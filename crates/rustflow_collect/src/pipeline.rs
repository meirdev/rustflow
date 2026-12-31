//! The pipeline between the ingest threads and the encoder thread: decoded
//! flows, or raw packets already serialized, cross it in chunks.

use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::time::{Duration, Instant};
use std::{io, thread};

use jiff::Timestamp;
use prometheus_client::metrics::counter::Counter;
use rustflow_core::common_flow::CommonFlow;
use serde::Serialize;

use crate::encoder::Serialization;
use crate::enrich::EnrichmentEngine;
use crate::sink::Sink;

/// How often buffered output is pushed out when flows trickle in too slowly
/// to fill the write buffer.
const FLUSH_INTERVAL: Duration = Duration::from_millis(250);

/// Records accumulated per channel send. Per-packet sends (mutex + condvar
/// per packet) measurably dominate the pipeline's overhead; chunking
/// amortizes them ~25x at 10 flows/packet.
const CHUNK_RECORDS: usize = 256;

/// A chunk of raw packets is also sent once its lines are this long: a
/// packet can be many kilobytes of JSON.
const CHUNK_RAW_BYTES: usize = 128 * 1024;

/// A partial chunk waits at most this long. It is also the ingest loop's
/// socket read timeout, so an idle loop wakes up to hand its chunk over.
pub const CHUNK_FLUSH_TIMEOUT: Duration = Duration::from_millis(100);

/// Depth of the ingest -> encoder channel, in chunks.
/// Deep enough to absorb encoder stalls (row-group flushes, file rotation)
/// without dropping, yet bounded by design: when the encoder truly falls
/// behind, ingest blocks, the socket buffer fills, and the kernel drops
/// (visibly in its counters) — memory can never grow without limit.
/// Worst case ~260k buffered flows or 128 MiB of raw packets, for which the
/// process was measured to take 200 to 250 MB.
const PIPELINE_DEPTH: usize = 1024;

/// What crosses the channel: decoded flows for `--format common`, or the
/// JSON lines the ingest thread wrote for `--format raw`.
enum Chunk {
    Flows(Vec<CommonFlow>),
    /// JSON lines, and the flows the packets they hold carry.
    Raw {
        lines: Vec<u8>,
        flows: usize,
    },
}

/// The encoder thread and the channel feeding it. Each ingest thread gets
/// a producer; once every producer is dropped the channel closes, the
/// encoder drains every queued chunk, finalizes the output, and `drain`
/// returns — so nothing decoded before shutdown is lost.
pub struct Pipeline {
    tx: mpsc::SyncSender<Chunk>,
    handle: thread::JoinHandle<io::Result<()>>,
    /// A discard sink never looks at raw bytes, so they are not produced.
    discard: bool,
}

impl Pipeline {
    /// Spawn the encoder thread: it owns enrichment + serialization + writing,
    /// so the ingest threads only decode. `written` counts the flows handed
    /// to the sink.
    pub fn spawn(sink: Sink, enrichment: EnrichmentEngine, written: Counter) -> io::Result<Self> {
        let discard = sink.serialization() == Serialization::Discard;
        let (tx, rx) = mpsc::sync_channel::<Chunk>(PIPELINE_DEPTH);
        // Returns once the channel is closed (ingest ended) and the output
        // is finished; for parquet that includes the footer.
        let handle = thread::Builder::new()
            .name("encoder".into())
            .spawn(move || encoder_loop(rx, sink, &enrichment, &written))?;
        Ok(Self {
            tx,
            handle,
            discard,
        })
    }

    /// An ingest thread's end of the pipeline, for flows.
    pub fn flows(&self) -> FlowProducer {
        FlowProducer {
            tx: self.tx.clone(),
            flows: Vec::with_capacity(CHUNK_RECORDS),
            chunk_started: Instant::now(),
        }
    }

    /// An ingest thread's end of the pipeline, for raw packets.
    pub fn packets(&self) -> PacketProducer {
        PacketProducer {
            tx: self.tx.clone(),
            lines: Vec::new(),
            packets: 0,
            flows: 0,
            discard: self.discard,
            chunk_started: Instant::now(),
        }
    }

    /// Close the channel and wait for the encoder to write everything out.
    /// Every producer must be gone by then, or this never returns.
    pub fn drain(self) -> io::Result<()> {
        let Self { tx, handle, .. } = self;
        drop(tx);
        handle
            .join()
            .unwrap_or_else(|_| Err(io::Error::other("encoder thread panicked")))
    }
}

/// The encoder thread is gone: it panicked, or its output was closed.
/// Nothing sent from here on would be written.
#[derive(Debug)]
pub struct EncoderGone;

/// Hands flows to the encoder thread over the bounded channel, a chunk at
/// a time. Dropping it flushes what is buffered.
pub struct FlowProducer {
    tx: mpsc::SyncSender<Chunk>,
    flows: Vec<CommonFlow>,
    /// When the first flow of the current chunk arrived.
    chunk_started: Instant,
}

impl FlowProducer {
    /// Queue the flows `decode` adds to the chunk; sends to the encoder once
    /// a chunk is full or has waited long enough, so a slow trickle is not
    /// held back.
    pub fn push<T>(
        &mut self,
        decode: impl FnOnce(&mut Vec<CommonFlow>) -> T,
    ) -> Result<T, EncoderGone> {
        if self.flows.is_empty() {
            self.chunk_started = Instant::now();
        }
        let decoded = decode(&mut self.flows);
        if self.flows.len() >= CHUNK_RECORDS {
            self.flush()?;
        } else {
            self.flush_if_due()?;
        }
        Ok(decoded)
    }

    fn flush_if_due(&mut self) -> Result<(), EncoderGone> {
        if self.chunk_started.elapsed() >= CHUNK_FLUSH_TIMEOUT {
            self.flush()?;
        }
        Ok(())
    }

    /// Send whatever is buffered, even a partial chunk (idle / shutdown).
    pub fn flush(&mut self) -> Result<(), EncoderGone> {
        if self.flows.is_empty() {
            return Ok(());
        }
        let flows = std::mem::replace(&mut self.flows, Vec::with_capacity(CHUNK_RECORDS));
        send(&self.tx, Chunk::Flows(flows))
    }
}

impl Drop for FlowProducer {
    fn drop(&mut self) {
        // A dead encoder is reported when the pipeline is drained.
        let _ = self.flush();
    }
}

/// Hands raw packets to the encoder thread as the JSON lines it writes, a
/// chunk at a time. Dropping it flushes what is buffered.
pub struct PacketProducer {
    tx: mpsc::SyncSender<Chunk>,
    lines: Vec<u8>,
    /// The packets of the current chunk, and the flows they carry.
    packets: usize,
    flows: usize,
    discard: bool,
    /// When the first packet of the current chunk arrived.
    chunk_started: Instant,
}

impl PacketProducer {
    /// Queue a packet, which carries `flows`, as one JSON line.
    pub fn push<T: Serialize + ?Sized>(
        &mut self,
        packet: &T,
        flows: usize,
    ) -> Result<(), EncoderGone> {
        if self.packets == 0 {
            self.chunk_started = Instant::now();
        }
        if !self.discard {
            serde_json::to_writer(&mut self.lines, packet).expect("packet types serialize");
            self.lines.push(b'\n');
        }
        self.packets += 1;
        self.flows += flows;
        if self.packets >= CHUNK_RECORDS || self.lines.len() >= CHUNK_RAW_BYTES {
            self.flush()
        } else {
            self.flush_if_due()
        }
    }

    /// Send what is buffered if it has waited long enough. A push does this
    /// itself; datagrams that give nothing to push must not hold it back.
    pub fn flush_if_due(&mut self) -> Result<(), EncoderGone> {
        if self.chunk_started.elapsed() >= CHUNK_FLUSH_TIMEOUT {
            self.flush()?;
        }
        Ok(())
    }

    /// Send whatever is buffered, even a partial chunk (idle / shutdown).
    pub fn flush(&mut self) -> Result<(), EncoderGone> {
        if self.packets == 0 {
            return Ok(());
        }
        let lines = std::mem::take(&mut self.lines);
        let flows = std::mem::take(&mut self.flows);
        self.packets = 0;
        send(&self.tx, Chunk::Raw { lines, flows })
    }
}

impl Drop for PacketProducer {
    fn drop(&mut self) {
        // A dead encoder is reported when the pipeline is drained.
        let _ = self.flush();
    }
}

fn send(tx: &mpsc::SyncSender<Chunk>, chunk: Chunk) -> Result<(), EncoderGone> {
    tx.send(chunk).map_err(|_| EncoderGone)
}

/// The encoder thread's body: drains chunks until every sender is gone,
/// then finishes the output; it ends before that only when the output is
/// closed. Rotation is checked per chunk and on the flush deadline, so an
/// idle pipeline still closes its window on time.
fn encoder_loop(
    rx: Receiver<Chunk>,
    mut sink: Sink,
    enrichment: &EnrichmentEngine,
    written: &Counter,
) -> io::Result<()> {
    let schema = sink.schema().cloned();
    let mut timer = FlushTimer::new(FLUSH_INTERVAL);

    loop {
        match rx.recv_timeout(timer.remaining()) {
            Ok(chunk) => {
                sink.rotate_if_due(Timestamp::now());
                match chunk {
                    Chunk::Flows(flows) => {
                        let schema = schema.as_ref().expect("flows go to a sink with a schema");
                        let tables = enrichment.snapshot();
                        // Made for each chunk: its values borrow from the
                        // chunk's flows and from the tables.
                        let mut row = schema.row();
                        for flow in &flows {
                            row.fill(flow, &tables);
                            sink.write(row.values())?;
                        }
                        written.inc_by(flows.len() as u64);
                    }
                    Chunk::Raw { lines, flows } => {
                        sink.write_raw(&lines)?;
                        written.inc_by(flows as u64);
                    }
                }
            }
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => break,
        }
        if timer.due() {
            sink.rotate_if_due(Timestamp::now());
            sink.flush()?;
        }
    }
    sink.finish()
}

/// A deadline that fires once per interval however often it is polled.
/// `recv_timeout(interval)` alone restarts its clock on every message, so a
/// steady trickle would never flush.
struct FlushTimer {
    next: Instant,
    interval: Duration,
}

impl FlushTimer {
    fn new(interval: Duration) -> Self {
        Self {
            next: Instant::now() + interval,
            interval,
        }
    }

    fn remaining(&self) -> Duration {
        self.next.saturating_duration_since(Instant::now())
    }

    fn due(&mut self) -> bool {
        let now = Instant::now();
        if now < self.next {
            return false;
        }
        // One interval after the previous deadline, so the cadence does not
        // drift under load; after a longer stall, one interval from now.
        let anchored = self.next + self.interval;
        self.next = if anchored > now {
            anchored
        } else {
            now + self.interval
        };
        true
    }
}
