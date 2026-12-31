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
use crate::field::Kind;
use crate::sink::Sink;
use crate::{extra_field, flow_field};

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
/// a [`Producer`]; once every producer is dropped the channel closes, the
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
    /// so the ingest threads only decode. `extra` are the kinds of the
    /// extra fields; `written` counts the flows handed to the sink.
    pub fn spawn(
        sink: Sink,
        extra: Vec<Kind>,
        enrichment: EnrichmentEngine,
        written: Counter,
    ) -> io::Result<Self> {
        let discard = sink.serialization() == Serialization::Discard;
        let (tx, rx) = mpsc::sync_channel::<Chunk>(PIPELINE_DEPTH);
        // Returns once the channel is closed (ingest ended) and the output
        // is finished; for parquet that includes the footer.
        let handle = thread::Builder::new()
            .name("encoder".into())
            .spawn(move || encoder_loop(rx, sink, &extra, &enrichment, &written))?;
        Ok(Self {
            tx,
            handle,
            discard,
        })
    }

    /// An ingest thread's end of the pipeline.
    pub fn producer(&self) -> Producer {
        Producer {
            tx: self.tx.clone(),
            flows: Vec::with_capacity(CHUNK_RECORDS),
            raw: Vec::new(),
            raw_records: 0,
            raw_flows: 0,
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

/// Batches records into chunks and hands them to the encoder thread over
/// the bounded channel. Dropping it flushes what is buffered.
pub struct Producer {
    tx: mpsc::SyncSender<Chunk>,
    flows: Vec<CommonFlow>,
    raw: Vec<u8>,
    raw_records: usize,
    raw_flows: usize,
    discard: bool,
    /// When the first record of the current chunk arrived.
    chunk_started: Instant,
}

impl Producer {
    /// Queue the flows `decode` adds to the chunk; sends to the encoder once
    /// a chunk is full or has waited long enough, so a slow trickle is not
    /// held back.
    pub fn push<T>(
        &mut self,
        decode: impl FnOnce(&mut Vec<CommonFlow>) -> T,
    ) -> Result<T, EncoderGone> {
        self.start_chunk();
        let decoded = decode(&mut self.flows);
        self.send_if_ready(self.flows.len() >= CHUNK_RECORDS)?;
        Ok(decoded)
    }

    /// Queue a raw packet as one JSON line.
    pub fn push_raw<T: Serialize + ?Sized>(
        &mut self,
        record: &T,
        flows: usize,
    ) -> Result<(), EncoderGone> {
        self.start_chunk();
        if !self.discard {
            serde_json::to_writer(&mut self.raw, record).expect("packet types serialize");
            self.raw.push(b'\n');
        }
        self.raw_records += 1;
        self.raw_flows += flows;
        self.send_if_ready(self.raw_records >= CHUNK_RECORDS || self.raw.len() >= CHUNK_RAW_BYTES)
    }

    fn start_chunk(&mut self) {
        if self.flows.is_empty() && self.raw_records == 0 {
            self.chunk_started = Instant::now();
        }
    }

    fn send_if_ready(&mut self, full: bool) -> Result<(), EncoderGone> {
        if full {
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
        if !self.flows.is_empty() {
            let full = std::mem::replace(&mut self.flows, Vec::with_capacity(CHUNK_RECORDS));
            self.send(Chunk::Flows(full))?;
        }
        if self.raw_records > 0 {
            let lines = std::mem::take(&mut self.raw);
            let flows = std::mem::take(&mut self.raw_flows);
            self.raw_records = 0;
            self.send(Chunk::Raw { lines, flows })?;
        }
        Ok(())
    }

    fn send(&self, chunk: Chunk) -> Result<(), EncoderGone> {
        self.tx.send(chunk).map_err(|_| EncoderGone)
    }
}

impl Drop for Producer {
    fn drop(&mut self) {
        // A dead encoder is reported when the pipeline is drained.
        let _ = self.flush();
    }
}

/// The encoder thread's body: drains chunks until every sender is gone,
/// then finishes the output; it ends before that only when the output is
/// closed. Rotation is checked per chunk and on the flush deadline, so an
/// idle pipeline still closes its window on time.
///
/// A flow is written as a row of values: of its own fields, of the extra
/// fields, which are of the kinds `extra`, and of the enrichment's.
fn encoder_loop(
    rx: Receiver<Chunk>,
    mut sink: Sink,
    extra: &[Kind],
    enrichment: &EnrichmentEngine,
    written: &Counter,
) -> io::Result<()> {
    let fields = flow_field::COUNT + extra.len() + enrichment.output_fields().len();
    let mut timer = FlushTimer::new(FLUSH_INTERVAL);

    loop {
        match rx.recv_timeout(timer.remaining()) {
            Ok(chunk) => {
                sink.rotate_if_due(Timestamp::now());
                match chunk {
                    Chunk::Flows(flows) => {
                        let tables = enrichment.snapshot();
                        // Made for each chunk: its values borrow from the
                        // chunk's flows and from the tables.
                        let mut row = vec![None; fields];
                        for flow in &flows {
                            let (known, enriched) =
                                row.split_at_mut(flow_field::COUNT + extra.len());
                            let (own, extra_values) = known
                                .split_first_chunk_mut()
                                .expect("the flow's own fields are first");
                            flow_field::read(flow, own);
                            extra_field::read(flow, extra, extra_values);
                            tables.enrich(known, enriched);
                            sink.write(&row)?;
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
