//! The way from the ingest threads to the output: they fill chunks, which
//! the encoder thread enriches, encodes and writes.

use std::sync::mpsc::{self, Receiver, RecvTimeoutError, SyncSender};
use std::time::{Duration, Instant};
use std::{io, mem, thread};

use jiff::Timestamp;
use prometheus_client::metrics::counter::Counter;
use rustflow_core::common_flow::CommonFlow;

use crate::enrich::EnrichmentEngine;
use crate::shutdown::Shutdown;
use crate::sink::Sink;

/// How often buffered output is pushed out when flows trickle in too slowly
/// to fill the write buffer.
const FLUSH_INTERVAL: Duration = Duration::from_millis(250);

/// A chunk is sent once it has this many flows. Per-packet sends (mutex +
/// condvar per packet) measurably dominate the pipeline's overhead; chunking
/// amortizes them ~25x at 10 flows/packet.
const CHUNK_FLOWS: usize = 256;

/// Or once its lines are this long.
const CHUNK_BYTES: usize = 128 * 1024;

/// A partial chunk waits at most this long. It is also the ingest loop's
/// socket read timeout, so an idle loop wakes up to hand its chunk over.
pub const CHUNK_TIMEOUT: Duration = Duration::from_millis(100);

/// Depth of the ingest -> encoder channel, in chunks.
/// Deep enough to absorb encoder stalls (row-group flushes, file rotation)
/// without dropping, yet bounded by design: when the encoder truly falls
/// behind, ingest blocks, the socket buffer fills, and the kernel drops
/// (visibly in its counters) — memory can never grow without limit.
/// Worst case ~260k buffered flows or 128 MiB of raw packets, for which the
/// process was measured to take 200 to 250 MB.
const PIPELINE_DEPTH: usize = 1024;

/// What crosses to the encoder thread at once.
#[derive(Default)]
pub struct Chunk {
    /// For `--format common`.
    pub flows: Vec<CommonFlow>,
    /// For `--format raw`: packets as the JSON lines to write.
    pub lines: Vec<u8>,
    /// How many flows are in either.
    pub flow_count: usize,
}

impl Chunk {
    fn is_empty(&self) -> bool {
        self.flow_count == 0 && self.lines.is_empty()
    }

    fn is_full(&self) -> bool {
        self.flows.len() >= CHUNK_FLOWS || self.lines.len() >= CHUNK_BYTES
    }
}

/// An ingest thread's end of the pipeline.
pub struct Producer {
    /// Filled by the thread, and sent by the methods here.
    pub chunk: Chunk,
    /// When the chunk got its first content.
    started: Option<Instant>,
    tx: SyncSender<Chunk>,
    shutdown: Shutdown,
}

impl Producer {
    /// Sends the chunk if it is full or has waited long enough, so that a
    /// slow trickle is not held back.
    pub fn send_if_due(&mut self) {
        if self.chunk.is_empty() {
            return;
        }
        let started = self.started.get_or_insert_with(Instant::now);
        if self.chunk.is_full() || started.elapsed() >= CHUNK_TIMEOUT {
            self.send();
        }
    }

    /// Sends what the chunk has. The encoder thread is gone when that fails:
    /// it panicked, or its output was closed. Nothing would be written from
    /// then on, so the inputs are ended; [`Pipeline::finish`] has the error.
    pub fn send(&mut self) {
        if self.chunk.is_empty() {
            return;
        }
        self.started = None;
        // The next one is likely to need as much memory, which saves growing
        // to it.
        let next = Chunk {
            flows: Vec::with_capacity(self.chunk.flows.len()),
            lines: Vec::with_capacity(self.chunk.lines.len()),
            flow_count: 0,
        };
        if self.tx.send(mem::replace(&mut self.chunk, next)).is_err() {
            self.shutdown.request();
        }
    }
}

/// The encoder thread and the channel feeding it.
pub struct Pipeline {
    tx: SyncSender<Chunk>,
    encoder: thread::JoinHandle<io::Result<()>>,
}

impl Pipeline {
    /// `written` counts the flows handed to the sink.
    pub fn spawn(sink: Sink, enrichment: EnrichmentEngine, written: Counter) -> io::Result<Self> {
        let (tx, rx) = mpsc::sync_channel(PIPELINE_DEPTH);
        let encoder = thread::Builder::new()
            .name("encoder".into())
            .spawn(move || encode(&rx, sink, &enrichment, &written))?;
        Ok(Self { tx, encoder })
    }

    pub fn producer(&self, shutdown: Shutdown) -> Producer {
        Producer {
            chunk: Chunk::default(),
            started: None,
            tx: self.tx.clone(),
            shutdown,
        }
    }

    /// Waits for the encoder thread to write everything that was sent.
    /// Every producer must be gone by then, or this never returns.
    pub fn finish(self) -> io::Result<()> {
        drop(self.tx);
        self.encoder
            .join()
            .unwrap_or_else(|_| Err(io::Error::other("encoder thread panicked")))
    }
}

/// Writes chunks until every producer is gone, then finishes the output; it
/// ends before that only when the output is closed. Rotation is also checked
/// at every flush, so an idle pipeline still closes its window on time.
fn encode(
    rx: &Receiver<Chunk>,
    mut sink: Sink,
    enrichment: &EnrichmentEngine,
    written: &Counter,
) -> io::Result<()> {
    let schema = sink.schema().clone();
    let mut flushed = Instant::now();
    loop {
        let received = rx.recv_timeout(FLUSH_INTERVAL.saturating_sub(flushed.elapsed()));
        sink.rotate_if_due(Timestamp::now());
        match received {
            Ok(chunk) => {
                let tables = enrichment.snapshot();
                // Made for each chunk: its values borrow from the chunk's
                // flows and from the tables.
                let mut row = schema.row();
                sink.write(|stream| {
                    stream.write_raw(&chunk.lines);
                    for flow in &chunk.flows {
                        row.fill(flow, &tables);
                        stream.write(row.values());
                    }
                })?;
                written.inc_by(chunk.flow_count as u64);
            }
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => return sink.finish(),
        }
        if flushed.elapsed() >= FLUSH_INTERVAL {
            sink.flush()?;
            flushed = Instant::now();
        }
    }
}
