//! Where the encoded flows go: a stream, or a tree of files.

mod errors;
mod file;
mod metrics;
mod tree;

use std::io::{self, ErrorKind, Write};
use std::path::PathBuf;

use errors::SinkErrors;
use jiff::Timestamp;
use log::warn;
use metrics::CountingWriter;
pub use metrics::OutputMetrics;
use prometheus_client::metrics::counter::Counter;
use rustflow_core::common_flow::CommonFlow;
use tree::Tree;
pub use tree::{LEVEL_3_MINUTES, Layout, MAX_PARTITION_LEVEL, Partitioning, TreeConfig};

use crate::encoder::{Encoder, Serialization};
use crate::field::Value;
use crate::schema::Schema;

/// Where the output goes, as the arguments say.
#[derive(Clone, Debug)]
pub enum Output {
    Stdout,
    File(PathBuf),
    /// Files in a directory, a new one every interval.
    Tree(TreeConfig),
}

/// How flows are encoded, for a tree to open an encoder for each file.
struct Encoding {
    serialization: Serialization,
    schema: Schema,
    /// Counts the bytes written.
    bytes: Counter,
}

impl Encoding {
    fn open(&self, out: impl Write + Send + 'static) -> io::Result<Box<dyn Encoder>> {
        let out = CountingWriter::new(out, self.bytes.clone());
        self.serialization.open(Box::new(out), &self.schema)
    }
}

/// The encoder thread's output. What could not be written is lost, and the
/// next write tries again: errors are counted and logged here, and returned
/// only when no write can succeed any more.
pub struct Sink {
    serialization: Serialization,
    stdout: bool,
    target: Target,
    errors: SinkErrors,
}

enum Target {
    /// Stdout or one file, until the end.
    Stream(Box<dyn Encoder>),
    Tree(Box<Tree>),
}

impl Target {
    /// The encoder to write to.
    fn encoder(&mut self) -> io::Result<&mut dyn Encoder> {
        match self {
            Self::Stream(encoder) => Ok(&mut **encoder),
            Self::Tree(tree) => tree.encoder(),
        }
    }
}

impl Sink {
    /// Creates the output's first file, so that a bad path fails at startup.
    pub fn open(
        output: Output,
        mut serialization: Serialization,
        schema: Schema,
        metrics: &OutputMetrics,
    ) -> io::Result<Self> {
        let stdout = matches!(output, Output::Stdout);
        if serialization == Serialization::Parquet && stdout {
            warn!("Parquet cannot stream to stdout; writing an Arrow IPC stream instead");
            serialization = Serialization::ArrowIpc;
        }
        let encoding = Encoding {
            serialization,
            schema,
            bytes: metrics.bytes.clone(),
        };
        let target = match output {
            // Not even an empty file is written.
            _ if serialization == Serialization::Discard => {
                Target::Stream(encoding.open(io::sink())?)
            }
            Output::Stdout => Target::Stream(encoding.open(io::stdout())?),
            Output::File(path) => Target::Stream(encoding.open(file::create(&path)?)?),
            Output::Tree(config) => {
                let tree = Tree::open(config, encoding, metrics, Timestamp::now())?;
                Target::Tree(Box::new(tree))
            }
        };
        Ok(Self {
            serialization,
            stdout,
            target,
            errors: SinkErrors::new(metrics),
        })
    }

    pub fn serialization(&self) -> Serialization {
        self.serialization
    }

    /// Writes `flow` with `added`, its value for each of the added fields.
    pub fn write(&mut self, flow: &CommonFlow, added: &[Option<Value<'_>>]) -> io::Result<()> {
        let encoder = self.target.encoder();
        let written = encoder.and_then(|encoder| encoder.encode(flow, added));
        self.observe(written)
    }

    /// Writes packets already serialized as JSON lines.
    pub fn write_raw(&mut self, lines: &[u8]) -> io::Result<()> {
        let encoder = self.target.encoder();
        let written = encoder.and_then(|encoder| encoder.write_raw(lines));
        self.observe(written)
    }

    /// Ends the current file of a tree if `now` is outside its interval.
    pub fn rotate_if_due(&mut self, now: Timestamp) {
        if let Target::Tree(tree) = &mut self.target {
            self.errors.rotate(tree.rotate_if_due(now));
        }
    }

    pub fn flush(&mut self) -> io::Result<()> {
        let flushed = match &mut self.target {
            Target::Stream(encoder) => encoder.flush(),
            Target::Tree(tree) => tree.flush(),
        };
        self.observe(flushed)
    }

    fn observe(&mut self, result: io::Result<()>) -> io::Result<()> {
        match result {
            // As with `| head`. Only on stdout: a named pipe given as the
            // output file can get another reader.
            Err(e) if self.stdout && e.kind() == ErrorKind::BrokenPipe => {
                Err(io::Error::new(e.kind(), "stdout was closed by its reader"))
            }
            result => {
                self.errors.write(result);
                Ok(())
            }
        }
    }

    /// Ends the output, and waits for the work on a tree's files to
    /// complete.
    pub fn finish(self) -> io::Result<()> {
        match self.target {
            Target::Stream(mut encoder) => encoder.finish(),
            Target::Tree(tree) => tree.finish(),
        }
    }
}
