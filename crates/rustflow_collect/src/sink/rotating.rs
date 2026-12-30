use std::io;
use std::ops::Range;

use jiff::Timestamp;
use rustflow_core::common_flow::CommonFlow;

use super::Serialization;
use super::destination::{Destination, Opened, PendingRename};
use super::encoder::Encoder;
use super::expire::Expirer;
use super::hook::{FileHook, Job};
use super::metrics::{CountingWriter, OutputMetrics};
use crate::field::Value;
use crate::schema::Schema;

/// A [`Destination`] plus the encoder for its current window.
pub struct RotatingSink {
    serialization: Serialization,
    destination: Destination,
    schema: Schema,
    metrics: OutputMetrics,
    /// `None` after a rotation until the next write, so an idle interval
    /// leaves no empty file behind.
    current: Option<Window>,
    hook: Option<FileHook>,
    expirer: Option<Expirer>,
}

struct Window {
    encoder: Box<dyn Encoder>,
    pending: Option<PendingRename>,
    /// The Unix time the file is for; `None` when all of it.
    time: Option<Range<i64>>,
    /// Whether it holds anything besides a header.
    written: bool,
}

impl Window {
    /// Finishes the stream, then gives the file its final name. The rename
    /// happens even when finishing failed: a truncated window is worth more
    /// than one hidden behind a `.tmp` name. A file nothing was written to
    /// is removed.
    fn close(mut self, hook: Option<&FileHook>) -> io::Result<()> {
        let finished = self.encoder.finish();
        let Some(pending) = self.pending else {
            return finished;
        };
        if !self.written {
            return finished.and(pending.discard());
        }
        let window = pending.window();
        // Only a complete file is handed to the command.
        let path = finished.and(pending.commit())?;
        if let Some(hook) = hook {
            hook.run(Job { path, window });
        }
        Ok(())
    }
}

impl RotatingSink {
    pub fn serialization(&self) -> Serialization {
        self.serialization
    }

    pub fn open(
        serialization: Serialization,
        destination: Destination,
        schema: Schema,
        metrics: OutputMetrics,
    ) -> io::Result<Self> {
        Self::open_at(
            serialization,
            destination,
            schema,
            metrics,
            Timestamp::now(),
        )
    }

    /// The first window is opened right away, so a bad path fails at startup.
    pub fn open_at(
        serialization: Serialization,
        destination: Destination,
        schema: Schema,
        metrics: OutputMetrics,
        now: Timestamp,
    ) -> io::Result<Self> {
        let mut sink = Self {
            serialization,
            destination,
            schema,
            metrics,
            current: None,
            hook: None,
            expirer: None,
        };
        sink.current = Some(sink.open_window(now)?);
        Ok(sink)
    }

    /// Runs `hook` for every file this sink completes.
    pub fn with_hook(mut self, hook: FileHook) -> Self {
        self.hook = Some(hook);
        self
    }

    /// Removes old files from the tree while this sink lives.
    pub fn with_expirer(mut self, expirer: Expirer) -> Self {
        self.expirer = Some(expirer);
        self
    }

    fn open_window(&self, now: Timestamp) -> io::Result<Window> {
        let Opened {
            writer,
            pending,
            window,
        } = self.destination.open_for(now)?;
        let writer = Box::new(CountingWriter::new(writer, self.metrics.bytes.clone()));
        let encoder = self.serialization.open(writer, &self.schema)?;
        Ok(Window {
            encoder,
            pending,
            time: window,
            written: false,
        })
    }

    /// The window to write to.
    fn window(&mut self) -> io::Result<&mut Window> {
        if self.current.is_none() {
            let window = self.open_window(Timestamp::now())?;
            self.current = Some(window);
        }
        let window = self.current.as_mut().expect("opened above");
        if !window.written {
            window.written = true;
            if window.pending.is_some() {
                self.metrics.files.inc();
            }
        }
        Ok(window)
    }

    pub fn write(&mut self, flow: &CommonFlow, added: &[Option<Value<'_>>]) -> io::Result<()> {
        self.window()?.encoder.encode(flow, added)
    }

    pub fn write_raw(&mut self, lines: &[u8]) -> io::Result<()> {
        self.window()?.encoder.write_raw(lines)
    }

    /// Closes the current window if `now` is past it, or before it since the
    /// clock was set back; the next window opens on the next write.
    /// `Ok(false)` when nothing was due.
    pub fn rotate_if_due(&mut self, now: Timestamp) -> io::Result<bool> {
        let Some(time) = self.current.as_ref().and_then(|w| w.time.as_ref()) else {
            return Ok(false);
        };
        if time.contains(&now.as_second()) {
            return Ok(false);
        }
        if let Some(previous) = self.current.take() {
            previous.close(self.hook.as_ref())?;
        }
        Ok(true)
    }

    pub fn flush(&mut self) -> io::Result<()> {
        match &mut self.current {
            Some(window) => window.encoder.flush(),
            None => Ok(()),
        }
    }

    /// Ends the stream, gives a rotated file its final name, and waits for
    /// the `-x` commands still queued and for a sweep of old files in
    /// progress.
    pub fn finish(mut self) -> io::Result<()> {
        let result = match self.current.take() {
            Some(window) => window.close(self.hook.as_ref()),
            None => Ok(()),
        };
        if let Some(hook) = self.hook.take() {
            hook.finish();
        }
        if let Some(expirer) = self.expirer.take() {
            expirer.finish();
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sink::layout::tests::plain;

    #[test]
    fn a_window_ends_when_the_clock_is_set_back_before_it() {
        let dir = tempfile::tempdir().unwrap();
        let destination = Destination::Partitioned {
            layout: plain(dir.path()),
            interval_secs: 3600,
        };
        let time = |seconds| Timestamp::from_second(seconds).unwrap();
        let mut sink = RotatingSink::open_at(
            Serialization::Ndjson,
            destination,
            Schema::new(&[]).unwrap(),
            OutputMetrics::default(),
            time(7200),
        )
        .unwrap();

        assert!(!sink.rotate_if_due(time(7200)).unwrap());
        assert!(!sink.rotate_if_due(time(10799)).unwrap());
        assert!(sink.rotate_if_due(time(7199)).unwrap());
    }
}
