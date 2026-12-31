//! The output with `--interval`: a tree of files, each for a window of time.

mod expire;
mod hook;
mod layout;

use std::io;
use std::ops::Range;
use std::time::Duration;

use expire::{Expirer, Expiry};
use hook::{FileHook, Job};
use jiff::Timestamp;
pub use layout::{LEVEL_3_MINUTES, Layout, MAX_PARTITION_LEVEL, Partitioning};

use super::file::PendingRename;
use super::stream::Stream;
use super::{Encoding, OutputMetrics};

/// A tree as the arguments describe it.
#[derive(Clone, Debug)]
pub struct TreeConfig {
    pub layout: Layout,
    /// Run for every completed file.
    pub exec: Option<String>,
    /// Remove files this long after their interval ended.
    pub expire: Option<Duration>,
    /// Run for every file `expire` removes.
    pub expire_exec: Option<String>,
}

pub struct Tree {
    layout: Layout,
    encoding: Encoding,
    metrics: OutputMetrics,
    /// `None` after a rotation until the next write, so an idle interval
    /// leaves no empty file behind.
    current: Option<Current>,
    hook: Option<FileHook>,
    expirer: Option<Expirer>,
}

/// The file being written.
struct Current {
    stream: Stream,
    file: PendingRename,
    window: Range<Timestamp>,
    /// Whether it holds anything besides a header.
    written: bool,
}

impl Current {
    fn open(layout: &Layout, encoding: &Encoding, now: Timestamp) -> io::Result<Self> {
        let window = layout.window(now);
        let (out, file) = PendingRename::create(layout.path_for(window.start))?;
        Ok(Self {
            stream: encoding.start(out),
            file,
            window,
            written: false,
        })
    }

    /// Finishes the stream, then gives the file its final name. The rename
    /// happens even when finishing failed: a truncated window is worth more
    /// than one hidden behind a `.tmp` name. A file nothing was written to
    /// is removed.
    fn close(mut self, hook: Option<&FileHook>) -> io::Result<()> {
        let finished = self.stream.finish();
        if !self.written {
            return finished.and(self.file.discard());
        }
        // Only a complete file is handed to the command.
        let path = finished.and(self.file.commit())?;
        if let Some(hook) = hook {
            hook.run(Job {
                path,
                window: self.window.start,
            });
        }
        Ok(())
    }
}

impl Tree {
    /// The first file is opened right away, so a bad path fails at startup.
    pub fn open(
        config: TreeConfig,
        encoding: Encoding,
        metrics: &OutputMetrics,
        now: Timestamp,
    ) -> io::Result<Self> {
        let layout = config.layout;
        let hook = |option, command: Option<String>| {
            command
                .map(|command| FileHook::spawn(option, &command, &layout.root, metrics))
                .transpose()
        };
        // Before the first file, so that a command that cannot run leaves
        // none.
        let exec = hook("-x", config.exec)?;
        let expire_exec = hook("--expire-exec", config.expire_exec)?;

        let current = Current::open(&layout, &encoding, now)?;
        let expirer = config
            .expire
            .map(|max_age| {
                let expiry = Expiry {
                    layout: layout.clone(),
                    max_age,
                    hook: expire_exec,
                    metrics: metrics.clone(),
                };
                Expirer::spawn(expiry)
            })
            .transpose()?;
        Ok(Self {
            layout,
            encoding,
            metrics: metrics.clone(),
            current: Some(current),
            hook: exec,
            expirer,
        })
    }

    /// The stream of the file to write to, for a write.
    pub fn stream(&mut self) -> io::Result<&mut Stream> {
        if self.current.is_none() {
            let current = Current::open(&self.layout, &self.encoding, Timestamp::now())?;
            self.current = Some(current);
        }
        let current = self.current.as_mut().expect("opened above");
        if !current.written {
            current.written = true;
            self.metrics.files.inc();
        }
        Ok(&mut current.stream)
    }

    /// Closes the current file if `now` is past its window, or before it
    /// since the clock was set back; the next file opens on the next write.
    /// `Ok(false)` when nothing was due.
    pub fn rotate_if_due(&mut self, now: Timestamp) -> io::Result<bool> {
        let Some(ended) = self.current.take_if(|file| !file.window.contains(&now)) else {
            return Ok(false);
        };
        ended.close(self.hook.as_ref())?;
        Ok(true)
    }

    pub fn flush(&mut self) -> io::Result<()> {
        match &mut self.current {
            Some(current) => current.stream.flush(),
            None => Ok(()),
        }
    }

    /// Closes the current file, then waits for the `-x` commands still
    /// queued and for a sweep of old files in progress.
    pub fn finish(self) -> io::Result<()> {
        let result = match self.current {
            Some(current) => current.close(self.hook.as_ref()),
            None => Ok(()),
        };
        if let Some(hook) = self.hook {
            hook.finish();
        }
        if let Some(expirer) = self.expirer {
            expirer.finish();
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::encoder::Serialization;
    use crate::schema::Schema;

    #[test]
    fn a_window_ends_when_the_clock_is_set_back_before_it() {
        let dir = tempfile::tempdir().unwrap();
        let config = TreeConfig {
            layout: Layout {
                interval: Duration::from_secs(3600),
                ..layout::tests::plain(dir.path())
            },
            exec: None,
            expire: None,
            expire_exec: None,
        };
        let metrics = OutputMetrics::default();
        let encoding = Encoding {
            serialization: Serialization::Ndjson,
            schema: Schema::new(&[], &[]).unwrap(),
            bytes: metrics.bytes.clone(),
        };
        let time = |seconds| Timestamp::from_second(seconds).unwrap();
        let mut tree = Tree::open(config, encoding, &metrics, time(7200)).unwrap();

        assert!(!tree.rotate_if_due(time(7200)).unwrap());
        assert!(!tree.rotate_if_due(time(10799)).unwrap());
        assert!(tree.rotate_if_due(time(7199)).unwrap());
    }
}
