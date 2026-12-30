use std::fs::File;
use std::io::{self, Write};
use std::ops::Range;
use std::path::{Path, PathBuf};

use jiff::Timestamp;

use super::layout::Layout;

/// Where bytes go. Knows about paths, temporary names, and renames, and
/// nothing about formats.
#[derive(Clone, Debug)]
pub enum Destination {
    Stdout,
    File(PathBuf),
    /// One file per interval window, named by the layout.
    Partitioned {
        layout: Layout,
        interval_secs: i64,
    },
    Null,
}

pub struct Opened {
    pub writer: Box<dyn Write + Send>,
    pub pending: Option<PendingRename>,
    /// The Unix time the file is for; `None` when all of it.
    pub window: Option<Range<i64>>,
}

/// A file being written under a temporary name. It gets its final,
/// glob-visible name once it is complete, or when it is dropped, so a
/// panic on the writing thread does not hide the file.
///
/// The final name is never taken from an existing file: a restart inside
/// an interval window, or two collectors sharing a tree, produce
/// `flows-X-1.parquet`, `flows-X-2.parquet`, ... next to `flows-X.parquet`.
#[derive(Debug)]
pub struct PendingRename {
    tmp: PathBuf,
    final_path: PathBuf,
    /// Start of the window the file holds.
    window: Timestamp,
    committed: bool,
}

impl PendingRename {
    /// Returns the name the file ended up with.
    pub fn commit(mut self) -> io::Result<PathBuf> {
        self.committed = true;
        self.claim()
    }

    /// Removes the file.
    pub fn discard(mut self) -> io::Result<()> {
        self.committed = true;
        std::fs::remove_file(&self.tmp)
    }

    fn claim(&self) -> io::Result<PathBuf> {
        claim_final_name(&self.tmp, &self.final_path).map_err(|e| {
            io::Error::new(
                e.kind(),
                format!(
                    "moving {} to {}: {e}",
                    self.tmp.display(),
                    self.final_path.display()
                ),
            )
        })
    }

    pub fn window(&self) -> Timestamp {
        self.window
    }
}

impl Drop for PendingRename {
    fn drop(&mut self) {
        if !self.committed {
            let _ = self.claim();
        }
    }
}

/// How many `-N` suffixes to try before giving up on a window.
const MAX_NAME_ATTEMPTS: u32 = 1000;

/// Moves `tmp` to `wanted`, or to the first free `wanted-N`, without ever
/// replacing a file. A hard link fails when the target exists, unlike
/// `rename`, which makes the claim atomic. File systems without hard links
/// fall back to a check-then-rename.
fn claim_final_name(tmp: &Path, wanted: &Path) -> io::Result<PathBuf> {
    for candidate in candidates(wanted) {
        match std::fs::hard_link(tmp, &candidate) {
            Ok(()) => {
                std::fs::remove_file(tmp)?;
                return Ok(candidate);
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(_) if candidate.exists() => {}
            Err(_) => {
                std::fs::rename(tmp, &candidate)?;
                return Ok(candidate);
            }
        }
    }
    Err(io::Error::other(format!(
        "no free name after {MAX_NAME_ATTEMPTS} attempts"
    )))
}

fn candidates(wanted: &Path) -> impl Iterator<Item = PathBuf> + '_ {
    let stem = wanted
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "output".to_string());
    let extension = wanted
        .extension()
        .map(|e| format!(".{}", e.to_string_lossy()))
        .unwrap_or_default();

    std::iter::once(wanted.to_path_buf()).chain(
        (1..MAX_NAME_ATTEMPTS)
            .map(move |n| wanted.with_file_name(format!("{stem}-{n}{extension}"))),
    )
}

impl Destination {
    /// Opens the stream for the window containing `now`.
    pub fn open_for(&self, now: Timestamp) -> io::Result<Opened> {
        match self {
            Destination::Stdout => Ok(Opened {
                writer: Box::new(io::stdout()),
                pending: None,
                window: None,
            }),
            Destination::Null => Ok(Opened {
                writer: Box::new(io::sink()),
                pending: None,
                window: None,
            }),
            Destination::File(path) => Ok(Opened {
                writer: Box::new(create(path)?),
                pending: None,
                window: None,
            }),
            Destination::Partitioned {
                layout,
                interval_secs,
            } => {
                // Windows are aligned to the epoch so file names land on
                // round boundaries, e.g. the top of every hour for `1h`.
                let window_start = now.as_second().div_euclid(*interval_secs) * interval_secs;
                let stamp = Timestamp::from_second(window_start).unwrap_or(now);
                let final_path = layout.path_for(stamp);
                let (file, tmp) = create_temporary(&final_path)?;
                Ok(Opened {
                    writer: Box::new(file),
                    pending: Some(PendingRename {
                        tmp,
                        final_path,
                        window: stamp,
                        committed: false,
                    }),
                    window: Some(window_start..window_start + interval_secs),
                })
            }
        }
    }
}

fn create(path: &Path) -> io::Result<File> {
    create_parent(path)?;
    File::create(path).map_err(|e| cannot_create(path, &e))
}

fn create_parent(path: &Path) -> io::Result<()> {
    match path.parent() {
        Some(parent) => std::fs::create_dir_all(parent).map_err(|e| cannot_create(parent, &e)),
        None => Ok(()),
    }
}

fn cannot_create(path: &Path, error: &io::Error) -> io::Error {
    let message = format!("cannot create {}: {error}", path.display());
    io::Error::new(error.kind(), message)
}

/// `flows-X.parquet` is written as `.flows-X.parquet.<number>.tmp` in the
/// same directory, so the final move is atomic and `*.parquet` globs skip
/// it. The number is the process ID, or the next that no file has: in
/// containers, collectors that share a tree can all be process 1.
fn create_temporary(final_path: &Path) -> io::Result<(File, PathBuf)> {
    let name = final_path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "output".to_string());

    create_parent(final_path)?;
    let mut number = std::process::id();
    loop {
        let path = final_path.with_file_name(format!(".{name}.{number}.tmp"));
        match File::create_new(&path) {
            Ok(file) => return Ok((file, path)),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => number = number.wrapping_add(1),
            Err(e) => return Err(cannot_create(&path, &e)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sink::layout::tests::plain;

    #[test]
    fn two_files_of_one_window_are_kept_apart() {
        let dir = tempfile::tempdir().unwrap();
        let destination = Destination::Partitioned {
            layout: plain(dir.path()),
            interval_secs: 3600,
        };
        let opened = [(); 2].map(|()| destination.open_for(Timestamp::UNIX_EPOCH).unwrap());

        let mut written = Vec::new();
        for (text, mut opened) in ["one", "two"].into_iter().zip(opened) {
            opened.writer.write_all(text.as_bytes()).unwrap();
            let path = opened.pending.unwrap().commit().unwrap();
            written.push(std::fs::read_to_string(path).unwrap());
        }
        assert_eq!(written, ["one", "two"]);
    }
}
