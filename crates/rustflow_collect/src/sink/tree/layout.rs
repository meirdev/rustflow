//! How a rotated output tree is laid out: where the file of a window goes,
//! and which files and directories in it are the collector's own.

use std::fs;
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::time::Duration;

use jiff::Timestamp;
use jiff::civil::DateTime;
use jiff::tz::TimeZone;

pub const MAX_PARTITION_LEVEL: u8 = 3;

/// Directory resolution, in minutes, of the deepest partitioning level.
pub const LEVEL_3_MINUTES: u32 = 5;

/// How partition directories are named.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Partitioning {
    /// `2026/08/27/12/00`: one directory per date part.
    Plain,
    /// `date=2026-08-27/hour=12/minute=00`: the Hive convention, which
    /// query engines read as columns and prune by.
    Hive,
}

impl Partitioning {
    /// The directories of a level, as a time format.
    fn format(self, level: u8) -> &'static str {
        match (self, level) {
            (_, 0) => "",
            (Self::Plain, 1) => "%Y/%m/%d",
            (Self::Plain, 2) => "%Y/%m/%d/%H",
            (Self::Plain, _) => "%Y/%m/%d/%H/%M",
            (Self::Hive, 1) => "date=%Y-%m-%d",
            (Self::Hive, 2) => "date=%Y-%m-%d/hour=%H",
            (Self::Hive, _) => "date=%Y-%m-%d/hour=%H/minute=%M",
        }
    }

    /// When the period of the partition directory `path` starts, as Unix
    /// time. `path` is relative to the root, and of any level; `None` if it
    /// is not a partition directory.
    fn start(self, path: &str) -> Option<i64> {
        let first = match self {
            Self::Plain => "0000/01/01/00/00",
            Self::Hive => "date=0000-01-01/hour=00/minute=00",
        };
        let format = self.format(MAX_PARTITION_LEVEL);
        let deepest = format!("{path}{}", first.get(path.len()..)?);
        let start = DateTime::strptime(format, deepest).ok()?;
        // `2026/1` was completed to `2026/11/01`, which is not inside it.
        let inside = Path::new(&start.strftime(format).to_string()).starts_with(path);
        let minute = u32::from(start.minute().unsigned_abs());
        let in_steps = minute.is_multiple_of(LEVEL_3_MINUTES);
        (inside && in_steps).then_some(TimeZone::UTC.to_timestamp(start).ok()?.as_second())
    }
}

/// The window start as it appears in a rotated file's name.
pub const STAMP_FORMAT: &str = "%Y%m%dT%H%M%SZ";

/// One output tree, as `--output`, `--prefix`, `--serialization`,
/// `--interval`, `--level` and `--hive` describe it. Files are recognised by
/// name alone: see [`Layout::name`].
#[derive(Clone, Debug)]
pub struct Layout {
    pub root: PathBuf,
    pub prefix: String,
    pub extension: String,
    /// How long the window of a file is, in whole seconds.
    pub interval: Duration,
    pub level: u8,
    pub partitioning: Partitioning,
}

/// A file of the tree.
#[derive(Debug)]
pub struct Entry {
    pub path: PathBuf,
    /// Start of the window the file holds, from its name.
    pub window: Timestamp,
    /// Still being written, or left behind by a crash.
    pub temporary: bool,
}

/// What [`Layout::ended_before`] finds.
#[derive(Debug, Default)]
pub struct Old {
    pub files: Vec<Entry>,
    /// Partition directories, each before the one holding it.
    pub dirs: Vec<PathBuf>,
}

impl Layout {
    fn interval_secs(&self) -> i64 {
        self.interval.as_secs() as i64
    }

    /// The window `now` is in. Windows are aligned to the epoch, so that
    /// they start on round times, e.g. the top of every hour for `1h`.
    pub fn window(&self, now: Timestamp) -> Range<Timestamp> {
        let interval = self.interval_secs();
        let start = now.as_second().div_euclid(interval) * interval;
        let time = |second, otherwise| Timestamp::from_second(second).unwrap_or(otherwise);
        time(start, now)..time(start + interval, Timestamp::MAX)
    }

    /// The file holding the interval window starting at `stamp`:
    /// `<prefix>-<window start>.<extension>` under the level's directory.
    pub fn path_for(&self, stamp: Timestamp) -> PathBuf {
        let step = i64::from(LEVEL_3_MINUTES) * 60;
        let bucket = stamp.as_second().div_euclid(step) * step;
        let bucket = Timestamp::from_second(bucket).unwrap_or(stamp);
        let dir = bucket.strftime(self.partitioning.format(self.level));
        let name = format!(
            "{}-{}.{}",
            self.prefix,
            stamp.strftime(STAMP_FORMAT),
            self.extension
        );
        self.root.join(dir.to_string()).join(name)
    }

    /// The files of this tree whose window ended before `time`, a Unix time,
    /// and the partition directories, of every level, that can hold one.
    /// Later directories are not even listed; those that cannot be read are
    /// skipped.
    pub fn ended_before(&self, time: i64) -> Old {
        let mut old = Old::default();
        self.find_started_before(time - self.interval_secs(), "", &mut old);
        old
    }

    fn find_started_before(&self, cutoff: i64, dir: &str, old: &mut Old) {
        let Ok(entries) = fs::read_dir(self.root.join(dir)) else {
            return;
        };
        for entry in entries.flatten() {
            let Ok(kind) = entry.file_type() else {
                continue;
            };
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if kind.is_dir() {
                let dir = match dir {
                    "" => name.into_owned(),
                    parent => format!("{parent}/{name}"),
                };
                if (self.partitioning.start(&dir)).is_some_and(|start| start < cutoff) {
                    self.find_started_before(cutoff, &dir, old);
                    old.dirs.push(entry.path());
                }
            } else if kind.is_file()
                && let Some((window, temporary)) = self.name(&name)
                && window.as_second() < cutoff
            {
                old.files.push(Entry {
                    path: entry.path(),
                    window,
                    temporary,
                });
            }
        }
    }

    /// The window in the name of a file this collector wrote, and whether
    /// the name is temporary: `<prefix>-<stamp>[-N].<extension>`, or
    /// `.<name>.<number>.tmp` while being written.
    fn name(&self, name: &str) -> Option<(Timestamp, bool)> {
        let (name, temporary) = match name.strip_prefix('.').and_then(|n| n.strip_suffix(".tmp")) {
            Some(name) => {
                let (name, number) = name.rsplit_once('.')?;
                (is_number(number).then_some(name)?, true)
            }
            None => (name, false),
        };
        let stamp = name
            .strip_prefix(self.prefix.as_str())?
            .strip_prefix('-')?
            .strip_suffix(self.extension.as_str())?
            .strip_suffix('.')?;
        let stamp = match stamp.split_once('-') {
            Some((stamp, n)) => is_number(n).then_some(stamp)?,
            None => stamp,
        };
        Some((parse_stamp(stamp)?, temporary))
    }
}

/// The time of a stamp in [`STAMP_FORMAT`].
fn parse_stamp(stamp: &str) -> Option<Timestamp> {
    let time = DateTime::strptime(STAMP_FORMAT, stamp).ok()?;
    // Parsing also takes numbers with fewer digits than are written.
    (time.strftime(STAMP_FORMAT).to_string() == stamp)
        .then_some(TimeZone::UTC.to_timestamp(time).ok()?)
}

fn is_number(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
}

#[cfg(test)]
pub(crate) mod tests {
    use std::fs::File;

    use super::*;

    pub(crate) fn stamp(s: &str) -> Timestamp {
        parse_stamp(s).unwrap()
    }

    pub(crate) fn plain(root: &Path) -> Layout {
        Layout {
            root: root.to_path_buf(),
            prefix: "flows".into(),
            extension: "parquet".into(),
            interval: Duration::from_secs(300),
            level: MAX_PARTITION_LEVEL,
            partitioning: Partitioning::Plain,
        }
    }

    #[test]
    fn paths_follow_the_level_and_the_partitioning() {
        let path = |partitioning, level| {
            let layout = Layout {
                partitioning,
                level,
                ..plain(Path::new("root"))
            };
            let path = layout.path_for(stamp("20260827T120700Z"));
            path.to_str().unwrap().to_owned()
        };
        for (level, plain, hive) in [
            (0, "", ""),
            (1, "2026/08/27/", "date=2026-08-27/"),
            (2, "2026/08/27/12/", "date=2026-08-27/hour=12/"),
            (3, "2026/08/27/12/05/", "date=2026-08-27/hour=12/minute=05/"),
        ] {
            let expected = |dir| format!("root/{dir}flows-20260827T120700Z.parquet");
            assert_eq!(path(Partitioning::Plain, level), expected(plain));
            assert_eq!(path(Partitioning::Hive, level), expected(hive));
        }
    }

    #[test]
    fn names_of_own_files_carry_their_window() {
        let layout = plain(Path::new("/out"));
        let name = |name: &str| layout.name(name).map(|(w, tmp)| (w.as_second(), tmp));
        let t = stamp("20260820T120000Z").as_second();

        assert_eq!(name("flows-20260820T120000Z.parquet"), Some((t, false)));
        assert_eq!(name("flows-20260820T120000Z-3.parquet"), Some((t, false)));
        assert_eq!(
            name(".flows-20260820T120000Z.parquet.4242.tmp"),
            Some((t, true))
        );

        for other in [
            "flows-20260820T120000Z.ndjson",
            "netflow-20260820T120000Z.parquet",
            "flows-20260820T120000Z-x.parquet",
            "flows-20260820T120000Z-.parquet",
            "flows-2026082T120000Z.parquet",
            "flows-20261320T120000Z.parquet",
            ".flows-20260820T120000Z.parquet.tmp",
            ".flows-20260820T120000Z.parquet.pid.tmp",
            "notes.txt",
            "flows-",
        ] {
            assert_eq!(name(other), None, "{other}");
        }
    }

    #[test]
    fn partition_directories_start_with_their_period() {
        let start = |path: &str| {
            let plain = Partitioning::Plain.start(path);
            plain.or(Partitioning::Hive.start(path))
        };
        for (path, expected) in [
            ("2026", "20260101T000000Z"),
            ("2026/12", "20261201T000000Z"),
            ("2026/08/20", "20260820T000000Z"),
            ("2026/08/20/12", "20260820T120000Z"),
            ("2026/08/20/12/35", "20260820T123500Z"),
            ("date=2026-08-20", "20260820T000000Z"),
            ("date=2026-08-20/hour=23", "20260820T230000Z"),
            ("date=2026-08-20/hour=12/minute=35", "20260820T123500Z"),
        ] {
            assert_eq!(start(path), Some(stamp(expected).as_second()), "{path}");
        }
        for path in [
            "archive",
            "26",
            "2026/1",
            "2026/13",
            "2026/2026",
            "2026/08/20/12/37",
            "2026/08/20/12/35/00",
            "date=2026",
            "date=2026-8-20",
            "date=2026-13-20",
            "date=2026-08-20/12",
            "date=2026-08-20/hour=12/minute=37",
            "date=2026-08-20/hour=12/minute=35/x=1",
        ] {
            assert_eq!(start(path), None, "{path}");
        }
    }

    #[test]
    fn what_ended_before_a_time_leaves_out_later_and_other_directories() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let touch = |path: &str| {
            let path = root.join(path);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            File::create(path).unwrap();
        };
        touch("flows-20260820T110000Z.parquet");
        touch("2026/08/19/23/.flows-20260819T230000Z.parquet.7.tmp");
        touch("2026/08/20/11/flows-20260820T115500Z.parquet");
        touch("2026/08/20/11/flows-20260820T120000Z.parquet");
        touch("2026/08/20/12/flows-20260820T110000Z.parquet");
        touch("archive/flows-20260820T110000Z.parquet");

        let relative = |path: &Path| {
            path.strip_prefix(root)
                .unwrap()
                .to_str()
                .unwrap()
                .to_owned()
        };
        let old = plain(root).ended_before(stamp("20260820T120500Z").as_second());

        let mut files: Vec<_> = (old.files.iter())
            .map(|file| (relative(&file.path), file.temporary))
            .collect();
        files.sort();
        assert_eq!(
            files,
            [
                (
                    "2026/08/19/23/.flows-20260819T230000Z.parquet.7.tmp".into(),
                    true
                ),
                ("2026/08/20/11/flows-20260820T115500Z.parquet".into(), false),
                ("flows-20260820T110000Z.parquet".into(), false),
            ]
        );

        let dirs: Vec<_> = old.dirs.iter().map(|dir| relative(dir)).collect();
        assert_eq!(dirs.len(), 6, "{dirs:?}");
        for (index, dir) in dirs.iter().enumerate() {
            let inside = |other: &String| Path::new(other).starts_with(dir);
            assert!(!dirs[index + 1..].iter().any(inside), "{dirs:?}");
        }
    }
}
