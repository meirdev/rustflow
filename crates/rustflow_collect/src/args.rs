use std::net::IpAddr;
use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Result, bail};
use clap::Args as ClapArgs;
use rustflow_core::duration;
use rustflow_detect::AlertCommand;

use crate::encoder::Serialization;
use crate::fields::ExtraFieldArg;
use crate::input::Input;
use crate::sink::{LEVEL_3_MINUTES, Layout, MAX_PARTITION_LEVEL, Output, Partitioning, TreeConfig};

/// Arguments for the `collect` subcommand.
#[derive(ClapArgs)]
pub struct CollectArgs {
    /// Where flow data comes from: `netflow://[host]:port` or
    /// `sflow://[host]:port` listens on UDP, `netflow+pcap://capture.pcap`
    /// or `sflow+pcap://capture.pcap` reads a capture file. Repeat to
    /// combine several. A URL ending in `?per_port=true` tells exporters
    /// apart by their source port as well as their address
    #[arg(short = 'I', long, value_name = "URL", required = true)]
    pub input: Vec<Input>,

    /// Socket receive buffer size in bytes
    #[arg(
        long,
        default_value = "4194304",
        value_name = "BYTES",
        // The system takes the size as an `int`.
        value_parser = clap::value_parser!(u32).range(..=i64::from(i32::MAX))
    )]
    pub recv_buffer: u32,

    /// Output format: packets as they are, or normalized flows
    #[arg(short, long, value_enum, default_value = "raw")]
    pub format: OutputFormat,

    /// Serialization format for output; `--format raw` takes only `ndjson`
    /// and `discard`
    #[arg(short, long, value_enum, default_value = "ndjson")]
    pub serialization: Serialization,

    /// Output path (stdout if not specified). Without `--interval` this is a
    /// single file; with `--interval` it is the root directory of the
    /// rotated output tree.
    #[arg(short, long)]
    pub output: Option<PathBuf>,

    /// Start a new output file every interval (e.g. `10m`, `1h`).
    /// Requires `--output`, which then names a directory instead of a file.
    #[arg(
        short = 'i',
        long,
        value_name = "DURATION",
        requires = "output",
        value_parser = duration::parse
    )]
    pub interval: Option<Duration>,

    /// Directory partitioning of the output tree: 1 = `%Y/%m/%d`,
    /// 2 = `%Y/%m/%d/%H`, 3 = `%Y/%m/%d/%H` plus a 5 minute bucket. Without
    /// it, files sit directly in the output directory. Requires `--interval`.
    #[arg(
        short = 'l',
        long,
        value_parser = clap::value_parser!(u8).range(1..=MAX_PARTITION_LEVEL as i64),
        requires = "interval"
    )]
    pub level: Option<u8>,

    /// Name partition directories the Hive way,
    /// `date=2026-08-27/hour=12/minute=00`, which query engines read as
    /// columns and prune by. Requires `--level`.
    #[arg(long, requires = "level")]
    pub hive: bool,

    /// File name prefix inside the output tree, e.g. `flows` produces
    /// `flows-20240102T150500Z.parquet`. Requires `--interval`.
    #[arg(
        long,
        default_value = "flows",
        requires = "interval",
        value_parser = parse_prefix
    )]
    pub prefix: String,

    /// Run a command after each rotated file is complete. `%f` is the file,
    /// `%p` its path below the output directory, `%t` the window start as
    /// in the file name, `%u` the same as Unix time; without a placeholder
    /// the file is appended. The command is split on whitespace and runs
    /// without a shell. Requires `--interval`.
    #[arg(
        short = 'x',
        long = "exec",
        value_name = "COMMAND",
        requires = "interval"
    )]
    pub exec: Option<String>,

    /// Remove rotated files this long after their interval ended (e.g. `7d`,
    /// `30d`)
    #[arg(
        long,
        value_name = "DURATION",
        requires = "interval",
        value_parser = duration::parse
    )]
    pub expire: Option<Duration>,

    /// Run a command after `--expire` removes a file, with the same
    /// placeholders as `-x`; the file is already gone when it runs.
    #[arg(long, value_name = "COMMAND", requires = "expire")]
    pub expire_exec: Option<String>,

    /// Host address for Prometheus metrics HTTP server
    #[arg(long, default_value = "0.0.0.0")]
    pub metrics_host: IpAddr,

    /// Port for Prometheus metrics HTTP server
    #[arg(long, default_value = "9090")]
    pub metrics_port: u16,

    /// Path to a CSV file with custom IE (Information Element) mappings
    #[arg(long)]
    pub ie_mapping: Option<PathBuf>,

    /// Copy an element of every NetFlow v9 and IPFIX data record into a
    /// column of its own. ELEMENT is a name (`ingressVRFID`), an ID (`234`)
    /// or `enterprise/ID` (`9/12232`), and must be known, from IANA or from
    /// --ie-mapping. `@NUMBER` gives the field its protobuf field number,
    /// 1000 or more; without it, the next free one. Repeat for several
    /// fields.
    #[arg(long = "extra-field", value_name = "NAME=ELEMENT[@NUMBER]")]
    pub extra_fields: Vec<ExtraFieldArg>,

    /// Write only these columns, by name: common flow fields, extra
    /// fields and enrichment outputs
    #[arg(long, value_name = "NAME,...", value_delimiter = ',')]
    pub fields: Vec<String>,

    /// Template cache timeout, in seconds or with a unit (e.g. `20m`)
    #[arg(
        long,
        default_value = "30m",
        value_name = "DURATION",
        value_parser = parse_template_timeout
    )]
    pub template_timeout: Duration,

    /// Flow enrichment configuration. Requires `--format common`
    ///
    /// Format: `type=prefix_lookup|exact,source=file.csv,key_column=col,
    /// fields=<key>@col:output|col2:output2;<key2>@col:output3[,
    /// reload=30s|watch]`. An output may be followed by `:type` (string,
    /// unsigned, signed, float, boolean or timestamp; string by default)
    /// and by `:number`, its protobuf field number. key_column names the CSV
    /// column holding the prefixes or keys; omit it for MMDB sources. An
    /// exact lookup can combine several keys with `+`, e.g.
    /// key_column=exporter+ifindex and fields=sampler_address+in_if@name:
    /// in_if_name
    #[arg(long = "enrich")]
    pub enrich: Vec<String>,

    /// Raise an alert when the traffic matching a rule crosses its
    /// threshold. FILE holds the rules, in YAML; see docs/detect.md.
    /// The file is reloaded when it changes. Alerts are logged, and also go
    /// to --alert-exec. Requires `--format common`
    #[arg(long, value_name = "FILE")]
    pub detect: Option<PathBuf>,

    /// A command run each time an alert is raised, updated or cleared,
    /// with the event as JSON on its standard input. It is split on
    /// whitespace, without a shell: `/usr/local/bin/notify --to ops`
    #[arg(long, value_name = "COMMAND", requires = "detect")]
    pub alert_exec: Option<AlertCommand>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
pub enum OutputFormat {
    /// Each packet, in the structure of its protocol.
    Raw,
    /// Each flow, in one structure for every protocol.
    Common,
}

impl CollectArgs {
    /// What clap cannot check: the flags against each other's values.
    pub fn check(&self) -> Result<()> {
        if self.format == OutputFormat::Raw {
            if !self.serialization.takes_raw() {
                bail!(
                    "--serialization {} requires --format common",
                    self.serialization
                );
            }
            for (flag, given) in [
                ("--extra-field", !self.extra_fields.is_empty()),
                ("--fields", !self.fields.is_empty()),
                ("--enrich", !self.enrich.is_empty()),
                ("--detect", self.detect.is_some()),
            ] {
                if given {
                    bail!("{flag} requires --format common");
                }
            }
        }
        if let Some(interval) = self.interval {
            check_interval(interval, self.level)?;
        }
        if let (Some(expire), Some(interval)) = (self.expire, self.interval)
            && expire < interval
        {
            bail!("--expire must be at least as long as --interval");
        }
        Ok(())
    }

    pub fn output(&self) -> Output {
        let Some(path) = &self.output else {
            return Output::Stdout;
        };
        let Some(interval) = self.interval else {
            return Output::File(path.clone());
        };
        Output::Tree(TreeConfig {
            layout: Layout {
                root: path.clone(),
                prefix: self.prefix.clone(),
                extension: self.serialization.extension().into(),
                interval,
                level: self.level.unwrap_or(0),
                partitioning: if self.hive {
                    Partitioning::Hive
                } else {
                    Partitioning::Plain
                },
            },
            exec: self.exec.clone(),
            expire: self.expire,
            expire_exec: self.expire_exec.clone(),
        })
    }
}

fn parse_prefix(value: &str) -> Result<String, String> {
    if value.contains(std::path::is_separator) {
        return Err("expected the start of a file name, not a path".to_owned());
    }
    Ok(value.to_owned())
}

fn parse_template_timeout(value: &str) -> Result<Duration, String> {
    let timeout = duration::parse(value)?;
    if timeout.is_zero() {
        return Err("templates would expire as they arrive".to_owned());
    }
    Ok(timeout)
}

/// A window must be whole seconds and sit inside one partition directory,
/// so the directory means what it says: every file under hour 13 is of a
/// window in hour 13. That takes an interval dividing the directory's
/// period.
fn check_interval(interval: Duration, level: Option<u8>) -> Result<()> {
    if interval.is_zero() || interval.subsec_nanos() != 0 {
        bail!("--interval must be whole seconds");
    }
    let Some(level) = level else {
        return Ok(());
    };
    let (period, name) = match level {
        1 => (86400, "a day"),
        2 => (3600, "an hour"),
        _ => (u64::from(LEVEL_3_MINUTES) * 60, "5 minutes"),
    };
    if !period.is_multiple_of(interval.as_secs()) {
        bail!(
            "--interval must divide {name} at --level {level}, e.g. {}",
            examples(period)
        );
    }
    Ok(())
}

/// A few intervals dividing `period`, largest first.
fn examples(period: u64) -> String {
    [
        (3600, "1h"),
        (1800, "30m"),
        (600, "10m"),
        (300, "5m"),
        (60, "1m"),
        (30, "30s"),
    ]
    .into_iter()
    .filter(|(seconds, _)| period.is_multiple_of(*seconds))
    .map(|(_, name)| name)
    .take(3)
    .collect::<Vec<_>>()
    .join(", ")
}

#[cfg(test)]
mod tests {
    use clap::Parser;

    use super::*;

    #[derive(Parser)]
    struct Cli {
        #[command(flatten)]
        args: CollectArgs,
    }

    fn parse(args: &[&str]) -> Result<CollectArgs, clap::Error> {
        Cli::try_parse_from(["rustflow"].into_iter().chain(args.iter().copied()))
            .map(|cli| cli.args)
    }

    #[test]
    fn intervals_must_fit_their_partition() {
        let s = Duration::from_secs;
        let ok = |interval, level| check_interval(interval, level).is_ok();

        assert!(ok(s(7 * 60), None));
        assert!(ok(s(7 * 3600), None));
        assert!(ok(s(8 * 3600), Some(1)));
        assert!(!ok(s(7 * 3600), Some(1)));
        assert!(ok(s(5 * 60), Some(2)));
        assert!(ok(s(3600), Some(2)));
        assert!(!ok(s(7 * 60), Some(2)));
        assert!(!ok(s(2 * 3600), Some(2)));
        assert!(ok(s(60), Some(3)));
        assert!(ok(s(300), Some(3)));
        assert!(!ok(s(120), Some(3)));
        assert!(!ok(s(600), Some(3)));
        assert!(!ok(Duration::from_millis(1500), None));
        assert!(!ok(Duration::ZERO, None));

        let error = check_interval(s(7 * 60), Some(2)).unwrap_err().to_string();
        assert_eq!(
            error,
            "--interval must divide an hour at --level 2, e.g. 1h, 30m, 10m"
        );
        let error = check_interval(s(600), Some(3)).unwrap_err().to_string();
        assert_eq!(
            error,
            "--interval must divide 5 minutes at --level 3, e.g. 5m, 1m, 30s"
        );
    }

    #[test]
    fn hive_needs_a_partition_level() {
        let base = ["-I", "netflow://:9995", "-o", "out", "-i", "1m"];
        let parse_with = |extra: &[&str]| {
            let args: Vec<_> = base.iter().chain(extra).copied().collect();
            parse(&args)
        };
        assert!(parse_with(&["--hive"]).is_err());
        assert_eq!(parse_with(&["--hive", "-l", "1"]).unwrap().level, Some(1));
        assert_eq!(parse_with(&[]).unwrap().level, None);
    }

    #[test]
    fn output_flags_are_checked_against_each_other() {
        let error = |args: &[&str]| {
            let base = ["-I", "netflow://:9995", "-o", "out"];
            let args: Vec<_> = base.iter().chain(args).copied().collect();
            parse(&args).unwrap().check().err().map(|e| e.to_string())
        };

        assert_eq!(
            error(&["-s", "parquet"]).as_deref(),
            Some("--serialization parquet requires --format common")
        );
        assert_eq!(error(&["-s", "ndjson"]), None);
        assert_eq!(
            error(&["-i", "1m", "--expire", "30s"]).as_deref(),
            Some("--expire must be at least as long as --interval")
        );
        assert_eq!(
            error(&["-i", "1m", "-l", "3", "--hive", "--expire", "1h"]),
            None
        );
    }

    #[test]
    fn an_input_is_required() {
        assert!(parse(&[]).is_err());
        let args = parse(&["-I", "sflow://:6343", "-I", "netflow://:9995"]).unwrap();
        assert_eq!(args.input.len(), 2);
    }
}
