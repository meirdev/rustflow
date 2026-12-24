//! Flow records that carry no sampling rate: the rate the rules file gives
//! for their exporter, and a warning when it gives none.

use std::net::IpAddr;

use ipnet::IpNet;
use log::warn;
use rustc_hash::FxHashMap;

/// How long an exporter's records may carry no rate before it is warned
/// about: NetFlow v9 and IPFIX exporters send theirs apart from the flows,
/// every few minutes, so the first records after a start have none.
const GRACE: i64 = 15 * 60;

/// The sampling rates of the rules file, for records that carry none.
#[derive(Debug, Default, PartialEq)]
pub(crate) struct Sampling {
    /// By exporter, the longest prefix first.
    exporters: Vec<(IpNet, u32)>,
    default: Option<u32>,
}

impl Sampling {
    pub fn new(mut exporters: Vec<(IpNet, u32)>, default: Option<u32>) -> Self {
        exporters.sort_by_key(|(net, _)| std::cmp::Reverse(net.prefix_len()));
        Self { exporters, default }
    }

    fn rate_for(&self, exporter: IpAddr) -> Option<u32> {
        let exporter = exporter.to_canonical();
        let listed = self
            .exporters
            .iter()
            .find(|(net, _)| net.contains(&exporter));
        listed.map(|(_, rate)| *rate).or(self.default)
    }
}

struct Exporter {
    /// The rate the rules give it.
    rate: Option<u32>,
    /// When its first record without a rate came, a Unix second.
    since: i64,
    warned: bool,
}

/// What a probe knows of the exporters whose records carry no rate.
#[derive(Default)]
pub(crate) struct Unrated {
    exporters: FxHashMap<IpAddr, Exporter>,
}

impl Unrated {
    /// The rate the rules give for a record of `exporter` received at
    /// `now`, a Unix second, that carries none.
    pub fn rate(&mut self, sampling: &Sampling, exporter: IpAddr, now: i64) -> Option<u32> {
        let known = self.exporters.entry(exporter).or_insert_with(|| Exporter {
            rate: sampling.rate_for(exporter),
            since: now,
            warned: false,
        });
        if known.rate.is_none() && !known.warned && now - known.since >= GRACE {
            known.warned = true;
            warn!(
                "Flow records from {exporter} have carried no sampling rate for {} minutes, and count as unsampled; give its rate under `exporters` in the rules file",
                GRACE / 60
            );
        }
        known.rate
    }

    /// Takes the rates of rules loaded again.
    pub fn reload(&mut self, sampling: &Sampling) {
        for (exporter, known) in &mut self.exporters {
            known.rate = sampling.rate_for(*exporter);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_longest_prefix_gives_the_rate() {
        let net = |text: &str, rate| (text.parse().unwrap(), rate);
        let exporters = vec![net("192.0.2.0/24", 500), net("192.0.2.1/32", 2000)];
        let sampling = Sampling::new(exporters, Some(1000));
        let rate = |exporter: &str| sampling.rate_for(exporter.parse().unwrap());
        assert_eq!(rate("192.0.2.1"), Some(2000));
        assert_eq!(rate("192.0.2.9"), Some(500));
        assert_eq!(rate("198.51.100.1"), Some(1000));
        // An IPv4 exporter heard on a dual-stack socket.
        assert_eq!(rate("::ffff:192.0.2.1"), Some(2000));
        assert_eq!(Sampling::default().rate_for([192, 0, 2, 1].into()), None);
    }

    #[test]
    fn a_reload_changes_the_rate_of_an_exporter_already_seen() {
        let exporter: IpAddr = [192, 0, 2, 1].into();
        let mut unrated = Unrated::default();
        assert_eq!(unrated.rate(&Sampling::default(), exporter, 0), None);
        let sampling = Sampling::new(Vec::new(), Some(100));
        unrated.reload(&sampling);
        assert_eq!(unrated.rate(&sampling, exporter, 1), Some(100));
    }
}
