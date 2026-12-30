use std::time::{Duration, Instant};

use super::common_properties::CommonProperties;
use super::sampling::SamplingParams;
use crate::information_element::ElementId;
use crate::timed_map::BoundedTimedMap;
use crate::value::Value;

/// What a sampling rate applies to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Scope {
    /// The whole observation domain.
    Domain(u32),
    /// The domain's data records sent with this template.
    Template(u32, u16),
    /// The domain's data records naming this sampler or selector.
    Sampler(u32, u64),
    /// The data records naming this sampler in a domain that does not know
    /// it: Cisco IOS-XR exports its sampler options under another source id
    /// than the data records.
    ExporterSampler(u64),
    /// The domain's data records naming no sampler: the rate of every
    /// sampler, if they agree.
    AnySampler(u32),
    /// The data records of a domain that has no rate of its own: the latest
    /// rate of a record scoped to the whole exporter that names no sampler.
    Exporter,
    /// The same, when the exporter's records name samplers: the rate of
    /// every one of them, if they agree.
    AnyExporterSampler,
}

/// What an options record speaks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Extent {
    /// Part of the domain, such as an interface: only a rate naming a
    /// sampler is learned from it.
    Partial,
    Domain,
    /// The whole exporter, every domain included: NetFlow v9's System scope,
    /// which some exporters send under a source id of its own, or an IPFIX
    /// record that names no domain.
    Exporter,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Rate {
    OneIn(u32),
    Conflicting,
}

#[derive(Debug)]
pub struct ExporterOptions {
    sampling_rates: BoundedTimedMap<Scope, Rate>,
    /// By domain, with that of the whole exporter under `None`.
    system_init_ms: BoundedTimedMap<Option<u32>, u64>,
    pub(super) common_properties: CommonProperties,
}

impl ExporterOptions {
    pub fn new(capacity: usize, ttl: Duration) -> Self {
        Self {
            sampling_rates: BoundedTimedMap::new(capacity, ttl),
            system_init_ms: BoundedTimedMap::new(capacity, ttl),
            common_properties: CommonProperties::new(ttl),
        }
    }

    pub(super) fn learn<'v>(
        &mut self,
        domain: u32,
        extent: Extent,
        fields: impl IntoIterator<Item = (ElementId, &'v Value)>,
        now: Instant,
    ) {
        let mut params = SamplingParams::default();
        for (id, value) in fields {
            params.observe(id, value);
            if id == ElementId::SYSTEM_INIT_TIME_MILLISECONDS
                && extent != Extent::Partial
                && let Value::DateTimeMilliseconds(millis) = *value
            {
                self.system_init_ms.insert_at(Some(domain), millis, now);
                if extent == Extent::Exporter {
                    self.system_init_ms.insert_at(None, millis, now);
                }
            }
        }
        self.learn_sampling_rate(domain, extent, &params, now);
    }

    fn learn_sampling_rate(
        &mut self,
        domain: u32,
        extent: Extent,
        params: &SamplingParams,
        now: Instant,
    ) {
        let Some(rate) = params.rate() else {
            return;
        };
        let rates = &mut self.sampling_rates;
        let Some(sampler) = params.sampler() else {
            if extent == Extent::Exporter {
                rates.insert_at(Scope::Exporter, Rate::OneIn(rate), now);
            }
            let scope = match params.template() {
                Some(template) => Scope::Template(domain, template),
                None => Scope::Domain(domain),
            };
            if extent != Extent::Partial {
                rates.insert_at(scope, Rate::OneIn(rate), now);
            }
            return;
        };
        rates.insert_at(Scope::Sampler(domain, sampler), Rate::OneIn(rate), now);
        rates.insert_at(Scope::ExporterSampler(sampler), Rate::OneIn(rate), now);
        self.agree(Scope::AnySampler(domain), rate, now);
        if extent == Extent::Exporter {
            self.agree(Scope::AnyExporterSampler, rate, now);
        }
    }

    /// Keeps `rate` for `scope` as long as every sampler states the same.
    fn agree(&mut self, scope: Scope, rate: u32, now: Instant) {
        let agreed = match self.sampling_rates.get_at(&scope, now) {
            // Not refreshed, so the conflict ends once the sampler that
            // caused it stops being stated.
            Some(Rate::Conflicting) => return,
            Some(&Rate::OneIn(known)) if known != rate => Rate::Conflicting,
            _ => Rate::OneIn(rate),
        };
        self.sampling_rates.insert_at(scope, agreed, now);
    }

    pub(super) fn sampling_rate(
        &self,
        domain: u32,
        template: u16,
        sampler: Option<u64>,
        now: Instant,
    ) -> Option<u32> {
        let get = |scope| match self.sampling_rates.get_at(&scope, now) {
            Some(&Rate::OneIn(rate)) => Some(rate),
            _ => None,
        };
        sampler
            .and_then(|sampler| {
                get(Scope::Sampler(domain, sampler))
                    .or_else(|| get(Scope::ExporterSampler(sampler)))
            })
            .or_else(|| get(Scope::Template(domain, template)))
            .or_else(|| get(Scope::Domain(domain)))
            .or_else(|| get(Scope::AnySampler(domain)))
            .or_else(|| get(Scope::Exporter))
            .or_else(|| get(Scope::AnyExporterSampler))
    }

    pub(super) fn system_init_ms(&self, domain: u32, now: Instant) -> Option<u64> {
        self.system_init_ms
            .get_at(&Some(domain), now)
            .or_else(|| self.system_init_ms.get_at(&None, now))
            .copied()
    }
}
