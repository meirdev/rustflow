use crate::information_element::ElementId;
use crate::value::Value;

/// What a record states about sampling, each as sent.
#[derive(Debug, Default)]
pub(super) struct SamplingParams {
    rate: Option<u64>,
    packet_interval: Option<u64>,
    packet_space: Option<u64>,
    size: Option<u64>,
    population: Option<u64>,
    sampler: Option<u64>,
    template: Option<u64>,
}

impl SamplingParams {
    /// Whether [`observe`](Self::observe) reads `id`. A template with none
    /// of these has the same sampling rate for all its records.
    pub(super) fn reads(id: ElementId) -> bool {
        Self::default().param(id).is_some()
    }

    pub(super) fn observe(&mut self, id: ElementId, value: &Value) {
        if let Some(param) = self.param(id) {
            *param = value.as_u64();
        }
    }

    fn param(&mut self, id: ElementId) -> Option<&mut Option<u64>> {
        let param = match id {
            ElementId::SAMPLING_INTERVAL | ElementId::SAMPLER_RANDOM_INTERVAL => &mut self.rate,
            ElementId::SAMPLING_PACKET_INTERVAL => &mut self.packet_interval,
            ElementId::SAMPLING_PACKET_SPACE => &mut self.packet_space,
            ElementId::SAMPLING_SIZE => &mut self.size,
            ElementId::SAMPLING_POPULATION => &mut self.population,
            ElementId::SAMPLER_ID | ElementId::SELECTOR_ID => &mut self.sampler,
            ElementId::TEMPLATE_ID => &mut self.template,
            _ => return None,
        };
        Some(param)
    }

    pub(super) fn sampler(&self) -> Option<u64> {
        self.sampler
    }

    pub(super) fn template(&self) -> Option<u16> {
        self.template?.try_into().ok()
    }

    /// The 1-in-N rate. The PSAMP pairs (RFC 5477) select
    /// `samplingPacketInterval` packets out of every `samplingPacketInterval +
    /// samplingPacketSpace`, and `samplingSize` out of every
    /// `samplingPopulation`, which is a rate only when it is a whole 1 in N.
    /// A `samplingPacketInterval` on its own is read as the rate, which is
    /// how many exporters use it.
    pub(super) fn rate(&self) -> Option<u32> {
        let [rate, size, population, interval, space] = [
            self.rate,
            self.size,
            self.population,
            self.packet_interval,
            self.packet_space,
        ]
        .map(|param| u32::try_from(param?).ok());
        rate.or_else(|| whole_ratio(size?, population?.into()))
            .or_else(|| match (interval, space) {
                (Some(interval), Some(space)) => {
                    whole_ratio(interval, u64::from(interval) + u64::from(space))
                }
                (interval, None) => interval,
                (None, Some(_)) => None,
            })
            .filter(|&rate| rate != 0)
    }
}

fn whole_ratio(part: u32, whole: u64) -> Option<u32> {
    let part = u64::from(part);
    if part == 0 || !whole.is_multiple_of(part) {
        return None;
    }
    u32::try_from(whole / part).ok()
}
