use std::sync::Arc;

use super::CommonFlow;
use crate::information_element::ElementId;
use crate::set::Set;
use crate::value::Value;

/// The information elements to copy from each data record into
/// [`CommonFlow::extra`], in this order.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExtraFields(Box<[ElementId]>);

impl ExtraFields {
    pub fn new(ids: impl IntoIterator<Item = ElementId>) -> Self {
        Self(ids.into_iter().collect())
    }

    pub fn ids(&self) -> &[ElementId] {
        &self.0
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// The extra values of every data record of a datagram, row after row.
// The flows of a datagram share one allocation, each with its row of it.
// One for each flow, made by the thread that reads and freed by the one
// that writes, slowed a collector with extra fields down by half.
#[derive(Debug)]
pub(super) struct ExtraRows {
    /// The values in a row: one for each of the extra fields.
    width: usize,
    values: Vec<Option<Value>>,
}

impl ExtraRows {
    pub(super) fn row(&self, row: u32) -> &[Option<Value>] {
        let start = row as usize * self.width;
        (self.values.get(start..start + self.width)).unwrap_or(&[])
    }
}

impl CommonFlow {
    /// The values of the processor's [`ExtraFields`], in their order:
    /// `None` where the record has no such element. Empty unless extra
    /// fields are set.
    pub fn extra(&self) -> &[Option<Value>] {
        match &self.extra_rows {
            Some(rows) => rows.row(self.extra_row),
            None => &[],
        }
    }

    pub fn set_extra(&mut self, values: Vec<Option<Value>>) {
        let width = values.len();
        self.extra_rows = (width != 0).then(|| Arc::new(ExtraRows { width, values }));
        self.extra_row = 0;
    }
}

/// Adds `converted`, the flows of the data records of `sets`, to `flows`,
/// each with the values of `extra` from its record.
pub(crate) fn extend_with_extra<S>(
    flows: &mut impl Extend<CommonFlow>,
    converted: impl Iterator<Item = CommonFlow>,
    sets: &[Set<S>],
    extra: &ExtraFields,
) {
    if extra.is_empty() {
        flows.extend(converted);
        return;
    }
    // The conversions give one flow for each data record, in order.
    let rows = Arc::new(ExtraRows {
        width: extra.ids().len(),
        values: extra_values(sets, extra),
    });
    flows.extend((0..).zip(converted).map(|(row, mut flow)| {
        flow.extra_rows = Some(Arc::clone(&rows));
        flow.extra_row = row;
        flow
    }));
}

fn extra_values<S>(sets: &[Set<S>], extra: &ExtraFields) -> Vec<Option<Value>> {
    let mut values = Vec::new();
    for data_set in sets.iter().filter_map(Set::as_data) {
        // An element the template repeats gives its first value.
        let fields = &data_set.template.fields;
        let positions: Vec<_> = (extra.ids().iter())
            .map(|&id| fields.iter().position(|field| field.element_id() == id))
            .collect();
        for record in &data_set.records {
            values.extend(
                (positions.iter())
                    .map(|position| position.and_then(|index| record.get(index).cloned())),
            );
        }
    }
    values
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;
    use std::time::Instant;

    use jiff::Timestamp;

    use super::*;
    use crate::reader::{NetflowProcessor, Processor};

    const FIELDS: [u8; 12] = [
        0, 8, 0, 4, // sourceIPv4Address
        0, 1, 0, 4, // octetDeltaCount
        0, 252, 0, 4, // ingressPhysicalInterface
    ];
    const FIRST: [u8; 12] = [192, 0, 2, 1, 0, 0, 0, 100, 0, 0, 0, 5];
    const SECOND: [u8; 12] = [192, 0, 2, 2, 0, 0, 0, 200, 0, 0, 0, 6];

    fn set(id: u16, body: &[&[u8]]) -> Vec<u8> {
        let body = body.concat();
        let length = u16::try_from(4 + body.len()).unwrap();
        [&id.to_be_bytes()[..], &length.to_be_bytes(), &body].concat()
    }

    fn ipfix() -> Vec<u8> {
        let template = set(2, &[&[1, 0, 0, 3], &FIELDS]);
        let sets = [template, set(256, &[&FIRST]), set(256, &[&SECOND])].concat();
        let length = u16::try_from(16 + sets.len()).unwrap();
        [&[0, 10][..], &length.to_be_bytes(), &[0; 12], &sets].concat()
    }

    fn netflow_v9() -> Vec<u8> {
        let template = set(0, &[&[1, 0, 0, 3], &FIELDS]);
        let flow_sets = [template, set(256, &[&FIRST, &SECOND])].concat();
        [&[0, 9, 0, 3][..], &[0; 16], &flow_sets].concat()
    }

    fn flows(processor: &mut NetflowProcessor, payload: &[u8]) -> Vec<CommonFlow> {
        let mut flows = Vec::new();
        let from = ([192, 0, 2, 9], 2055).into();
        let received = Timestamp::UNIX_EPOCH;
        processor
            .process(from, payload, received, Instant::now(), &mut flows)
            .unwrap();
        flows
    }

    #[test]
    fn each_flow_has_the_values_of_its_record() {
        let extra = ExtraFields::new([
            ElementId::INGRESS_PHYSICAL_INTERFACE,
            ElementId::SOURCE_IPV4_ADDRESS,
            ElementId::SOURCE_TRANSPORT_PORT,
        ]);
        for payload in [ipfix(), netflow_v9()] {
            let mut processor = NetflowProcessor::default().with_extra_fields(extra.clone());
            let flows = flows(&mut processor, &payload);

            let extra: Vec<_> = flows.iter().map(CommonFlow::extra).collect();
            assert_eq!(
                extra,
                [
                    [
                        Some(Value::Unsigned32(5)),
                        Some(Value::Ipv4Address(Ipv4Addr::new(192, 0, 2, 1))),
                        None,
                    ],
                    [
                        Some(Value::Unsigned32(6)),
                        Some(Value::Ipv4Address(Ipv4Addr::new(192, 0, 2, 2))),
                        None,
                    ],
                ]
            );
            assert_eq!(flows[1].bytes, Some(200));
        }
    }

    #[test]
    fn without_extra_fields_the_flows_have_none() {
        let flows = flows(&mut NetflowProcessor::default(), &ipfix());

        assert_eq!(flows.len(), 2);
        assert!(flows.iter().all(|flow| flow.extra().is_empty()));
    }

    #[test]
    fn set_extra_replaces_the_values() {
        let mut flow = flows(&mut NetflowProcessor::default(), &ipfix()).remove(0);

        flow.set_extra(vec![Some(Value::Unsigned32(7)), None]);
        assert_eq!(flow.extra(), [Some(Value::Unsigned32(7)), None]);

        flow.set_extra(Vec::new());
        assert!(flow.extra().is_empty());
    }
}
