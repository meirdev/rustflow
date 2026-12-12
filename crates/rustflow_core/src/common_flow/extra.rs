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
