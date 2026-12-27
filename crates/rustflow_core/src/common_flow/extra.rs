use std::sync::Arc;

use super::CommonFlow;
use super::sets::Records;
use crate::information_element::ElementId;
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

/// Gives `flows`, the flows of the data records of `sets`, the values of
/// `extra` from their records.
pub(super) fn add_extra<'a>(
    flows: &mut [CommonFlow],
    sets: impl Iterator<Item = Records<'a>>,
    extra: &ExtraFields,
) {
    if extra.is_empty() {
        return;
    }
    // The conversions give one flow for each data record, in order.
    let rows = Arc::new(ExtraRows {
        width: extra.ids().len(),
        values: extra_values(sets, extra),
    });
    for (row, flow) in (0..).zip(flows) {
        flow.extra_rows = Some(Arc::clone(&rows));
        flow.extra_row = row;
    }
}

fn extra_values<'a>(
    sets: impl Iterator<Item = Records<'a>>,
    extra: &ExtraFields,
) -> Vec<Option<Value>> {
    let mut values = Vec::new();
    for set in sets {
        // An element the template repeats gives its first value. One it
        // does not have may be among the record's common properties.
        let positions: Vec<_> = (extra.ids().iter())
            .map(|&id| set.fields.iter().position(|field| field.element_id() == id))
            .collect();
        for record in set.iter() {
            values.extend(extra.ids().iter().zip(&positions).map(|(&id, position)| {
                position
                    .and_then(|index| record.values.get(index))
                    .or_else(|| record.common_property(id))
                    .cloned()
            }));
        }
    }
    values
}
