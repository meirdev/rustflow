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

/// The values of `extra` from each record of `sets`, or `None` if it has no
/// fields.
pub(super) fn extra_rows<'a>(
    sets: impl Iterator<Item = Records<'a>>,
    extra: &ExtraFields,
) -> Option<Arc<ExtraRows>> {
    if extra.is_empty() {
        return None;
    }
    let mut values = Vec::new();
    for set in sets {
        // An element the template repeats gives its first value.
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
    Some(Arc::new(ExtraRows {
        width: extra.ids().len(),
        values,
    }))
}

/// Gives each of `flows`, the flows of the records `rows` was made from in
/// order, its row.
pub(super) fn with_extra(
    flows: impl Iterator<Item = CommonFlow>,
    rows: Option<Arc<ExtraRows>>,
) -> impl Iterator<Item = CommonFlow> {
    (0..).zip(flows).map(move |(row, mut flow)| {
        if let Some(rows) = &rows {
            flow.extra_rows = Some(Arc::clone(rows));
            flow.extra_row = row;
        }
        flow
    })
}
