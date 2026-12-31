use rustc_hash::FxHashMap;

use super::{Row, Source, copy};
use crate::enrich::key::Key;
use crate::field::Value;

#[derive(Default)]
pub struct ExactTable {
    entries: FxHashMap<Box<[Key]>, Row>,
}

impl ExactTable {
    /// Whether the row replaced an earlier one.
    pub fn insert(&mut self, key: Box<[Key]>, row: Row) -> bool {
        self.entries.insert(key, row).is_some()
    }
}

impl Source for ExactTable {
    fn lookup<'a>(&'a self, key: &[Key], fields: &[(usize, usize)], out: &mut [Option<Value<'a>>]) {
        if let Some(row) = self.entries.get(key) {
            copy(row, fields, out);
        }
    }

    fn len(&self) -> usize {
        self.entries.len()
    }
}
