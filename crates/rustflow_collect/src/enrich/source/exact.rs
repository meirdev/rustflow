use rustc_hash::FxHashMap;

use super::{Row, Source};
use crate::enrich::key::Key;

#[derive(Default)]
pub struct ExactTable {
    entries: FxHashMap<Box<[Key]>, Row>,
}

impl ExactTable {
    pub fn insert(&mut self, key: Box<[Key]>, row: Row) {
        self.entries.insert(key, row);
    }
}

impl Source for ExactTable {
    fn lookup(&self, key: &[Key]) -> Option<Row> {
        self.entries.get(key).cloned()
    }

    fn len(&self) -> usize {
        self.entries.len()
    }
}
