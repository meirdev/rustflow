use std::collections::HashSet;
use std::io::Read;
use std::net::IpAddr;
use std::path::Path;

use anyhow::{Result, anyhow, bail};
use csv::StringRecord;
use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use log::warn;
use prefix_trie::PrefixMap;
use rustc_hash::FxHashMap;

use crate::enrich::Key;
use crate::enrich::config::Lookup;
use crate::fields::{Kind, Value};

/// A value for each column, or `None` for an empty cell.
type Row = Box<[Option<Value<'static>>]>;

/// The rows of a CSV, by their key.
pub enum CsvTable {
    Exact(FxHashMap<Box<[Key]>, Row>),
    Prefix(Box<Prefixes>),
}

#[derive(Default)]
pub struct Prefixes {
    ipv4: PrefixMap<Ipv4Net, Row>,
    ipv6: PrefixMap<Ipv6Net, Row>,
}

impl Prefixes {
    /// Whether the row replaced an earlier one.
    fn insert(&mut self, net: IpNet, row: Row) -> bool {
        match net {
            IpNet::V4(net) => self.ipv4.insert(net.trunc(), row).is_some(),
            IpNet::V6(net) => self.ipv6.insert(net.trunc(), row).is_some(),
        }
    }

    /// The row of the longest prefix that `ip` is in.
    fn get(&self, ip: IpAddr) -> Option<&Row> {
        match ip {
            IpAddr::V4(ip) => self.ipv4.get_lpm(&ip.into()).map(|(_, row)| row),
            IpAddr::V6(ip) => self.ipv6.get_lpm(&ip.into()).map(|(_, row)| row),
        }
    }
}

impl CsvTable {
    /// Reads `input`, the CSV of the file or command `source`. `keys` are
    /// the columns that together form the key, and the kind of each;
    /// `columns` are the ones a row holds.
    pub fn read(
        source: &Path,
        input: impl Read,
        lookup: Lookup,
        keys: &[(String, Kind)],
        columns: &[(String, Kind)],
    ) -> Result<Self> {
        let mut table = match lookup {
            Lookup::Exact => Self::Exact(FxHashMap::default()),
            Lookup::Prefix => Self::Prefix(Box::default()),
        };

        let mut reader = csv::Reader::from_reader(input);
        let headers: Vec<_> = reader.headers()?.iter().map(str::trim).collect();
        let mut seen = HashSet::new();
        if headers.iter().any(|h| h.is_empty() || !seen.insert(h)) {
            bail!("CSV headers must be nonempty and unique");
        }
        let find = |role: &str, columns: &[(String, Kind)]| -> Result<Vec<Column>> {
            let columns = columns.iter().map(|(name, kind)| {
                let index = (headers.iter().position(|header| header == name))
                    .ok_or_else(|| anyhow!("CSV {role} column '{name}' not found"))?;
                Ok(Column {
                    index,
                    name: name.clone(),
                    kind: *kind,
                })
            });
            columns.collect()
        };
        let keys = find("key", keys)?;
        let columns = find("field", columns)?;

        let mut replaced = 0;
        let mut first_replaced = None;
        for record in reader.records() {
            let record = record?;
            let line = record.position().map_or(0, |position| position.line());
            let replaces = table
                .insert(&record, &keys, &columns)
                .map_err(|error| anyhow!("line {line}: {error}"))?;
            if replaces {
                replaced += 1;
                first_replaced.get_or_insert_with(|| {
                    let key: Vec<_> = keys.iter().map(|column| column.cell(&record)).collect();
                    (key.join(","), line)
                });
            }
        }
        if let Some((key, line)) = first_replaced {
            warn!(
                "{}: rows that replaced an earlier one with the same key: {replaced}, the first \
                 on line {line} ('{key}')",
                source.display()
            );
        }
        Ok(table)
    }

    /// Whether the record's row replaced an earlier one. The error is what
    /// is wrong with the record.
    fn insert(
        &mut self,
        record: &StringRecord,
        keys: &[Column],
        columns: &[Column],
    ) -> Result<bool, String> {
        if keys.iter().any(|column| column.cell(record).is_empty()) {
            return Err("empty key".into());
        }
        let row = (columns.iter())
            .map(|column| match column.cell(record) {
                "" => Ok(None),
                cell => column.parse(cell).map(Some),
            })
            .collect::<Result<Row, _>>()?;
        Ok(match self {
            Self::Exact(rows) => {
                let key = keys.iter().map(|column| {
                    let value = column.parse(column.cell(record))?;
                    Ok(Key::of(&value).expect("key columns are of kinds that are keys"))
                });
                rows.insert(key.collect::<Result<_, String>>()?, row)
                    .is_some()
            }
            Self::Prefix(rows) => {
                let cell = keys[0].cell(record);
                let net = (cell.parse())
                    .map_err(|_| keys[0].wrong(cell, "a prefix like 192.0.2.0/24"))?;
                rows.insert(net, row)
            }
        })
    }

    fn get(&self, key: &[Key]) -> Option<&Row> {
        match (self, key) {
            (Self::Exact(rows), key) => rows.get(key),
            (Self::Prefix(rows), [Key::Ip(ip)]) => rows.get(*ip),
            (Self::Prefix(_), _) => None,
        }
    }

    pub fn lookup<'a>(
        &'a self,
        key: &[Key],
        fields: &[(usize, usize)],
        out: &mut [Option<Value<'a>>],
    ) {
        let Some(row) = self.get(key) else { return };
        for &(column, output) in fields {
            if let Some(value) = &row[column] {
                out[output] = Some(value.borrowed());
            }
        }
    }

    pub fn len(&self) -> usize {
        match self {
            Self::Exact(rows) => rows.len(),
            Self::Prefix(rows) => rows.ipv4.len() + rows.ipv6.len(),
        }
    }
}

struct Column {
    /// Its position in a record.
    index: usize,
    name: String,
    kind: Kind,
}

impl Column {
    fn cell<'a>(&self, record: &'a StringRecord) -> &'a str {
        record.get(self.index).unwrap_or_default().trim()
    }

    fn parse(&self, cell: &str) -> Result<Value<'static>, String> {
        let (value, expected) = match self.kind {
            Kind::Unsigned => (cell.parse().ok().map(Value::Unsigned), "an unsigned number"),
            Kind::Signed => (cell.parse().ok().map(Value::Signed), "a signed number"),
            Kind::Float => (cell.parse().ok().map(Value::Float), "a number"),
            Kind::Boolean => (cell.parse().ok().map(Value::Boolean), "true or false"),
            Kind::Timestamp => (
                cell.parse().ok().map(Value::Timestamp),
                "a time in nanoseconds",
            ),
            Kind::Address => (cell.parse().ok().map(Value::Address), "an IP address"),
            Kind::Text => (Some(Value::Text(cell.to_owned().into())), "text"),
            Kind::Mac | Kind::Octets | Kind::FlowType => (None, "of a type a CSV column can have"),
        };
        value.ok_or_else(|| self.wrong(cell, expected))
    }

    fn wrong(&self, cell: &str, expected: &str) -> String {
        format!("'{cell}' in column '{}' is not {expected}", self.name)
    }
}
