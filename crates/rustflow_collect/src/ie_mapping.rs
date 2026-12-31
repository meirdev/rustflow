use std::borrow::Cow;
use std::collections::HashSet;
use std::path::Path;

use anyhow::{Context, Result, anyhow, bail};
use log::{info, warn};
use rustflow_core::information_element::{ElementId, InformationElement, Registry};
use serde::Deserialize;

#[derive(Deserialize)]
struct Row {
    id: u16,
    enterprise_number: Option<u32>,
    name: String,
    data_type: String,
}

impl Row {
    fn element(self) -> Result<InformationElement> {
        if self.name.is_empty() {
            bail!("the element has no name");
        }
        // Type records name IANA's elements with the number 0 (RFC 5610
        // section 3.8).
        let enterprise = self.enterprise_number.filter(|&number| number != 0);
        Ok(InformationElement {
            id: ElementId::new(enterprise, self.id)?,
            name: Cow::Owned(self.name),
            data_type: self.data_type.parse().map_err(|_| {
                anyhow!(
                    "unknown data type '{}', expected one of IPFIX's, such as unsigned32, \
                     ipv4Address or string",
                    self.data_type
                )
            })?,
            semantic: None,
        })
    }
}

/// IANA's elements, and those of the CSV file at `path`.
pub fn load_registry(path: Option<&Path>) -> Result<Registry> {
    let mut registry = Registry::iana();
    if let Some(path) = path {
        let count = load(&mut registry, path)
            .with_context(|| format!("Failed to load IE mappings from {}", path.display()))?;
        info!(
            "Loaded {count} custom IE definitions from {}",
            path.display()
        );
    }
    Ok(registry)
}

/// Adds the elements of the CSV file at `path`; returns how many.
fn load(registry: &mut Registry, path: &Path) -> Result<usize> {
    let mut reader = csv::ReaderBuilder::new()
        .trim(csv::Trim::All)
        .from_path(path)?;
    let headers = reader.headers()?.clone();
    let mut defined = HashSet::new();
    for record in reader.records() {
        let record = record?;
        let row: Row = record.deserialize(Some(&headers))?;
        let line = record.position().map_or(0, |position| position.line());
        let element = row.element().with_context(|| format!("line {line}"))?;
        let (id, name, data_type) = (element.id, element.name.clone(), element.data_type);
        if !defined.insert(id) {
            bail!("line {line}: element {id} is defined twice");
        }
        if let Some(replaced) = registry.insert(element)?
            && (&replaced.name, replaced.data_type) != (&name, data_type)
        {
            warn!(
                "Element {id}, {} of type {}, is replaced by {name} of type {data_type}; \
                 a vendor's element needs its enterprise_number",
                replaced.name, replaced.data_type
            );
        }
    }
    Ok(defined.len())
}
