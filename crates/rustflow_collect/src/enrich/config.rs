use std::collections::HashMap;
use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use rustflow_core::duration;

use super::{Group, Key, MAX_KEYS};
use crate::fields::{Field, Kind};
use crate::reload::ReloadPolicy;

const DEFAULT_TIMEOUT: Duration = Duration::from_secs(30);

/// What `--enrich` gives.
#[derive(Debug, Clone)]
pub struct TableConfig {
    pub source: SourceConfig,
    pub groups: Vec<Group>,
}

#[derive(Debug, Clone)]
pub struct SourceConfig {
    /// The file, or the executable of a command.
    pub path: PathBuf,
    pub format: Format,
    pub reload: ReloadPolicy,
    /// The columns read from the source, and the kind of their values.
    pub columns: Vec<(String, Kind)>,
}

/// The `keys` are the columns that together form the key, and the kind of
/// each.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Format {
    Csv {
        lookup: Lookup,
        keys: Vec<(String, Kind)>,
    },
    /// A command that prints a CSV.
    Command {
        lookup: Lookup,
        keys: Vec<(String, Kind)>,
        /// How long it may run.
        timeout: Duration,
    },
    Mmdb,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lookup {
    Prefix,
    Exact,
}

const PARAMETERS: &[&str] = &[
    "type",
    "format",
    "source",
    "command",
    "timeout",
    "key_column",
    "fields",
    "reload",
];

/// The kind a source column is given by `name`.
fn column_kind(name: &str) -> Option<Kind> {
    Some(match name {
        "string" => Kind::Text,
        "unsigned" => Kind::Unsigned,
        "signed" => Kind::Signed,
        "float" => Kind::Float,
        "boolean" => Kind::Boolean,
        "timestamp" => Kind::Timestamp,
        _ => return None,
    })
}

/// A column of the source and the output its values go to, from
/// `source:output[:type][:number]`.
fn parse_field(spec: &str) -> Result<(&str, Field)> {
    let mut parts = spec.split(':').map(str::trim);
    let mut name = || parts.next().filter(|name| !name.is_empty());
    let (Some(column), Some(output)) = (name(), name()) else {
        bail!("Invalid field mapping, expected source:output[:type][:number]: '{spec}'");
    };
    let (mut kind, mut number) = (None, None);
    for part in parts {
        let repeated = match (part.parse::<u32>(), column_kind(part)) {
            (Ok(value), _) => number.replace(value).is_some(),
            (_, Some(value)) => kind.replace(value).is_some(),
            _ => bail!(
                "'{part}' in '{spec}' is neither a field number nor a type: \
                 string, unsigned, signed, float, boolean or timestamp"
            ),
        };
        if repeated {
            bail!("Field mapping '{spec}' gives a type or a number twice");
        }
    }
    let field = Field {
        name: output.to_owned(),
        kind: kind.unwrap_or(Kind::Text),
        number,
    };
    Ok((column, field))
}

/// The position of the key called `name` in `known`, and its kind.
fn find_key(name: &str, known: &[(String, Kind)]) -> Result<(usize, Kind)> {
    let is_key = |(_, kind): &(String, Kind)| Key::accepts(*kind);
    match known.iter().position(|key| key.0 == name && is_key(key)) {
        Some(index) => Ok((index, known[index].1)),
        None => {
            let keys = known.iter().filter(|key| is_key(key));
            let names: Vec<_> = keys.map(|(name, _)| name.as_str()).collect();
            bail!(
                "Unknown lookup key '{name}'. Valid keys: {}",
                names.join(", ")
            )
        }
    }
}

/// The position of `item` in `items`, where it is added if it is new.
fn position<T: PartialEq>(items: &mut Vec<T>, item: T) -> usize {
    items.iter().position(|i| *i == item).unwrap_or_else(|| {
        items.push(item);
        items.len() - 1
    })
}

/// A group of the `fields` parameter, and the kinds of its keys. The columns
/// it reads and the outputs it fills are added to `columns` and `outputs`.
fn parse_group(
    group: &str,
    known: &[(String, Kind)],
    columns: &mut Vec<(String, Kind)>,
    outputs: &mut Vec<Field>,
) -> Result<(Group, Vec<Kind>)> {
    let (key, specs) = group.split_once('@').ok_or_else(|| {
        anyhow!(
            "Invalid field group, expected <key>@<source>:<output>[:<type>][:<number>][|...]: \
             '{group}'"
        )
    })?;
    let (keys, kinds) = (key.split('+'))
        .map(|name| find_key(name.trim(), known))
        .collect::<Result<(Vec<_>, Vec<_>)>>()?;
    if keys.len() > MAX_KEYS {
        bail!("At most {MAX_KEYS} lookup keys can be combined: '{key}'");
    }

    let mut fields = Vec::new();
    for spec in specs.split('|').map(str::trim).filter(|s| !s.is_empty()) {
        let (column, output) = parse_field(spec)?;
        let column = position(columns, (column.to_owned(), output.kind));
        fields.push((column, position(outputs, output)));
    }
    if fields.is_empty() {
        bail!("Field group has no mappings: '{group}'");
    }
    Ok((Group { keys, fields }, kinds))
}

/// Parses an `--enrich` argument. `known` are the fields a flow has before
/// enrichment, in their order in its row; the outputs the argument adds go
/// to `outputs`.
pub fn parse(arg: &str, known: &[(String, Kind)], outputs: &mut Vec<Field>) -> Result<TableConfig> {
    let mut params = HashMap::new();
    for part in arg.split(',') {
        let (key, value) = part
            .split_once('=')
            .ok_or_else(|| anyhow!("Expected key=value: '{part}'"))?;
        let (key, value) = (key.trim(), value.trim());

        if value.is_empty() {
            bail!("Empty '{key}' parameter");
        }
        if !PARAMETERS.contains(&key) {
            bail!("Unknown parameter '{key}'");
        }
        if params.insert(key, value).is_some() {
            bail!("Duplicate parameter '{key}'");
        }
    }

    let get = |key: &str| params.get(key).copied();
    let required = |key: &str| get(key).ok_or_else(|| anyhow!("Missing '{key}' parameter"));

    let lookup = match required("type")? {
        "prefix_lookup" => Lookup::Prefix,
        "exact" => Lookup::Exact,
        other => bail!("Unknown type '{other}'"),
    };

    let (path, timeout) = match (get("source"), get("command")) {
        (Some(_), None) if get("timeout").is_some() => {
            bail!("'timeout' is not valid for a file source")
        }
        (Some(path), None) => (path, None),
        (None, Some(program)) => {
            let timeout = match get("timeout") {
                Some(value) => {
                    duration::parse(value).map_err(|e| anyhow!("Invalid timeout '{value}': {e}"))?
                }
                None => DEFAULT_TIMEOUT,
            };
            if timeout.is_zero() {
                bail!("Command timeout must not be zero");
            }
            (program, Some(timeout))
        }
        (Some(_), Some(_)) => bail!("'source' and 'command' are mutually exclusive"),
        (None, None) => bail!("Missing 'source' or 'command' parameter"),
    };
    let path = std::path::absolute(path)?;

    let format = match get("format") {
        Some(format) => format,
        // An executable's extension says nothing about what it prints.
        None if timeout.is_some() => "csv",
        None => (path.extension().and_then(|extension| extension.to_str()))
            .context("Specify format=csv or format=mmdb when source has no extension")?,
    };

    let mut columns = Vec::new();
    let (groups, mut kinds) = (required("fields")?.split(';').map(str::trim))
        .filter(|group| !group.is_empty())
        .map(|group| parse_group(group, known, &mut columns, outputs))
        .collect::<Result<(Vec<_>, Vec<_>)>>()?;
    kinds.dedup();
    let [key_kinds] = kinds.as_slice() else {
        match kinds.len() {
            0 => bail!("'fields' has no field mappings"),
            _ => bail!(
                "All lookup groups of one source must use the same key types in the same order"
            ),
        }
    };
    if lookup == Lookup::Prefix && *key_kinds != [Kind::Address] {
        bail!("prefix_lookup takes a single address field as key");
    }

    let format = match format.to_ascii_lowercase().as_str() {
        "csv" => {
            let key_columns: Vec<_> = required("key_column")?.split('+').map(str::trim).collect();
            if key_columns.len() != key_kinds.len() {
                bail!(
                    "'key_column' lists {} columns for {} lookup keys",
                    key_columns.len(),
                    key_kinds.len()
                );
            }
            if key_columns.contains(&"") {
                bail!("Empty CSV key column");
            }
            let key_columns = key_columns.into_iter().map(str::to_owned);
            let keys = key_columns.zip(key_kinds.iter().copied()).collect();
            match timeout {
                Some(timeout) => Format::Command {
                    lookup,
                    keys,
                    timeout,
                },
                None => Format::Csv { lookup, keys },
            }
        }
        "mmdb" if timeout.is_some() => bail!("A command supports only CSV"),
        "mmdb" if lookup == Lookup::Exact => bail!("MMDB supports only prefix_lookup"),
        "mmdb" if get("key_column").is_some() => bail!("'key_column' is not valid for MMDB"),
        "mmdb" => Format::Mmdb,
        _ => bail!("Unknown format '{format}'"),
    };

    let reload = match get("reload") {
        Some(reload) => reload.parse()?,
        None => ReloadPolicy::Never,
    };
    if timeout.is_some() && reload == ReloadPolicy::Watch {
        bail!("A command cannot be watched; use a reload interval");
    }

    Ok(TableConfig {
        source: SourceConfig {
            path,
            format,
            reload,
            columns,
        },
        groups,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fields::Row;

    fn field(name: &str, kind: Kind, number: Option<u32>) -> Field {
        Field {
            name: name.into(),
            kind,
            number,
        }
    }

    /// Parses for a flow with the `extra` fields; the outputs are the
    /// second value.
    fn parse_with(arg: &str, extra: &[Field]) -> Result<(TableConfig, Vec<Field>)> {
        let mut outputs = Vec::new();
        let config = parse(arg, &Row::known_fields(extra), &mut outputs)?;
        Ok((config, outputs))
    }

    fn error(arg: &str) -> String {
        parse_with(arg, &[]).unwrap_err().to_string()
    }

    fn key(name: &str) -> usize {
        find_key(name, &Row::known_fields(&[])).unwrap().0
    }

    #[test]
    fn composite_keys_pair_columns_with_flow_fields() {
        let (config, _) = parse_with(
            "type=exact,source=ifnames.csv,key_column=exporter+ifindex,\
             fields=sampler_address+in_if@name:in_if_name;sampler_address+out_if@name:out_if_name",
            &[],
        )
        .unwrap();

        assert_eq!(
            config.source.format,
            Format::Csv {
                lookup: Lookup::Exact,
                keys: vec![
                    ("exporter".into(), Kind::Address),
                    ("ifindex".into(), Kind::Unsigned),
                ],
            }
        );
        let sampler = key("sampler_address");
        assert_eq!(config.groups[0].keys, [sampler, key("in_if")]);
        assert_eq!(config.groups[1].keys, [sampler, key("out_if")]);
    }

    #[test]
    fn an_output_can_have_a_type_and_a_field_number() {
        let parse = |fields: &str| {
            let arg = format!("type=prefix_lookup,source=a.csv,key_column=net,fields={fields}");
            parse_with(&arg, &[])
        };

        let (config, outputs) =
            parse("src_addr@asn:src_asn:unsigned:1001|name:src_name|ok:src_ok:1003:boolean")
                .unwrap();
        assert_eq!(
            outputs,
            [
                field("src_asn", Kind::Unsigned, Some(1001)),
                field("src_name", Kind::Text, None),
                field("src_ok", Kind::Boolean, Some(1003)),
            ]
        );
        assert_eq!(
            config.source.columns[0],
            ("asn".to_string(), Kind::Unsigned)
        );
        assert_eq!(config.groups[0].fields, [(0, 0), (1, 1), (2, 2)]);

        for invalid in [
            "src_addr@asn:src_asn:number",
            "src_addr@asn:src_asn:unsigned:signed",
            "src_addr@asn:src_asn:1:2",
        ] {
            assert!(parse(invalid).is_err(), "{invalid}");
        }
    }

    #[test]
    fn groups_share_columns_and_outputs() {
        let (config, outputs) = parse_with(
            "type=prefix_lookup,source=a.csv,key_column=net,\
             fields=src_addr@asn:asn|org:org;next_hop@asn:asn|asn:number:unsigned",
            &[],
        )
        .unwrap();
        let fields: Vec<_> = config.groups.into_iter().map(|g| g.fields).collect();
        assert_eq!(fields, [[(0, 0), (1, 1)], [(0, 0), (2, 2)]]);
        assert_eq!(outputs.len(), 3);
    }

    #[test]
    fn an_extra_field_can_be_a_lookup_key() {
        let fields = [
            field("vrf", Kind::Unsigned, None),
            field("tunnel", Kind::Address, None),
            field("label", Kind::Octets, None),
        ];
        let extra = &fields;
        let (config, _) = parse_with(
            "type=exact,source=vrf.csv,key_column=exporter+id,\
             fields=sampler_address+vrf@name:vrf_name",
            extra,
        )
        .unwrap();
        let vrf = Row::known_fields(&[]).len();
        assert_eq!(config.groups[0].keys, [key("sampler_address"), vrf]);

        let prefix = "type=prefix_lookup,source=a.csv,key_column=net,fields=";
        assert!(parse_with(&format!("{prefix}tunnel@name:n"), extra).is_ok());
        assert!(parse_with(&format!("{prefix}vrf@name:n"), extra).is_err());
        assert!(parse_with(&format!("{prefix}other@name:n"), extra).is_err());
        // Octets are not keys.
        assert!(parse_with(&format!("{prefix}label@name:n"), extra).is_err());
    }

    #[test]
    fn composite_keys_are_validated() {
        assert!(
            error(
                "type=exact,source=a.csv,key_column=exporter,fields=sampler_address+in_if@name:n"
            )
            .contains("lists 1 columns for 2 lookup keys")
        );
        assert!(
            error(
                "type=exact,source=a.csv,key_column=a+b,\
                 fields=sampler_address+in_if@name:n;in_if+sampler_address@name:m"
            )
            .contains("same key types in the same order")
        );
        assert!(
            error("type=prefix_lookup,source=a.csv,key_column=a+b,fields=src_addr+in_if@name:n")
                .contains("single address field")
        );
        assert!(
            error(
                "type=exact,source=a.csv,key_column=a+b+c+d+e,\
                 fields=in_if+out_if+src_port+dst_port+proto@name:n"
            )
            .contains("At most 4 lookup keys")
        );
    }

    #[test]
    fn command_is_a_csv_source_with_a_timeout() {
        let parse = |extra: &str| {
            let arg = "type=exact,command=/opt/ifnames.sh,key_column=number,fields=proto@name:n";
            parse_with(&format!("{arg}{extra}"), &[]).unwrap().0
        };
        let timeout = |config: &TableConfig| match config.source.format {
            Format::Command { timeout, .. } => Some(timeout),
            _ => None,
        };

        let config = parse("");
        assert_eq!(config.source.path, PathBuf::from("/opt/ifnames.sh"));
        assert_eq!(timeout(&config), Some(DEFAULT_TIMEOUT));

        let config = parse(",timeout=2m,reload=5m");
        assert_eq!(timeout(&config), Some(Duration::from_secs(120)));
        assert_eq!(
            config.source.reload,
            ReloadPolicy::Interval(Duration::from_secs(300))
        );
    }

    #[test]
    fn command_is_validated() {
        assert!(
            error("type=exact,source=a.csv,command=a.sh,key_column=k,fields=proto@name:n")
                .contains("mutually exclusive")
        );
        assert!(
            error("type=exact,key_column=k,fields=proto@name:n")
                .contains("Missing 'source' or 'command'")
        );
        assert!(
            error("type=exact,source=a.csv,timeout=5s,key_column=k,fields=proto@name:n")
                .contains("'timeout' is not valid for a file source")
        );
        assert!(
            error("type=exact,command=a.sh,reload=watch,key_column=k,fields=proto@name:n")
                .contains("cannot be watched")
        );
        assert!(
            error("type=prefix_lookup,command=a.sh,format=mmdb,fields=src_addr@asn:n")
                .contains("supports only CSV")
        );
        assert!(
            error("type=exact,command=a.sh,timeout=0s,key_column=k,fields=proto@name:n")
                .contains("must not be zero")
        );
        assert!(
            error("type=exact,command=a.sh,timeout=soon,key_column=k,fields=proto@name:n")
                .contains("Invalid timeout 'soon'")
        );
    }
}
