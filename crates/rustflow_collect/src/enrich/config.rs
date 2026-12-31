use std::collections::HashMap;
use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use rustflow_core::common_flow::CommonFlow;
use rustflow_core::duration;

use crate::enrich::Key;
use crate::field::{Field, Kind};
use crate::flow_field;
use crate::reload::ReloadPolicy;

/// The most lookup keys one group may combine.
pub const MAX_KEYS: usize = 4;

const DEFAULT_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lookup {
    Prefix,
    Exact,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SourceFormat {
    Csv {
        lookup: Lookup,
        /// The columns that together form the key, and the kind of each.
        key_columns: Vec<(String, Kind)>,
        /// Given when the source is a command that prints the table: how
        /// long it may run.
        command_timeout: Option<Duration>,
    },
    Mmdb,
}

#[derive(Debug, Clone)]
pub struct SourceConfig {
    /// The file, or the executable of a command.
    pub path: PathBuf,
    pub format: SourceFormat,
    pub reload: ReloadPolicy,
    /// The columns read from the source, and the kind of their values.
    pub columns: Vec<(String, Kind)>,
}

/// A field of the flow that a lookup takes as a key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LookupKey {
    /// The position of its value in a flow's row.
    pub index: usize,
    kind: Kind,
}

impl LookupKey {
    /// The key called `name`: a field of the flow, or one of `extra`.
    fn find(name: &str, extra: &[Field]) -> Result<Self> {
        let own = flow_field::columns();
        let own = own.iter().map(|column| (column.name.as_str(), column.kind));
        let extra = extra.iter().map(|field| (field.name.as_str(), field.kind));
        let keys: Vec<_> = (own.chain(extra).enumerate())
            .filter_map(|(index, (name, kind))| {
                let kind = Key::kind(kind)?;
                Some((name, Self { index, kind }))
            })
            .collect();
        match keys.iter().find(|(known, _)| *known == name) {
            Some((_, key)) => Ok(*key),
            None => {
                let names: Vec<_> = keys.iter().map(|(name, _)| *name).collect();
                bail!(
                    "Unknown lookup key '{name}'. Valid keys: {}",
                    names.join(", ")
                )
            }
        }
    }
}

/// A group of the `fields` parameter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FieldMapping {
    /// The fields that together form the lookup key.
    pub keys: Vec<LookupKey>,
    /// A column, by its position in [`SourceConfig::columns`], and the
    /// field its values go to, which is of their kind.
    pub fields: Vec<(usize, Field)>,
}

#[derive(Debug, Clone)]
pub struct EnrichmentConfig {
    pub source: SourceConfig,
    pub mappings: Vec<FieldMapping>,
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

/// A source column and the field its values go to, from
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
    if CommonFlow::FIELD_NAMES.contains(&output) {
        bail!("Output field '{output}' is the name of a flow field");
    }
    let field = Field {
        name: output.to_owned(),
        kind: kind.unwrap_or(Kind::Text),
        number,
    };
    Ok((column, field))
}

/// The groups of the `fields` parameter. The source columns they read are
/// added to `columns`.
fn parse_field_mappings(
    value: &str,
    extra: &[Field],
    columns: &mut Vec<(String, Kind)>,
) -> Result<Vec<FieldMapping>> {
    let mut mappings = Vec::new();

    for group in value.split(';').map(str::trim).filter(|g| !g.is_empty()) {
        let (key, specs) = group.split_once('@').ok_or_else(|| {
            anyhow!(
                "Invalid field group, expected <key>@<source>:<output>[:<type>][:<number>][|...]: \
                 '{group}'"
            )
        })?;

        let keys = key
            .split('+')
            .map(|key| LookupKey::find(key.trim(), extra))
            .collect::<Result<Vec<_>>>()?;
        if keys.len() > MAX_KEYS {
            bail!("At most {MAX_KEYS} lookup keys can be combined: '{key}'");
        }

        let mut fields = Vec::new();
        for spec in specs.split('|').map(str::trim).filter(|s| !s.is_empty()) {
            let (column, field) = parse_field(spec)?;
            let index = match columns.iter().position(|(name, _)| name == column) {
                Some(index) if columns[index].1 == field.kind => index,
                Some(_) => bail!("Source column '{column}' is given two types"),
                None => {
                    columns.push((column.to_owned(), field.kind));
                    columns.len() - 1
                }
            };
            fields.push((index, field));
        }
        if fields.is_empty() {
            bail!("Field group has no mappings: '{group}'");
        }
        mappings.push(FieldMapping { keys, fields });
    }

    if mappings.is_empty() {
        bail!("'fields' has no field mappings");
    }

    Ok(mappings)
}

/// The configuration `--enrich` gives. A lookup key is a field of the flow
/// or one of `extra`, the extra fields.
pub fn parse_enrich_arg(arg: &str, extra: &[Field]) -> Result<EnrichmentConfig> {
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

    let (path, command_timeout) = match (get("source"), get("command")) {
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
        None if command_timeout.is_some() => "csv",
        None => (path.extension().and_then(|extension| extension.to_str()))
            .context("Specify format=csv or format=mmdb when source has no extension")?,
    };

    let mut columns = Vec::new();
    let mappings = parse_field_mappings(required("fields")?, extra, &mut columns)?;

    let kinds =
        |mapping: &FieldMapping| -> Vec<Kind> { mapping.keys.iter().map(|key| key.kind).collect() };
    let key_kinds = kinds(&mappings[0]);
    if mappings.iter().any(|mapping| kinds(mapping) != key_kinds) {
        bail!("All lookup groups of one source must use the same key types in the same order");
    }
    if lookup == Lookup::Prefix && key_kinds != [Kind::Address] {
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
            SourceFormat::Csv {
                lookup,
                key_columns: key_columns.zip(key_kinds).collect(),
                command_timeout,
            }
        }
        "mmdb" if command_timeout.is_some() => bail!("A command supports only CSV"),
        "mmdb" if lookup == Lookup::Exact => bail!("MMDB supports only prefix_lookup"),
        "mmdb" if get("key_column").is_some() => bail!("'key_column' is not valid for MMDB"),
        "mmdb" => SourceFormat::Mmdb,
        _ => bail!("Unknown format '{format}'"),
    };

    let reload = match get("reload") {
        Some(reload) => reload.parse()?,
        None => ReloadPolicy::Never,
    };
    if command_timeout.is_some() && reload == ReloadPolicy::Watch {
        bail!("A command cannot be watched; use a reload interval");
    }

    Ok(EnrichmentConfig {
        source: SourceConfig {
            path,
            format,
            reload,
            columns,
        },
        mappings,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn field(name: &str, kind: Kind, number: Option<u32>) -> Field {
        Field {
            name: name.into(),
            kind,
            number,
        }
    }

    fn key(name: &str) -> LookupKey {
        LookupKey::find(name, &[]).unwrap()
    }

    #[test]
    fn composite_keys_pair_columns_with_flow_fields() {
        let config = parse_enrich_arg(
            "type=exact,source=ifnames.csv,key_column=exporter+ifindex,\
             fields=sampler_address+in_if@name:in_if_name;sampler_address+out_if@name:out_if_name",
            &[],
        )
        .unwrap();

        assert_eq!(
            config.source.format,
            SourceFormat::Csv {
                lookup: Lookup::Exact,
                key_columns: vec![
                    ("exporter".into(), Kind::Address),
                    ("ifindex".into(), Kind::Unsigned),
                ],
                command_timeout: None,
            }
        );
        let sampler = key("sampler_address");
        assert_eq!(config.mappings[0].keys, [sampler, key("in_if")]);
        assert_eq!(config.mappings[1].keys, [sampler, key("out_if")]);
    }

    #[test]
    fn an_output_can_have_a_type_and_a_field_number() {
        let mappings = |fields: &str| {
            let arg = format!("type=prefix_lookup,source=a.csv,key_column=net,fields={fields}");
            parse_enrich_arg(&arg, &[]).map(|config| {
                let fields = config.mappings.into_iter().flat_map(|m| m.fields);
                let outputs: Vec<_> = fields.map(|(_, field)| field).collect();
                (config.source.columns, outputs)
            })
        };

        let (columns, outputs) =
            mappings("src_addr@asn:src_asn:unsigned:1001|name:src_name|ok:src_ok:1003:boolean")
                .unwrap();
        assert_eq!(
            outputs,
            [
                field("src_asn", Kind::Unsigned, Some(1001)),
                field("src_name", Kind::Text, None),
                field("src_ok", Kind::Boolean, Some(1003)),
            ]
        );
        assert_eq!(columns[0], ("asn".to_string(), Kind::Unsigned));

        for invalid in [
            "src_addr@asn:src_asn:number",
            "src_addr@asn:src_asn:unsigned:signed",
            "src_addr@asn:src_asn:1:2",
            // One column read as two types.
            "src_addr@asn:src_asn:unsigned;dst_addr@asn:dst_asn",
        ] {
            assert!(mappings(invalid).is_err(), "{invalid}");
        }
    }

    #[test]
    fn an_extra_field_can_be_a_lookup_key() {
        let fields = [
            field("vrf", Kind::Unsigned, None),
            field("tunnel", Kind::Address, None),
            field("label", Kind::Octets, None),
        ];
        let extra = &fields;
        let config = parse_enrich_arg(
            "type=exact,source=vrf.csv,key_column=exporter+id,\
             fields=sampler_address+vrf@name:vrf_name",
            extra,
        )
        .unwrap();
        let vrf = LookupKey {
            index: flow_field::COUNT,
            kind: Kind::Unsigned,
        };
        assert_eq!(config.mappings[0].keys, [key("sampler_address"), vrf]);

        let prefix = "type=prefix_lookup,source=a.csv,key_column=net,fields=";
        assert!(parse_enrich_arg(&format!("{prefix}tunnel@name:n"), extra).is_ok());
        assert!(parse_enrich_arg(&format!("{prefix}vrf@name:n"), extra).is_err());
        assert!(parse_enrich_arg(&format!("{prefix}other@name:n"), extra).is_err());
        // Octets are not keys.
        assert!(parse_enrich_arg(&format!("{prefix}label@name:n"), extra).is_err());
    }

    #[test]
    fn composite_keys_are_validated() {
        let error = |arg: &str| parse_enrich_arg(arg, &[]).unwrap_err().to_string();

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
    fn an_output_field_cannot_be_a_flow_field() {
        for name in ["proto", "src_mac", "flow_type"] {
            let error = parse_enrich_arg(
                &format!("type=exact,source=a.csv,key_column=k,fields=proto@name:{name}"),
                &[],
            )
            .unwrap_err();
            assert!(
                error.to_string().contains("is the name of a flow field"),
                "{error}"
            );
        }
    }

    #[test]
    fn command_is_a_csv_source_with_a_timeout() {
        let parse = |extra: &str| {
            parse_enrich_arg(&format!(
                "type=exact,command=/opt/ifnames.sh,key_column=number,fields=proto@name:n{extra}"
            ), &[])
            .unwrap()
        };

        let timeout = |config: &EnrichmentConfig| match config.source.format {
            SourceFormat::Csv {
                command_timeout, ..
            } => command_timeout,
            SourceFormat::Mmdb => None,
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
        let error = |arg: &str| parse_enrich_arg(arg, &[]).unwrap_err().to_string();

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
