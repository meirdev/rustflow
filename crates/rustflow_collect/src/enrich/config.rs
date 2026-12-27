use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::time::Duration;

use rustflow_core::common_flow::CommonFlow;
use rustflow_core::for_each_flow_field;

use crate::duration;
use crate::enrich::{Error, Key, ReloadPolicy, Result};
use crate::field::{Field, Kind, Value};

/// The most lookup keys one group may combine.
pub const MAX_KEYS: usize = 4;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CsvLookup {
    Prefix,
    /// The kind of each key column's keys.
    Exact(Vec<Kind>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SourceFormat {
    Csv {
        key_columns: Vec<String>,
        lookup: CsvLookup,
    },
    Mmdb,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Origin {
    File(PathBuf),
    Command { program: PathBuf, timeout: Duration },
}

impl Origin {
    pub fn path(&self) -> &Path {
        match self {
            Self::File(path) | Self::Command { program: path, .. } => path,
        }
    }
}

#[derive(Debug, Clone)]
pub struct SourceConfig {
    origin: Origin,
    format: SourceFormat,
    reload: ReloadPolicy,
    /// The columns read from the source, and the kind of their values.
    columns: Vec<(String, Kind)>,
}

impl SourceConfig {
    pub fn new(
        origin: Origin,
        format: SourceFormat,
        columns: Vec<(String, Kind)>,
        reload: ReloadPolicy,
    ) -> Result<Self> {
        if origin.path().as_os_str().is_empty() {
            return Err(Error::Config("Empty source".into()));
        }

        if let Origin::Command { timeout, .. } = &origin {
            if format == SourceFormat::Mmdb {
                return Err(Error::Config("A command supports only CSV".into()));
            }
            if matches!(reload, ReloadPolicy::Watch { .. }) {
                return Err(Error::Config(
                    "A command cannot be watched; use a reload interval".into(),
                ));
            }
            if timeout.is_zero() {
                return Err(Error::Config("Command timeout must not be zero".into()));
            }
        }

        if columns.is_empty() {
            return Err(Error::Config(
                "At least one source column is required".into(),
            ));
        }

        let mut seen = HashSet::new();
        for (column, _) in &columns {
            if column.trim().is_empty() || !seen.insert(column) {
                return Err(Error::Config(
                    "Source columns must be nonempty and unique".into(),
                ));
            }
        }

        if let SourceFormat::Csv { key_columns, .. } = &format
            && (key_columns.is_empty() || key_columns.iter().any(|c| c.trim().is_empty()))
        {
            return Err(Error::Config("Empty CSV key column".into()));
        }

        let origin = match origin {
            Origin::File(path) => Origin::File(std::path::absolute(path)?),
            Origin::Command { program, timeout } => Origin::Command {
                program: std::path::absolute(program)?,
                timeout,
            },
        };

        Ok(Self {
            origin,
            format,
            columns,
            reload,
        })
    }

    pub fn origin(&self) -> &Origin {
        &self.origin
    }

    /// The file, or the executable of a command.
    pub fn source(&self) -> &Path {
        self.origin.path()
    }

    pub fn format(&self) -> &SourceFormat {
        &self.format
    }

    pub fn columns(&self) -> &[(String, Kind)] {
        &self.columns
    }

    pub fn reload(&self) -> ReloadPolicy {
        self.reload
    }
}

pub const DEFAULT_DEBOUNCE: Duration = Duration::from_millis(250);

pub const MIN_INTERVAL: Duration = Duration::from_secs(10);

pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(30);

impl FromStr for ReloadPolicy {
    type Err = Error;

    fn from_str(value: &str) -> Result<Self> {
        Ok(match value {
            "never" => Self::Never,
            "watch" => Self::Watch {
                debounce: DEFAULT_DEBOUNCE,
            },
            _ => {
                let interval = duration::parse(value).map_err(|e| {
                    Error::Config(format!("Invalid reload duration '{value}': {e}"))
                })?;
                if interval < MIN_INTERVAL {
                    return Err(Error::Config(format!(
                        "Reload interval '{value}' must be at least {MIN_INTERVAL:?}"
                    )));
                }
                Self::Interval(interval)
            }
        })
    }
}

/// What a lookup takes as a key: a field of the flow, or one of its extra
/// fields.
#[derive(Debug, Clone)]
pub struct LookupKey {
    name: String,
    kind: Kind,
    source: KeySource,
}

#[derive(Debug, Clone, Copy)]
enum KeySource {
    Flow(fn(&CommonFlow) -> Option<Key>),
    /// An extra field, by its position.
    Extra(usize),
}

macro_rules! flow_keys {
    ($( $name:ident : $kind:ident $presence:ident ),* $(,)?) => {
        flow_keys!(@keys [] $( $name : $kind $presence, )*);
    };
    (@keys [$($acc:tt)*] $name:ident : Protocol $presence:ident, $($rest:tt)*) => {
        flow_keys!(@keys [$($acc)*] $($rest)*);
    };
    (@keys [$($acc:tt)*] $name:ident : Timestamp $presence:ident, $($rest:tt)*) => {
        flow_keys!(@keys [$($acc)*] $($rest)*);
    };
    (@keys [$($acc:tt)*] $name:ident : Mac $presence:ident, $($rest:tt)*) => {
        flow_keys!(@keys [$($acc)*] $($rest)*);
    };
    (@keys [$($acc:tt)*] $name:ident : Ip required, $($rest:tt)*) => {
        flow_keys!(@keys [$($acc)*
            (stringify!($name), Kind::Address, |flow| Some(Key::Ip(flow.$name))),
        ] $($rest)*);
    };
    (@keys [$($acc:tt)*] $name:ident : Ip optional, $($rest:tt)*) => {
        flow_keys!(@keys [$($acc)*
            (stringify!($name), Kind::Address, |flow| flow.$name.map(Key::Ip)),
        ] $($rest)*);
    };
    (@keys [$($acc:tt)*] $name:ident : $kind:ident optional, $($rest:tt)*) => {
        flow_keys!(@keys [$($acc)*
            (stringify!($name), Kind::Unsigned, |flow| {
                flow.$name.map(|value| Key::Number(value.into()))
            }),
        ] $($rest)*);
    };
    (@keys [$($acc:tt)*] $name:ident : $kind:ident required, $($rest:tt)*) => {
        flow_keys!(@keys [$($acc)*
            (stringify!($name), Kind::Unsigned, |flow| Some(Key::Number(flow.$name.into()))),
        ] $($rest)*);
    };
    (@keys [$($acc:tt)*]) => {
        /// The fields of the flow that can be keys: the addresses and the
        /// numbers.
        const FLOW_KEYS: &[(&str, Kind, fn(&CommonFlow) -> Option<Key>)] = &[$($acc)*];
    };
}
for_each_flow_field!(flow_keys);

impl LookupKey {
    /// The key called `name`: a field of the flow, or one of `extra`.
    fn find(name: &str, extra: &[Field]) -> Result<Self> {
        let flow = FLOW_KEYS.iter().map(|&(name, kind, extract)| Self {
            name: name.into(),
            kind,
            source: KeySource::Flow(extract),
        });
        let extra = (extra.iter().enumerate())
            .filter(|(_, field)| Key::accepts(field.kind))
            .map(|(index, field)| Self {
                name: field.name.clone(),
                kind: field.kind,
                source: KeySource::Extra(index),
            });
        let mut keys: Vec<Self> = flow.chain(extra).collect();
        match keys.iter().position(|key| key.name == name) {
            Some(index) => Ok(keys.swap_remove(index)),
            None => {
                let names: Vec<_> = keys.iter().map(|key| key.name.as_str()).collect();
                Err(Error::Config(format!(
                    "Unknown lookup key '{name}'. Valid keys: {}",
                    names.join(", ")
                )))
            }
        }
    }

    pub fn kind(&self) -> Kind {
        self.kind
    }

    /// The key of `flow`, whose extra fields have the values `extra`.
    pub fn extract(&self, flow: &CommonFlow, extra: &[Option<Value<'_>>]) -> Option<Key> {
        match self.source {
            KeySource::Flow(extract) => extract(flow),
            KeySource::Extra(index) => Key::of(extra.get(index)?.as_ref()?),
        }
    }
}

// A name finds one key, and function pointers do not compare reliably.
impl PartialEq for LookupKey {
    fn eq(&self, other: &Self) -> bool {
        self.name == other.name
    }
}

impl Eq for LookupKey {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FieldMapping {
    /// The fields that together form the lookup key.
    pub keys: Vec<LookupKey>,
    pub source_column: String,
    /// The field the column's values go to, which is of their kind.
    pub output: Field,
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

#[derive(Clone, Copy)]
enum Lookup {
    Prefix,
    Exact,
}

impl FromStr for Lookup {
    type Err = Error;

    fn from_str(value: &str) -> Result<Self> {
        match value {
            "prefix_lookup" => Ok(Self::Prefix),
            "exact" => Ok(Self::Exact),
            other => Err(Error::Config(format!("Unknown type '{other}'"))),
        }
    }
}

#[derive(Clone, Copy)]
enum Format {
    Csv,
    Mmdb,
}

impl FromStr for Format {
    type Err = Error;

    fn from_str(value: &str) -> Result<Self> {
        if value.eq_ignore_ascii_case("csv") {
            Ok(Self::Csv)
        } else if value.eq_ignore_ascii_case("mmdb") {
            Ok(Self::Mmdb)
        } else {
            Err(Error::Config(format!("Unknown format '{value}'")))
        }
    }
}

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

fn parse_field_mappings(value: &str, extra: &[Field]) -> Result<Vec<FieldMapping>> {
    let mut mappings = Vec::new();

    for group in value.split(';').map(str::trim).filter(|g| !g.is_empty()) {
        let (key, specs) = group.split_once('@').ok_or_else(|| {
            Error::Config(format!(
                "Invalid field group, expected <key>@<source>:<output>[:<type>][:<number>][|...]: '{group}'"
            ))
        })?;

        let keys = key
            .split('+')
            .map(|key| LookupKey::find(key.trim(), extra))
            .collect::<Result<Vec<LookupKey>>>()?;
        if keys.len() > MAX_KEYS {
            return Err(Error::Config(format!(
                "At most {MAX_KEYS} lookup keys can be combined: '{key}'"
            )));
        }
        let mut any = false;
        for spec in specs.split('|').map(str::trim).filter(|s| !s.is_empty()) {
            let mut parts = spec.split(':').map(str::trim);
            let (source_column, output_field) = match (parts.next(), parts.next()) {
                (Some(source), Some(output)) if !source.is_empty() && !output.is_empty() => {
                    (source, output)
                }
                _ => {
                    return Err(Error::Config(format!(
                        "Invalid field mapping, expected source:output[:type][:number]: '{spec}'"
                    )));
                }
            };
            let (mut kind, mut number) = (None, None);
            for part in parts {
                let repeated = match (part.parse::<u32>(), column_kind(part)) {
                    (Ok(value), _) => number.replace(value).is_some(),
                    (_, Some(value)) => kind.replace(value).is_some(),
                    _ => {
                        return Err(Error::Config(format!(
                            "'{part}' in '{spec}' is neither a field number nor a type: \
                             string, unsigned, signed, float, boolean or timestamp"
                        )));
                    }
                };
                if repeated {
                    return Err(Error::Config(format!(
                        "Field mapping '{spec}' gives a type or a number twice"
                    )));
                }
            }
            if CommonFlow::FIELD_NAMES.contains(&output_field) {
                return Err(Error::Config(format!(
                    "Output field '{output_field}' is the name of a flow field"
                )));
            }

            mappings.push(FieldMapping {
                keys: keys.clone(),
                source_column: source_column.to_owned(),
                output: Field {
                    name: output_field.to_owned(),
                    kind: kind.unwrap_or(Kind::Text),
                    number,
                },
            });
            any = true;
        }
        if !any {
            return Err(Error::Config(format!(
                "Field group has no mappings: '{group}'"
            )));
        }
    }

    if mappings.is_empty() {
        return Err(Error::Config("'fields' has no field mappings".into()));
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
            .ok_or_else(|| Error::Config(format!("Expected key=value: '{part}'")))?;
        let (key, value) = (key.trim(), value.trim());

        if value.is_empty() {
            return Err(Error::Config(format!("Empty '{key}' parameter")));
        }
        if !PARAMETERS.contains(&key) {
            return Err(Error::Config(format!("Unknown parameter '{key}'")));
        }
        if params.insert(key, value).is_some() {
            return Err(Error::Config(format!("Duplicate parameter '{key}'")));
        }
    }

    let required = |key: &str| {
        params
            .get(key)
            .copied()
            .ok_or_else(|| Error::Config(format!("Missing '{key}' parameter")))
    };

    let forbid =
        |keys: &[&str], context: &str| match keys.iter().find(|key| params.contains_key(*key)) {
            Some(key) => Err(Error::Config(format!("'{key}' is not valid for {context}"))),
            None => Ok(()),
        };

    let lookup: Lookup = required("type")?.parse()?;
    let origin = match (params.get("source"), params.get("command")) {
        (Some(path), None) => {
            forbid(&["timeout"], "a file source")?;
            Origin::File(PathBuf::from(path))
        }
        (None, Some(program)) => Origin::Command {
            program: PathBuf::from(program),
            timeout: match params.get("timeout") {
                Some(value) => duration::parse(value)
                    .map_err(|e| Error::Config(format!("Invalid timeout '{value}': {e}")))?,
                None => DEFAULT_TIMEOUT,
            },
        },
        (Some(_), Some(_)) => {
            return Err(Error::Config(
                "'source' and 'command' are mutually exclusive".into(),
            ));
        }
        (None, None) => {
            return Err(Error::Config(
                "Missing 'source' or 'command' parameter".into(),
            ));
        }
    };

    let format: Format = match (params.get("format"), &origin) {
        (Some(format), _) => format.parse()?,
        (None, Origin::File(path)) => path
            .extension()
            .and_then(|extension| extension.to_str())
            .ok_or_else(|| {
                Error::Config(
                    "Specify format=csv or format=mmdb when source has no extension".into(),
                )
            })?
            .parse()?,
        // An executable's extension says nothing about what it prints.
        (None, Origin::Command { .. }) => Format::Csv,
    };

    let mappings = parse_field_mappings(required("fields")?, extra)?;

    let key_kinds: Vec<Kind> = mappings[0].keys.iter().map(LookupKey::kind).collect();
    if (mappings.iter()).any(|m| {
        !m.keys
            .iter()
            .map(LookupKey::kind)
            .eq(key_kinds.iter().copied())
    }) {
        return Err(Error::Config(
            "All lookup groups of one source must use the same key types in the same order".into(),
        ));
    }

    if matches!(lookup, Lookup::Prefix) && key_kinds != [Kind::Address] {
        return Err(Error::Config(
            "prefix_lookup takes a single address field as key".into(),
        ));
    }

    let format = match (format, lookup) {
        (Format::Csv, lookup) => {
            let key_columns: Vec<String> = required("key_column")?
                .split('+')
                .map(|column| column.trim().to_owned())
                .collect();
            if key_columns.len() != key_kinds.len() {
                return Err(Error::Config(format!(
                    "'key_column' lists {} columns for {} lookup keys",
                    key_columns.len(),
                    key_kinds.len()
                )));
            }
            SourceFormat::Csv {
                key_columns,
                lookup: match lookup {
                    Lookup::Prefix => CsvLookup::Prefix,
                    Lookup::Exact => CsvLookup::Exact(key_kinds),
                },
            }
        }
        (Format::Mmdb, Lookup::Prefix) => {
            forbid(&["key_column"], "MMDB")?;
            SourceFormat::Mmdb
        }
        (Format::Mmdb, Lookup::Exact) => {
            return Err(Error::Config("MMDB supports only prefix_lookup".into()));
        }
    };

    let reload = params
        .get("reload")
        .map(|v| v.parse())
        .transpose()?
        .unwrap_or_default();

    let mut columns: Vec<(String, Kind)> = Vec::new();
    for mapping in &mappings {
        let column = &mapping.source_column;
        match columns.iter().find(|(name, _)| name == column) {
            Some((_, kind)) if *kind != mapping.output.kind => {
                return Err(Error::Config(format!(
                    "Source column '{column}' is given two types"
                )));
            }
            Some(_) => {}
            None => columns.push((column.clone(), mapping.output.kind)),
        }
    }

    Ok(EnrichmentConfig {
        source: SourceConfig::new(origin, format, columns, reload)?,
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

    fn names(mapping: &FieldMapping) -> Vec<&str> {
        mapping.keys.iter().map(|key| key.name.as_str()).collect()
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
            config.source.format(),
            &SourceFormat::Csv {
                key_columns: vec!["exporter".into(), "ifindex".into()],
                lookup: CsvLookup::Exact(vec![Kind::Address, Kind::Unsigned]),
            }
        );
        assert_eq!(names(&config.mappings[0]), ["sampler_address", "in_if"]);
        assert_eq!(names(&config.mappings[1]), ["sampler_address", "out_if"]);
    }

    #[test]
    fn an_output_can_have_a_type_and_a_field_number() {
        let mappings = |fields: &str| {
            let arg = format!("type=prefix_lookup,source=a.csv,key_column=net,fields={fields}");
            parse_enrich_arg(&arg, &[]).map(|config| {
                let outputs = config.mappings.iter();
                let outputs = outputs.map(|m| m.output.clone());
                (
                    config.source.columns().to_vec(),
                    outputs.collect::<Vec<_>>(),
                )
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
        assert_eq!(names(&config.mappings[0]), ["sampler_address", "vrf"]);

        let flow = CommonFlow::new(
            rustflow_core::common_flow::FlowType::Ipfix,
            0,
            [192, 0, 2, 1].into(),
            0,
        );
        let key = &config.mappings[0].keys[1];
        assert_eq!(key.extract(&flow, &[None]), None);
        assert_eq!(
            key.extract(&flow, &[Some(Value::Unsigned(7))]),
            Some(Key::Number(7))
        );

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

        let config = parse("");
        assert_eq!(
            config.source.origin(),
            &Origin::Command {
                program: "/opt/ifnames.sh".into(),
                timeout: DEFAULT_TIMEOUT,
            }
        );
        assert!(matches!(config.source.format(), SourceFormat::Csv { .. }));

        let config = parse(",timeout=2m,reload=5m");
        assert_eq!(
            config.source.origin(),
            &Origin::Command {
                program: "/opt/ifnames.sh".into(),
                timeout: Duration::from_secs(120),
            }
        );
        assert_eq!(
            config.source.reload(),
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
