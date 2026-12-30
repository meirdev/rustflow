use std::num::{IntErrorKind, ParseIntError};
use std::str::FromStr;

use anyhow::{Context, Result, anyhow, bail};
use rustflow_core::common_flow::CommonFlow;
use rustflow_core::information_element::{DataType, ElementId, Registry};
use rustflow_core::value;

use crate::field::{Field, Kind, Value};

/// `--extra-field NAME=ELEMENT[@NUMBER]`, before the element is looked up.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtraFieldArg {
    name: String,
    element: String,
    number: Option<u32>,
}

impl FromStr for ExtraFieldArg {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, String> {
        let (name, element) = value
            .split_once('=')
            .map(|(name, element)| (name.trim(), element.trim()))
            .filter(|(name, element)| !name.is_empty() && !element.is_empty())
            .ok_or("expected NAME=ELEMENT[@NUMBER], e.g. vrf=ingressVRFID")?;
        let (element, number) = match element.split_once('@') {
            None => (element, None),
            Some((element, number)) => {
                let number = number
                    .trim()
                    .parse()
                    .map_err(|_| format!("'{number}' is not a protobuf field number"))?;
                (element.trim(), Some(number))
            }
        };
        Ok(Self {
            name: name.into(),
            element: element.into(),
            number,
        })
    }
}

/// An extra field with its element found in the registry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtraField {
    pub id: ElementId,
    pub field: Field,
}

impl ExtraFieldArg {
    /// The element is a name, an ID, or `enterprise/ID`. It must be in
    /// the registry, which gives it the data type its values decode as.
    pub fn resolve(&self, registry: &Registry) -> Result<ExtraField> {
        let Self {
            name,
            element,
            number,
        } = self;
        let id = element_id(element, registry)
            .with_context(|| format!("Extra field '{name}': cannot look up element '{element}'"))?;
        let element = registry.get(id).ok_or_else(|| {
            anyhow!(
                "Extra field '{name}': element {element} is not in the registry; \
                 add it with --ie-mapping"
            )
        })?;
        let kind = kind_of(element.data_type).ok_or_else(|| {
            anyhow!(
                "Extra field '{name}': element {} of type {} cannot be a column",
                element.name,
                element.data_type
            )
        })?;
        Ok(ExtraField {
            id,
            field: Field {
                name: name.clone(),
                kind,
                number: *number,
            },
        })
    }
}

/// The kind of an element's values; `None` for a type with no column
/// form: lists, and unsigned256.
fn kind_of(data_type: DataType) -> Option<Kind> {
    use DataType as D;
    Some(match data_type {
        D::Unsigned8 | D::Unsigned16 | D::Unsigned32 | D::Unsigned64 => Kind::Unsigned,
        D::Signed8 | D::Signed16 | D::Signed32 | D::Signed64 => Kind::Signed,
        D::Float32 | D::Float64 => Kind::Float,
        D::Boolean => Kind::Boolean,
        D::DateTimeSeconds
        | D::DateTimeMilliseconds
        | D::DateTimeMicroseconds
        | D::DateTimeNanoseconds => Kind::Timestamp,
        D::Ipv4Address | D::Ipv6Address => Kind::Address,
        D::MacAddress => Kind::Mac,
        D::OctetArray => Kind::Octets,
        D::String => Kind::Text,
        _ => return None,
    })
}

/// A record's value as a field of `kind` holds it; `None` when it is not
/// of that kind.
fn value_of(value: &value::Value, kind: Kind) -> Option<Value<'_>> {
    use value::Value as V;
    Some(match (kind, value) {
        (Kind::Unsigned, value) => Value::Unsigned(value.as_u64()?),
        (Kind::Signed, V::Signed8(v)) => Value::Signed((*v).into()),
        (Kind::Signed, V::Signed16(v)) => Value::Signed((*v).into()),
        (Kind::Signed, V::Signed32(v)) => Value::Signed((*v).into()),
        (Kind::Signed, V::Signed64(v)) => Value::Signed(*v),
        (Kind::Float, V::Float32(v)) => Value::Float((*v).into()),
        (Kind::Float, V::Float64(v)) => Value::Float(*v),
        (Kind::Boolean, V::Boolean(v)) => Value::Boolean(*v),
        (Kind::Timestamp, value) => {
            let nanos = value.to_timestamp()?.as_nanosecond();
            Value::Timestamp(i64::try_from(nanos).ok()?)
        }
        (Kind::Text, V::String(v)) => Value::Text(v.as_str().into()),
        (Kind::Address, V::Ipv4Address(v)) => Value::Address((*v).into()),
        (Kind::Address, V::Ipv6Address(v)) => Value::Address((*v).into()),
        (Kind::Mac, V::MacAddress(v)) => Value::Mac(*v),
        (Kind::Octets, V::OctetArray(v)) => Value::Octets(v),
        _ => return None,
    })
}

/// Sets `values` to those of the extra fields of `flow`, which are of
/// `kinds`: `None` where its record has no such element, or a value not
/// of the field's kind.
pub fn read<'a>(flow: &'a CommonFlow, kinds: &[Kind], values: &mut [Option<Value<'a>>]) {
    let record = flow.extra();
    for (index, (value, kind)) in values.iter_mut().zip(kinds).enumerate() {
        *value =
            (record.get(index).and_then(Option::as_ref)).and_then(|value| value_of(value, *kind));
    }
}

fn number<T: FromStr<Err = ParseIntError>>(text: &str) -> Result<T> {
    text.parse().map_err(|e: ParseIntError| match e.kind() {
        IntErrorKind::PosOverflow => anyhow!("{text} is too large"),
        _ => anyhow!("'{text}' is not a number"),
    })
}

fn element_id(element: &str, registry: &Registry) -> Result<ElementId> {
    let id = match element.split_once('/') {
        Some((enterprise, id)) => ElementId::new(Some(number(enterprise)?), number(id)?)?,
        None if element.starts_with(|c: char| c.is_ascii_digit()) => {
            ElementId::new(None, number(element)?)?
        }
        None => match registry.find(element).as_slice() {
            [] => bail!("no such name"),
            [id] => *id,
            [first, second, ..] => {
                bail!("elements {first} and {second} both have that name; give the ID instead")
            }
        },
    };
    Ok(id)
}
