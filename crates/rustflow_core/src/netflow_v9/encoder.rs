use std::fmt;
use std::sync::Arc;

use bytes::BufMut;

use super::*;
use crate::template::FieldSpecifier;
use crate::value::{self, Value, encode_value};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum EncodeError {
    BufferTooSmall {
        needed: usize,
        remaining: usize,
    },
    TooManyRecords {
        count: usize,
    },
    FlowSetTooLong {
        flow_set_id: u16,
        length: usize,
    },
    TooManyFields {
        template_id: u16,
    },
    InvalidTemplateId(u16),
    EnterpriseField {
        template_id: u16,
    },
    RecordLength {
        template_id: u16,
        fields: usize,
        values: usize,
    },
    WrongType {
        template_id: u16,
        field: usize,
        data_type: DataType,
    },
    Value {
        template_id: u16,
        field: usize,
        error: value::EncodeError,
    },
}

impl fmt::Display for EncodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BufferTooSmall { needed, remaining } => write!(
                f,
                "the packet needs {needed} octets, the buffer has room for {remaining}"
            ),
            Self::TooManyRecords { count } => {
                write!(f, "{count} records are more than the count holds")
            }
            Self::FlowSetTooLong {
                flow_set_id,
                length,
            } => write!(
                f,
                "FlowSet {flow_set_id} is {length} octets, more than its length field holds"
            ),
            Self::TooManyFields { template_id } => {
                write!(f, "template {template_id} has too many fields")
            }
            Self::InvalidTemplateId(template_id) => write!(f, "invalid template ID {template_id}"),
            Self::EnterpriseField { template_id } => write!(
                f,
                "template {template_id} has a field with an enterprise number"
            ),
            Self::RecordLength {
                template_id,
                fields,
                values,
            } => write!(
                f,
                "a record of template {template_id} has {values} values for {fields} fields"
            ),
            Self::WrongType {
                template_id,
                field,
                data_type,
            } => write!(
                f,
                "field {field} of template {template_id} is of type {data_type}, its value is not"
            ),
            Self::Value {
                template_id, field, ..
            } => write!(
                f,
                "field {field} of template {template_id} cannot be encoded"
            ),
        }
    }
}

impl std::error::Error for EncodeError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Value { error, .. } => Some(error),
            _ => None,
        }
    }
}

type Result<T = ()> = std::result::Result<T, EncodeError>;

/// Writes a packet of version 9 whose count is the number of its records,
/// whatever its header says. Only the header can tell how many there are when
/// a FlowSet is undecoded.
///
/// Values are checked against the types `registry` gives their elements;
/// those of elements it does not have are not.
pub fn encode_packet(out: &mut impl BufMut, packet: &Packet, registry: &Registry) -> Result<usize> {
    // Written aside: lengths are filled in once what they count is written,
    // and an error leaves nothing in `out`.
    let mut buffer = Vec::new();
    encode_message(&mut buffer, packet, registry)?;
    let needed = buffer.len();
    let remaining = out.remaining_mut();
    if remaining < needed {
        return Err(EncodeError::BufferTooSmall { needed, remaining });
    }
    out.put_slice(&buffer);
    Ok(needed)
}

fn encode_message(out: &mut Vec<u8>, packet: &Packet, registry: &Registry) -> Result {
    let Packet { header, flow_sets } = packet;
    let Header {
        version: _,
        count,
        sys_uptime,
        unix_secs,
        sequence_number,
        source_id,
    } = *header;
    let count = match record_count(flow_sets) {
        Some(count) => u16::try_from(count).map_err(|_| EncodeError::TooManyRecords { count })?,
        None => count,
    };
    out.put_u16(VERSION);
    out.put_u16(count);
    out.put_u32(sys_uptime);
    out.put_u32(unix_secs);
    out.put_u32(sequence_number);
    out.put_u32(source_id);
    flow_sets
        .iter()
        .try_for_each(|flow_set| encode_flow_set(out, flow_set, registry))
}

/// The template, options template and data records together (RFC 3954 §5.1);
/// `None` if a FlowSet is undecoded.
fn record_count(flow_sets: &[FlowSet]) -> Option<usize> {
    flow_sets
        .iter()
        .map(|flow_set| match flow_set {
            FlowSet::Templates(templates) => Some(templates.len()),
            FlowSet::OptionsTemplates(templates) => Some(templates.len()),
            FlowSet::Data(data_set) => Some(data_set.records.len()),
            FlowSet::OptionsData(data_set) => Some(data_set.records.len()),
            FlowSet::Undecoded { .. } => None,
            FlowSet::Unknown { .. } => Some(0),
        })
        .sum()
}

fn encode_flow_set(out: &mut Vec<u8>, flow_set: &FlowSet, registry: &Registry) -> Result {
    match flow_set {
        FlowSet::Templates(templates) => frame_flow_set(
            out,
            TEMPLATE_FLOW_SET_ID,
            TEMPLATE_RECORD_HEADER_LENGTH,
            |out| {
                templates
                    .iter()
                    .try_for_each(|template| encode_template(out, template))
            },
        ),
        FlowSet::OptionsTemplates(templates) => frame_flow_set(
            out,
            OPTIONS_TEMPLATE_FLOW_SET_ID,
            OPTIONS_TEMPLATE_RECORD_HEADER_LENGTH,
            |out| {
                templates
                    .iter()
                    .try_for_each(|template| encode_options_template(out, template))
            },
        ),
        FlowSet::Data(DataSet { template, records }) => {
            let template = TemplateRef::Data(Arc::clone(template));
            encode_data_flow_set(out, template, records, registry)
        }
        FlowSet::OptionsData(DataSet { template, records }) => {
            let template = TemplateRef::Options(Arc::clone(template));
            encode_data_flow_set(out, template, records, registry)
        }
        // As sent: any padding is already in the body.
        FlowSet::Undecoded { set_id, body } | FlowSet::Unknown { set_id, body } => {
            frame_flow_set(out, *set_id, 0, |out| {
                out.put_slice(body);
                Ok(())
            })
        }
    }
}

fn encode_data_flow_set(
    out: &mut Vec<u8>,
    template: TemplateRef,
    records: &[Vec<Value>],
    registry: &Registry,
) -> Result {
    let template_id = check_template_id(template.template_id())?;
    let record_length = field_lengths(&template).map(usize::from).sum();
    let template = resolve(template, registry);
    frame_flow_set(out, template_id, record_length, |out| {
        records
            .iter()
            .try_for_each(|record| encode_record(out, &template, record))
    })
}

/// Writes a FlowSet around what `body` writes, padded to four octets unless
/// the padding would be long enough to be read as a record, of at least
/// `min_record_length` octets.
fn frame_flow_set(
    out: &mut Vec<u8>,
    flow_set_id: u16,
    min_record_length: usize,
    body: impl FnOnce(&mut Vec<u8>) -> Result,
) -> Result {
    let start = out.len();
    out.put_u16(flow_set_id);
    out.put_u16(0);
    body(out)?;
    let length = out.len() - start;
    let padding = length.next_multiple_of(4) - length;
    if padding < min_record_length {
        out.put_bytes(0, padding);
    }
    let length = out.len() - start;
    let field = u16::try_from(length).map_err(|_| EncodeError::FlowSetTooLong {
        flow_set_id,
        length,
    })?;
    out[start + 2..start + 4].copy_from_slice(&field.to_be_bytes());
    Ok(())
}

fn check_template_id(template_id: u16) -> Result<u16> {
    if template_id < MIN_TEMPLATE_ID {
        return Err(EncodeError::InvalidTemplateId(template_id));
    }
    Ok(template_id)
}

fn encode_template(out: &mut Vec<u8>, template: &Template) -> Result {
    let Template {
        template_id,
        fields,
    } = template;
    let field_count = u16::try_from(fields.len()).map_err(|_| EncodeError::TooManyFields {
        template_id: *template_id,
    })?;
    out.put_u16(check_template_id(*template_id)?);
    out.put_u16(field_count);
    fields
        .iter()
        .try_for_each(|field| encode_field_specifier(out, *template_id, field))
}

fn encode_options_template(out: &mut Vec<u8>, template: &OptionsTemplate<ScopeField>) -> Result {
    let OptionsTemplate {
        template_id,
        scope_fields,
        option_fields,
    } = template;
    // Lengths in octets, four per field.
    let octets = |count: usize| {
        count
            .checked_mul(4)
            .and_then(|octets| u16::try_from(octets).ok())
            .ok_or(EncodeError::TooManyFields {
                template_id: *template_id,
            })
    };
    out.put_u16(check_template_id(*template_id)?);
    out.put_u16(octets(scope_fields.len())?);
    out.put_u16(octets(option_fields.len())?);
    for scope in scope_fields {
        let ScopeField { field_type, length } = *scope;
        out.put_u16(field_type.into());
        out.put_u16(length);
    }
    option_fields
        .iter()
        .try_for_each(|field| encode_field_specifier(out, *template_id, field))
}

fn encode_field_specifier(out: &mut Vec<u8>, template_id: u16, field: &FieldSpecifier) -> Result {
    let FieldSpecifier {
        information_element_id,
        field_length,
        enterprise_number,
    } = *field;
    if enterprise_number.is_some() {
        return Err(EncodeError::EnterpriseField { template_id });
    }
    out.put_u16(information_element_id);
    out.put_u16(field_length);
    Ok(())
}

fn encode_record(
    out: &mut Vec<u8>,
    template: &ResolvedTemplate<ScopeField>,
    values: &[Value],
) -> Result {
    let ResolvedTemplate {
        template,
        data_types,
    } = template;
    let template_id = template.template_id();
    if values.len() != data_types.len() {
        return Err(EncodeError::RecordLength {
            template_id,
            fields: data_types.len(),
            values: values.len(),
        });
    }
    let fields = field_lengths(template).zip(data_types).zip(values);
    for (field, ((length, data_type), value)) in fields.enumerate() {
        if let Some(data_type) = *data_type
            && !data_type.admits(value)
        {
            return Err(EncodeError::WrongType {
                template_id,
                field,
                data_type,
            });
        }
        encode_value(out, value, *data_type, length).map_err(|error| EncodeError::Value {
            template_id,
            field,
            error,
        })?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encode(flow_set: FlowSet) -> Result {
        let header = Header {
            version: VERSION,
            count: 1,
            sys_uptime: 0,
            unix_secs: 0,
            sequence_number: 0,
            source_id: 0,
        };
        let flow_sets = vec![flow_set];
        let packet = Packet { header, flow_sets };
        encode_packet(&mut Vec::new(), &packet, &Registry::iana()).map(drop)
    }

    #[test]
    fn the_version_and_the_count_are_those_of_the_packet() {
        let template = Arc::new(Template {
            template_id: 256,
            fields: vec![FieldSpecifier {
                information_element_id: 4,
                field_length: 1,
                enterprise_number: None,
            }],
        });
        let mut packet = Packet {
            header: Header {
                version: 5,
                count: 77,
                sys_uptime: 0,
                unix_secs: 0,
                sequence_number: 0,
                source_id: 0,
            },
            flow_sets: vec![
                FlowSet::Templates(vec![Arc::clone(&template)]),
                FlowSet::Data(DataSet {
                    template,
                    records: vec![vec![Value::Unsigned8(6)]; 2],
                }),
            ],
        };
        let start = |packet: &Packet| {
            let mut out = Vec::new();
            encode_packet(&mut out, packet, &Registry::iana()).unwrap();
            out[..4].to_vec()
        };
        assert_eq!(start(&packet), [0, 9, 0, 3]);

        packet.flow_sets.push(FlowSet::Undecoded {
            set_id: 257,
            body: vec![0; 4],
        });
        assert_eq!(start(&packet), [0, 9, 0, 77]);
    }

    /// RFC 3954 erratum 2096: padding is shorter than any record of the
    /// FlowSet.
    #[test]
    fn a_flow_set_is_padded_only_by_less_than_a_record() {
        let flow_set = |field_length, record: Vec<Value>, records| {
            let template = Arc::new(Template {
                template_id: 256,
                fields: vec![FieldSpecifier {
                    information_element_id: 1,
                    field_length,
                    enterprise_number: None,
                }],
            });
            let packet = Packet {
                header: Header {
                    version: VERSION,
                    count: records as u16,
                    sys_uptime: 0,
                    unix_secs: 0,
                    sequence_number: 0,
                    source_id: 0,
                },
                flow_sets: vec![FlowSet::Data(DataSet {
                    template,
                    records: vec![record; records],
                })],
            };
            let mut out = Vec::new();
            encode_packet(&mut out, &packet, &Registry::iana()).unwrap();
            out[20..].to_vec()
        };
        assert_eq!(
            flow_set(1, vec![Value::Unsigned64(6)], 5),
            [1, 0, 0, 9, 6, 6, 6, 6, 6]
        );
        assert_eq!(
            flow_set(5, vec![Value::Unsigned64(6)], 1),
            [1, 0, 0, 12, 0, 0, 0, 0, 6, 0, 0, 0]
        );
    }

    #[test]
    fn values_of_another_type_are_refused() {
        // For the system scope and octetDeltaCount.
        let options = |values| {
            encode(FlowSet::OptionsData(DataSet {
                template: Arc::new(OptionsTemplate {
                    template_id: 256,
                    scope_fields: vec![ScopeField {
                        field_type: ScopeType::System,
                        length: 4,
                    }],
                    option_fields: vec![FieldSpecifier {
                        information_element_id: 1,
                        field_length: 4,
                        enterprise_number: None,
                    }],
                }),
                records: vec![values],
            }))
        };
        let wrong_type = |field| {
            Err(EncodeError::WrongType {
                template_id: 256,
                field,
                data_type: DataType::Unsigned64,
            })
        };
        let number = Value::Unsigned32(1);
        assert_eq!(options(vec![number.clone(), number.clone()]), Ok(()));
        assert_eq!(
            options(vec![Value::Float32(1.0), number.clone()]),
            wrong_type(0)
        );
        assert_eq!(options(vec![number, Value::Signed32(-1)]), wrong_type(1));
    }

    #[test]
    fn template_ids_below_256_are_refused() {
        for (template_id, expected) in [
            (255, Err(EncodeError::InvalidTemplateId(255))),
            (256, Ok(())),
        ] {
            let template = Arc::new(Template {
                template_id,
                fields: Vec::new(),
            });
            let options_template = Arc::new(OptionsTemplate {
                template_id,
                scope_fields: Vec::new(),
                option_fields: Vec::new(),
            });
            for flow_set in [
                FlowSet::Templates(vec![Arc::clone(&template)]),
                FlowSet::OptionsTemplates(vec![Arc::clone(&options_template)]),
                FlowSet::Data(DataSet {
                    template,
                    records: Vec::new(),
                }),
                FlowSet::OptionsData(DataSet {
                    template: options_template,
                    records: Vec::new(),
                }),
            ] {
                assert_eq!(encode(flow_set), expected);
            }
        }
    }
}
