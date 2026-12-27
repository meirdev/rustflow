use std::fmt;

use bytes::BufMut;

use super::*;
use crate::information_element::{DataType, Registry};
use crate::template::{ResolvedTemplate, TemplateRef};
use crate::value::{
    self, BasicList, ListRecords, SubTemplateList, SubTemplateMultiList, Value, encode_value,
    natural_length,
};

const LONG_LENGTH: u8 = 255;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum EncodeError {
    BufferTooSmall {
        needed: usize,
        remaining: usize,
    },
    MessageTooLong {
        length: usize,
    },
    SetTooLong {
        set_id: u16,
        length: usize,
    },
    InvalidTemplateId(u16),
    TooManyFields {
        template_id: u16,
    },
    NoScopeFields {
        template_id: u16,
    },
    InvalidElementId {
        template_id: u16,
        element_id: u16,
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
    FieldTooLong {
        template_id: u16,
        field: usize,
        length: usize,
    },
}

impl fmt::Display for EncodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BufferTooSmall { needed, remaining } => write!(
                f,
                "the message needs {needed} octets, the buffer has room for {remaining}"
            ),
            Self::MessageTooLong { length } => {
                write!(
                    f,
                    "the message is {length} octets, more than its length field holds"
                )
            }
            Self::SetTooLong { set_id, length } => {
                write!(
                    f,
                    "set {set_id} is {length} octets, more than its length field holds"
                )
            }
            Self::InvalidTemplateId(template_id) => write!(f, "invalid template ID {template_id}"),
            Self::TooManyFields { template_id } => {
                write!(f, "template {template_id} has too many fields")
            }
            Self::NoScopeFields { template_id } => {
                write!(f, "options template {template_id} has no scope field")
            }
            Self::InvalidElementId {
                template_id,
                element_id,
            } => write!(
                f,
                "template {template_id}: element ID {element_id} does not fit in 15 bits"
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
            Self::FieldTooLong {
                template_id,
                field,
                length,
            } => write!(
                f,
                "field {field} of template {template_id} is {length} octets, more than its length holds"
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

#[derive(Clone, Copy)]
struct Field {
    template_id: u16,
    index: usize,
}

impl Field {
    fn check_type(self, data_type: Option<DataType>, value: &Value) -> Result {
        match data_type {
            Some(data_type) if !data_type.admits(value) => Err(EncodeError::WrongType {
                template_id: self.template_id,
                field: self.index,
                data_type,
            }),
            _ => Ok(()),
        }
    }

    fn value_error(self, error: value::EncodeError) -> EncodeError {
        EncodeError::Value {
            template_id: self.template_id,
            field: self.index,
            error,
        }
    }

    fn too_long(self, length: usize) -> EncodeError {
        EncodeError::FieldTooLong {
            template_id: self.template_id,
            field: self.index,
            length,
        }
    }
}

/// Writes a message of version 10 and of the length its sets take, whatever
/// its header says.
///
/// Values are checked against the types `registry` gives their elements;
/// those of elements it does not have are not.
pub fn encode_packet(out: &mut impl BufMut, packet: &Packet, registry: &Registry) -> Result<usize> {
    // Written aside: lengths are filled in once what they count is written,
    // and an error leaves nothing in `out`.
    let mut encoder = Encoder {
        out: Vec::new(),
        registry,
    };
    encoder.encode_message(packet)?;
    let needed = encoder.out.len();
    let remaining = out.remaining_mut();
    if remaining < needed {
        return Err(EncodeError::BufferTooSmall { needed, remaining });
    }
    out.put_slice(&encoder.out);
    Ok(needed)
}

struct Encoder<'a> {
    out: Vec<u8>,
    registry: &'a Registry,
}

impl Encoder<'_> {
    fn encode_message(&mut self, packet: &Packet) -> Result {
        let Packet { header, sets } = packet;
        let Header {
            version: _,
            length: _,
            export_time,
            sequence_number,
            observation_domain_id,
        } = *header;
        self.out.put_u16(VERSION);
        self.out.put_u16(0);
        self.out.put_u32(export_time);
        self.out.put_u32(sequence_number);
        self.out.put_u32(observation_domain_id);
        for set in sets {
            self.encode_set(set)?;
        }
        self.fill_length(0)
            .map_err(|length| EncodeError::MessageTooLong { length })
    }

    /// Fills in the length of the message, set or list group that starts at
    /// `start`: each has it in its third and fourth octets. Fails with a
    /// length that does not fit.
    fn fill_length(&mut self, start: usize) -> std::result::Result<(), usize> {
        let length = self.out.len() - start;
        let field = u16::try_from(length).map_err(|_| length)?;
        self.out[start + 2..start + 4].copy_from_slice(&field.to_be_bytes());
        Ok(())
    }

    fn encode_set(&mut self, set: &Set) -> Result {
        match set {
            Set::Templates(templates) => {
                self.frame_set(TEMPLATE_SET_ID, MIN_TEMPLATE_RECORD_LENGTH, |encoder| {
                    templates
                        .iter()
                        .try_for_each(|template| encoder.encode_template(template))
                })
            }
            Set::OptionsTemplates(templates) => self.frame_set(
                OPTIONS_TEMPLATE_SET_ID,
                MIN_TEMPLATE_RECORD_LENGTH,
                |encoder| {
                    templates
                        .iter()
                        .try_for_each(|template| encoder.encode_options_template(template))
                },
            ),
            Set::Data(DataSet { template, records }) => {
                self.encode_data_set(&TemplateRef::Data(Arc::clone(template)), records)
            }
            Set::OptionsData(DataSet { template, records }) => {
                self.encode_data_set(&TemplateRef::Options(Arc::clone(template)), records)
            }
            // As sent: any padding is already in the body.
            Set::Undecoded { set_id, body } | Set::Unknown { set_id, body } => {
                self.frame_set(*set_id, 0, |encoder| {
                    encoder.out.put_slice(body);
                    Ok(())
                })
            }
        }
    }

    fn encode_data_set(&mut self, template: &TemplateRef, records: &[Vec<Value>]) -> Result {
        let template_id = template.template_id();
        if template_id < MIN_TEMPLATE_ID {
            return Err(EncodeError::InvalidTemplateId(template_id));
        }
        self.frame_set(template_id, min_record_length(template), |encoder| {
            encoder.encode_records(template, records)
        })
    }

    /// Writes a set around what `body` writes, padded to four octets unless
    /// the padding would be long enough to be read as a record, of at least
    /// `min_record_length` octets (RFC 7011 §3.3.1).
    fn frame_set(
        &mut self,
        set_id: u16,
        min_record_length: usize,
        body: impl FnOnce(&mut Self) -> Result,
    ) -> Result {
        let start = self.out.len();
        self.out.put_u16(set_id);
        self.out.put_u16(0);
        body(self)?;
        let length = self.out.len() - start;
        let padding = length.next_multiple_of(4) - length;
        if padding < min_record_length {
            self.out.put_bytes(0, padding);
        }
        self.fill_length(start)
            .map_err(|length| EncodeError::SetTooLong { set_id, length })
    }

    fn encode_template(&mut self, template: &Template) -> Result {
        let Template {
            template_id,
            fields,
        } = template;
        let template_id = *template_id;
        let field_count =
            u16::try_from(fields.len()).map_err(|_| EncodeError::TooManyFields { template_id })?;
        if !is_valid_template_header(template_id, field_count, TEMPLATE_SET_ID) {
            return Err(EncodeError::InvalidTemplateId(template_id));
        }
        self.out.put_u16(template_id);
        self.out.put_u16(field_count);
        fields
            .iter()
            .try_for_each(|field| self.encode_field_specifier(template_id, field))
    }

    fn encode_options_template(&mut self, template: &OptionsTemplate) -> Result {
        let OptionsTemplate {
            template_id,
            scope_fields,
            option_fields,
        } = template;
        let template_id = *template_id;
        let field_count = u16::try_from(scope_fields.len() + option_fields.len())
            .map_err(|_| EncodeError::TooManyFields { template_id })?;
        if !is_valid_template_header(template_id, field_count, OPTIONS_TEMPLATE_SET_ID) {
            return Err(EncodeError::InvalidTemplateId(template_id));
        }
        self.out.put_u16(template_id);
        self.out.put_u16(field_count);
        // A withdrawal has no scope field count (RFC 7011 §8.1).
        if field_count == 0 {
            return Ok(());
        }
        if scope_fields.is_empty() {
            return Err(EncodeError::NoScopeFields { template_id });
        }
        self.out.put_u16(scope_fields.len() as u16);
        scope_fields
            .iter()
            .chain(option_fields)
            .try_for_each(|field| self.encode_field_specifier(template_id, field))
    }

    fn encode_field_specifier(&mut self, template_id: u16, field: &FieldSpecifier) -> Result {
        let FieldSpecifier {
            information_element_id,
            field_length,
            enterprise_number,
        } = *field;
        if information_element_id & ENTERPRISE_BIT != 0 {
            return Err(EncodeError::InvalidElementId {
                template_id,
                element_id: information_element_id,
            });
        }
        match enterprise_number {
            Some(enterprise_number) => {
                self.out.put_u16(information_element_id | ENTERPRISE_BIT);
                self.out.put_u16(field_length);
                self.out.put_u32(enterprise_number);
            }
            None => {
                self.out.put_u16(information_element_id);
                self.out.put_u16(field_length);
            }
        }
        Ok(())
    }

    fn encode_records(&mut self, template: &TemplateRef, records: &[Vec<Value>]) -> Result {
        let template = resolve(template.clone(), self.registry);
        records
            .iter()
            .try_for_each(|record| self.encode_record(&template, record))
    }

    fn encode_record(&mut self, template: &ResolvedTemplate, values: &[Value]) -> Result {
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
        let fields = template.fields().zip(data_types).zip(values);
        for (index, ((field, data_type), value)) in fields.enumerate() {
            let at = Field { template_id, index };
            self.encode_field(at, field.field_length, *data_type, value)?;
        }
        Ok(())
    }

    fn encode_field(
        &mut self,
        at: Field,
        length: u16,
        data_type: Option<DataType>,
        value: &Value,
    ) -> Result {
        at.check_type(data_type, value)?;
        if length != VARIABLE_LENGTH {
            let start = self.out.len();
            self.encode_content(at, value, data_type, Some(length))?;
            // Only a list can come out another length than asked.
            if self.out.len() - start != usize::from(length) {
                return Err(at.value_error(value::EncodeError::InvalidLength { length }));
            }
            return Ok(());
        }

        // A one-octet prefix, widened to 255 and a two-octet length once the
        // content turns out to be longer.
        let prefix_at = self.out.len();
        self.out.put_u8(0);
        self.encode_content(at, value, data_type, None)?;
        let content = self.out.len() - prefix_at - 1;
        if content < usize::from(LONG_LENGTH) {
            self.out[prefix_at] = content as u8;
        } else {
            let long = u16::try_from(content).map_err(|_| at.too_long(content))?;
            self.out[prefix_at] = LONG_LENGTH;
            self.out
                .splice(prefix_at + 1..prefix_at + 1, long.to_be_bytes());
        }
        Ok(())
    }

    fn encode_content(
        &mut self,
        at: Field,
        value: &Value,
        data_type: Option<DataType>,
        length: Option<u16>,
    ) -> Result {
        match value {
            Value::BasicList(list) => self.encode_basic_list(at, list),
            Value::SubTemplateList(list) => {
                let SubTemplateList { semantic, records } = list.as_ref();
                self.out.put_u8((*semantic).into());
                self.out.put_u16(list_template_id(records));
                self.encode_list_records(records)
            }
            Value::SubTemplateMultiList(list) => {
                let SubTemplateMultiList { semantic, groups } = list.as_ref();
                self.out.put_u8((*semantic).into());
                groups
                    .iter()
                    .try_for_each(|group| self.encode_list_group(at, group))
            }
            _ => {
                let length = match length {
                    Some(length) => length,
                    None => {
                        let natural = natural_length(value)
                            .ok_or(at.value_error(value::EncodeError::Unsupported))?;
                        u16::try_from(natural).map_err(|_| at.too_long(natural))?
                    }
                };
                encode_value(&mut self.out, value, data_type, length)
                    .map_err(|error| at.value_error(error))
            }
        }
    }

    fn encode_basic_list(&mut self, at: Field, list: &BasicList) -> Result {
        let BasicList {
            semantic,
            field,
            values,
        } = list;
        self.out.put_u8((*semantic).into());
        self.encode_field_specifier(at.template_id, field)?;
        let data_type = self.registry.data_type(field.element_id());
        values
            .iter()
            .try_for_each(|value| self.encode_field(at, field.field_length, data_type, value))
    }

    fn encode_list_group(&mut self, at: Field, group: &ListRecords) -> Result {
        let start = self.out.len();
        self.out.put_u16(list_template_id(group));
        self.out.put_u16(0);
        self.encode_list_records(group)?;
        self.fill_length(start)
            .map_err(|length| at.too_long(length))
    }

    fn encode_list_records(&mut self, records: &ListRecords) -> Result {
        match records {
            ListRecords::Decoded { template, records } => self.encode_records(template, records),
            ListRecords::Undecoded { data, .. } => {
                self.out.put_slice(data);
                Ok(())
            }
        }
    }
}

fn list_template_id(records: &ListRecords) -> u16 {
    match records {
        ListRecords::Decoded { template, .. } => template.template_id(),
        ListRecords::Undecoded { template_id, .. } => *template_id,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::information_element::{ElementId, ListSemantic};

    fn field(element: ElementId, field_length: u16) -> FieldSpecifier {
        FieldSpecifier {
            information_element_id: element.id(),
            field_length,
            enterprise_number: element.enterprise(),
        }
    }

    fn message(sets: Vec<Set>) -> std::result::Result<Vec<u8>, EncodeError> {
        let header = Header {
            version: VERSION,
            length: 0,
            export_time: 0,
            sequence_number: 0,
            observation_domain_id: 0,
        };
        let mut out = Vec::new();
        encode_packet(&mut out, &Packet { header, sets }, &Registry::iana())?;
        Ok(out)
    }

    fn data_set(fields: Vec<FieldSpecifier>, record: Vec<Value>) -> Set {
        Set::Data(DataSet {
            template: Arc::new(Template {
                template_id: 256,
                fields,
            }),
            records: vec![record],
        })
    }

    /// Encodes a record of one field.
    fn encode(field: FieldSpecifier, value: Value) -> Result {
        message(vec![data_set(vec![field], vec![value])]).map(drop)
    }

    #[test]
    fn a_set_is_padded_only_by_less_than_a_record() {
        let protocol = field(ElementId::iana(4), 1);
        let interface = field(ElementId::iana(10), 4);
        let name = field(ElementId::iana(82), VARIABLE_LENGTH);
        let set = |fields, record| message(vec![data_set(fields, record)]).unwrap()[16..].to_vec();

        // Three octets of padding could be read as three more records.
        assert_eq!(
            set(vec![protocol], vec![Value::Unsigned8(6)]),
            [1, 0, 0, 5, 6]
        );
        assert_eq!(
            set(vec![name], vec![Value::String("ab".into())]),
            [1, 0, 0, 7, 2, b'a', b'b']
        );
        assert_eq!(
            set(
                vec![protocol, interface],
                vec![Value::Unsigned8(6), Value::Unsigned32(7)]
            ),
            [1, 0, 0, 12, 6, 0, 0, 0, 7, 0, 0, 0]
        );
    }

    #[test]
    fn template_records_that_cannot_be_read_back_are_refused() {
        let fields = vec![field(ElementId::iana(4), 1)];
        let reserved = Template {
            template_id: 255,
            fields: fields.clone(),
        };
        assert_eq!(
            message(vec![Set::Templates(vec![Arc::new(reserved)])]),
            Err(EncodeError::InvalidTemplateId(255))
        );
        let unscoped = OptionsTemplate {
            template_id: 256,
            scope_fields: vec![],
            option_fields: fields,
        };
        assert_eq!(
            message(vec![Set::OptionsTemplates(vec![Arc::new(unscoped)])]),
            Err(EncodeError::NoScopeFields { template_id: 256 })
        );
    }

    #[test]
    fn values_of_another_type_are_refused() {
        let wrong_type = Err(EncodeError::WrongType {
            template_id: 256,
            field: 0,
            data_type: DataType::Unsigned64,
        });
        let octets = field(ElementId::OCTET_DELTA_COUNT, 8);
        let text = || Value::String("12345678".into());
        assert_eq!(encode(octets, Value::Unsigned64(1)), Ok(()));
        assert_eq!(encode(octets, text()), wrong_type);

        let list = |value| {
            Value::BasicList(Box::new(BasicList {
                semantic: ListSemantic::AllOf,
                field: octets,
                values: vec![value],
            }))
        };
        let lists = field(ElementId::iana(291), VARIABLE_LENGTH);
        assert_eq!(encode(lists, list(Value::Unsigned64(1))), Ok(()));
        assert_eq!(encode(lists, list(text())), wrong_type);

        // No telling what type it is.
        let unknown = FieldSpecifier {
            enterprise_number: Some(32473),
            ..octets
        };
        assert_eq!(encode(unknown, text()), Ok(()));
    }
}
