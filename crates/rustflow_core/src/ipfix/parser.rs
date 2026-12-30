use std::sync::Arc;
use std::time::{Duration, Instant};

use winnow::binary::{be_u16, be_u32, u8};
use winnow::combinator::{cond, repeat, seq};
use winnow::error::{ContextError, StrContext, StrContextValue};
use winnow::token::take;
use winnow::{Parser as _, Result};

use super::learned::LearnedElements;
use super::*;
use crate::ParseError;
use crate::information_element::{DataType, ListSemantic, Registry};
use crate::set::DataSet;
use crate::template::{ResolvedTemplate, TemplateRef};
use crate::timed_map::BoundedTimedMap;
use crate::value::{BasicList, ListRecords, SubTemplateList, SubTemplateMultiList, Value};

pub(super) type DomainId = u32;
type TemplateId = u16;

#[derive(Debug)]
pub struct Parser {
    registry: Registry,
    learned: LearnedElements,
    templates: BoundedTimedMap<(DomainId, TemplateId), ResolvedTemplate>,
    /// When the message being parsed was received, which templates and
    /// learned elements expire by.
    now: Instant,
}

impl Parser {
    /// Keeps up to `template_capacity` templates and `element_capacity`
    /// elements the exporter defines itself, each until `ttl` after it was
    /// last received.
    pub fn new(
        registry: Registry,
        template_capacity: usize,
        element_capacity: usize,
        ttl: Duration,
    ) -> Self {
        Self {
            registry,
            learned: LearnedElements::new(element_capacity, ttl),
            templates: BoundedTimedMap::new(template_capacity, ttl),
            now: Instant::now(),
        }
    }

    pub fn parse(&mut self, input: &[u8]) -> Result<Packet, ParseError> {
        self.parse_at(input, Instant::now())
    }

    pub fn parse_at(&mut self, mut input: &[u8], now: Instant) -> Result<Packet, ParseError> {
        self.now = now;
        self.parse_packet(&mut input).map_err(ParseError)
    }

    fn parse_packet(&mut self, input: &mut &[u8]) -> Result<Packet> {
        let header = parse_header(input)?;
        let mut body = take(header.length - HEADER_LENGTH)
            .context(StrContext::Label("message body"))
            .parse_next(input)?;
        // A malformed message is discarded whole (RFC 7011 §9.1), templates
        // included, so it is checked before any of them is kept.
        check_sets(body)?;

        let mut sets = Vec::new();
        while !body.is_empty() {
            sets.push(self.parse_set(&mut body, header.observation_domain_id)?);
        }

        Ok(Packet { header, sets })
    }

    fn parse_set(&mut self, input: &mut &[u8], domain: DomainId) -> Result<Set> {
        let (set_id, mut body) = parse_set_header(input)?;
        // Withdrawals are ignored, as they must be over UDP (RFC 7011 §8.4).
        let set = match set_id {
            TEMPLATE_SET_ID => {
                let templates = parse_records(&mut body, parse_template.map(Arc::new))?;
                for template in templates.iter().filter(|t| !is_withdrawal(t)) {
                    self.insert(domain, TemplateRef::Data(Arc::clone(template)));
                }
                Set::Templates(templates)
            }
            OPTIONS_TEMPLATE_SET_ID => {
                let templates = parse_records(&mut body, parse_options_template.map(Arc::new))?;
                for template in templates.iter().filter(|t| !is_options_withdrawal(t)) {
                    self.insert(domain, TemplateRef::Options(Arc::clone(template)));
                }
                Set::OptionsTemplates(templates)
            }
            id if id >= MIN_TEMPLATE_ID => {
                let set = self.decode_data_set(domain, id, body);
                if let Set::OptionsData(data_set) = &set {
                    self.learned
                        .learn(domain, data_set, &self.registry, self.now);
                }
                set
            }
            id => Set::Unknown {
                set_id: id,
                body: body.to_vec(),
            },
        };
        Ok(set)
    }

    /// Keeps `template` with the data types the registry gives its fields;
    /// the others are learned elements, looked up as each record is decoded
    /// since what is learned changes.
    fn insert(&mut self, domain: DomainId, template: TemplateRef) {
        let key = (domain, template.template_id());
        let template = resolve(template, &self.registry);
        self.templates.insert_at(key, template, self.now);
    }

    fn template(&self, domain: DomainId, template_id: TemplateId) -> Option<&ResolvedTemplate> {
        self.templates.get_at(&(domain, template_id), self.now)
    }

    fn data_type(&self, domain: DomainId, field: &FieldSpecifier) -> DataType {
        let id = field.element_id();
        self.registry
            .data_type(id)
            .or_else(|| self.learned.data_type(domain, id, self.now))
            .unwrap_or(DataType::OctetArray)
    }

    fn has_variable_length_list(&self, domain: DomainId, template: &ResolvedTemplate) -> bool {
        (template.template.fields().zip(&template.data_types)).any(|(field, data_type)| {
            field.field_length == VARIABLE_LENGTH
                && data_type
                    .unwrap_or_else(|| self.data_type(domain, field))
                    .is_list()
        })
    }

    fn decode_data_set(&self, domain: DomainId, set_id: TemplateId, body: &[u8]) -> Set {
        let undecoded = || Set::Undecoded {
            set_id,
            body: body.to_vec(),
        };
        let Some(resolved) = self.template(domain, set_id) else {
            return undecoded();
        };
        let min_length = min_record_length(&resolved.template);
        if !resolved.is_decodable(min_length) {
            return undecoded();
        }
        // A set is one or more records (RFC 7011 §2), so this is not padding
        // but data of another template.
        if !body.is_empty() && body.len() < min_length {
            return undecoded();
        }

        let decoder = Decoder {
            parser: self,
            domain,
            depth: 0,
        };
        let mut input = body;
        // Variable-length fields can make records longer than the least
        // they can be, so this is a guess, and a bounded one.
        let mut records = Vec::with_capacity((body.len() / min_length).min(64));
        // A record of zeros would hold a list of no octets, and a list is
        // never shorter than its header (RFC 6313 §4.5): at the end of a set
        // such records are its padding.
        let zeros_are_padding = self.has_variable_length_list(domain, resolved);
        let mut end = 0;
        // Fewer octets than the smallest record are padding (RFC 7011 §3.3.1).
        while input.len() >= min_length {
            let zeros = zeros_are_padding && input[..min_length].iter().all(|&octet| octet == 0);
            match decoder.parse_record(&mut input, resolved) {
                Ok(record) => records.push(record),
                Err(_) => return undecoded(),
            }
            if !zeros {
                end = records.len();
            }
        }
        records.truncate(end);

        match &resolved.template {
            TemplateRef::Data(template) => Set::Data(DataSet {
                template: Arc::clone(template),
                records,
            }),
            TemplateRef::Options(template) => Set::OptionsData(DataSet {
                template: Arc::clone(template),
                records,
            }),
        }
    }
}

/// Decodes the values of one domain's records. Lists hold records and
/// values too, so it recurses, and `depth` says into how many lists.
struct Decoder<'a> {
    parser: &'a Parser,
    domain: DomainId,
    depth: usize,
}

impl Decoder<'_> {
    fn parse_record(&self, input: &mut &[u8], template: &ResolvedTemplate) -> Result<Vec<Value>> {
        let mut record = Vec::with_capacity(template.data_types.len());
        for (field, data_type) in template.template.fields().zip(&template.data_types) {
            let length = parse_field_length(input, field.field_length)?;
            let bytes = take(length).parse_next(input)?;
            let data_type = data_type.unwrap_or_else(|| self.parser.data_type(self.domain, field));
            record.push(self.decode_value(data_type, bytes));
        }
        Ok(record)
    }

    fn decode_value(&self, data_type: DataType, bytes: &[u8]) -> Value {
        let list = match data_type {
            DataType::BasicList => self
                .decode_list(bytes, Self::parse_basic_list)
                .map(Value::BasicList),
            DataType::SubTemplateList => self
                .decode_list(bytes, Self::parse_sub_template_list)
                .map(Value::SubTemplateList),
            DataType::SubTemplateMultiList => self
                .decode_list(bytes, Self::parse_sub_template_multi_list)
                .map(Value::SubTemplateMultiList),
            _ => None,
        };
        list.unwrap_or_else(|| data_type.decode_or_octets(bytes))
    }

    /// `None` for a list that is malformed or nested too deep, which is kept
    /// as octets.
    fn decode_list<T>(
        &self,
        mut bytes: &[u8],
        parse: impl Fn(&Self, &mut &[u8]) -> Result<T>,
    ) -> Option<Box<T>> {
        if self.depth == MAX_LIST_DEPTH {
            return None;
        }
        let content = Self {
            depth: self.depth + 1,
            ..*self
        };
        parse(&content, &mut bytes).ok().map(Box::new)
    }

    fn parse_basic_list(&self, input: &mut &[u8]) -> Result<BasicList> {
        let semantic = parse_list_semantic(input)?;
        let field = parse_field_specifier(input)?;
        let data_type = self.parser.data_type(self.domain, &field);
        let values = parse_all(input, |input| {
            let length = parse_field_length(input, field.field_length)?;
            let bytes = take(length).parse_next(input)?;
            Ok(self.decode_value(data_type, bytes))
        })?;

        Ok(BasicList {
            semantic,
            field,
            values,
        })
    }

    fn parse_sub_template_list(&self, input: &mut &[u8]) -> Result<SubTemplateList> {
        let semantic = parse_list_semantic(input)?;
        let template_id = be_u16.parse_next(input)?;
        let records = self.parse_list_records(input, template_id)?;

        Ok(SubTemplateList { semantic, records })
    }

    fn parse_sub_template_multi_list(&self, input: &mut &[u8]) -> Result<SubTemplateMultiList> {
        let semantic = parse_list_semantic(input)?;
        let groups = parse_all(input, |input| {
            let template_id = be_u16.parse_next(input)?;
            // RFC 6313 gives an empty group's length as both 4 and 0; a
            // length between them is shorter than the group's own header.
            let length = be_u16
                .map(usize::from)
                .verify(|&length: &usize| !(1..LIST_GROUP_HEADER_SIZE).contains(&length))
                .context(StrContext::Label("list group length"))
                .parse_next(input)?;
            let mut records = take(length.saturating_sub(LIST_GROUP_HEADER_SIZE))
                .context(StrContext::Label("list group records"))
                .parse_next(input)?;
            self.parse_list_records(&mut records, template_id)
        })?;

        Ok(SubTemplateMultiList { semantic, groups })
    }

    fn parse_list_records(
        &self,
        input: &mut &[u8],
        template_id: TemplateId,
    ) -> Result<ListRecords> {
        let template = self
            .parser
            .template(self.domain, template_id)
            .filter(|resolved| resolved.is_decodable(min_record_length(&resolved.template)));
        Ok(match template {
            Some(template) => ListRecords::Decoded {
                template: template.template.clone(),
                records: parse_all(input, |input| self.parse_record(input, template))?,
            },
            None => ListRecords::Undecoded {
                template_id,
                data: std::mem::take(input).to_vec(),
            },
        })
    }
}

fn parse_list_semantic(input: &mut &[u8]) -> Result<ListSemantic> {
    u8.map(ListSemantic::from).parse_next(input)
}

fn parse_all<'i, T>(
    input: &mut &'i [u8],
    mut item: impl FnMut(&mut &'i [u8]) -> Result<T>,
) -> Result<Vec<T>> {
    let mut items = Vec::new();
    while !input.is_empty() {
        let before = input.len();
        items.push(item(input)?);
        // One of no octets would repeat forever.
        if input.len() == before {
            return Err(ContextError::new());
        }
    }
    Ok(items)
}

fn parse_set_header<'i>(input: &mut &'i [u8]) -> Result<(u16, &'i [u8])> {
    let set_id = be_u16
        .context(StrContext::Label("set ID"))
        .parse_next(input)?;
    let length = be_u16
        .verify(|&length| length >= SET_HEADER_LENGTH)
        .context(StrContext::Label("set length"))
        .context(StrContext::Expected(StrContextValue::Description(
            "at least the 4-octet set header",
        )))
        .parse_next(input)?;
    let body = take(length - SET_HEADER_LENGTH)
        .context(StrContext::Label("set body"))
        .parse_next(input)?;
    Ok((set_id, body))
}

/// Fails where parsing the sets would: on a set header or a template record.
fn check_sets(mut body: &[u8]) -> Result<()> {
    while !body.is_empty() {
        let (set_id, mut set) = parse_set_header(&mut body)?;
        match set_id {
            TEMPLATE_SET_ID => drop(parse_records(&mut set, parse_template)?),
            OPTIONS_TEMPLATE_SET_ID => drop(parse_records(&mut set, parse_options_template)?),
            _ => {}
        }
    }
    Ok(())
}

fn parse_records<'i, T>(
    body: &mut &'i [u8],
    record: impl winnow::Parser<&'i [u8], T, ContextError>,
) -> Result<Vec<T>> {
    let mut records = Vec::new();
    let mut record = record.context(StrContext::Label("template record"));
    // Zero octets after the last record are padding (RFC 7011 §3.3.1): no
    // record starts with Template ID 0. Over UDP, where withdrawals are not
    // sent, a template record is at least 8 octets, so padding can be 4.
    while body.len() >= MIN_TEMPLATE_RECORD_LENGTH && body.iter().any(|&octet| octet != 0) {
        records.push(record.parse_next(body)?);
    }
    Ok(records)
}

fn parse_header(input: &mut &[u8]) -> Result<Header> {
    seq!(Header {
        version: be_u16
            .verify(|&version| version == VERSION)
            .context(StrContext::Label("version"))
            .context(StrContext::Expected(StrContextValue::Description("10"))),
        length: be_u16
            .verify(|&length| length >= HEADER_LENGTH)
            .context(StrContext::Label("length"))
            .context(StrContext::Expected(StrContextValue::Description(
                "at least the 16-octet header"
            ))),
        export_time: be_u32,
        sequence_number: be_u32,
        observation_domain_id: be_u32,
    })
    .context(StrContext::Label("header"))
    .parse_next(input)
}

fn parse_field_specifier(input: &mut &[u8]) -> Result<FieldSpecifier> {
    let (id, field_length) = (be_u16, be_u16).parse_next(input)?;
    let enterprise_number = cond(id & ENTERPRISE_BIT != 0, be_u32).parse_next(input)?;

    Ok(FieldSpecifier {
        information_element_id: id & !ENTERPRISE_BIT,
        field_length,
        enterprise_number,
    })
}

fn parse_field_length(input: &mut &[u8], field_length: u16) -> Result<usize> {
    if field_length != VARIABLE_LENGTH {
        return Ok(usize::from(field_length));
    }
    match u8.parse_next(input)? {
        255 => be_u16.map(usize::from).parse_next(input),
        length => Ok(usize::from(length)),
    }
}

fn parse_template(input: &mut &[u8]) -> Result<Template> {
    let (template_id, field_count) = (be_u16, be_u16)
        .verify(|&(template_id, field_count)| {
            is_valid_template_header(template_id, field_count, TEMPLATE_SET_ID)
        })
        .context(StrContext::Label("template ID"))
        .context(StrContext::Expected(StrContextValue::Description(
            "256 or above, or 2 to withdraw all templates",
        )))
        .parse_next(input)?;
    let fields = repeat(usize::from(field_count), parse_field_specifier).parse_next(input)?;

    Ok(Template {
        template_id,
        fields,
    })
}

fn parse_options_template(input: &mut &[u8]) -> Result<OptionsTemplate> {
    let (template_id, field_count) = (be_u16, be_u16)
        .verify(|&(template_id, field_count)| {
            is_valid_template_header(template_id, field_count, OPTIONS_TEMPLATE_SET_ID)
        })
        .context(StrContext::Label("options template ID"))
        .context(StrContext::Expected(StrContextValue::Description(
            "256 or above, or 3 to withdraw all options templates",
        )))
        .parse_next(input)?;

    // Withdrawal has no scope field count.
    if field_count == 0 {
        return Ok(OptionsTemplate {
            template_id,
            scope_fields: Vec::new(),
            option_fields: Vec::new(),
        });
    }

    let scope_field_count = be_u16
        .verify(|&count| count != 0 && count <= field_count)
        .context(StrContext::Label("scope field count"))
        .context(StrContext::Expected(StrContextValue::Description(
            "between 1 and the field count",
        )))
        .parse_next(input)?;
    let scope_fields =
        repeat(usize::from(scope_field_count), parse_field_specifier).parse_next(input)?;
    let option_fields = repeat(
        usize::from(field_count - scope_field_count),
        parse_field_specifier,
    )
    .parse_next(input)?;

    Ok(OptionsTemplate {
        template_id,
        scope_fields,
        option_fields,
    })
}
