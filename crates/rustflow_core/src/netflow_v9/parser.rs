use std::sync::Arc;
use std::time::{Duration, Instant};

use winnow::binary::{be_u16, be_u32};
use winnow::combinator::{empty, repeat, seq};
use winnow::error::{ContextError, StrContext, StrContextValue};
use winnow::token::take;
use winnow::{Parser as _, Result};

use super::*;
use crate::ParseError;
use crate::information_element::{DataType, Registry};
use crate::set::DataSet;
use crate::template::{FieldSpecifier, OptionsTemplate, ResolvedTemplate, Template};
use crate::timed_map::BoundedTimedMap;
use crate::value::Value;

type SourceId = u32;
type TemplateId = u16;

#[derive(Debug)]
pub struct Parser {
    registry: Registry,
    templates: BoundedTimedMap<(SourceId, TemplateId), ResolvedTemplate<ScopeField>>,
    /// When the packet being parsed was received, which templates expire by.
    now: Instant,
}

impl Parser {
    /// Keeps up to `template_capacity` templates, each until `ttl` after it
    /// was last received.
    pub fn new(registry: Registry, template_capacity: usize, ttl: Duration) -> Self {
        Self {
            registry,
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

        // A malformed FlowSet discards the packet, but the templates before it
        // are kept: only IPFIX says to discard them too (RFC 7011 §9.1).
        let mut flow_sets = Vec::new();
        while input.len() >= usize::from(FLOW_SET_HEADER_LENGTH) {
            flow_sets.push(self.parse_flow_set(input, header.source_id)?);
        }

        Ok(Packet { header, flow_sets })
    }

    fn parse_flow_set(&mut self, input: &mut &[u8], source_id: SourceId) -> Result<FlowSet> {
        let flow_set_id = be_u16.parse_next(input)?;
        let length = be_u16
            .verify(|&length| length >= FLOW_SET_HEADER_LENGTH)
            .context(StrContext::Label("flow set length"))
            .context(StrContext::Expected(StrContextValue::Description(
                "at least the 4-octet flow set header",
            )))
            .parse_next(input)?;
        let mut body = take(length - FLOW_SET_HEADER_LENGTH)
            .context(StrContext::Label("flow set body"))
            .parse_next(input)?;

        let flow_set = match flow_set_id {
            TEMPLATE_FLOW_SET_ID => {
                let templates = parse_records(
                    &mut body,
                    TEMPLATE_RECORD_HEADER_LENGTH,
                    parse_template.map(Arc::new),
                )?;
                for template in &templates {
                    self.insert(source_id, TemplateRef::Data(Arc::clone(template)));
                }
                FlowSet::Templates(templates)
            }
            OPTIONS_TEMPLATE_FLOW_SET_ID => {
                let templates = parse_records(
                    &mut body,
                    OPTIONS_TEMPLATE_RECORD_HEADER_LENGTH,
                    parse_options_template.map(Arc::new),
                )?;
                for template in &templates {
                    self.insert(source_id, TemplateRef::Options(Arc::clone(template)));
                }
                FlowSet::OptionsTemplates(templates)
            }
            id if id >= MIN_TEMPLATE_ID => self.decode_data_flow_set(source_id, id, body),
            id => FlowSet::Unknown(id),
        };
        Ok(flow_set)
    }

    fn insert(&mut self, source_id: SourceId, template: TemplateRef) {
        let key = (source_id, template.template_id());
        let (scope_fields, fields) = split_fields(&template);
        // A scope value is a number, of the width its template gives it.
        let scope_types = scope_fields.iter().map(|_| Some(DataType::Unsigned64));
        let data_types = scope_types
            .chain(fields.iter().map(|field| self.data_type(field)))
            .collect();
        let template = ResolvedTemplate {
            template,
            data_types,
        };
        self.templates.insert_at(key, template, self.now);
    }

    fn data_type(&self, field: &FieldSpecifier) -> Option<DataType> {
        self.registry
            .get(field.element_id())
            .map(|element| element.data_type)
    }

    fn decode_data_flow_set(&self, source_id: SourceId, flow_set_id: u16, body: &[u8]) -> FlowSet {
        let undecoded = || FlowSet::Undecoded {
            set_id: flow_set_id,
            body: body.to_vec(),
        };
        let Some(resolved) = self.templates.get_at(&(source_id, flow_set_id), self.now) else {
            return undecoded();
        };
        let record_length = field_lengths(&resolved.template).sum();
        if !resolved.is_decodable(record_length) {
            return undecoded();
        }
        // A FlowSet is one or more records (RFC 3954 §2), so this is not
        // padding but data of another template.
        if !body.is_empty() && body.len() < record_length {
            return undecoded();
        }

        let records = body
            .chunks_exact(record_length)
            .map(|record| decode_record(resolved, record))
            .collect();

        match &resolved.template {
            TemplateRef::Data(template) => FlowSet::Data(DataSet {
                template: Arc::clone(template),
                records,
            }),
            TemplateRef::Options(template) => FlowSet::OptionsData(DataSet {
                template: Arc::clone(template),
                records,
            }),
        }
    }
}

fn decode_record(template: &ResolvedTemplate<ScopeField>, mut record: &[u8]) -> Vec<Value> {
    field_lengths(&template.template)
        .zip(&template.data_types)
        .map(|(length, data_type)| {
            let (value, rest) = record.split_at(length);
            record = rest;
            data_type
                .unwrap_or(DataType::OctetArray)
                .decode_or_octets(value)
        })
        .collect()
}

fn parse_records<'i, T>(
    body: &mut &'i [u8],
    min_record_length: usize,
    mut record: impl winnow::Parser<&'i [u8], T, ContextError>,
) -> Result<Vec<T>> {
    let mut records = Vec::new();
    // What follows the last record is padding: octets too few for another,
    // or zeros, as no record starts with Template ID 0.
    while body.len() >= min_record_length && body.iter().any(|&octet| octet != 0) {
        records.push(record.parse_next(body)?);
    }
    Ok(records)
}

/// The scope fields, which only an options template has, and the others.
fn split_fields(template: &TemplateRef) -> (&[ScopeField], &[FieldSpecifier]) {
    match template {
        TemplateRef::Data(template) => (&[], &template.fields),
        TemplateRef::Options(template) => (&template.scope_fields, &template.option_fields),
    }
}

fn field_lengths(template: &TemplateRef) -> impl Iterator<Item = usize> {
    let (scope_fields, fields) = split_fields(template);
    let scope_lengths = scope_fields.iter().map(|scope| scope.length);
    scope_lengths
        .chain(fields.iter().map(|field| field.field_length))
        .map(usize::from)
}

fn parse_header(input: &mut &[u8]) -> Result<Header> {
    seq!(Header {
        version: be_u16
            .verify(|&version| version == VERSION)
            .context(StrContext::Label("version"))
            .context(StrContext::Expected(StrContextValue::Description("9"))),
        count: be_u16,
        sys_uptime: be_u32,
        unix_secs: be_u32,
        sequence_number: be_u32,
        source_id: be_u32,
    })
    .parse_next(input)
}

fn parse_field_specifier(input: &mut &[u8]) -> Result<FieldSpecifier> {
    seq!(FieldSpecifier {
        information_element_id: be_u16,
        field_length: be_u16,
        enterprise_number: empty.value(None),
    })
    .parse_next(input)
}

fn parse_template_id(input: &mut &[u8]) -> Result<u16> {
    be_u16
        .verify(|&template_id| template_id >= MIN_TEMPLATE_ID)
        .context(StrContext::Label("template ID"))
        .context(StrContext::Expected(StrContextValue::Description(
            "256 or above",
        )))
        .parse_next(input)
}

fn parse_template(input: &mut &[u8]) -> Result<Template> {
    let template_id = parse_template_id(input)?;
    let field_count = be_u16.parse_next(input)?;
    let fields = repeat(usize::from(field_count), parse_field_specifier).parse_next(input)?;

    Ok(Template {
        template_id,
        fields,
    })
}

fn parse_options_template(input: &mut &[u8]) -> Result<OptionsTemplate<ScopeField>> {
    let template_id = parse_template_id(input)?;
    let scope_length = parse_fields_length(input, "option scope length")?;
    let option_length = parse_fields_length(input, "option length")?;

    let scope_fields =
        repeat(usize::from(scope_length / 4), parse_scope_field).parse_next(input)?;
    let option_fields =
        repeat(usize::from(option_length / 4), parse_field_specifier).parse_next(input)?;

    Ok(OptionsTemplate {
        template_id,
        scope_fields,
        option_fields,
    })
}

fn parse_fields_length(input: &mut &[u8], label: &'static str) -> Result<u16> {
    be_u16
        .verify(|&length| length % 4 == 0)
        .context(StrContext::Label(label))
        .context(StrContext::Expected(StrContextValue::Description(
            "a multiple of 4 octets",
        )))
        .parse_next(input)
}

fn parse_scope_field(input: &mut &[u8]) -> Result<ScopeField> {
    seq!(ScopeField {
        field_type: be_u16.map(ScopeType::from),
        length: be_u16,
    })
    .parse_next(input)
}
