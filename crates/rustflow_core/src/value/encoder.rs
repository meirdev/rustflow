use std::fmt;

use bytes::BufMut;

use super::{NtpTimestamp, Value};
use crate::information_element::DataType;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum EncodeError {
    InvalidLength { length: u16 },
    Unsupported,
}

impl fmt::Display for EncodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength { length } => {
                write!(f, "the value cannot be written in {length} octets")
            }
            Self::Unsupported => f.write_str("the value has no fixed-length encoding"),
        }
    }
}

impl std::error::Error for EncodeError {}

impl DataType {
    /// Whether a field of this type can hold `value`. An integer or a float
    /// may be of another width: its field can be shorter than the type
    /// (RFC 7011 §6.2), or longer in what exporters send. Octets are what a
    /// value that did not decode is kept as, and null is never encoded.
    pub(crate) fn admits(self, value: &Value) -> bool {
        match value {
            Value::Unsigned8(_)
            | Value::Unsigned16(_)
            | Value::Unsigned32(_)
            | Value::Unsigned64(_)
            | Value::Unsigned256(_) => matches!(
                self,
                Self::Unsigned8
                    | Self::Unsigned16
                    | Self::Unsigned32
                    | Self::Unsigned64
                    | Self::Unsigned256
            ),
            Value::Signed8(_) | Value::Signed16(_) | Value::Signed32(_) | Value::Signed64(_) => {
                matches!(
                    self,
                    Self::Signed8 | Self::Signed16 | Self::Signed32 | Self::Signed64
                )
            }
            Value::Float32(_) | Value::Float64(_) => matches!(self, Self::Float32 | Self::Float64),
            Value::Boolean(_) => self == Self::Boolean,
            Value::MacAddress(_) => self == Self::MacAddress,
            Value::String(_) => self == Self::String,
            Value::DateTimeSeconds(_) => self == Self::DateTimeSeconds,
            Value::DateTimeMilliseconds(_) => self == Self::DateTimeMilliseconds,
            Value::DateTimeMicroseconds(_) => self == Self::DateTimeMicroseconds,
            Value::DateTimeNanoseconds(_) => self == Self::DateTimeNanoseconds,
            Value::Ipv4Address(_) => self == Self::Ipv4Address,
            Value::Ipv6Address(_) => self == Self::Ipv6Address,
            Value::BasicList(_) => self == Self::BasicList,
            Value::SubTemplateList(_) => self == Self::SubTemplateList,
            Value::SubTemplateMultiList(_) => self == Self::SubTemplateMultiList,
            Value::OctetArray(_) | Value::Null => true,
        }
    }

    /// The octets of an integer or a float of this type, the most a field of
    /// it may take (RFC 7011 §6.2); 0 for the other types.
    fn number_length(self) -> usize {
        match self {
            Self::Unsigned8 | Self::Signed8 => 1,
            Self::Unsigned16 | Self::Signed16 => 2,
            Self::Unsigned32 | Self::Signed32 | Self::Float32 => 4,
            Self::Unsigned64 | Self::Signed64 | Self::Float64 => 8,
            Self::Unsigned256 => 32,
            _ => 0,
        }
    }
}

/// Writes `value` in a field of `length` octets. An integer or a float may be
/// of fewer octets than the field, up to those of `data_type`, the type of the
/// field's element, if it is known.
pub fn encode_value(
    out: &mut impl BufMut,
    value: &Value,
    data_type: Option<DataType>,
    length: u16,
) -> Result<(), EncodeError> {
    out.put_slice(octets(value, data_type, length)?.as_slice());
    Ok(())
}

/// The octets a value is written as: copied when short, borrowed when they
/// are already there.
enum Octets<'a> {
    Inline { buf: [u8; 32], len: usize },
    Borrowed(&'a [u8]),
}

impl Octets<'_> {
    fn inline(octets: &[u8]) -> Self {
        let mut buf = [0; 32];
        buf[..octets.len()].copy_from_slice(octets);
        Self::Inline {
            buf,
            len: octets.len(),
        }
    }

    fn as_slice(&self) -> &[u8] {
        match self {
            Self::Inline { buf, len } => &buf[..*len],
            Self::Borrowed(octets) => octets,
        }
    }
}

fn octets(
    value: &Value,
    data_type: Option<DataType>,
    length: u16,
) -> Result<Octets<'_>, EncodeError> {
    let invalid = EncodeError::InvalidLength { length };
    let exactly = |size: usize| (usize::from(length) == size).then_some(()).ok_or(invalid);
    let type_length = data_type.map_or(0, DataType::number_length);
    let up_to = |size: usize| size.max(type_length);

    Ok(match value {
        Value::Unsigned8(v) => unsigned(u64::from(*v), up_to(1), length)?,
        Value::Unsigned16(v) => unsigned(u64::from(*v), up_to(2), length)?,
        Value::Unsigned32(v) => unsigned(u64::from(*v), up_to(4), length)?,
        Value::Unsigned64(v) => unsigned(*v, up_to(8), length)?,
        Value::Signed8(v) => signed(i64::from(*v), up_to(1), length)?,
        Value::Signed16(v) => signed(i64::from(*v), up_to(2), length)?,
        Value::Signed32(v) => signed(i64::from(*v), up_to(4), length)?,
        Value::Signed64(v) => signed(*v, 8, length)?,
        Value::Unsigned256(v) => {
            let size = usize::from(length);
            if !(1..=32).contains(&size) || v[..32 - size].iter().any(|&b| b != 0) {
                return Err(invalid);
            }
            Octets::Borrowed(&v[32 - size..])
        }

        Value::Float32(v) => match length {
            4 => Octets::inline(&v.to_be_bytes()),
            8 if type_length == 8 => Octets::inline(&f64::from(*v).to_be_bytes()),
            _ => return Err(invalid),
        },
        Value::Float64(v) => match length {
            8 => Octets::inline(&v.to_be_bytes()),
            4 if v.is_nan() || f64::from(*v as f32) == *v => {
                Octets::inline(&(*v as f32).to_be_bytes())
            }
            _ => return Err(invalid),
        },

        Value::Boolean(v) => {
            exactly(1)?;
            Octets::inline(&[if *v { 1 } else { 2 }])
        }
        Value::MacAddress(v) => {
            exactly(6)?;
            Octets::inline(&v.octets())
        }
        Value::Ipv4Address(v) => {
            exactly(4)?;
            Octets::inline(&v.octets())
        }
        Value::Ipv6Address(v) => {
            exactly(16)?;
            Octets::inline(&v.octets())
        }
        Value::OctetArray(v) => {
            exactly(v.len())?;
            Octets::Borrowed(v)
        }
        Value::String(v) => {
            exactly(v.len())?;
            Octets::Borrowed(v.as_bytes())
        }

        Value::DateTimeSeconds(v) => {
            exactly(4)?;
            Octets::inline(&v.to_be_bytes())
        }
        Value::DateTimeMilliseconds(v) => {
            exactly(8)?;
            Octets::inline(&v.to_be_bytes())
        }
        Value::DateTimeMicroseconds(v) | Value::DateTimeNanoseconds(v) => {
            exactly(8)?;
            let NtpTimestamp { seconds, fraction } = *v;
            Octets::inline(&((u64::from(seconds) << 32) | u64::from(fraction)).to_be_bytes())
        }

        Value::BasicList(_)
        | Value::SubTemplateList(_)
        | Value::SubTemplateMultiList(_)
        | Value::Null => return Err(EncodeError::Unsupported),
    })
}

pub fn natural_length(value: &Value) -> Option<usize> {
    Some(match value {
        Value::Unsigned8(_) | Value::Signed8(_) | Value::Boolean(_) => 1,
        Value::Unsigned16(_) | Value::Signed16(_) => 2,
        Value::Unsigned32(_)
        | Value::Signed32(_)
        | Value::Float32(_)
        | Value::Ipv4Address(_)
        | Value::DateTimeSeconds(_) => 4,
        Value::MacAddress(_) => 6,
        Value::Unsigned64(_)
        | Value::Signed64(_)
        | Value::Float64(_)
        | Value::DateTimeMilliseconds(_)
        | Value::DateTimeMicroseconds(_)
        | Value::DateTimeNanoseconds(_) => 8,
        Value::Ipv6Address(_) => 16,
        Value::Unsigned256(_) => 32,
        Value::OctetArray(v) => v.len(),
        Value::String(v) => v.len(),
        Value::BasicList(_)
        | Value::SubTemplateList(_)
        | Value::SubTemplateMultiList(_)
        | Value::Null => return None,
    })
}

fn unsigned(value: u64, size: usize, length: u16) -> Result<Octets<'static>, EncodeError> {
    let octets = usize::from(length);
    let fits = (1..=size).contains(&octets) && (octets >= 8 || value >> (8 * octets) == 0);
    if !fits {
        return Err(EncodeError::InvalidLength { length });
    }
    let mut buf = [0; 32];
    buf[24..].copy_from_slice(&value.to_be_bytes());
    Ok(Octets::inline(&buf[32 - octets..]))
}

fn signed(value: i64, size: usize, length: u16) -> Result<Octets<'static>, EncodeError> {
    let octets = usize::from(length);
    let fits = (1..=size).contains(&octets) && {
        let shift = 64 - 8 * octets;
        (value << shift) >> shift == value
    };
    if !fits {
        return Err(EncodeError::InvalidLength { length });
    }
    Ok(Octets::inline(&value.to_be_bytes()[8 - octets..]))
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use super::*;
    use crate::value::MacAddress;

    fn encoded(value: &Value, length: u16) -> std::result::Result<Vec<u8>, EncodeError> {
        let mut out = Vec::new();
        encode_value(&mut out, value, None, length)?;
        Ok(out)
    }

    #[test]
    fn integers_in_their_size_or_fewer_octets() {
        assert_eq!(encoded(&Value::Unsigned16(0x0102), 2), Ok(vec![1, 2]));
        assert_eq!(encoded(&Value::Unsigned64(1500), 4), Ok(vec![0, 0, 5, 220]));
        assert_eq!(encoded(&Value::Unsigned64(u64::MAX), 8), Ok(vec![0xff; 8]));
        assert_eq!(encoded(&Value::Signed32(-2), 1), Ok(vec![0xfe]));
        assert_eq!(
            encoded(&Value::Signed64(i64::MIN), 8),
            Ok(i64::MIN.to_be_bytes().to_vec())
        );

        let invalid = |length| Err(EncodeError::InvalidLength { length });
        // Does not fit.
        assert_eq!(encoded(&Value::Unsigned64(0x1_0000), 2), invalid(2));
        assert_eq!(encoded(&Value::Signed16(200), 1), invalid(1));
        assert_eq!(encoded(&Value::Signed16(-129), 1), invalid(1));
        // Longer than the type, or empty.
        assert_eq!(encoded(&Value::Unsigned16(1), 4), invalid(4));
        assert_eq!(encoded(&Value::Unsigned8(0), 0), invalid(0));
        assert_eq!(encoded(&Value::Signed64(1), 9), invalid(9));
        assert_eq!(encoded(&Value::Signed8(0), 0), invalid(0));
    }

    #[test]
    fn numbers_fill_a_field_up_to_the_length_of_its_type() {
        let encoded = |value, data_type, length| {
            let mut out = Vec::new();
            encode_value(&mut out, &value, Some(data_type), length).map(|()| out)
        };
        assert_eq!(
            encoded(Value::Unsigned16(443), DataType::Unsigned64, 4),
            Ok(vec![0, 0, 1, 187])
        );
        assert_eq!(
            encoded(Value::Unsigned8(7), DataType::Unsigned256, 32),
            Ok([vec![0; 31], vec![7]].concat())
        );
        assert_eq!(
            encoded(Value::Signed8(-2), DataType::Signed32, 4),
            Ok(vec![0xff, 0xff, 0xff, 0xfe])
        );
        assert_eq!(
            encoded(Value::Float32(1.5), DataType::Float64, 8),
            Ok(1.5f64.to_be_bytes().to_vec())
        );

        let invalid = |length| Err(EncodeError::InvalidLength { length });
        assert_eq!(
            encoded(Value::Unsigned8(6), DataType::Unsigned16, 4),
            invalid(4)
        );
        assert_eq!(
            encoded(Value::Signed8(1), DataType::Signed64, 9),
            invalid(9)
        );
        assert_eq!(
            encoded(Value::Float32(1.5), DataType::Float32, 8),
            invalid(8)
        );
    }

    #[test]
    fn floats_booleans_and_unsigned256() {
        assert_eq!(
            encoded(&Value::Float64(1.5), 4),
            Ok(1.5f32.to_be_bytes().to_vec())
        );
        assert_eq!(
            encoded(&Value::Float64(0.1), 4),
            Err(EncodeError::InvalidLength { length: 4 })
        );
        assert_eq!(encoded(&Value::Boolean(true), 1), Ok(vec![1]));
        assert_eq!(encoded(&Value::Boolean(false), 1), Ok(vec![2]));

        let mut wide = [0u8; 32];
        wide[31] = 7;
        assert_eq!(
            encoded(&Value::Unsigned256(Box::new(wide)), 2),
            Ok(vec![0, 7])
        );
        wide[0] = 1;
        assert!(encoded(&Value::Unsigned256(Box::new(wide)), 2).is_err());
    }

    #[test]
    fn errors_write_nothing() {
        let mut out = vec![0xff];
        assert!(encode_value(&mut out, &Value::Unsigned16(1), None, 4).is_err());
        assert_eq!(out, [0xff]);
    }

    #[test]
    fn fixed_size_values_need_their_exact_length() {
        assert_eq!(
            encoded(&Value::String("eth0".into()), 4),
            Ok(b"eth0".to_vec())
        );
        assert!(encoded(&Value::String("eth0".into()), 8).is_err());
        assert!(encoded(&Value::OctetArray(vec![1, 2]), 3).is_err());
        assert!(encoded(&Value::Ipv4Address(Ipv4Addr::LOCALHOST), 16).is_err());
        assert_eq!(encoded(&Value::Null, 4), Err(EncodeError::Unsupported));
    }

    #[test]
    fn decoding_reads_back_what_was_encoded() {
        let cases = [
            (DataType::Unsigned8, Value::Unsigned8(200), 1),
            (DataType::Unsigned64, Value::Unsigned64(1500), 4),
            (DataType::Signed32, Value::Signed32(-70_000), 4),
            (DataType::Signed64, Value::Signed64(-5), 2),
            (DataType::Float32, Value::Float32(2.5), 4),
            (DataType::Float64, Value::Float64(0.1), 8),
            (DataType::Boolean, Value::Boolean(false), 1),
            (
                DataType::MacAddress,
                Value::MacAddress(MacAddress::from([1, 2, 3, 4, 5, 6])),
                6,
            ),
            (
                DataType::Ipv4Address,
                Value::Ipv4Address(Ipv4Addr::new(192, 0, 2, 1)),
                4,
            ),
            (
                DataType::Ipv6Address,
                Value::Ipv6Address(Ipv6Addr::LOCALHOST),
                16,
            ),
            (DataType::String, Value::String("eth0".into()), 4),
            (DataType::OctetArray, Value::OctetArray(vec![9, 8, 7]), 3),
            (
                DataType::DateTimeSeconds,
                Value::DateTimeSeconds(1_700_000_000),
                4,
            ),
            (
                DataType::DateTimeMilliseconds,
                Value::DateTimeMilliseconds(1_700_000_000_123),
                8,
            ),
            (
                DataType::DateTimeNanoseconds,
                Value::DateTimeNanoseconds(NtpTimestamp {
                    seconds: 1,
                    fraction: 2,
                }),
                8,
            ),
        ];
        for (data_type, value, length) in cases {
            let bytes = encoded(&value, length).unwrap();
            assert_eq!(data_type.decode(&bytes), Ok(value), "{data_type}");
        }
    }

    #[test]
    fn types_admit_their_own_kind_of_value() {
        assert!(DataType::Unsigned64.admits(&Value::Unsigned8(1)));
        assert!(DataType::Unsigned8.admits(&Value::Unsigned32(1)));
        assert!(DataType::Float64.admits(&Value::Float32(1.5)));
        assert!(DataType::Ipv4Address.admits(&Value::OctetArray(vec![1])));

        assert!(!DataType::Unsigned64.admits(&Value::Signed64(1)));
        assert!(!DataType::Unsigned64.admits(&Value::Float64(1.5)));
        assert!(!DataType::Unsigned64.admits(&Value::String("12345678".into())));
        assert!(!DataType::Ipv4Address.admits(&Value::Unsigned32(1)));
        assert!(!DataType::DateTimeMilliseconds.admits(&Value::DateTimeSeconds(1)));
    }
}
