use std::fmt;

use super::{NtpTimestamp, Value};
use crate::information_element::DataType;

#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum DecodeError {
    InvalidLength { data_type: DataType, len: usize },
    InvalidBoolean(u8),
    InvalidUtf8(std::str::Utf8Error),
    Unsupported(DataType),
}

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength { data_type, len } => {
                write!(f, "invalid length {len} for {data_type}")
            }
            Self::InvalidBoolean(b) => write!(f, "invalid boolean value {b}"),
            Self::InvalidUtf8(_) => f.write_str("invalid UTF-8 string"),
            Self::Unsupported(data_type) => write!(f, "unsupported data type {data_type}"),
        }
    }
}

impl std::error::Error for DecodeError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::InvalidUtf8(e) => Some(e),
            _ => None,
        }
    }
}

impl DataType {
    pub fn decode(&self, data: &[u8]) -> Result<Value, DecodeError> {
        let invalid_length = || DecodeError::InvalidLength {
            data_type: *self,
            len: data.len(),
        };

        // Each arm returns its own result: checking the length once, after the
        // match, copies every value again and slows down parsing by a fifth.
        match self {
            Self::OctetArray => Ok(Value::OctetArray(data.to_vec())),
            Self::String => std::str::from_utf8(data)
                .map(|text| Value::String(text.to_owned()))
                .map_err(DecodeError::InvalidUtf8),

            Self::Unsigned8 => unsigned(data, 1).ok_or_else(invalid_length),
            Self::Unsigned16 => unsigned(data, 2).ok_or_else(invalid_length),
            Self::Unsigned32 => unsigned(data, 4).ok_or_else(invalid_length),
            Self::Unsigned64 => unsigned(data, 8).ok_or_else(invalid_length),
            Self::Unsigned256 => unsigned256(data).ok_or_else(invalid_length),

            Self::Signed8 => signed(data, 1).ok_or_else(invalid_length),
            Self::Signed16 => signed(data, 2).ok_or_else(invalid_length),
            Self::Signed32 => signed(data, 4).ok_or_else(invalid_length),
            Self::Signed64 => signed(data, 8).ok_or_else(invalid_length),

            Self::Float32 => fixed(data)
                .map(|v| Value::Float32(f32::from_be_bytes(v)))
                .ok_or_else(invalid_length),
            Self::Float64 if data.len() == 4 => fixed(data)
                .map(|v| Value::Float64(f32::from_be_bytes(v).into()))
                .ok_or_else(invalid_length),
            Self::Float64 => fixed(data)
                .map(|v| Value::Float64(f64::from_be_bytes(v)))
                .ok_or_else(invalid_length),

            Self::Boolean => match data {
                [1] => Ok(Value::Boolean(true)),
                [2] => Ok(Value::Boolean(false)),
                [b] => Err(DecodeError::InvalidBoolean(*b)),
                _ => Err(invalid_length()),
            },

            Self::MacAddress => fixed::<6>(data)
                .map(|v| Value::MacAddress(v.into()))
                .ok_or_else(invalid_length),
            Self::Ipv4Address => fixed::<4>(data)
                .map(|v| Value::Ipv4Address(v.into()))
                .ok_or_else(invalid_length),
            Self::Ipv6Address => fixed::<16>(data)
                .map(|v| Value::Ipv6Address(v.into()))
                .ok_or_else(invalid_length),

            Self::DateTimeSeconds => fixed(data)
                .map(|v| Value::DateTimeSeconds(u32::from_be_bytes(v)))
                .ok_or_else(invalid_length),
            Self::DateTimeMilliseconds => fixed(data)
                .map(|v| Value::DateTimeMilliseconds(u64::from_be_bytes(v)))
                .ok_or_else(invalid_length),
            Self::DateTimeMicroseconds => ntp(data)
                .map(Value::DateTimeMicroseconds)
                .ok_or_else(invalid_length),
            Self::DateTimeNanoseconds => ntp(data)
                .map(Value::DateTimeNanoseconds)
                .ok_or_else(invalid_length),

            Self::BasicList | Self::SubTemplateList | Self::SubTemplateMultiList => {
                Err(DecodeError::Unsupported(*self))
            }
        }
    }

    pub fn decode_or_octets(&self, data: &[u8]) -> Value {
        self.decode(data)
            .unwrap_or_else(|_| Value::OctetArray(data.to_vec()))
    }
}

fn fixed<const N: usize>(data: &[u8]) -> Option<[u8; N]> {
    data.try_into().ok()
}

fn unsigned(data: &[u8], size: usize) -> Option<Value> {
    let value = read_unsigned(data)?;
    Some(match data.len().max(size) {
        1 => Value::Unsigned8(value as u8),
        2 => Value::Unsigned16(value as u16),
        3 | 4 => Value::Unsigned32(value as u32),
        _ => Value::Unsigned64(value),
    })
}

fn signed(data: &[u8], size: usize) -> Option<Value> {
    let value = read_signed(data)?;
    Some(match data.len().max(size) {
        1 => Value::Signed8(value as i8),
        2 => Value::Signed16(value as i16),
        3 | 4 => Value::Signed32(value as i32),
        _ => Value::Signed64(value),
    })
}

fn read_unsigned(data: &[u8]) -> Option<u64> {
    // A copy of a length known only at run time is a call to memcpy, so the
    // usual sizes are read directly.
    Some(match *data {
        [a] => a.into(),
        [a, b] => u16::from_be_bytes([a, b]).into(),
        [a, b, c, d] => u32::from_be_bytes([a, b, c, d]).into(),
        [a, b, c, d, e, f, g, h] => u64::from_be_bytes([a, b, c, d, e, f, g, h]),
        _ => {
            if data.is_empty() || data.len() > 8 {
                return None;
            }
            let mut bytes = [0u8; 8];
            bytes[8 - data.len()..].copy_from_slice(data);
            u64::from_be_bytes(bytes)
        }
    })
}

fn read_signed(data: &[u8]) -> Option<i64> {
    if data.is_empty() || data.len() > 8 {
        return None;
    }
    // Extend the most significant bit through the leading bytes.
    let extension = if data[0] & 0x80 != 0 { 0xff } else { 0x00 };
    let mut bytes = [extension; 8];
    bytes[8 - data.len()..].copy_from_slice(data);
    Some(i64::from_be_bytes(bytes))
}

fn unsigned256(data: &[u8]) -> Option<Value> {
    if data.is_empty() || data.len() > 32 {
        return None;
    }
    let mut bytes = [0u8; 32];
    bytes[32 - data.len()..].copy_from_slice(data);
    Some(Value::Unsigned256(Box::new(bytes)))
}

fn ntp(data: &[u8]) -> Option<NtpTimestamp> {
    let value = fixed(data).map(u64::from_be_bytes)?;
    Some(NtpTimestamp {
        seconds: (value >> 32) as u32,
        fraction: value as u32,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_or_octets_keeps_bad_values_as_octets() {
        assert_eq!(
            DataType::Unsigned16.decode_or_octets(&[1, 2]),
            Value::Unsigned16(0x0102)
        );
        // A boolean is 1 or 2.
        assert_eq!(
            DataType::Boolean.decode_or_octets(&[7]),
            Value::OctetArray(vec![7])
        );
        // Too long for any integer.
        assert_eq!(
            DataType::Unsigned64.decode_or_octets(&[0; 9]),
            Value::OctetArray(vec![0; 9])
        );
    }

    #[test]
    fn integers_take_the_wider_of_their_type_and_field() {
        let cases: &[(DataType, &[u8], Value)] = &[
            (DataType::Unsigned8, &[0, 0, 1, 44], Value::Unsigned32(300)),
            (DataType::Unsigned8, &[0, 0, 1], Value::Unsigned32(1)),
            (
                DataType::Unsigned16,
                &[0, 0, 0, 0, 0, 1],
                Value::Unsigned64(1),
            ),
            (DataType::Unsigned32, &[0, 1], Value::Unsigned32(1)),
            (DataType::Signed8, &[0xff, 0xfe], Value::Signed16(-2)),
            (DataType::Signed32, &[0xff], Value::Signed32(-1)),
        ];
        for (data_type, data, expected) in cases {
            assert_eq!(
                data_type.decode(data).as_ref(),
                Ok(expected),
                "{data_type} {data:?}"
            );
        }
    }

    #[test]
    fn unsigned_values() {
        let cases: &[(&[u8], Option<u64>)] = &[
            (&[0x00], Some(0)),
            (&[0xff], Some(255)),
            (&[0x01, 0x00], Some(256)),
            (&[0x12, 0x34, 0x56], Some(0x12_34_56)),
            (&[0x00, 0x01], Some(1)),
            (&[0xff; 4], Some(u32::MAX as u64)),
            (&[0xff; 8], Some(u64::MAX)),
            (&[0x80, 0, 0, 0, 0, 0, 0, 0], Some(1u64 << 63)),
        ];

        for &(data, expected) in cases {
            assert_eq!(read_unsigned(data), expected, "data={data:02x?}");
        }
    }

    #[test]
    fn signed_values() {
        let cases: &[(&[u8], Option<i64>)] = &[
            (&[0x00], Some(0)),
            (&[0x7f], Some(127)),
            (&[0x80], Some(-128)),
            (&[0xff], Some(-1)),
            (&[0x00, 0x80], Some(128)),
            (&[0xff, 0xfe], Some(-2)),
            (&[0x80, 0x00], Some(-32768)),
            (&[0x7f, 0xff, 0xff], Some(8_388_607)),
            (&[0x80, 0x00, 0x00], Some(-8_388_608)),
            (&[0xff; 8], Some(-1)),
            (
                &[0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
                Some(i64::MAX),
            ),
            (&[0x80, 0, 0, 0, 0, 0, 0, 0], Some(i64::MIN)),
        ];

        for &(data, expected) in cases {
            assert_eq!(read_signed(data), expected, "data={data:02x?}");
        }
    }

    #[test]
    fn invalid_lengths() {
        for data in [&[][..], &[0; 9]] {
            assert_eq!(read_unsigned(data), None);
            assert_eq!(read_signed(data), None);
        }
    }

    #[test]
    fn every_supported_width() {
        for len in 1..=8 {
            let zeros = vec![0x00; len];
            let ones = vec![0xff; len];

            let unsigned_max = u64::MAX >> (8 * (8 - len));

            assert_eq!(read_unsigned(&zeros), Some(0));
            assert_eq!(read_unsigned(&ones), Some(unsigned_max));
            assert_eq!(read_signed(&zeros), Some(0));
            assert_eq!(read_signed(&ones), Some(-1));
        }
    }
}
