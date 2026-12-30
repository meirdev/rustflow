mod iana;
mod registry;

use std::borrow::Cow;
use std::fmt;

pub use self::registry::{Registry, RegistryError};

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, strum::Display, strum::EnumString, num_enum::TryFromPrimitive,
)]
#[strum(serialize_all = "camelCase")]
#[repr(u8)]
#[non_exhaustive]
pub enum DataType {
    OctetArray = 0,
    Unsigned8 = 1,
    Unsigned16 = 2,
    Unsigned32 = 3,
    Unsigned64 = 4,
    Signed8 = 5,
    Signed16 = 6,
    Signed32 = 7,
    Signed64 = 8,
    Float32 = 9,
    Float64 = 10,
    Boolean = 11,
    MacAddress = 12,
    String = 13,
    DateTimeSeconds = 14,
    DateTimeMilliseconds = 15,
    DateTimeMicroseconds = 16,
    DateTimeNanoseconds = 17,
    Ipv4Address = 18,
    Ipv6Address = 19,
    BasicList = 20,
    SubTemplateList = 21,
    SubTemplateMultiList = 22,
    Unsigned256 = 23,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, strum::Display, num_enum::FromPrimitive)]
#[strum(serialize_all = "camelCase")]
#[repr(u8)]
#[non_exhaustive]
pub enum Semantic {
    Default = 0,
    Quantity = 1,
    TotalCounter = 2,
    DeltaCounter = 3,
    Identifier = 4,
    Flags = 5,
    List = 6,
    SnmpCounter = 7,
    SnmpGauge = 8,
    /// A value IANA has not assigned.
    #[num_enum(catch_all)]
    Unassigned(u8),
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, num_enum::FromPrimitive, num_enum::IntoPrimitive,
)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "camelCase"))]
#[repr(u8)]
#[non_exhaustive]
pub enum ListSemantic {
    /// None of the elements are actual properties of the Data Record.
    NoneOf = 0x00,
    /// Exactly one element is an actual property of the Data Record (XOR).
    ExactlyOneOf = 0x01,
    /// One or more elements are actual properties of the Data Record (OR).
    OneOrMoreOf = 0x02,
    /// All elements are actual properties of the Data Record.
    AllOf = 0x03,
    /// The elements are ordered.
    Ordered = 0x04,
    /// A value IANA has not assigned, as sent.
    #[num_enum(catch_all)]
    Unassigned(u8),
    /// The semantic is not specified; the Collecting Process draws its own
    /// conclusions.
    Undefined = 0xff,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, num_enum::IntoPrimitive)]
#[repr(u8)]
#[non_exhaustive]
pub enum FlowEndReason {
    /// The Flow was considered to be idle.
    IdleTimeout = 0x01,
    /// The Flow was reported while still active, for example after its
    /// maximum lifetime was reached.
    ActiveTimeout = 0x02,
    /// The Metering Process detected the end of the Flow, for example the
    /// TCP FIN flag.
    EndOfFlowDetected = 0x03,
    /// An external event, for example a shutdown of the Metering Process.
    ForcedEnd = 0x04,
    /// The Metering Process or the Exporting Process ran out of resources.
    LackOfResources = 0x05,
}

impl DataType {
    pub(crate) const fn is_list(self) -> bool {
        matches!(
            self,
            Self::BasicList | Self::SubTemplateList | Self::SubTemplateMultiList
        )
    }

    /// Whether an element of this type can have `semantic` (RFC 5610 §3.10).
    pub const fn supports_semantic(self, semantic: Semantic) -> bool {
        match self {
            // unsigned256 came later (RFC 9740), without a rule of its own.
            Self::Unsigned8
            | Self::Unsigned16
            | Self::Unsigned32
            | Self::Unsigned64
            | Self::Unsigned256 => true,
            Self::Signed8 | Self::Signed16 | Self::Signed32 | Self::Signed64 => {
                !matches!(semantic, Semantic::Flags)
            }
            Self::Float32 | Self::Float64 => {
                !matches!(semantic, Semantic::Identifier | Semantic::Flags)
            }
            // The RFC allows an octetArray only the default, but IANA has
            // since registered some that are identifiers and flags.
            Self::OctetArray => matches!(
                semantic,
                Semantic::Default | Semantic::Identifier | Semantic::Flags
            ),
            // Lists came later too (RFC 6313), with a semantic of their own.
            Self::BasicList | Self::SubTemplateList | Self::SubTemplateMultiList => {
                matches!(semantic, Semantic::Default | Semantic::List)
            }
            Self::Boolean
            | Self::MacAddress
            | Self::String
            | Self::DateTimeSeconds
            | Self::DateTimeMilliseconds
            | Self::DateTimeMicroseconds
            | Self::DateTimeNanoseconds
            | Self::Ipv4Address
            | Self::Ipv6Address => matches!(semantic, Semantic::Default),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ElementId {
    enterprise: Option<u32>,
    id: u16,
}

impl fmt::Display for ElementId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.enterprise {
            None => write!(f, "{}", self.id),
            Some(enterprise) => write!(f, "{enterprise}/{}", self.id),
        }
    }
}

// In IPFIX, the high bit of the 16-bit wire field is the enterprise flag,
// leaving 15 bits for the Information Element ID.
const MAX_ELEMENT_ID: u16 = 0x7fff;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvalidElementId(pub u16);

impl fmt::Display for InvalidElementId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "element ID {} of an enterprise does not fit in 15 bits",
            self.0
        )
    }
}

impl std::error::Error for InvalidElementId {}

impl ElementId {
    #[cfg(feature = "serde")]
    pub(crate) fn key(self) -> Cow<'static, str> {
        if self.enterprise.is_none()
            && let Ok(index) = iana::ELEMENTS.binary_search_by_key(&self.id, |&(id, ..)| id)
        {
            return iana::ELEMENTS[index].1.into();
        }
        self.to_string().into()
    }

    /// An enterprise's IDs have 15 bits. Without one, `id` can also be a
    /// NetFlow v9 field type, which has all 16: Cisco's firewalls send some
    /// above 32767.
    pub const fn new(enterprise: Option<u32>, id: u16) -> Result<Self, InvalidElementId> {
        if enterprise.is_some() && id > MAX_ELEMENT_ID {
            return Err(InvalidElementId(id));
        }
        Ok(Self { enterprise, id })
    }

    pub const fn enterprise(self) -> Option<u32> {
        self.enterprise
    }

    pub const fn id(self) -> u16 {
        self.id
    }

    /// Without checking that `id` fits in 15 bits, as a field specifier's
    /// does once its enterprise bit is masked off.
    pub(crate) const fn new_unchecked(enterprise: Option<u32>, id: u16) -> Self {
        Self { enterprise, id }
    }

    /// Used for the built-in IANA elements (see the `iana` module).
    pub(crate) const fn iana(id: u16) -> Self {
        assert!(
            id <= MAX_ELEMENT_ID,
            "IANA Information Element ID exceeds 15 bits"
        );
        Self::new_unchecked(None, id)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InformationElement {
    pub id: ElementId,
    pub name: Cow<'static, str>,
    pub data_type: DataType,
    pub semantic: Option<Semantic>,
}
