mod extra;
mod fields;
mod ipfix;
mod netflow_v5;
mod netflow_v9;
mod options;
mod packet;
mod sampling;
mod sets;
mod sflow_v5;

use std::net::IpAddr;
use std::sync::Arc;

pub use self::extra::ExtraFields;
use self::extra::ExtraRows;
pub(crate) use self::extra::add_extra;
pub use self::ipfix::from_ipfix;
pub use self::netflow_v5::from_netflow_v5;
pub use self::netflow_v9::from_netflow_v9;
pub use self::options::ExporterOptions;
pub use self::sflow_v5::from_sflow_v5;
use crate::mac_address::MacAddress;

#[derive(Debug, Clone, Copy, PartialEq, Eq, strum::Display, strum::IntoStaticStr)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "SCREAMING_SNAKE_CASE"))]
#[strum(serialize_all = "SCREAMING_SNAKE_CASE")]
pub enum FlowType {
    NetflowV5,
    NetflowV9,
    Ipfix,
    SflowV5,
}

impl FlowType {
    /// The name in metrics, unlike the `NETFLOW_V5` of a flow and of messages.
    pub fn name(self) -> &'static str {
        match self {
            Self::NetflowV5 => "netflow_v5",
            Self::NetflowV9 => "netflow_v9",
            Self::Ipfix => "ipfix",
            Self::SflowV5 => "sflow_v5",
        }
    }
}

#[macro_export]
macro_rules! for_each_flow_field {
    ($callback:ident) => {
        $callback! {
            flow_type: Protocol required,
            time_received_ns: Timestamp required,
            sampler_address: Ip required,
            sequence_num: U32 required,
            sampling_rate: U32 optional,
            time_flow_start_ns: Timestamp optional,
            time_flow_end_ns: Timestamp optional,
            bytes: U64 optional,
            packets: U64 optional,
            src_addr: Ip optional,
            dst_addr: Ip optional,
            src_mac: Mac optional,
            dst_mac: Mac optional,
            etype: U16 optional,
            proto: U8 optional,
            src_port: U16 optional,
            dst_port: U16 optional,
            in_if: U32 optional,
            out_if: U32 optional,
            ip_tos: U8 optional,
            ip_ttl: U8 optional,
            tcp_flags: U16 optional,
            icmp_type: U8 optional,
            icmp_code: U8 optional,
            ipv6_flow_label: U32 optional,
            fragment_id: U32 optional,
            fragment_offset: U16 optional,
            src_as: U32 optional,
            dst_as: U32 optional,
            next_hop: Ip optional,
            src_net: U8 optional,
            dst_net: U8 optional,
            bgp_next_hop: Ip optional,
            src_vlan: U16 optional,
            dst_vlan: U16 optional,
            observation_domain_id: U32 optional,
            forwarding_status: U32 optional,
        }
    };
}

/// The Rust type of a field type in [`for_each_flow_field`].
macro_rules! flow_field_type {
    (Protocol) => {
        FlowType
    };
    (Timestamp) => {
        i64
    };
    (U8) => {
        u8
    };
    (U16) => {
        u16
    };
    (U32) => {
        u32
    };
    (U64) => {
        u64
    };
    (Ip) => {
        IpAddr
    };
    (Mac) => {
        MacAddress
    };
}

/// Defines [`CommonFlow`] and [`CommonFlow::new`] from the fields of
/// [`for_each_flow_field`], one at a time, gathering the struct's fields,
/// `new`'s parameters (the required fields) and its initializers.
macro_rules! define_common_flow {
    (@field [$($field:tt)*] [$($param:tt)*] [$($init:tt)*]) => {
        #[derive(Debug, Clone)]
        #[non_exhaustive]
        pub struct CommonFlow {
            $($field)*
            /// What [`CommonFlow::extra`] gives: the flow's row of the
            /// values of its datagram. Two fields and not one type of
            /// their own, which would be padded: a larger flow slows the
            /// collector down even when no extra fields are set.
            extra_rows: Option<Arc<ExtraRows>>,
            extra_row: u32,
        }

        impl CommonFlow {
            /// A flow with the required fields set and the rest empty.
            pub fn new($($param)*) -> Self {
                Self { $($init)* extra_rows: None, extra_row: 0 }
            }
        }
    };
    (@field [$($field:tt)*] [$($param:tt)*] [$($init:tt)*]
        $name:ident: $type:ident required, $($rest:tt)*) => {
        define_common_flow!(@field
            [$($field)* pub $name: flow_field_type!($type),]
            [$($param)* $name: flow_field_type!($type),]
            [$($init)* $name,]
            $($rest)*);
    };
    (@field [$($field:tt)*] [$($param:tt)*] [$($init:tt)*]
        $name:ident: $type:ident optional, $($rest:tt)*) => {
        define_common_flow!(@field
            [$($field)* pub $name: Option<flow_field_type!($type)>,]
            [$($param)*]
            [$($init)* $name: None,]
            $($rest)*);
    };
    // After the `@field` arms, which it would match too.
    ($($fields:tt)*) => {
        define_common_flow!(@field [] [] [] $($fields)*);
    };
}

for_each_flow_field!(define_common_flow);

macro_rules! define_field_names {
    ($( $name:ident : $kind:ident $presence:ident ),* $(,)?) => {
        impl CommonFlow {
            /// The names of the fields, in order.
            pub const FIELD_NAMES: &[&str] = &[$( stringify!($name), )*];
        }
    };
}

for_each_flow_field!(define_field_names);

/// The fields that have a value, and the extra values if there are any.
#[cfg(feature = "serde")]
macro_rules! serialize_common_flow {
    (@entry $map:ident, $flow:ident, $name:ident required) => {
        $map.serialize_entry(stringify!($name), &$flow.$name)?;
    };
    (@entry $map:ident, $flow:ident, $name:ident optional) => {
        if let Some(value) = &$flow.$name {
            $map.serialize_entry(stringify!($name), value)?;
        }
    };
    ($( $name:ident : $kind:ident $presence:ident ),* $(,)?) => {
        impl serde::Serialize for CommonFlow {
            fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                use serde::ser::SerializeMap;

                let mut map = serializer.serialize_map(None)?;
                $( serialize_common_flow!(@entry map, self, $name $presence); )*
                if !self.extra().is_empty() {
                    map.serialize_entry("extra", self.extra())?;
                }
                map.end()
            }
        }
    };
}

#[cfg(feature = "serde")]
for_each_flow_field!(serialize_common_flow);
