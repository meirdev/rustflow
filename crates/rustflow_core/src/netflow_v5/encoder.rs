use std::fmt;

use bytes::BufMut;

use super::*;

/// Length of the packet header in octets.
const HEADER_LENGTH: usize = 24;

/// Length of a flow record in octets.
const RECORD_LENGTH: usize = 48;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum EncodeError {
    BufferTooSmall { needed: usize, remaining: usize },
    Sampling(Sampling),
    TooManyRecords { count: usize },
}

impl fmt::Display for EncodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BufferTooSmall { needed, remaining } => write!(
                f,
                "the packet needs {needed} octets, the buffer has room for {remaining}"
            ),
            Self::Sampling(Sampling { mode, interval }) => write!(
                f,
                "sampling mode {mode} and interval {interval} do not fit in 2 and 14 bits"
            ),
            Self::TooManyRecords { count } => {
                write!(f, "{count} flow records are more than the count holds")
            }
        }
    }
}

impl std::error::Error for EncodeError {}

/// Writes a packet of version 5 whose count is the number of its flow records,
/// whatever its header says.
pub fn encode_packet(out: &mut impl BufMut, packet: &Packet) -> Result<usize, EncodeError> {
    let records = packet.flow_records.len();
    let count =
        u16::try_from(records).map_err(|_| EncodeError::TooManyRecords { count: records })?;
    let needed = HEADER_LENGTH + records * RECORD_LENGTH;
    let remaining = out.remaining_mut();
    if remaining < needed {
        return Err(EncodeError::BufferTooSmall { needed, remaining });
    }
    let sampling = sampling_word(packet.header.sampling_interval)?;

    put_header(out, &packet.header, count, sampling);
    for record in &packet.flow_records {
        put_flow_record(out, record);
    }
    Ok(needed)
}

fn sampling_word(sampling: Sampling) -> Result<u16, EncodeError> {
    let Sampling { mode, interval } = sampling;
    if mode >> (16 - SAMPLING_INTERVAL_BITS) != 0 || interval >> SAMPLING_INTERVAL_BITS != 0 {
        return Err(EncodeError::Sampling(sampling));
    }
    Ok(u16::from(mode) << SAMPLING_INTERVAL_BITS | interval)
}

fn put_header(out: &mut impl BufMut, header: &Header, count: u16, sampling: u16) {
    out.put_u16(VERSION);
    out.put_u16(count);
    out.put_u32(header.sys_uptime);
    out.put_u32(header.unix_secs);
    out.put_u32(header.unix_nsecs);
    out.put_u32(header.flow_sequence);
    out.put_u8(header.engine_type);
    out.put_u8(header.engine_id);
    out.put_u16(sampling);
}

fn put_flow_record(out: &mut impl BufMut, record: &FlowRecord) {
    out.put_slice(&record.srcaddr.octets());
    out.put_slice(&record.dstaddr.octets());
    out.put_slice(&record.nexthop.octets());
    out.put_u16(record.input);
    out.put_u16(record.output);
    out.put_u32(record.d_pkts);
    out.put_u32(record.d_octets);
    out.put_u32(record.first);
    out.put_u32(record.last);
    out.put_u16(record.srcport);
    out.put_u16(record.dstport);
    out.put_u8(0); // pad1
    out.put_u8(record.tcp_flags);
    out.put_u8(record.prot);
    out.put_u8(record.tos);
    out.put_u16(record.src_as);
    out.put_u16(record.dst_as);
    out.put_u8(record.src_mask);
    out.put_u8(record.dst_mask);
    out.put_bytes(0, 2); // pad2
}
