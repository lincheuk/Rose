//! Just enough QUIC wire parsing for the socket filter: long headers and the frames a
//! client's first Initial packet may contain.

use crate::config::get_varint;

/// Largest connection id QUIC allows.
const MAX_CID_LEN: usize = 20;

/// The fixed bit of a packet's first byte. Neither end offers to do without it, so a
/// packet that comes without it is one quinn would drop.
pub(crate) const FIXED_BIT: u8 = 0x40;
/// The bit that tells a long header from a short one.
const LONG_HEADER: u8 = 0x80;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LongType {
    Initial,
    ZeroRtt,
    Handshake,
    Retry,
}

/// The first long-header packet of an (unmasked) datagram.
#[derive(Debug)]
pub(crate) struct LongHeader<'a> {
    pub(crate) ty: LongType,
    pub(crate) version: u32,
    pub(crate) dcid: &'a [u8],
    pub(crate) scid: &'a [u8],
    /// Length of the token field (Initial packets only, otherwise zero).
    pub(crate) token_len: usize,
    /// Offset of the packet number field (zero for Retry packets).
    pub(crate) pn_offset: usize,
    /// Total length of this packet within the datagram (zero for Retry packets).
    pub(crate) packet_len: usize,
}

impl<'a> LongHeader<'a> {
    /// Parses the header at the start of `datagram`. Returns `None` if it is not a
    /// well-formed long header or the packet does not fit in the datagram.
    pub(crate) fn parse(datagram: &'a [u8]) -> Option<Self> {
        let first = *datagram.first()?;
        // The fixed bit as well: quinn drops what comes without it only after the filter
        // has made up its mind.
        if first & (LONG_HEADER | FIXED_BIT) != LONG_HEADER | FIXED_BIT {
            return None;
        }
        let ty = match (first >> 4) & 0x03 {
            0 => LongType::Initial,
            1 => LongType::ZeroRtt,
            2 => LongType::Handshake,
            _ => LongType::Retry,
        };
        let version = u32::from_be_bytes(datagram.get(1..5)?.try_into().ok()?);
        let mut pos = 5;
        let dcid_len = usize::from(*datagram.get(pos)?);
        pos += 1;
        if dcid_len > MAX_CID_LEN {
            return None;
        }
        let dcid = datagram.get(pos..pos + dcid_len)?;
        pos += dcid_len;
        let scid_len = usize::from(*datagram.get(pos)?);
        pos += 1;
        if scid_len > MAX_CID_LEN {
            return None;
        }
        let scid = datagram.get(pos..pos + scid_len)?;
        pos += scid_len;

        if ty == LongType::Retry {
            return Some(Self {
                ty,
                version,
                dcid,
                scid,
                token_len: 0,
                pn_offset: 0,
                packet_len: 0,
            });
        }

        let mut token_len = 0;
        if ty == LongType::Initial {
            let (len, used) = get_varint(datagram.get(pos..)?)?;
            pos += used;
            token_len = usize::try_from(len).ok()?;
            pos = pos.checked_add(token_len)?;
            if pos > datagram.len() {
                return None;
            }
        }
        let (length, used) = get_varint(datagram.get(pos..)?)?;
        pos += used;
        let packet_len = pos.checked_add(usize::try_from(length).ok()?)?;
        if packet_len > datagram.len() {
            return None;
        }
        Some(Self {
            ty,
            version,
            dcid,
            scid,
            token_len,
            pn_offset: pos,
            packet_len,
        })
    }
}

/// Extracts the CRYPTO stream from the frames of a client's first Initial packet.
///
/// Only PADDING, PING and CRYPTO frames are allowed, and the CRYPTO frames must cover the
/// stream contiguously, in order, starting at offset zero. Anything else (in particular
/// ACK and CONNECTION_CLOSE frames, which a first flight never contains) yields `None`.
pub(crate) fn first_flight_crypto(frames: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut pos = 0;
    while pos < frames.len() {
        match frames[pos] {
            // PADDING, PING
            0x00 | 0x01 => pos += 1,
            // CRYPTO
            0x06 => {
                pos += 1;
                let (offset, used) = get_varint(&frames[pos..])?;
                pos += used;
                let (len, used) = get_varint(&frames[pos..])?;
                pos += used;
                let len = usize::try_from(len).ok()?;
                if offset != out.len() as u64 {
                    return None;
                }
                out.extend_from_slice(frames.get(pos..pos.checked_add(len)?)?);
                pos += len;
            }
            _ => return None,
        }
    }
    Some(out)
}

#[cfg(test)]
#[path = "../tests/unit/wire.rs"]
mod tests;
