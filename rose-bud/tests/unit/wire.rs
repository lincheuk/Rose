use super::*;
use crate::config::{has_empty_initial_source_cid, put_varint, zero_rtt_parameters};

fn long(
    first: u8,
    version: u32,
    dcid: &[u8],
    scid: &[u8],
    token: Option<&[u8]>,
    body: usize,
) -> Vec<u8> {
    let mut out = vec![first];
    out.extend_from_slice(&version.to_be_bytes());
    out.push(dcid.len() as u8);
    out.extend_from_slice(dcid);
    out.push(scid.len() as u8);
    out.extend_from_slice(scid);
    if let Some(token) = token {
        put_varint(&mut out, token.len() as u64);
        out.extend_from_slice(token);
    }
    put_varint(&mut out, body as u64);
    out.extend(std::iter::repeat_n(0xaa, body));
    out
}

#[test]
fn varints() {
    for value in [
        0u64,
        1,
        63,
        64,
        16383,
        16384,
        (1 << 30) - 1,
        1 << 30,
        (1 << 62) - 1,
    ] {
        let mut encoded = Vec::new();
        put_varint(&mut encoded, value);
        assert_eq!(get_varint(&encoded), Some((value, encoded.len())));
        for cut in 0..encoded.len() {
            assert_eq!(get_varint(&encoded[..cut]), None);
        }
    }
    assert_eq!(get_varint(&[0x25]), Some((37, 1)));
    assert_eq!(get_varint(&[0x7b, 0xbd]), Some((15293, 2)));
    assert_eq!(
        get_varint(&[0x9d, 0x7f, 0x3e, 0x7d]),
        Some((494_878_333, 4))
    );
}

#[test]
fn initial_header() {
    let dcid = [1u8; 16];
    let packet = long(0xc3, 0x4275_6401, &dcid, &[], Some(&[]), 300);
    let header = LongHeader::parse(&packet).unwrap();
    assert_eq!(header.ty, LongType::Initial);
    assert_eq!(header.version, 0x4275_6401);
    assert_eq!(header.dcid, dcid);
    assert!(header.scid.is_empty());
    assert_eq!(header.token_len, 0);
    assert_eq!(header.pn_offset, 1 + 4 + 1 + 16 + 1 + 1 + 2);
    assert_eq!(header.packet_len, packet.len());

    // A coalesced packet after it does not confuse the lengths.
    let mut coalesced = packet.clone();
    coalesced.extend_from_slice(&long(0xd0, 0x4275_6401, &dcid, &[], None, 50));
    let header = LongHeader::parse(&coalesced).unwrap();
    assert_eq!(header.packet_len, packet.len());

    // QUIC v1 sets the second bit of every long header (the fixed bit).
    for first in [0x80u8, 0x90, 0xa0, 0xb0] {
        assert!(LongHeader::parse(&long(first, 0x4275_6401, &dcid, &[], Some(b""), 50)).is_none());
    }

    let with_token = long(0xc0, 1, &[2u8; 8], &[3u8; 5], Some(b"token"), 40);
    let header = LongHeader::parse(&with_token).unwrap();
    assert_eq!(header.token_len, 5);
    assert_eq!(header.scid, [3u8; 5]);
    assert_eq!(header.packet_len, with_token.len());
    assert_eq!(with_token.len() - header.pn_offset, 40);
}

#[test]
fn other_long_headers() {
    let zero_rtt = long(0xd1, 7, &[1u8; 16], &[], None, 100);
    let header = LongHeader::parse(&zero_rtt).unwrap();
    assert_eq!(header.ty, LongType::ZeroRtt);
    assert_eq!(header.token_len, 0);
    assert_eq!(header.packet_len, zero_rtt.len());

    let handshake = long(0xe2, 7, &[1u8; 8], &[], None, 100);
    assert_eq!(
        LongHeader::parse(&handshake).unwrap().ty,
        LongType::Handshake
    );

    let mut retry = vec![0xf0];
    retry.extend_from_slice(&7u32.to_be_bytes());
    retry.extend_from_slice(&[0, 8, 1, 2, 3, 4, 5, 6, 7, 8, 9, 9, 9]);
    let header = LongHeader::parse(&retry).unwrap();
    assert_eq!(header.ty, LongType::Retry);
    assert_eq!(header.scid.len(), 8);
}

#[test]
fn malformed_headers() {
    assert!(LongHeader::parse(&[]).is_none());
    // Short header.
    assert!(LongHeader::parse(&[0x40; 64]).is_none());

    let packet = long(0xc3, 1, &[1u8; 16], &[2u8; 4], Some(b"tok"), 100);
    assert!(LongHeader::parse(&packet).is_some());
    for cut in 0..packet.len() {
        assert!(LongHeader::parse(&packet[..cut]).is_none(), "cut at {cut}");
    }
    // Connection ids longer than 20 bytes do not exist.
    let mut bad = packet.clone();
    bad[5] = 21;
    assert!(LongHeader::parse(&bad).is_none());
    let bad = long(0xc3, 1, &[1u8; 8], &[2u8; 21], Some(&[]), 100);
    assert!(LongHeader::parse(&bad).is_none());
    // A token length that points past the datagram.
    let mut bad = long(0xc3, 1, &[1u8; 8], &[], None, 0);
    bad.truncate(bad.len() - 1);
    bad.extend_from_slice(&[0xbf, 0xff, 0xff, 0xff, 0x00]);
    assert!(LongHeader::parse(&bad).is_none());
}

#[test]
fn parsing_never_panics() {
    // Deterministic pseudo-random inputs with the long-header bit set.
    let mut state = 0x1234_5678_9abc_def0u64;
    let mut next = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    for _ in 0..50_000 {
        let len = (next() % 80) as usize;
        let mut buf: Vec<u8> = (0..len).map(|_| next() as u8).collect();
        if let Some(first) = buf.first_mut() {
            *first |= 0x80;
        }
        if buf.len() > 5 {
            // Keep the connection id lengths plausible so that parsing gets further.
            buf[5] %= 24;
        }
        let _ = LongHeader::parse(&buf);
        let _ = first_flight_crypto(&buf);
        let mut frames = buf.clone();
        if !frames.is_empty() {
            frames[0] = 0x06;
        }
        let _ = first_flight_crypto(&frames);
    }
}

fn crypto_frame(offset: u64, data: &[u8]) -> Vec<u8> {
    let mut out = vec![0x06];
    put_varint(&mut out, offset);
    put_varint(&mut out, data.len() as u64);
    out.extend_from_slice(data);
    out
}

#[test]
fn first_flight_frames() {
    let message: Vec<u8> = (0..200u8).collect();

    let mut frames = crypto_frame(0, &message);
    frames.extend_from_slice(&[0u8; 500]);
    assert_eq!(first_flight_crypto(&frames).unwrap(), message);

    // Padding and PING in front, the stream split over two frames.
    let mut frames = vec![0x00, 0x01, 0x00];
    frames.extend_from_slice(&crypto_frame(0, &message[..77]));
    frames.push(0x00);
    frames.extend_from_slice(&crypto_frame(77, &message[77..]));
    assert_eq!(first_flight_crypto(&frames).unwrap(), message);

    // No CRYPTO at all is an empty stream.
    assert_eq!(first_flight_crypto(&[0u8; 100]).unwrap(), Vec::<u8>::new());
    assert_eq!(first_flight_crypto(&[]).unwrap(), Vec::<u8>::new());

    // Gaps, overlaps and reordering are refused.
    assert!(first_flight_crypto(&crypto_frame(1, &message)).is_none());
    let mut frames = crypto_frame(0, &message[..77]);
    frames.extend_from_slice(&crypto_frame(78, &message[78..]));
    assert!(first_flight_crypto(&frames).is_none());
    let mut frames = crypto_frame(0, &message[..77]);
    frames.extend_from_slice(&crypto_frame(70, &message[70..]));
    assert!(first_flight_crypto(&frames).is_none());

    // Frames a first flight never contains: ACK, CONNECTION_CLOSE, STREAM, ...
    for frame_type in [0x02u8, 0x03, 0x08, 0x1c, 0x1d, 0x1e, 0x30, 0x40, 0xff] {
        let mut frames = crypto_frame(0, &message);
        frames.push(frame_type);
        frames.extend_from_slice(&[0u8; 8]);
        assert!(
            first_flight_crypto(&frames).is_none(),
            "frame {frame_type:#x}"
        );
    }

    // Truncated CRYPTO frames.
    let frames = crypto_frame(0, &message);
    for cut in 1..frames.len() {
        assert!(
            first_flight_crypto(&frames[..cut]).is_none(),
            "cut at {cut}"
        );
    }
}

#[test]
fn zero_rtt_parameter_encoding() {
    // id, length, value: initial_max_data, initial_max_stream_data_bidi_local/remote,
    // initial_max_streams_bidi, max_datagram_frame_size.
    let expected: Vec<u8> = [
        &[0x04, 0x04, 0x80, 0x10, 0x00, 0x00][..],
        &[0x05, 0x04, 0x80, 0x20, 0x00, 0x00],
        &[0x06, 0x04, 0x80, 0x20, 0x00, 0x00],
        &[0x08, 0x02, 0x40, 0x40],
        &[0x20, 0x02, 0x44, 0xb0],
    ]
    .concat();
    assert_eq!(zero_rtt_parameters(), expected);
}

#[test]
fn initial_source_connection_id_check() {
    let base = zero_rtt_parameters();
    assert!(!has_empty_initial_source_cid(&[]));
    assert!(!has_empty_initial_source_cid(&base));
    assert!(has_empty_initial_source_cid(&[0x0f, 0x00]));
    let with = |extra: &[u8]| [&base[..], extra].concat();
    assert!(has_empty_initial_source_cid(&with(&[0x0f, 0x00])));
    assert!(has_empty_initial_source_cid(
        &[&[0x0f, 0x00][..], &base].concat()
    ));
    // Non-empty, duplicated, or in a truncated encoding.
    assert!(!has_empty_initial_source_cid(&with(&[0x0f, 0x01, 0xaa])));
    assert!(!has_empty_initial_source_cid(&with(&[
        0x0f, 0x00, 0x0f, 0x00
    ])));
    assert!(!has_empty_initial_source_cid(&with(&[0x0f])));
    assert!(!has_empty_initial_source_cid(&with(&[
        0x0f, 0x00, 0x21, 0x05, 0x00
    ])));
    assert!(!has_empty_initial_source_cid(&with(&[0x0f, 0x00, 0x21])));
    // A two-byte encoding of the same id is the same parameter.
    assert!(has_empty_initial_source_cid(&with(&[0x40, 0x0f, 0x00])));
}
