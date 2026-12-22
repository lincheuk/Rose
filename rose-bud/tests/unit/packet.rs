use super::*;
use crate::keys::ServerKeys;

const CIPHERS: [BudCipher; 2] = [BudCipher::Aes128Gcm, BudCipher::ChaCha20Poly1305];

/// Protects a packet with `local` and opens it with `remote` through quinn's traits.
fn transfer(local: &dyn PacketKey, remote: &dyn PacketKey, number: u64) -> bool {
    let header = [0x43u8, 1, 2, 3, 4, 5, 6, 7, 8, 9];
    let body = b"frames of a packet";
    let mut packet = header.to_vec();
    packet.extend_from_slice(body);
    packet.extend_from_slice(&[0u8; TAG_LEN]);
    local.encrypt(number, &mut packet, header.len());
    assert_ne!(&packet[header.len()..header.len() + body.len()], body);
    let mut payload = BytesMut::from(&packet[header.len()..]);
    match remote.decrypt(number, &header, &mut payload) {
        Ok(()) => {
            assert_eq!(&payload[..], body);
            true
        }
        Err(_) => false,
    }
}

#[test]
fn packet_protection_round_trip_and_tampering() {
    for cipher in CIPHERS {
        let key = BudPacketKey::new(cipher, &[1u8; 32]);
        let header = b"header bytes";
        let plain = b"payload bytes of some length".to_vec();
        let mut sealed = plain.clone();
        let tag = key.seal(77, header, &mut sealed);
        assert_ne!(sealed, plain);
        sealed.extend_from_slice(&tag);

        let mut ok = sealed.clone();
        assert_eq!(key.open(77, header, &mut ok).ok(), Some(plain.len()));
        assert_eq!(ok[..plain.len()], plain[..]);

        for i in 0..sealed.len() {
            let mut bad = sealed.clone();
            bad[i] ^= 0x10;
            assert!(
                key.open(77, header, &mut bad).is_err(),
                "{cipher:?} byte {i}"
            );
        }
        assert!(key.open(78, header, &mut sealed.clone()).is_err());
        assert!(key.open(77, b"header byteS", &mut sealed.clone()).is_err());
        assert!(
            key.open(77, header, &mut sealed[..TAG_LEN - 1].to_vec())
                .is_err()
        );
        let other = BudPacketKey::new(cipher, &[2u8; 32]);
        assert!(other.open(77, header, &mut sealed.clone()).is_err());

        // The nonce is the IV XOR the packet number, so equal plaintexts under different
        // packet numbers give unrelated ciphertexts.
        let mut again = plain.clone();
        key.seal(78, header, &mut again);
        assert_ne!(again[..], sealed[..plain.len()]);
    }
    // The two ciphers are different functions of the same secret.
    let mut a = [0u8; 32];
    let mut b = [0u8; 32];
    BudPacketKey::new(CIPHERS[0], &[1u8; 32]).seal(0, b"", &mut a);
    BudPacketKey::new(CIPHERS[1], &[1u8; 32]).seal(0, b"", &mut b);
    assert_ne!(a, b);
}

/// Sealed packets of many lengths, pinned as a digest for each cipher: what a peer built
/// from another version of the AEAD crates has to produce too.
#[test]
fn packet_protection_known_answers() {
    // Lengths around the block size, around the widths at which a GHASH or Poly1305
    // implementation starts to take several blocks per step, and a full packet.
    const LENGTHS: [usize; 14] = [0, 1, 15, 16, 17, 63, 64, 65, 127, 128, 129, 255, 1184, 1452];
    let digest = |cipher| {
        let key = BudPacketKey::new(cipher, &[1u8; 32]);
        let mut all = Vec::new();
        for (index, len) in LENGTHS.into_iter().enumerate() {
            let header: Vec<u8> = (0..index as u8).collect();
            let mut packet: Vec<u8> = (0..len).map(|i| (i * 7 + len) as u8).collect();
            let plain = packet.clone();
            let tag = key.seal(1 << (index * 4), &header, &mut packet);
            packet.extend_from_slice(&tag);
            all.extend_from_slice(&packet);
            assert_eq!(
                key.open(1 << (index * 4), &header, &mut packet).ok(),
                Some(len)
            );
            assert_eq!(packet[..len], plain[..]);
        }
        let hash = crypto::hash(&[&all]);
        hash.iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>()
    };
    assert_eq!(
        digest(BudCipher::Aes128Gcm),
        "fdfa6302661a7db00971b90184b80b54e22f50ad75b3cb616d06c95de16a2504"
    );
    assert_eq!(
        digest(BudCipher::ChaCha20Poly1305),
        "28b811eae2407a53443412f6c39ef70376ff06beefa8fbce250bc59ecbfb09d4"
    );
}

#[test]
fn usage_limits() {
    let aes = BudPacketKey::new(BudCipher::Aes128Gcm, &[1u8; 32]);
    assert_eq!(aes.confidentiality_limit(), 1 << 23);
    assert_eq!(aes.integrity_limit(), 1 << 52);
    let chacha = BudPacketKey::new(BudCipher::ChaCha20Poly1305, &[1u8; 32]);
    assert_eq!(chacha.confidentiality_limit(), 1 << 62);
    assert_eq!(chacha.integrity_limit(), 1 << 36);
    assert_eq!(aes.tag_len(), TAG_LEN);
    assert_eq!(chacha.tag_len(), TAG_LEN);
}

#[test]
fn key_sets_connect_client_and_server() {
    let (client_secret, server_secret) = ([3u8; 32], [4u8; 32]);
    for cipher in CIPHERS {
        for level in [Level::Long, Level::Short] {
            let client = keys(cipher, Side::Client, level, &client_secret, &server_secret);
            let server = keys(cipher, Side::Server, level, &client_secret, &server_secret);
            assert!(transfer(&*client.packet.local, &*server.packet.remote, 5));
            assert!(transfer(&*server.packet.local, &*client.packet.remote, 5));
            // The two directions use different keys.
            assert!(!transfer(&*client.packet.local, &*client.packet.remote, 5));
            assert!(!transfer(&*client.packet.local, &*server.packet.local, 5));
            // Receive keys never ask for padding; send keys always do.
            assert_eq!(client.header.remote.sample_size(), 16);
            assert_eq!(server.header.remote.sample_size(), 16);
            assert!(client.header.local.sample_size() > 16);
            assert!(server.header.local.sample_size() > 16);
        }
    }
}

/// A fake packet: `first` byte, `header_rest` bytes, a 4-byte packet number and a body.
fn fake_packet(first: u8, header_rest: usize) -> (Vec<u8>, usize) {
    let mut packet = vec![first];
    packet.extend((0..header_rest).map(|i| i as u8 ^ 0x5a));
    let pn_offset = packet.len();
    packet.extend_from_slice(&[0x00, 0x01, 0x02, 0x03]);
    packet.extend((0..64).map(|i| (i as u8).wrapping_mul(13)));
    (packet, pn_offset)
}

#[test]
fn header_protection_round_trip() {
    for cipher in CIPHERS {
        let secret = [7u8; 32];
        let send = BudHeaderKey::new(cipher, &secret, Padding::Wide);
        let receive = BudHeaderKey::new(cipher, &secret, Padding::None);
        // Long header with each packet number length, then short header.
        for (first, header_rest, bits) in [
            (0xc0u8, 22, 0x0fu8),
            (0xc1, 22, 0x0f),
            (0xc2, 22, 0x0f),
            (0xc3, 22, 0x0f),
            (0x40, 8, 0x1f),
            (0x43, 8, 0x1f),
            (0x43, 0, 0x1f),
        ] {
            let (plain, pn_offset) = fake_packet(first, header_rest);
            let pn_len = usize::from(first & 3) + 1;
            let mut packet = plain.clone();
            HeaderKey::encrypt(&send, pn_offset, &mut packet);
            // Only the low bits of the first byte and the packet number may change.
            assert_eq!(packet[0] & !bits, plain[0] & !bits);
            assert_eq!(packet[1..pn_offset], plain[1..pn_offset]);
            assert_eq!(packet[pn_offset + pn_len..], plain[pn_offset + pn_len..]);
            HeaderKey::decrypt(&receive, pn_offset, &mut packet);
            assert_eq!(packet, plain, "{cipher:?} first byte {first:#x}");
        }
        // The mask depends on the sample and on the key.
        let sample = [9u8; 16];
        assert_ne!(send.mask(&sample), send.mask(&[8u8; 16]));
        let other = BudHeaderKey::new(cipher, &[8u8; 32], Padding::None);
        assert_ne!(send.mask(&sample), other.mask(&sample));
        assert_eq!(send.mask(&sample), receive.mask(&sample));
    }
}

#[test]
fn aes_header_protection_known_answer() {
    // RFC 9001 appendix A.2: hp key, sample and mask of the client Initial packet.
    let hp: [u8; 16] = [
        0x9f, 0x50, 0x44, 0x9e, 0x04, 0xa0, 0xe8, 0x10, 0x28, 0x3a, 0x1e, 0x99, 0x33, 0xad, 0xed,
        0xd2,
    ];
    let sample: [u8; 16] = [
        0xd1, 0xb1, 0xc9, 0x8d, 0xd7, 0x68, 0x9f, 0xb8, 0xec, 0x11, 0xd2, 0x42, 0xb1, 0x23, 0xdc,
        0x9b,
    ];
    let key = BudHeaderKey {
        cipher: HeaderCipher::Aes(Box::new(Aes128::new_from_slice(&hp).unwrap())),
        pad_base: HP_SAMPLE_LEN,
        pad_current: AtomicUsize::new(HP_SAMPLE_LEN),
    };
    assert_eq!(key.mask(&sample)[..5], [0x43, 0x7b, 0x9a, 0xec, 0x36]);
}

#[test]
fn chacha_header_protection_known_answer() {
    // RFC 9001 appendix A.5.
    let hp: [u8; 32] = [
        0x25, 0xa2, 0x82, 0xb9, 0xe8, 0x2f, 0x06, 0xf2, 0x1f, 0x48, 0x89, 0x17, 0xa4, 0xfc, 0x8f,
        0x1b, 0x73, 0x57, 0x36, 0x85, 0x60, 0x85, 0x97, 0xd0, 0xef, 0xcb, 0x07, 0x6b, 0x0a, 0xb7,
        0xa7, 0xa4,
    ];
    let sample: [u8; 16] = [
        0x5e, 0x5c, 0xd5, 0x5c, 0x41, 0xf6, 0x90, 0x80, 0x57, 0x5d, 0x79, 0x99, 0xc2, 0x5a, 0x5b,
        0xfb,
    ];
    let key = BudHeaderKey {
        cipher: HeaderCipher::ChaCha(hp),
        pad_base: HP_SAMPLE_LEN,
        pad_current: AtomicUsize::new(HP_SAMPLE_LEN),
    };
    assert_eq!(key.mask(&sample)[..5], [0xae, 0xfe, 0xfe, 0x7d, 0x03]);
}

/// One block of ChaCha20 (RFC 8439 section 2.3), written out here so that the mask
/// has something to be compared with that does not seek in a key stream.
fn chacha20_block(key: &[u8; 32], counter: u32, nonce: &[u8; 12]) -> [u8; 64] {
    fn quarter(state: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
        state[a] = state[a].wrapping_add(state[b]);
        state[d] = (state[d] ^ state[a]).rotate_left(16);
        state[c] = state[c].wrapping_add(state[d]);
        state[b] = (state[b] ^ state[c]).rotate_left(12);
        state[a] = state[a].wrapping_add(state[b]);
        state[d] = (state[d] ^ state[a]).rotate_left(8);
        state[c] = state[c].wrapping_add(state[d]);
        state[b] = (state[b] ^ state[c]).rotate_left(7);
    }
    let word = |bytes: &[u8]| u32::from_le_bytes(bytes.try_into().unwrap());
    let mut initial = [0u32; 16];
    initial[..4].copy_from_slice(&[0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574]);
    for i in 0..8 {
        initial[4 + i] = word(&key[4 * i..4 * i + 4]);
    }
    initial[12] = counter;
    for i in 0..3 {
        initial[13 + i] = word(&nonce[4 * i..4 * i + 4]);
    }
    let mut state = initial;
    for _ in 0..10 {
        quarter(&mut state, 0, 4, 8, 12);
        quarter(&mut state, 1, 5, 9, 13);
        quarter(&mut state, 2, 6, 10, 14);
        quarter(&mut state, 3, 7, 11, 15);
        quarter(&mut state, 0, 5, 10, 15);
        quarter(&mut state, 1, 6, 11, 12);
        quarter(&mut state, 2, 7, 8, 13);
        quarter(&mut state, 3, 4, 9, 14);
    }
    let mut out = [0u8; 64];
    for i in 0..16 {
        let sum = state[i].wrapping_add(initial[i]);
        out[4 * i..4 * i + 4].copy_from_slice(&sum.to_le_bytes());
    }
    out
}

/// The block counter of the ChaCha20 header mask is taken from the packet: four bytes
/// anybody chooses. Every value has to give the mask of that block, the last one
/// (`0xffffffff`, the end of the key stream of a 32-bit counter) included, and none
/// may overflow or panic.
#[test]
fn chacha_header_protection_at_the_ends_of_the_counter() {
    let hp: [u8; 32] = crypto::random_array();
    let key = BudHeaderKey {
        cipher: HeaderCipher::ChaCha(hp),
        pad_base: HP_SAMPLE_LEN,
        pad_current: AtomicUsize::new(HP_SAMPLE_LEN),
    };
    let nonce: [u8; 12] = crypto::random_array();
    for counter in [0u32, 1, 2, 0x7fff_ffff, 0x8000_0000, u32::MAX - 1, u32::MAX] {
        let mut sample = [0u8; 16];
        sample[..4].copy_from_slice(&counter.to_le_bytes());
        sample[4..].copy_from_slice(&nonce);
        let block = chacha20_block(&hp, counter, &nonce);
        assert_eq!(key.mask(&sample), block[..16], "counter {counter:#x}");
    }
    assert_eq!(
        key.mask(&[0xff; 16]),
        chacha20_block(&hp, u32::MAX, &[0xff; 12])[..16]
    );
    // The reference agrees with RFC 9001 appendix A.5 as well.
    let hp: [u8; 32] = [
        0x25, 0xa2, 0x82, 0xb9, 0xe8, 0x2f, 0x06, 0xf2, 0x1f, 0x48, 0x89, 0x17, 0xa4, 0xfc, 0x8f,
        0x1b, 0x73, 0x57, 0x36, 0x85, 0x60, 0x85, 0x97, 0xd0, 0xef, 0xcb, 0x07, 0x6b, 0x0a, 0xb7,
        0xa7, 0xa4,
    ];
    let nonce = [
        0x41, 0xf6, 0x90, 0x80, 0x57, 0x5d, 0x79, 0x99, 0xc2, 0x5a, 0x5b, 0xfb,
    ];
    let counter = u32::from_le_bytes([0x5e, 0x5c, 0xd5, 0x5c]);
    assert_eq!(
        chacha20_block(&hp, counter, &nonce)[..5],
        [0xae, 0xfe, 0xfe, 0x7d, 0x03]
    );

    // A whole packet whose sample begins with `ff ff ff ff`, through the key as quinn
    // uses it: protected, and opened again.
    for first in [0xc3u8, 0x43] {
        let (mut packet, pn_offset) = fake_packet(first, 20);
        packet[pn_offset + 4..pn_offset + 8].fill(0xff);
        let original = packet.clone();
        let secret: [u8; HASH_LEN] = crypto::random_array();
        let sender = BudHeaderKey::new(BudCipher::ChaCha20Poly1305, &secret, Padding::None);
        let receiver = BudHeaderKey::new(BudCipher::ChaCha20Poly1305, &secret, Padding::None);
        sender.encrypt(pn_offset, &mut packet);
        assert_ne!(packet, original);
        assert_eq!(packet[pn_offset + 4..pn_offset + 8], [0xff; 4]);
        receiver.decrypt(pn_offset, &mut packet);
        assert_eq!(packet, original);
    }
}

#[test]
fn padding_requests() {
    for cipher in CIPHERS {
        for (padding, base) in [
            (Padding::Wide, PAD_BASE_WIDE),
            (Padding::Cid8, PAD_BASE_CID8),
        ] {
            let key = BudHeaderKey::new(cipher, &[5u8; 32], padding);
            let range = base..=base + usize::from(PAD_JITTER_MASK);
            let mut seen = std::collections::HashSet::new();
            for i in 0..400u32 {
                let size = key.sample_size();
                assert!(range.contains(&size), "{size}");
                // quinn reads the value twice per packet and expects the same answer.
                assert_eq!(key.sample_size(), size);
                seen.insert(size);
                let (mut packet, pn_offset) = fake_packet(0x43, 8);
                packet[20..24].copy_from_slice(&i.to_be_bytes());
                HeaderKey::encrypt(&key, pn_offset, &mut packet);
            }
            assert!(seen.len() >= 12, "{cipher:?} {padding:?}: {seen:?}");
        }
        let receive = BudHeaderKey::new(cipher, &[5u8; 32], Padding::None);
        for _ in 0..10 {
            let (mut packet, pn_offset) = fake_packet(0x43, 8);
            HeaderKey::decrypt(&receive, pn_offset, &mut packet);
            assert_eq!(receive.sample_size(), HP_SAMPLE_LEN);
        }
    }
    // The minimums the datagram mask needs (see the constants' documentation):
    // quinn pads a packet to `header_len - pn_len + 4 + sample_size()` bytes.
    assert_eq!(1 + 4 + PAD_BASE_WIDE, crate::mask::MIN_SHORT_DATAGRAM);
    assert_eq!(1 + 8 + 4 + PAD_BASE_CID8, crate::mask::MIN_SHORT_DATAGRAM);
    assert_eq!(
        1 + 4 + 1 + 1 + 8 + 2 + 4 + PAD_BASE_WIDE,
        crate::mask::MIN_LONG_DATAGRAM
    );
}

#[test]
fn key_update_chain() {
    let mut client = [1u8; 32];
    let mut server = [2u8; 32];
    for cipher in CIPHERS {
        let mut previous = packet_keys(cipher, Side::Client, &client, &server);
        for generation in 0..5 {
            let (next_client, next_server) = (next_secret(&client), next_secret(&server));
            assert_ne!(next_client, client);
            assert_ne!(next_client, next_server);
            assert_eq!(next_client, crypto::kdf1(&client, &[b"bud ku"]));
            client = next_client;
            server = next_server;
            let ours = packet_keys(cipher, Side::Client, &client, &server);
            let theirs = packet_keys(cipher, Side::Server, &client, &server);
            assert!(transfer(&*ours.local, &*theirs.remote, generation));
            assert!(transfer(&*theirs.local, &*ours.remote, generation));
            // Keys of the previous phase no longer fit.
            assert!(!transfer(&*previous.local, &*theirs.remote, generation));
            previous = ours;
        }
    }
}

#[test]
fn early_keys_go_one_way() {
    for cipher in CIPHERS {
        let secret = [6u8; 32];
        let (client_header, client_packet) = early_keys(cipher, Side::Client, &secret);
        let (server_header, server_packet) = early_keys(cipher, Side::Server, &secret);
        assert!(transfer(&*client_packet, &*server_packet, 0));
        assert!(client_header.sample_size() >= PAD_BASE_WIDE);
        assert_eq!(server_header.sample_size(), HP_SAMPLE_LEN);
        let (_, other) = early_keys(cipher, Side::Server, &[7u8; 32]);
        assert!(!transfer(&*client_packet, &*other, 0));
    }
}

#[test]
fn handshake_keys_witness_the_peer() {
    let (client_secret, server_secret) = ([3u8; 32], [4u8; 32]);
    let seen = Arc::new(AtomicBool::new(false));
    let server = handshake_keys(
        BudCipher::Aes128Gcm,
        Side::Server,
        &client_secret,
        &server_secret,
        seen.clone(),
    );
    let client = keys(
        BudCipher::Aes128Gcm,
        Side::Client,
        Level::Long,
        &client_secret,
        &server_secret,
    );
    let stranger = keys(
        BudCipher::Aes128Gcm,
        Side::Client,
        Level::Long,
        &[9u8; 32],
        &server_secret,
    );

    // Packets that do not authenticate leave the flag alone.
    assert!(!transfer(
        &*stranger.packet.local,
        &*server.packet.remote,
        0
    ));
    assert!(!seen.load(Ordering::Acquire));
    // Sending does not set it either.
    assert!(transfer(&*server.packet.local, &*client.packet.remote, 0));
    assert!(!seen.load(Ordering::Acquire));
    // One authentic packet does.
    assert!(transfer(&*client.packet.local, &*server.packet.remote, 0));
    assert!(seen.load(Ordering::Acquire));
    assert_eq!(server.packet.remote.tag_len(), TAG_LEN);
    assert_eq!(server.packet.remote.confidentiality_limit(), 1 << 23);
    assert_eq!(server.packet.remote.integrity_limit(), 1 << 52);
}

/// Builds a protected client Initial packet around `frames` using a 62-bit packet number
/// encoded in `pn_len` wire bytes (1..=4).
pub(crate) fn client_initial_with_pn_len(
    deployment: &Deployment,
    version: u32,
    dcid: &[u8],
    token: &[u8],
    full_number: u64,
    pn_len: usize,
    frames: &[u8],
) -> (Vec<u8>, usize) {
    assert!((1..=4).contains(&pn_len), "pn_len must be 1..=4");
    let first = 0xc0u8 | ((pn_len as u8) - 1);
    let mut packet = vec![first];
    packet.extend_from_slice(&version.to_be_bytes());
    packet.push(dcid.len() as u8);
    packet.extend_from_slice(dcid);
    packet.push(0);
    crate::config::put_varint(&mut packet, token.len() as u64);
    packet.extend_from_slice(token);
    let length = pn_len + frames.len() + TAG_LEN;
    packet.extend_from_slice(&((length as u16) | 0x4000).to_be_bytes());
    let pn_offset = packet.len();
    let pn_bytes = (full_number as u32).to_be_bytes();
    packet.extend_from_slice(&pn_bytes[4 - pn_len..]);
    let header_len = packet.len();
    packet.extend_from_slice(frames);
    packet.extend_from_slice(&[0u8; TAG_LEN]);
    let keys = initial_keys(deployment, dcid, Side::Client);
    keys.packet
        .local
        .encrypt(full_number, &mut packet, header_len);
    keys.header.local.encrypt(pn_offset, &mut packet);
    (packet, pn_offset)
}

/// Builds a protected client Initial packet around `frames` with a 4-byte packet number.
pub(crate) fn client_initial(
    deployment: &Deployment,
    version: u32,
    dcid: &[u8],
    token: &[u8],
    number: u32,
    frames: &[u8],
) -> (Vec<u8>, usize) {
    client_initial_with_pn_len(
        deployment,
        version,
        dcid,
        token,
        u64::from(number),
        4,
        frames,
    )
}

#[test]
fn initial_packets() {
    let deployment = Deployment::new(&ServerKeys::generate().public_key());
    let other_deployment = Deployment::new(&ServerKeys::generate().public_key());
    let dcid = [0x11u8; 16];
    let frames: Vec<u8> = (0..300u16).map(|i| i as u8).collect();

    for number in [0u32, 1, 2, 77, 70_000] {
        let (packet, pn_offset) = client_initial(&deployment, 1, &dcid, &[], number, &frames);
        // The frames are not visible in the protected packet.
        assert!(!packet.windows(32).any(|w| w == &frames[..32]));

        let mut scratch = packet.clone();
        let (opened, range) =
            open_client_initial(&deployment, &dcid, &mut scratch, pn_offset).unwrap();
        assert_eq!(opened, u64::from(number));
        assert_eq!(scratch[range], frames[..]);

        // Wrong connection id, wrong deployment, any flipped bit: nothing.
        let mut scratch = packet.clone();
        assert!(open_client_initial(&deployment, &[0x12u8; 16], &mut scratch, pn_offset).is_none());
        let mut scratch = packet.clone();
        assert!(open_client_initial(&other_deployment, &dcid, &mut scratch, pn_offset).is_none());
        for i in (0..packet.len()).step_by(7) {
            let mut scratch = packet.clone();
            scratch[i] ^= 0x04;
            assert!(
                open_client_initial(&deployment, &dcid, &mut scratch, pn_offset).is_none(),
                "byte {i}"
            );
        }
        // Too short to sample.
        let mut scratch = packet[..pn_offset + 19].to_vec();
        assert!(open_client_initial(&deployment, &dcid, &mut scratch, pn_offset).is_none());
    }

    // quinn's own key objects agree with the filter's shortcut: a server-side key set
    // opens what the client-side set protected, and the reverse direction differs.
    let client = initial_keys(&deployment, &dcid, Side::Client);
    let server = initial_keys(&deployment, &dcid, Side::Server);
    assert!(transfer(&*client.packet.local, &*server.packet.remote, 0));
    assert!(transfer(&*server.packet.local, &*client.packet.remote, 0));
    assert!(!transfer(&*client.packet.local, &*client.packet.remote, 0));
    let (c, s) = initial_secrets(&deployment, &dcid);
    assert_ne!(c, s);
    assert_ne!(initial_secrets(&deployment, &[0x12u8; 16]).0, c);
    assert_eq!(INITIAL_CIPHER, BudCipher::Aes128Gcm);
}

/// A packet protected with `local`: its header, and what quinn hands a receive
/// key behind it (the packet number is part of the header here).
fn sealed(local: &dyn PacketKey, number: u64) -> ([u8; 10], BytesMut) {
    let header = [0x43u8, 1, 2, 3, 4, 5, 6, 7, 8, 9];
    let mut packet = header.to_vec();
    packet.extend_from_slice(b"frames of a packet");
    packet.extend_from_slice(&[0u8; TAG_LEN]);
    local.encrypt(number, &mut packet, header.len());
    (header, BytesMut::from(&packet[header.len()..]))
}

fn tag_of(payload: &[u8]) -> [u8; TAG_LEN] {
    *payload.last_chunk::<TAG_LEN>().unwrap()
}

/// The receive keys of a server on several ports move the reply port of a client
/// for a packet that opened and whose number is above every number before it,
/// and for nothing else.
#[test]
fn bound_keys_move_the_reply_port_for_new_packets_only() {
    use std::time::Duration;
    for cipher in CIPHERS {
        let replies = Arc::new(ReplyPorts::new(Duration::from_secs(60), 16));
        let kick = Arc::new(PathKick::default());
        let client: SocketAddr = "198.51.100.7:4000".parse().unwrap();
        let bound = Bound::new(Binding::Server {
            replies: replies.clone(),
            kick: kick.clone(),
            began: client,
        });
        let (hs_secret, data_secret) = ([3u8; 32], [5u8; 32]);
        let seen = Arc::new(AtomicBool::new(false));
        let handshake = bound.handshake_key(cipher, &hs_secret, seen.clone());
        let data = bound.data_key(cipher, &data_secret);
        let updated = bound.data_key(cipher, &next_secret(&data_secret));
        let send_hs = BudPacketKey::new(cipher, &hs_secret);
        let send_data = BudPacketKey::new(cipher, &data_secret);
        let send_updated = BudPacketKey::new(cipher, &next_secret(&data_secret));
        let stranger = BudPacketKey::new(cipher, &[9u8; 32]);

        // A datagram with packet `number` of `local` arrives on socket `index` and
        // is given to `key`. Returns whether it opened.
        let arrives =
            |local: &BudPacketKey, key: &dyn PacketKey, number: u64, index: usize| -> bool {
                let (header, mut payload) = sealed(local, number);
                replies.arrived(&tag_of(&payload), index, client, 0);
                key.decrypt(number, &header, &mut payload).is_ok()
            };

        // A packet that does not open changes nothing: not the table, not the
        // note of its arrival, not the flag, and not what counts as new after it.
        assert!(!arrives(&stranger, &*handshake, 40, 2));
        assert!(!arrives(&stranger, &*data, 41, 2));
        assert_eq!((replies.get(client), replies.arrivals_pending()), (0, 2));
        assert!(!seen.load(Ordering::Acquire) && !kick.open());

        // The Handshake packets of the client on the second socket.
        assert!(arrives(&send_hs, &*handshake, 0, 1));
        assert_eq!(replies.get(client), 1);
        assert!(seen.load(Ordering::Acquire) && kick.open());
        // The same packet again to another socket, as somebody who recorded it
        // sends it: it opens once more, and is not new.
        assert!(arrives(&send_hs, &*handshake, 0, 2));
        assert_eq!(replies.get(client), 1);
        // One that was held back while a later one went through, and then sent
        // on to another socket: opened for the first time, and not new either.
        assert!(arrives(&send_hs, &*handshake, 2, 2));
        assert_eq!(replies.get(client), 2);
        assert!(arrives(&send_hs, &*handshake, 1, 3));
        assert_eq!(replies.get(client), 2);

        // 1-RTT packets count from their own first number.
        assert!(arrives(&send_data, &*data, 0, 3));
        assert_eq!(replies.get(client), 3);
        // A Handshake packet no longer moves anything, however high its number:
        // it was sent before every 1-RTT packet.
        assert!(arrives(&send_hs, &*handshake, 9, 1));
        assert_eq!(replies.get(client), 3);
        assert!(arrives(&send_data, &*data, 7, 1));
        assert_eq!(replies.get(client), 1);
        assert!(arrives(&send_data, &*data, 7, 2));
        assert!(arrives(&send_data, &*data, 6, 2));
        assert_eq!(replies.get(client), 1);

        // The keys after an update count on where those before them stopped.
        assert!(arrives(&send_updated, &*updated, 7, 2));
        assert_eq!(replies.get(client), 1);
        assert!(arrives(&send_updated, &*updated, 8, 2));
        assert_eq!(replies.get(client), 2);
        assert!(arrives(&send_data, &*data, 5, 3));
        assert!(arrives(&send_updated, &*updated, 8, 3));
        assert_eq!(replies.get(client), 2);
        assert!(arrives(&send_data, &*data, 20, 0));
        assert_eq!(replies.len(), 0, "back on the first socket");

        // Every packet that opened took its note along; those of the two that did
        // not are still there.
        assert_eq!(replies.arrivals_pending(), 2);
        // Too short to end in a tag: refused like by the plain key.
        let mut short = BytesMut::from(&[0u8; TAG_LEN - 1][..]);
        assert!(data.decrypt(21, &[0x43; 10], &mut short).is_err());
        // The highest packet number there is does not wrap anything.
        assert!(arrives(&send_data, &*data, u64::MAX, 1));
        assert!(arrives(&send_data, &*data, u64::MAX, 2));
        assert_eq!(replies.get(client), 1);
        assert_eq!(data.tag_len(), TAG_LEN);
        assert_eq!(replies.withheld(), 0);
    }
}

/// Nothing is decrypted before the tag was compared: what did not open is as it
/// arrived, and can be given to another key.
#[test]
fn a_packet_that_does_not_open_is_left_as_it_was() {
    for cipher in CIPHERS {
        let (right, wrong) = (
            BudPacketKey::new(cipher, &[5u8; 32]),
            BudPacketKey::new(cipher, &[6u8; 32]),
        );
        let (header, mut payload) = sealed(&right, 7);
        let arrived = payload.clone();
        assert!(wrong.decrypt(7, &header, &mut payload).is_err());
        assert!(right.decrypt(8, &header, &mut payload).is_err());
        assert_eq!(payload, arrived);
        assert!(right.decrypt(7, &header, &mut payload).is_ok());
        assert_eq!(&payload[..], b"frames of a packet");
    }
}

/// An endpoint changed its 1-RTT keys, and the peer, who has not heard of it,
/// sends under the keys before. quinn gives such a packet to the key of the next
/// phase once it dropped the old keys: it does not open there, and where it
/// arrived counts all the same, until the peer was heard in the new phase.
#[test]
fn bound_keys_know_a_packet_under_the_keys_before_an_own_update() {
    use std::time::Duration;
    for cipher in CIPHERS {
        let replies = Arc::new(ReplyPorts::new(Duration::from_secs(60), 16));
        let kick = Arc::new(PathKick::default());
        let client: SocketAddr = "198.51.100.7:4000".parse().unwrap();
        let bound = Bound::new(Binding::Server {
            replies: replies.clone(),
            kick: kick.clone(),
            began: client,
        });
        // The secrets of four key phases, and the keys as quinn asks for them:
        // those of a phase when the phase before it begins.
        let mut secrets = vec![[5u8; 32]];
        for phase in 1..4 {
            secrets.push(next_secret(&secrets[phase - 1]));
        }
        let send: Vec<BudPacketKey> = secrets
            .iter()
            .map(|secret| BudPacketKey::new(cipher, secret))
            .collect();
        let stranger = BudPacketKey::new(cipher, &[9u8; 32]);
        let mut keys = vec![
            bound.data_key(cipher, &secrets[0]),
            bound.data_key(cipher, &secrets[1]),
        ];
        let arrives =
            |local: &BudPacketKey, key: &dyn PacketKey, number: u64, index: usize| -> bool {
                let (header, mut payload) = sealed(local, number);
                replies.arrived(&tag_of(&payload), index, client, 0);
                key.decrypt(number, &header, &mut payload).is_ok()
            };

        assert!(arrives(&send[0], &*keys[0], 4, 1));
        assert_eq!((replies.get(client), replies.arrivals_pending()), (1, 0));
        // Before any change of keys there are no keys before: what the key of
        // the next phase does not open is nothing, whoever made it.
        assert!(!arrives(&send[0], &*keys[1], 5, 2));
        assert!(!arrives(&stranger, &*keys[1], 6, 2));
        assert_eq!((replies.get(client), replies.arrivals_pending()), (1, 2));

        assert!(!bound.keeps_a_key());

        // The endpoint goes on to phase 1 by itself.
        keys.push(bound.data_key(cipher, &secrets[2]));
        assert!(bound.keeps_a_key());
        // The peer's packet under the keys of phase 0, with the keys of phase 0
        // gone, does not open and moves the reply port; the note of its arrival
        // went with it.
        assert!(!arrives(&send[0], &*keys[2], 7, 3));
        assert_eq!((replies.get(client), replies.arrivals_pending()), (3, 2));
        // Not the same packet again, not one that was held back, and nothing
        // that the old keys do not open either.
        assert!(!arrives(&send[0], &*keys[2], 7, 2));
        assert!(!arrives(&send[0], &*keys[2], 6, 2));
        assert!(!arrives(&stranger, &*keys[2], 8, 2));
        assert!(!arrives(&send[3], &*keys[2], 9, 2));
        assert_eq!((replies.get(client), replies.arrivals_pending()), (3, 4));
        // What a key opens itself counts on from there.
        assert!(arrives(&send[0], &*keys[0], 7, 2));
        assert!(arrives(&send[0], &*keys[0], 8, 2));
        assert_eq!(replies.get(client), 2);
        assert!(!arrives(&send[0], &*keys[2], 9, 1));
        assert_eq!(replies.get(client), 1);

        // The peer follows: from its first packet in phase 1 on, one under the
        // keys of phase 0 is what it is to quinn, lost.
        assert!(arrives(&send[1], &*keys[1], 10, 2));
        assert_eq!(replies.get(client), 2);
        assert!(!bound.keeps_a_key());
        let pending = replies.arrivals_pending();
        assert!(!arrives(&send[0], &*keys[2], 11, 3));
        assert_eq!(
            (replies.get(client), replies.arrivals_pending()),
            (2, pending + 1)
        );

        // The same again one phase on: the endpoint goes to phase 2 by itself,
        // and the peer is in phase 1 still.
        keys.push(bound.data_key(cipher, &secrets[3]));
        assert!(!arrives(&send[0], &*keys[3], 12, 3));
        assert_eq!(replies.get(client), 2);
        assert!(!arrives(&send[1], &*keys[3], 13, 3));
        assert_eq!(replies.get(client), 3);
        assert!(arrives(&send[2], &*keys[2], 14, 1));
        assert!(!arrives(&send[1], &*keys[3], 15, 2));
        assert_eq!(replies.get(client), 1);
        assert_eq!(replies.withheld(), 0);

        // A change of keys that the peer began leaves nothing to keep: its
        // packet in phase 3 opened before the keys of phase 4 are asked for.
        assert!(arrives(&send[3], &*keys[3], 16, 2));
        let _phase_4 = bound.data_key(cipher, &next_secret(&secrets[3]));
        assert!(!bound.keeps_a_key());
    }
}

#[test]
fn decode_packet_number_rfc_vectors_and_62bit_bounds() {
    let m = MAX_QUIC_PACKET_NUMBER;
    assert_eq!(m, (1u64 << 62) - 1);

    // All 11 independent RFC 9000 appendix A.3 vectors across 1, 2, 3, and 4 byte widths,
    // plus final 62-bit upper-bound validation (M + 1 is an internal expected_pn only).
    let vectors: [(u64, u32, usize, Option<u64>, &str); 11] = [
        (0xa82f_30eb, 0x9b32, 2, Some(0xa82f_9b32), "RFC A.3 example"),
        (251, 4, 1, Some(260), "largest_pn = 250"),
        (1 << 24, 0, 3, Some(1 << 24), "3-byte width crossing 2^24"),
        (1 << 32, 0, 1, Some(1 << 32), "crossing 32-bit boundary"),
        (384, 0, 1, Some(512), "lower half-window equality"),
        (256, 128, 1, Some(384), "upper half-window equality"),
        (256, 129, 1, Some(129), "just above upper half-window"),
        (
            0,
            0xffff_ffff,
            4,
            Some((1 << 32) - 1),
            "4-byte full value without history",
        ),
        (m, 255, 1, Some(m), "largest valid 62-bit value"),
        (
            m + 1,
            255,
            1,
            Some(m),
            "recover M with expected M+1 (stale, not fresh)",
        ),
        (m + 1, 0, 1, None, "reject 2^62 above 62-bit bound"),
    ];
    for (expected_pn, truncated, pn_len, want, label) in vectors {
        assert_eq!(
            decode_packet_number(expected_pn, truncated, pn_len),
            want,
            "vector failed: {label}"
        );
    }

    // Defensive input validation.
    assert_eq!(decode_packet_number(0, 0, 0), None);
    assert_eq!(decode_packet_number(0, 0, 5), None);
    assert_eq!(decode_packet_number(0, 0x100, 1), None);
    assert_eq!(decode_packet_number(0, 0x1_0000, 2), None);
    assert_eq!(decode_packet_number(0, 0x100_0000, 3), None);
    assert_eq!(decode_packet_number(m + 2, 0, 1), None);
}

#[test]
fn open_client_initial_variable_pn_widths_and_u32_max_crossing() {
    let deployment = Deployment::new(&ServerKeys::generate().public_key());
    let dcid = [0x42u8; 16];
    let frames: Vec<u8> = (0..180u16).map(|i| (i as u8).wrapping_mul(3)).collect();

    let cases: [(u64, usize, u64); 8] = [
        (0, 1, 0),
        (260, 1, 251),
        (0x0001_0000, 2, 0x0001_0000),
        (1 << 24, 3, 1 << 24),
        (u64::from(u32::MAX), 4, 0),
        (1 << 32, 1, 1 << 32),
        (1 << 32, 2, 1 << 32),
        (MAX_QUIC_PACKET_NUMBER, 1, MAX_QUIC_PACKET_NUMBER),
    ];

    for (full_pn, pn_len, expected_pn) in cases {
        let (packet, pn_offset) =
            client_initial_with_pn_len(&deployment, 1, &dcid, &[], full_pn, pn_len, &frames);
        let mut scratch = packet.clone();
        let (opened, range) = open_client_initial_with_expected(
            &deployment,
            &dcid,
            &mut scratch,
            pn_offset,
            expected_pn,
        )
        .expect("variable-width Initial packet must open");
        assert_eq!(opened, full_pn);
        assert_eq!(&scratch[range], &frames[..]);

        // Cross-check against quinn's server Initial PacketKey for the same expanded PN.
        let server_keys = initial_keys(&deployment, &dcid, Side::Server);
        let mut q_scratch = packet.clone();
        server_keys.header.remote.decrypt(pn_offset, &mut q_scratch);
        let header_len = pn_offset + pn_len;
        let (hdr, body) = q_scratch.split_at_mut(header_len);
        let mut body_bytes = BytesMut::from(&*body);
        server_keys
            .packet
            .remote
            .decrypt(full_pn, hdr, &mut body_bytes)
            .expect("quinn server Initial key must open the same packet");
        assert_eq!(&body_bytes[..], &frames[..]);
    }

    // Packet number 2^62 encoded as 1-byte 0 with expected_pn = M + 1 must be rejected
    // before decryption by the 62-bit upper bound check.
    let (packet, pn_offset) = client_initial_with_pn_len(
        &deployment,
        1,
        &dcid,
        &[],
        MAX_QUIC_PACKET_NUMBER + 1,
        1,
        &frames,
    );
    let mut scratch = packet;
    assert!(
        open_client_initial_with_expected(
            &deployment,
            &dcid,
            &mut scratch,
            pn_offset,
            MAX_QUIC_PACKET_NUMBER + 1,
        )
        .is_none()
    );
}
