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
fn cipher_ids() {
    for cipher in CIPHERS {
        assert_eq!(BudCipher::from_id(cipher.id()), Some(cipher));
    }
    assert_eq!(BudCipher::Aes128Gcm.id(), 0);
    assert_eq!(BudCipher::ChaCha20Poly1305.id(), 1);
    for id in [2u16, 3, 255, 256, u16::MAX] {
        assert_eq!(BudCipher::from_id(id), None);
    }
    assert!(CIPHERS.contains(&BudCipher::preferred()));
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

/// Builds a protected client Initial packet around `frames`.
pub(crate) fn client_initial(
    deployment: &Deployment,
    version: u32,
    dcid: &[u8],
    token: &[u8],
    number: u32,
    frames: &[u8],
) -> (Vec<u8>, usize) {
    let mut packet = vec![0xc3];
    packet.extend_from_slice(&version.to_be_bytes());
    packet.push(dcid.len() as u8);
    packet.extend_from_slice(dcid);
    packet.push(0);
    crate::config::put_varint(&mut packet, token.len() as u64);
    packet.extend_from_slice(token);
    let length = 4 + frames.len() + TAG_LEN;
    packet.extend_from_slice(&((length as u16) | 0x4000).to_be_bytes());
    let pn_offset = packet.len();
    packet.extend_from_slice(&number.to_be_bytes());
    let header_len = packet.len();
    packet.extend_from_slice(frames);
    packet.extend_from_slice(&[0u8; TAG_LEN]);
    let keys = initial_keys(deployment, dcid, Side::Client);
    keys.packet
        .local
        .encrypt(u64::from(number), &mut packet, header_len);
    keys.header.local.encrypt(pn_offset, &mut packet);
    (packet, pn_offset)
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
        let range = open_client_initial(&deployment, &dcid, &mut scratch, pn_offset).unwrap();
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
