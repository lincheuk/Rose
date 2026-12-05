use super::*;

const SERVER: &str = "192.0.2.7:4433";

fn admission() -> ClientAdmission {
    ClientAdmission {
        server_addr: SERVER.parse().unwrap(),
        outcome: Arc::new(ClientOutcome::default()),
        closed: Arc::new(AtomicBool::new(false)),
    }
}

/// A long-header packet as a server sends it to a client: no destination id.
fn long(first: u8, version: u32, dcid: &[u8]) -> Vec<u8> {
    let mut out = vec![first];
    out.extend_from_slice(&version.to_be_bytes());
    out.push(dcid.len() as u8);
    out.extend_from_slice(dcid);
    out.extend_from_slice(&[8, 1, 2, 3, 4, 5, 6, 7, 8]);
    if first & 0x30 == 0 {
        out.push(0);
    }
    out.extend_from_slice(&[0x40, 100]);
    out.extend_from_slice(&[0u8; 100]);
    out
}

fn admit(admission: &ClientAdmission, datagram: &[u8]) -> bool {
    let shape = if datagram[0] & 0x80 == 0 {
        Shape::Short
    } else {
        Shape::Long
    };
    admission.admit(shape, datagram, SERVER.parse().unwrap())
}

#[test]
fn only_the_server_is_heard_and_only_while_the_connection_lives() {
    let a = admission();
    let initial = long(0xc0, BUD_VERSION, &[]);
    let short = [0x40u8; 40];
    assert!(admit(&a, &initial));
    assert!(admit(&a, &short));
    for other in ["192.0.2.7:4434", "192.0.2.8:4433", "[2001:db8::7]:4433"] {
        assert!(!a.admit(Shape::Long, &initial, other.parse().unwrap()));
        assert!(!a.admit(Shape::Short, &short, other.parse().unwrap()));
    }
    // The server's IPv4 address as a dual-stack socket reports it.
    assert!(a.admit(
        Shape::Long,
        &initial,
        "[::ffff:192.0.2.7]:4433".parse().unwrap()
    ));

    // Initial packets end with the handshake; everything ends with the connection.
    a.outcome.peer_finished.store(true, Ordering::Release);
    assert!(!admit(&a, &initial));
    assert!(admit(&a, &long(0xe0, BUD_VERSION, &[])));
    assert!(admit(&a, &short));
    a.closed.store(true, Ordering::Release);
    assert!(!admit(&a, &long(0xe0, BUD_VERSION, &[])));
    assert!(!admit(&a, &short));
}

/// quinn hands every packet of a datagram to the connection, and a connection reacts
/// to packets a Bud server never sends.
#[test]
fn every_packet_of_a_datagram_is_checked() {
    let a = admission();
    let initial = long(0xc0, BUD_VERSION, &[]);
    let handshake = long(0xe0, BUD_VERSION, &[]);
    let joined = |tail: &[u8]| [initial.as_slice(), tail].concat();

    // What a server really coalesces.
    assert!(admit(&a, &joined(&handshake)));
    assert!(admit(
        &a,
        &joined(&[handshake.as_slice(), &[0x40u8; 40]].concat())
    ));

    // Alone or behind a good packet: Version Negotiation (version 0), another
    // version, 0-RTT, Retry, a destination id, no fixed bit, a cut off packet.
    let bad = [
        long(0x80, 0, &[]),
        long(0xc0, 0, &[]),
        long(0xc0, 1, &[]),
        long(0xd0, BUD_VERSION, &[]),
        long(0xf0, BUD_VERSION, &[]),
        long(0xe0, BUD_VERSION, &[1]),
        long(0xa0, BUD_VERSION, &[]),
        handshake[..handshake.len() - 1].to_vec(),
    ];
    for packet in &bad {
        assert!(!admit(&a, packet), "{packet:02x?}");
        assert!(!admit(&a, &joined(packet)), "{packet:02x?}");
        assert!(
            !admit(&a, &joined(&[handshake.as_slice(), packet].concat())),
            "{packet:02x?}"
        );
    }

    // A 1-RTT packet without the fixed bit, alone and behind a good packet.
    assert!(!admit(&a, &[0x00u8; 40]));
    assert!(!admit(&a, &[0x3fu8; 40]));
    assert!(!admit(&a, &joined(&[0x00u8; 40])));
    assert!(!admit(&a, &joined(&[0])));

    // An Initial packet behind a Handshake packet once the handshake is over.
    a.outcome.peer_finished.store(true, Ordering::Release);
    assert!(admit(&a, &handshake));
    assert!(!admit(&a, &[handshake.as_slice(), &initial].concat()));
}
