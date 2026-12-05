use super::*;
use rose_core::Address;
use std::net::Ipv4Addr;

const MAX: usize = 1200;

fn mux(local: u32, peer: u32) -> Mux {
    Mux::new(local, peer, Arc::new(UdpCounters::default()))
}

fn key(session: u64, last: u8, port: u16) -> FlowKey {
    FlowKey {
        session,
        dest: Destination::new(Address::Ipv4(Ipv4Addr::new(192, 0, 2, last)), port),
    }
}

fn payload(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| (i as u8).wrapping_mul(7).wrapping_add(seed) & 0x7f)
        .collect()
}

/// Encodes one packet and returns the datagrams.
fn send(mux: &mut Mux, key: &FlowKey, data: &[u8], max: usize, now: Instant) -> Vec<Bytes> {
    let mut out = Vec::new();
    assert_eq!(
        mux.encode(key, data, Direction::Up, max, now, &mut out),
        Encoded::Sent
    );
    out
}

/// Delivers datagrams to `receiver`, returning the packets and the control replies.
fn deliver(receiver: &mut Mux, datagrams: Vec<Bytes>, now: Instant) -> (Vec<Received>, Vec<Bytes>) {
    let mut replies = Vec::new();
    let packets = datagrams
        .into_iter()
        .filter_map(|datagram| receiver.receive(datagram, now, &mut replies))
        .collect();
    (packets, replies)
}

/// One packet from `sender` to `receiver`, with the control replies fed back.
fn exchange(
    sender: &mut Mux,
    receiver: &mut Mux,
    key: &FlowKey,
    data: &[u8],
    now: Instant,
) -> Vec<Received> {
    let datagrams = send(sender, key, data, MAX, now);
    let (packets, replies) = deliver(receiver, datagrams, now);
    let (none, more) = deliver(sender, replies, now);
    assert!(none.is_empty() && more.is_empty());
    packets
}

#[test]
fn full_form_then_ack_then_compact_bytes() {
    let now = Instant::now();
    let (mut client, mut server) = (mux(64, 64), mux(64, 64));
    let flow = key(1, 7, 53);

    // First packet: full form, asking to bind flow 1.
    let first = send(&mut client, &flow, b"query", MAX, now);
    assert_eq!(first.len(), 1);
    let mut expected = vec![
        0x05, // session 1, form 01
        0x01, // bind flow 1
        0x01, 192, 0, 2, 7, 0x00, 0x35, // IPv4 192.0.2.7:53
    ];
    expected.extend_from_slice(b"query");
    assert_eq!(&first[0][..], &expected[..]);

    // The receiver delivers it and acknowledges the binding.
    let (packets, replies) = deliver(&mut server, first, now);
    assert_eq!(
        packets,
        [Received {
            session: 1,
            dest: flow.dest.clone(),
            payload: Bytes::from_static(b"query"),
        }]
    );
    assert_eq!(replies.len(), 1);
    assert_eq!(&replies[0][..], [0x07, OP_FLOW_ACK]); // flow 1, form 11

    // Until the acknowledgement arrives the sender keeps using the full form.
    let second = send(&mut client, &flow, b"again", MAX, now);
    assert_eq!(second[0][0], 0x05);
    deliver(&mut server, second, now);

    // After it, the compact form: one byte of header.
    deliver(&mut client, replies, now);
    let third = send(&mut client, &flow, b"small", MAX, now);
    assert_eq!(&third[0][..], b"\x04small");
    let (packets, replies) = deliver(&mut server, third, now);
    assert_eq!(packets[0].payload, &b"small"[..]);
    assert_eq!(packets[0].dest, flow.dest);
    assert!(replies.is_empty());

    let stats = client.counters().snapshot();
    assert_eq!(
        (stats.tx_full, stats.tx_compact, stats.flow_acks_received),
        (2, 1, 1)
    );
    let stats = server.counters().snapshot();
    assert_eq!((stats.rx_full, stats.rx_compact), (2, 1));
}

#[test]
fn repeated_full_datagrams_are_reacknowledged_sparingly() {
    let start = Instant::now();
    let (mut client, mut server) = (mux(64, 64), mux(64, 64));
    let flow = key(1, 7, 53);
    let (_, replies) = deliver(
        &mut server,
        send(&mut client, &flow, b"a", MAX, start),
        start,
    );
    assert_eq!(replies.len(), 1);
    // The acknowledgement was lost; the next full datagram right behind gets none...
    let (_, replies) = deliver(
        &mut server,
        send(&mut client, &flow, b"b", MAX, start),
        start,
    );
    assert!(replies.is_empty());
    // ...but one a little later does.
    let later = start + REACK_INTERVAL;
    let (_, replies) = deliver(
        &mut server,
        send(&mut client, &flow, b"c", MAX, later),
        later,
    );
    assert_eq!(&replies[0][..], [0x07, OP_FLOW_ACK]);
}

#[test]
fn flows_of_both_directions_are_independent() {
    let now = Instant::now();
    let (mut client, mut server) = (mux(64, 64), mux(64, 64));
    let up = key(3, 7, 53);
    // The server's first flow gets its own identifier 1, unrelated to the client's.
    let down = key(3, 9, 4000);
    assert_eq!(exchange(&mut client, &mut server, &up, b"up", now).len(), 1);
    assert_eq!(
        exchange(&mut server, &mut client, &down, b"down", now).len(),
        1
    );
    let compact_up = send(&mut client, &up, b"x", MAX, now);
    let compact_down = send(&mut server, &down, b"y", MAX, now);
    assert_eq!(&compact_up[0][..], b"\x04x");
    assert_eq!(&compact_down[0][..], b"\x04y");
    let (packets, _) = deliver(&mut server, compact_up, now);
    assert_eq!(packets[0].dest, up.dest);
    let (packets, _) = deliver(&mut client, compact_down, now);
    assert_eq!((packets[0].session, &packets[0].dest), (3, &down.dest));
}

#[test]
fn two_destinations_and_two_sessions_get_their_own_flows() {
    let now = Instant::now();
    let (mut client, mut server) = (mux(64, 64), mux(64, 64));
    let flows = [key(1, 7, 53), key(1, 8, 53), key(2, 7, 53)];
    for flow in &flows {
        exchange(&mut client, &mut server, flow, b"hello", now);
    }
    for (index, flow) in flows.iter().enumerate() {
        let datagrams = send(&mut client, flow, b"data", MAX, now);
        assert_eq!(
            datagrams[0][0],
            ((index as u8 + 1) << 2),
            "compact with its own id"
        );
        let (packets, _) = deliver(&mut server, datagrams, now);
        assert_eq!(
            (packets[0].session, &packets[0].dest),
            (flow.session, &flow.dest)
        );
    }
}

#[test]
fn domain_destinations_travel_in_the_full_form() {
    let now = Instant::now();
    let (mut client, mut server) = (mux(64, 64), mux(64, 64));
    let flow = FlowKey {
        session: 300,
        dest: Destination::domain("dns.example", 853),
    };
    let datagrams = send(&mut client, &flow, b"q", MAX, now);
    let mut expected = vec![0x44, 0xb1, 0x01, 0x03, 11];
    expected.extend_from_slice(b"dns.example");
    expected.extend_from_slice(&[0x03, 0x55, b'q']);
    assert_eq!(&datagrams[0][..], &expected[..]);
    let (packets, _) = deliver(&mut server, datagrams, now);
    assert_eq!(packets[0].session, 300);
    assert_eq!(packets[0].dest, flow.dest);
}

#[test]
fn unknown_flow_is_reset_and_sender_falls_back() {
    let start = Instant::now();
    let (mut client, mut server) = (mux(64, 64), mux(64, 64));
    let flow = key(1, 7, 53);
    exchange(&mut client, &mut server, &flow, b"one", start);
    assert_eq!(send(&mut client, &flow, b"two", MAX, start)[0][0], 0x04);

    server.forget_received_flows();
    let (packets, replies) = deliver(
        &mut server,
        send(&mut client, &flow, b"lost", MAX, start),
        start,
    );
    assert!(
        packets.is_empty(),
        "a compact datagram of an unknown flow is dropped"
    );
    assert_eq!(&replies[0][..], [0x07, OP_FLOW_RESET]);

    // The sender goes back to the full form and binds the same identifier again.
    deliver(&mut client, replies, start);
    let again = send(&mut client, &flow, b"three", MAX, start);
    assert_eq!(again[0][..2], [0x05, 0x01]);
    let (packets, replies) = deliver(&mut server, again, start);
    assert_eq!(packets[0].payload, &b"three"[..]);
    assert_eq!(&replies[0][..], [0x07, OP_FLOW_ACK]);
    deliver(&mut client, replies, start);
    assert_eq!(send(&mut client, &flow, b"four", MAX, start)[0][0], 0x04);

    let stats = client.counters().snapshot();
    assert_eq!(stats.flow_resets_received, 1);
    let stats = server.counters().snapshot();
    assert_eq!((stats.flow_resets_sent, stats.dropped_unknown_flow), (1, 1));
}

#[test]
fn flow_resets_are_rate_limited() {
    let start = Instant::now();
    let mut server = mux(64, 64);
    let compact = |flow: u64| {
        let mut out = Vec::new();
        put_varint(&mut out, flow << 2);
        out.push(b'x');
        Bytes::from(out)
    };
    // The same flow again right away: one reset only.
    let (_, replies) = deliver(&mut server, vec![compact(9), compact(9), compact(9)], start);
    assert_eq!(replies.len(), 1);
    // Flows that take turns are each answered once, not every time.
    let turns = vec![
        compact(10),
        compact(11),
        compact(10),
        compact(11),
        compact(9),
        compact(10),
    ];
    let (_, replies) = deliver(&mut server, turns, start + Duration::from_millis(10));
    assert_eq!(replies.len(), 2);
    // A flood over many flows: the burst and no more.
    let flood: Vec<Bytes> = (100..200).map(compact).collect();
    let (_, replies) = deliver(&mut server, flood, start);
    assert_eq!(replies.len() as u32, RESET_BURST - 3);
    // The limiter refills with time.
    let later = start + Duration::from_secs(1);
    let (_, replies) = deliver(&mut server, vec![compact(9)], later);
    assert_eq!(replies.len(), 1);
    let flood: Vec<Bytes> = (300..400).map(compact).collect();
    let (_, replies) = deliver(&mut server, flood, later);
    assert_eq!(replies.len() as u32, RESET_BURST - 1);
}

#[test]
fn large_packets_are_fragmented_and_reassembled() {
    let now = Instant::now();
    let (mut client, mut server) = (mux(64, 64), mux(64, 64));
    let flow = key(1, 7, 4000);
    let data = payload(5000, 3);

    // Not yet acknowledged: the fragments carry a full-form message.
    let fragments = send(&mut client, &flow, &data, MAX, now);
    assert_eq!(fragments.len(), 5);
    for (index, fragment) in fragments.iter().enumerate() {
        assert!(fragment.len() <= MAX);
        // Flow 1, form 10; packet id 0; index; count.
        assert_eq!(fragment[..5], [0x06, 0x00, 0x00, index as u8, 5]);
    }
    assert_eq!(
        fragments[0][5..7],
        [0x05, 0x01],
        "the message starts with a full-form header"
    );
    let (packets, replies) = deliver(&mut server, fragments, now);
    assert_eq!(packets.len(), 1);
    assert_eq!(packets[0].payload, &data[..]);
    assert_eq!(packets[0].dest, flow.dest);
    assert_eq!(
        &replies[0][..],
        [0x07, OP_FLOW_ACK],
        "the reassembled message binds the flow"
    );
    deliver(&mut client, replies, now);

    // Acknowledged: the fragments carry a compact message, in any order of arrival.
    let data = payload(MAX_UDP_PAYLOAD, 9);
    let mut fragments = send(&mut client, &flow, &data, MAX, now);
    assert_eq!(fragments.len(), (MAX_UDP_PAYLOAD + 1).div_ceil(MAX - 5));
    assert_eq!(
        fragments[0][..6],
        [0x06, 0x00, 0x01, 0, fragments.len() as u8, 0x04]
    );
    fragments.reverse();
    let (packets, _) = deliver(&mut server, fragments, now);
    assert_eq!(packets.len(), 1);
    assert_eq!(packets[0].payload, &data[..]);

    let stats = client.counters().snapshot();
    assert_eq!(stats.tx_fragmented, 2);
    let stats = server.counters().snapshot();
    assert_eq!(stats.rx_reassembled, 2);
}

#[test]
fn a_lost_fragment_loses_the_packet() {
    let start = Instant::now();
    let (mut client, mut server) = (mux(64, 64), mux(64, 64));
    let flow = key(1, 7, 4000);
    exchange(&mut client, &mut server, &flow, b"bind", start);

    let mut fragments = send(&mut client, &flow, &payload(3000, 1), MAX, start);
    assert_eq!(fragments.len(), 3);
    fragments.remove(1);
    let (packets, _) = deliver(&mut server, fragments, start);
    assert!(packets.is_empty());

    // The next packet is unaffected, and a duplicate fragment changes nothing.
    let data = payload(3000, 2);
    let mut fragments = send(&mut client, &flow, &data, MAX, start);
    fragments.insert(1, fragments[0].clone());
    let (packets, _) = deliver(&mut server, fragments, start);
    assert_eq!(packets.len(), 1);
    assert_eq!(packets[0].payload, &data[..]);

    // The incomplete packet is forgotten after its time to live.
    assert_eq!(server.reassembler.partial.len(), 1);
    server.sweep(start + REASSEMBLY_TTL, Duration::from_secs(60));
    assert!(server.reassembler.partial.is_empty());
    assert_eq!(server.reassembler.bytes, 0);
}

#[test]
fn reassembly_is_bounded() {
    let now = Instant::now();
    let mut server = mux(64, 64);
    // First fragments of many packets that never complete.
    for packet in 0..(REASSEMBLY_SLOTS as u16 * 3) {
        let mut fragment = vec![0x06];
        fragment.extend_from_slice(&packet.to_be_bytes());
        fragment.extend_from_slice(&[0, 2]);
        fragment.extend_from_slice(&[0xaa; 1000]);
        assert!(
            server
                .receive(Bytes::from(fragment), now, &mut Vec::new())
                .is_none()
        );
    }
    assert_eq!(server.reassembler.partial.len(), REASSEMBLY_SLOTS);
    assert_eq!(server.reassembler.bytes, REASSEMBLY_SLOTS * 1000);
}

#[test]
fn malformed_datagrams_are_dropped() {
    let now = Instant::now();
    let mut server = mux(64, 64);
    let cases: &[&[u8]] = &[
        &[],                                   // nothing
        &[0x45],                               // truncated varint
        &[0x05],                               // full form without bind id
        &[0x05, 0x01],                         // full form without address
        &[0x05, 0x01, 0x01, 1, 2, 3],          // truncated address
        &[0x05, 0x01, 0x09, 1, 2, 3, 4],       // unknown address type
        &[0x07],                               // control without operation
        &[0x07, 0x01, 0x00],                   // control with trailing bytes
        &[0x06, 0x00, 0x00, 0x00],             // fragment header cut short
        &[0x06, 0x00, 0x00, 0x00, 0x01, 0xaa], // a "fragment" of a one-piece packet
        &[0x06, 0x00, 0x00, 0x02, 0x02, 0xaa], // index beyond count
    ];
    for case in cases {
        let mut replies = Vec::new();
        assert!(
            server
                .receive(Bytes::copy_from_slice(case), now, &mut replies)
                .is_none(),
            "{case:02x?}"
        );
        assert!(replies.is_empty(), "{case:02x?}");
    }
    // An unknown control operation is ignored without complaint.
    assert!(
        server
            .receive(Bytes::from_static(&[0x07, 0x7f]), now, &mut Vec::new())
            .is_none()
    );
    // A fragment inside a fragment is refused.
    let mut inner = vec![0x06, 0x00, 0x09, 0x00, 0x02];
    inner.extend_from_slice(&[0xbb; 20]);
    let pieces = inner.split_at(10);
    for (index, piece) in [pieces.0, pieces.1].into_iter().enumerate() {
        let mut fragment = vec![0x06, 0x00, 0x01, index as u8, 2];
        fragment.extend_from_slice(piece);
        assert!(
            server
                .receive(Bytes::from(fragment), now, &mut Vec::new())
                .is_none()
        );
    }
    assert!(server.reassembler.partial.is_empty());
}

#[test]
fn binds_beyond_the_receive_table_are_delivered_but_not_acknowledged() {
    let now = Instant::now();
    // The sender believes the peer takes 64 flows; the receiver takes 2.
    let (mut client, mut server) = (mux(64, 64), mux(2, 64));
    for last in 1..=3u8 {
        let flow = key(1, last, 53);
        let (packets, replies) =
            deliver(&mut server, send(&mut client, &flow, b"x", MAX, now), now);
        assert_eq!(packets.len(), 1);
        assert_eq!(replies.len(), usize::from(last <= 2), "flow {last}");
    }
}

#[test]
fn identifiers_are_limited_to_the_peer_table_and_reused_after_idleness() {
    let start = Instant::now();
    let mut client = mux(64, 2);
    let (a, b, c) = (key(1, 1, 53), key(1, 2, 53), key(1, 3, 53));
    assert_eq!(
        send(&mut client, &a, b"x", MAX, start)[0][..2],
        [0x05, 0x01]
    );
    assert_eq!(
        send(&mut client, &b, b"x", MAX, start)[0][..2],
        [0x05, 0x02]
    );
    // No identifier left: full form without a bind request, which always works.
    assert_eq!(
        send(&mut client, &c, b"x", MAX, start)[0][..2],
        [0x05, 0x00]
    );

    // Flow `a` stays busy, flow `b` goes idle; `c` takes over its identifier.
    let later = start + MIN_REUSE_IDLE + Duration::from_secs(1);
    assert_eq!(
        send(&mut client, &a, b"x", MAX, later)[0][..2],
        [0x05, 0x01]
    );
    assert_eq!(
        send(&mut client, &c, b"x", MAX, later)[0][..2],
        [0x05, 0x02]
    );
    assert_eq!(client.flow_count(), 2);

    // An acknowledgement for the identifier now belongs to `c`, not to `b`.
    client.receive(
        Bytes::from_static(&[0x0b, OP_FLOW_ACK]),
        later,
        &mut Vec::new(),
    );
    assert_eq!(&send(&mut client, &c, b"x", MAX, later)[0][..], b"\x08x");
    assert_eq!(
        send(&mut client, &b, b"x", MAX, later)[0][..2],
        [0x05, 0x00]
    );
}

#[test]
fn a_smaller_peer_table_unbinds_the_flows_above_it() {
    let now = Instant::now();
    let mut client = mux(64, 64);
    let flows: Vec<FlowKey> = (1..=4).map(|last| key(1, last, 53)).collect();
    for flow in &flows {
        send(&mut client, flow, b"x", MAX, now);
    }
    for id in 1..=4u8 {
        client.receive(
            Bytes::from(vec![id << 2 | 3, OP_FLOW_ACK]),
            now,
            &mut Vec::new(),
        );
    }
    client.set_peer_table(2);
    assert_eq!(send(&mut client, &flows[0], b"x", MAX, now)[0][0], 0x04);
    assert_eq!(send(&mut client, &flows[1], b"x", MAX, now)[0][0], 0x08);
    assert_eq!(
        send(&mut client, &flows[2], b"x", MAX, now)[0][..2],
        [0x05, 0x00]
    );
    assert_eq!(
        send(&mut client, &flows[3], b"x", MAX, now)[0][..2],
        [0x05, 0x00]
    );
}

#[test]
fn ended_sessions_release_their_identifiers() {
    let now = Instant::now();
    let mut client = mux(64, 64);
    send(&mut client, &key(1, 1, 53), b"x", MAX, now);
    send(&mut client, &key(2, 1, 53), b"x", MAX, now);
    send(&mut client, &key(1, 2, 53), b"x", MAX, now);
    client.remove_session(1);
    assert_eq!(client.flow_count(), 1);
    // The identifiers of the ended flows rest for a while: a flow that starts at once
    // gets a fresh one.
    assert_eq!(
        send(&mut client, &key(3, 1, 53), b"x", MAX, now)[0][..2],
        [0x0d, 0x04]
    );
    let just_before = now + MIN_REUSE_IDLE - Duration::from_millis(1);
    assert_eq!(
        send(&mut client, &key(3, 2, 53), b"x", MAX, just_before)[0][..2],
        [0x0d, 0x05]
    );
    // After that the lowest free identifier goes to the next flow.
    let later = now + MIN_REUSE_IDLE;
    assert_eq!(
        send(&mut client, &key(3, 3, 53), b"x", MAX, later)[0][..2],
        [0x0d, 0x01]
    );
    assert_eq!(
        send(&mut client, &key(3, 4, 53), b"x", MAX, later)[0][..2],
        [0x0d, 0x03]
    );
}

/// The reason identifiers rest: a FlowAck for a flow that has ended may still be on
/// its way. If the identifier already belonged to a new flow, the new flow would
/// switch to the compact form before the peer bound it, and the peer would deliver its
/// packets to the old flow's destination.
#[test]
fn a_late_acknowledgement_of_an_ended_flow_does_not_acknowledge_a_new_one() {
    let now = Instant::now();
    let (mut client, mut server) = (mux(64, 64), mux(64, 64));
    let old = key(1, 1, 53);
    let datagrams = send(&mut client, &old, b"query", MAX, now);
    let (_, late_acks) = deliver(&mut server, datagrams, now);
    assert_eq!(late_acks.len(), 1);

    // The session ends before the acknowledgement arrives, and another one starts.
    client.remove_session(1);
    let new = key(2, 9, 4000);
    let first = send(&mut client, &new, b"hello", MAX, now);
    assert_eq!(first[0][..2], [0x09, 0x02], "a fresh identifier");
    deliver(&mut client, late_acks.clone(), now);
    // Still the full form: the stale acknowledgement was for nobody.
    let second = send(&mut client, &new, b"again", MAX, now);
    assert_eq!(second[0][..2], [0x09, 0x02]);

    // The same when the acknowledgement overtakes nothing but arrives a little later.
    let soon = now + Duration::from_secs(2);
    let third = send(&mut client, &key(3, 9, 4000), b"x", MAX, soon);
    assert_eq!(third[0][..2], [0x0d, 0x03]);
    deliver(&mut client, late_acks, soon);
    assert_eq!(
        send(&mut client, &key(3, 9, 4000), b"x", MAX, soon)[0][..2],
        [0x0d, 0x03]
    );
    // The peer delivers every packet of the new flows to their own destination.
    let (packets, _) = deliver(&mut server, second, now);
    assert_eq!(packets.len(), 1);
    assert_eq!(packets[0].dest, new.dest);
}

#[test]
fn resting_identifiers_are_not_available_even_when_none_is_free() {
    let now = Instant::now();
    // The peer accepts a single identifier.
    let mut client = mux(64, 1);
    assert_eq!(
        send(&mut client, &key(1, 1, 53), b"x", MAX, now)[0][..2],
        [0x05, 0x01]
    );
    client.remove_session(1);
    // No identifier: the full form without a bind, which needs none.
    let unbound = send(&mut client, &key(2, 1, 53), b"x", MAX, now);
    assert_eq!(unbound[0][..2], [0x09, 0x00]);
    // Once the identifier has rested, the flow binds it.
    let later = now + MIN_REUSE_IDLE;
    assert_eq!(
        send(&mut client, &key(2, 1, 53), b"x", MAX, later)[0][..2],
        [0x09, 0x01]
    );
}

#[test]
fn a_smaller_peer_table_discards_resting_identifiers_above_it() {
    let now = Instant::now();
    let mut client = mux(64, 64);
    for last in 1..=4 {
        send(&mut client, &key(1, last, 53), b"x", MAX, now);
    }
    client.remove_session(1);
    client.set_peer_table(2);
    let later = now + MIN_REUSE_IDLE;
    let ids: Vec<u8> = (1..=3)
        .map(|last| send(&mut client, &key(2, last, 53), b"x", MAX, later)[0][1])
        .collect();
    // Identifiers 3 and 4 are gone for good; the third flow stays unbound.
    assert_eq!(ids, [1, 2, 0]);
}

/// A fragment must never be joined with pieces of another packet, which is what a
/// reused packet identifier would otherwise do.
#[test]
fn fragments_of_different_packets_are_never_joined() {
    let start = Instant::now();
    let (mut client, mut server) = (mux(64, 64), mux(64, 64));
    let flow = key(1, 7, 4000);
    exchange(&mut client, &mut server, &flow, b"bind", start);

    // Packet A loses its last fragment.
    let a = send(&mut client, &flow, &payload(3000, 1), MAX, start);
    assert_eq!(a.len(), 3);
    let (packets, _) = deliver(&mut server, a[..2].to_vec(), start);
    assert!(packets.is_empty());

    // The packet identifier wraps around: packet B has the identifier of A.
    client.next_packet_id = client.next_packet_id.wrapping_sub(1);
    let data = payload(3000, 2);
    let b = send(&mut client, &flow, &data, MAX, start);
    assert_eq!(b[0][..3], a[0][..3], "same flow and packet identifier");
    // B's first fragment is lost, its second arrives where A's second already is.
    let (packets, _) = deliver(&mut server, b[1..].to_vec(), start);
    assert!(packets.is_empty(), "pieces of A and B were joined");
    // A's late last fragment does not complete anything either.
    let (packets, _) = deliver(&mut server, a[2..].to_vec(), start);
    assert!(packets.is_empty());

    // Pieces that have expired are not completed by a late one.
    let c = send(&mut client, &flow, &payload(3000, 3), MAX, start);
    let (packets, _) = deliver(&mut server, c[..2].to_vec(), start);
    assert!(packets.is_empty());
    let (packets, _) = deliver(&mut server, c[2..].to_vec(), start + REASSEMBLY_TTL);
    assert!(packets.is_empty());
}

/// A datagram that classifies as a QUIC v1 Initial.
fn quic_initial(len: usize) -> Vec<u8> {
    let mut out = vec![
        0xc0, 0, 0, 0, 1, 8, 1, 2, 3, 4, 5, 6, 7, 8, 0, 0, 0x43, 0xe8,
    ];
    out.resize(len, 0x5a);
    out
}

/// A QUIC short-header packet.
fn quic_short(len: usize) -> Vec<u8> {
    let mut out = vec![0x41];
    out.resize(len, 0x33);
    out
}

#[test]
fn first_uplink_packet_classifies_the_flow() {
    let now = Instant::now();
    let mut client = mux(64, 64);
    let quic = key(1, 1, 443);
    assert!(client.observe_uplink(&quic, &quic_initial(1200), false, now));
    assert!(client.is_quic(&quic));
    // A flow that starts with something else is not QUIC, whatever follows.
    let other = key(1, 2, 443);
    assert!(client.observe_uplink(&other, b"hello", false, now));
    assert!(client.observe_uplink(&other, &quic_initial(1200), true, now));
    assert!(!client.is_quic(&other));
    assert_eq!(client.counters().snapshot().quic_flows, 1);
}

#[test]
fn block_policy_drops_quic_flows_to_port_443_only() {
    let now = Instant::now();
    let mut client = mux(64, 64);
    let blocked = key(1, 1, 443);
    assert!(!client.observe_uplink(&blocked, &quic_initial(1250), true, now));
    // The retransmitted Initial and everything else of the flow is dropped too.
    assert!(!client.observe_uplink(&blocked, &quic_initial(1250), true, now));
    assert!(!client.observe_uplink(&blocked, &quic_short(100), false, now));
    let mut out = Vec::new();
    assert_eq!(
        client.encode(
            &blocked,
            &quic_short(100),
            Direction::Up,
            MAX,
            now,
            &mut out
        ),
        Encoded::Blocked
    );
    assert!(out.is_empty());

    // QUIC to another port, and non-QUIC to port 443, pass.
    let other_port = key(1, 1, 8443);
    assert!(client.observe_uplink(&other_port, &quic_initial(1250), true, now));
    let not_quic = key(1, 2, 443);
    assert!(client.observe_uplink(&not_quic, &quic_short(1250), true, now));
    // Without the block policy the same Initial passes.
    let tunnelled = key(2, 1, 443);
    assert!(client.observe_uplink(&tunnelled, &quic_initial(1250), false, now));
    assert_eq!(client.counters().snapshot().dropped_blocked, 4);
}

#[test]
fn quic_baseline_decides_between_fragmenting_and_dropping() {
    let now = Instant::now();
    let mut client = mux(64, 64);
    let flow = key(1, 1, 443);
    // The flow's first Initial is 1250 bytes: that is the baseline.
    assert!(client.observe_uplink(&flow, &quic_initial(1250), false, now));
    let mut out = Vec::new();
    let mut encode = |mux: &mut Mux, data: &[u8], max: usize| {
        out.clear();
        (
            mux.encode(&flow, data, Direction::Up, max, now, &mut out),
            out.len(),
        )
    };

    // Long-header packets are fragmented whatever their size.
    assert_eq!(
        encode(&mut client, &quic_initial(1250), MAX),
        (Encoded::Sent, 2)
    );
    assert_eq!(
        encode(&mut client, &quic_initial(1400), MAX),
        (Encoded::Sent, 2)
    );
    // Short-header packets up to the baseline are fragmented when they do not fit.
    assert_eq!(
        encode(&mut client, &quic_short(1250), MAX),
        (Encoded::Sent, 2)
    );
    assert_eq!(
        encode(&mut client, &quic_short(900), MAX),
        (Encoded::Sent, 1)
    );
    // Above the baseline they are path MTU probes: dropped when they do not fit...
    assert_eq!(
        encode(&mut client, &quic_short(1251), MAX),
        (Encoded::Oversize, 0)
    );
    assert_eq!(
        encode(&mut client, &quic_short(1400), MAX),
        (Encoded::Oversize, 0)
    );
    // ...and relayed unfragmented when they do.
    assert_eq!(
        encode(&mut client, &quic_short(1400), 1450),
        (Encoded::Sent, 1)
    );
    assert_eq!(client.counters().snapshot().dropped_oversize, 2);

    // A flow that is not QUIC is always fragmented.
    let plain = key(1, 2, 4000);
    assert!(client.observe_uplink(&plain, &quic_short(1400), false, now));
    out.clear();
    assert_eq!(
        client.encode(&plain, &quic_short(1400), Direction::Up, MAX, now, &mut out),
        Encoded::Sent
    );
    assert_eq!(out.len(), 2);
}

#[test]
fn quic_baseline_is_at_least_1200_and_per_direction() {
    let now = Instant::now();
    let mut server = mux(64, 64);
    let flow = key(1, 1, 443);
    assert!(server.observe_uplink(&flow, &quic_initial(1200), false, now));
    let mut out = Vec::new();
    // Before the remote's first long-header datagram the uplink baseline (1200) applies
    // to the downlink too.
    assert_eq!(
        server.encode(
            &flow,
            &quic_short(1201),
            Direction::Down,
            1100,
            now,
            &mut out
        ),
        Encoded::Oversize
    );
    // The remote answers with a 1350-byte long-header datagram: the downlink baseline.
    assert_eq!(
        server.encode(
            &flow,
            &quic_initial(1350),
            Direction::Down,
            1100,
            now,
            &mut out
        ),
        Encoded::Sent
    );
    out.clear();
    assert_eq!(
        server.encode(
            &flow,
            &quic_short(1350),
            Direction::Down,
            1100,
            now,
            &mut out
        ),
        Encoded::Sent
    );
    assert_eq!(out.len(), 2);
    assert_eq!(
        server.encode(
            &flow,
            &quic_short(1351),
            Direction::Down,
            1100,
            now,
            &mut out
        ),
        Encoded::Oversize
    );
    // The uplink baseline is unchanged.
    assert_eq!(
        server.encode(&flow, &quic_short(1201), Direction::Up, 1100, now, &mut out),
        Encoded::Oversize
    );
}

/// A server's first long-header datagram may be small (an acknowledgement in an
/// Initial packet, a Retry): it must not pull the downlink baseline below what the
/// client's first datagram already showed.
#[test]
fn a_small_first_downlink_datagram_does_not_lower_the_baseline() {
    let now = Instant::now();
    let mut server = mux(64, 64);
    let flow = key(1, 1, 443);
    assert!(server.observe_uplink(&flow, &quic_initial(1250), false, now));
    let mut out = Vec::new();
    let mut down = |mux: &mut Mux, data: &[u8]| {
        out.clear();
        (
            mux.encode(&flow, data, Direction::Down, MAX, now, &mut out),
            out.len(),
        )
    };
    assert_eq!(down(&mut server, &quic_initial(60)), (Encoded::Sent, 1));
    // The uplink's 1250 bytes still stand for the downlink.
    assert_eq!(down(&mut server, &quic_short(1250)), (Encoded::Sent, 2));
    assert_eq!(down(&mut server, &quic_short(1251)), (Encoded::Oversize, 0));
    // A larger long-header datagram raises the baseline, a smaller one after it does
    // not lower it again.
    assert_eq!(down(&mut server, &quic_initial(1350)), (Encoded::Sent, 2));
    assert_eq!(down(&mut server, &quic_initial(100)), (Encoded::Sent, 1));
    assert_eq!(down(&mut server, &quic_short(1350)), (Encoded::Sent, 2));
    assert_eq!(down(&mut server, &quic_short(1351)), (Encoded::Oversize, 0));
}

#[test]
fn unsendable_packets_are_reported() {
    let now = Instant::now();
    let mut client = mux(64, 64);
    let flow = key(1, 1, 53);
    let mut out = Vec::new();
    assert_eq!(
        client.encode(
            &flow,
            &vec![0; MAX_UDP_PAYLOAD + 1],
            Direction::Up,
            MAX,
            now,
            &mut out
        ),
        Encoded::Unsendable
    );
    // More than 255 fragments would be needed.
    assert_eq!(
        client.encode(&flow, &vec![0; 20_000], Direction::Up, 50, now, &mut out),
        Encoded::Unsendable
    );
    // No room for even one byte per fragment.
    assert_eq!(
        client.encode(&flow, &[0; 100], Direction::Up, 5, now, &mut out),
        Encoded::Unsendable
    );
    assert!(out.is_empty());
}

#[test]
fn idle_flows_are_swept() {
    let start = Instant::now();
    let mut client = mux(64, 64);
    send(&mut client, &key(1, 1, 53), b"x", MAX, start);
    send(
        &mut client,
        &key(1, 2, 53),
        b"x",
        MAX,
        start + Duration::from_secs(50),
    );
    client.sweep(start + Duration::from_secs(61), Duration::from_secs(60));
    assert_eq!(client.flow_count(), 1);
    // An idle time below the reuse minimum is raised to it.
    client.sweep(start + Duration::from_secs(52), Duration::ZERO);
    assert_eq!(client.flow_count(), 1);
    client.sweep(start + Duration::from_secs(56), Duration::ZERO);
    assert_eq!(client.flow_count(), 0);
}
