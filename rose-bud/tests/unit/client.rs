use super::*;

fn addresses(list: &[&str]) -> Vec<SocketAddr> {
    list.iter().map(|text| text.parse().unwrap()).collect()
}

#[test]
fn the_first_address_is_tried_first_and_failures_move_on() {
    let candidates = addresses(&["192.0.2.1:443", "192.0.2.2:443", "[2001:db8::1]:443"]);
    assert_eq!(pick_address(&candidates, None, 0), Some(candidates[0]));
    assert_eq!(pick_address(&candidates, None, 1), Some(candidates[1]));
    assert_eq!(pick_address(&candidates, None, 2), Some(candidates[2]));
    // After the last address the first one gets another chance.
    assert_eq!(pick_address(&candidates, None, 3), Some(candidates[0]));
    assert_eq!(pick_address(&[], None, 0), None);
    assert_eq!(pick_address(&candidates[..1], None, 5), Some(candidates[0]));
}

#[test]
fn the_address_that_worked_is_kept() {
    let candidates = addresses(&["192.0.2.1:443", "192.0.2.2:443", "192.0.2.3:443"]);
    let pinned = Some(candidates[1]);
    assert_eq!(pick_address(&candidates, pinned, 0), Some(candidates[1]));
    // When it stops working, the others follow in their order.
    assert_eq!(pick_address(&candidates, pinned, 1), Some(candidates[0]));
    assert_eq!(pick_address(&candidates, pinned, 2), Some(candidates[2]));
    assert_eq!(pick_address(&candidates, pinned, 3), Some(candidates[1]));
    // An address the name no longer resolves to is not used.
    let gone = Some("192.0.2.9:443".parse().unwrap());
    assert_eq!(pick_address(&candidates, gone, 0), Some(candidates[0]));
    // Duplicates in the answer count once.
    let doubled = addresses(&["192.0.2.1:443", "192.0.2.1:443", "192.0.2.2:443"]);
    assert_eq!(pick_address(&doubled, None, 1), Some(doubled[2]));
}

#[test]
fn the_watchdog_measures_how_long_the_peer_left_things_unanswered() {
    let start = Instant::now();
    let second = Duration::from_secs(1);
    let mut watchdog = Watchdog::new(10, 10);
    // Nothing sent, nothing received: an idle connection is not a silent peer.
    assert_eq!(watchdog.silent_for(10, 10, start + second), Duration::ZERO);
    assert_eq!(
        watchdog.silent_for(10, 10, start + 60 * second),
        Duration::ZERO
    );
    // Something goes out; from then on the peer owes an answer.
    let sent = start + 61 * second;
    assert_eq!(watchdog.silent_for(11, 10, sent), Duration::ZERO);
    assert_eq!(watchdog.silent_for(11, 10, sent + second), second);
    // Retransmissions do not restart the clock.
    assert_eq!(watchdog.silent_for(14, 10, sent + 5 * second), 5 * second);
    // Any datagram from the peer does.
    assert_eq!(
        watchdog.silent_for(15, 11, sent + 6 * second),
        Duration::ZERO
    );
    assert_eq!(
        watchdog.silent_for(15, 11, sent + 30 * second),
        Duration::ZERO
    );
    assert_eq!(
        watchdog.silent_for(16, 11, sent + 31 * second),
        Duration::ZERO
    );
    assert_eq!(watchdog.silent_for(16, 11, sent + 41 * second), 10 * second);
}

/// The client's own acknowledgements are not something the peer answers, so they
/// must not start the watchdog's clock: an exchange usually ends with one.
#[test]
fn acknowledgements_are_not_counted_as_asking_for_an_answer() {
    let mut stats = quinn::ConnectionStats::default();
    assert_eq!(asked(&stats), 0);
    stats.frame_tx.acks = 5;
    stats.frame_tx.connection_close = 1;
    stats.udp_tx.datagrams = 6;
    assert_eq!(asked(&stats), 0);
    stats.frame_tx.ping = 1;
    stats.frame_tx.stream = 2;
    stats.frame_tx.datagram = 3;
    stats.frame_tx.handshake_done = 1;
    assert_eq!(asked(&stats), 7);

    // An idle connection whose last packet was an acknowledgement stays quiet.
    let start = Instant::now();
    let mut watchdog = Watchdog::new(asked(&stats), 10);
    stats.frame_tx.acks += 1;
    stats.udp_tx.datagrams += 1;
    assert_eq!(
        watchdog.silent_for(asked(&stats), 10, start + Duration::from_secs(60)),
        Duration::ZERO
    );
}

#[test]
fn configuration_is_validated() {
    let config = || {
        BudClientConfig::new(
            Endpoint::new("127.0.0.1", 443),
            crate::ServerKeys::generate().public_key(),
            UserKey::generate(),
        )
    };
    assert!(config().validate().is_ok());
    assert_eq!(config().congestion, CongestionControl::Bbr);
    assert_eq!(config().dead_peer_timeout, Some(Duration::from_secs(15)));

    let mut padded = config();
    padded.request_padding = 4096;
    assert!(padded.validate().is_ok());
    padded.request_padding = 4097;
    assert!(matches!(padded.validate(), Err(Error::Config(_))));

    let mut watchdog = config();
    watchdog.dead_peer_timeout = Some(Duration::ZERO);
    assert!(matches!(watchdog.validate(), Err(Error::Config(_))));
    watchdog.dead_peer_timeout = None;
    assert!(watchdog.validate().is_ok());

    let mut handshake = config();
    handshake.handshake_timeout = Duration::ZERO;
    assert!(matches!(handshake.validate(), Err(Error::Config(_))));

    assert!(matches!(
        config()
            .with_congestion(CongestionControl::Brutal)
            .validate(),
        Err(Error::Config(_))
    ));
}

#[test]
fn rates_below_the_lowest_brutal_rate_are_rejected() {
    let config = |up: u64, down: u64| {
        BudClientConfig::new(
            Endpoint::new("127.0.0.1", 443),
            crate::ServerKeys::generate().public_key(),
            UserKey::generate(),
        )
        .with_rates(up, down)
    };
    let lowest = crate::MIN_BRUTAL_RATE;
    assert_eq!(lowest, 65_536);
    // Zero is "not set", the lowest rate is a rate.
    for (up, down) in [(0, 0), (lowest, 0), (0, lowest), (lowest, lowest)] {
        assert!(config(up, down).validate().is_ok(), "{up} {down}");
        assert!(BudClient::new(config(up, down)).is_ok(), "{up} {down}");
    }
    // Anything between the two is refused, for either direction and whatever the
    // congestion control: the download rate is what the server's Brutal sends at.
    for (up, down) in [
        (lowest - 1, 0),
        (1, 0),
        (0, lowest - 1),
        (0, 1),
        (62_500, 1_000_000),
        (1_000_000, 62_500),
    ] {
        for control in [
            CongestionControl::Bbr,
            CongestionControl::Cubic,
            CongestionControl::Brutal,
        ] {
            let config = config(up, down).with_congestion(control);
            let Err(Error::Config(message)) = config.validate() else {
                panic!("{up} {down} {control} was accepted");
            };
            // (Brutal without any upload rate is refused for that, first.)
            assert!(
                message.ends_with("the lowest rate is 0.525 Mbit/s (65536 bytes per second)")
                    || (control == CongestionControl::Brutal && up == 0),
                "{message}"
            );
            assert!(matches!(BudClient::new(config), Err(Error::Config(_))));
        }
    }
}

#[test]
fn the_acknowledgement_rule_needs_frames_sent_and_nothing_acknowledged() {
    let start = Instant::now();
    let at = |millis: u64| start + Duration::from_millis(millis);
    let silence = Duration::from_secs(2);
    let mut watch = AckWatch::new(0, 10, 100);
    // Nothing sent: however long, nothing to judge.
    assert_eq!(watch.check(0, 10, 100, at(60_000), silence), None);
    assert!(!watch.outstanding());
    // Frames go out and acknowledgements come in: fine.
    for step in 0..50u64 {
        assert_eq!(
            watch.check(
                0,
                10 + step,
                100 + step * 3,
                at(60_000 + step * 100),
                silence
            ),
            None
        );
    }
    // From here on nothing is acknowledged while frames keep going out.
    let base = 65_000;
    assert_eq!(watch.check(0, 59, 300, at(base), silence), None);
    assert!(watch.outstanding());
    assert_eq!(watch.check(0, 59, 301, at(base + 1000), silence), None);
    assert_eq!(watch.check(0, 59, 301, at(base + 1999), silence), None);
    // Two seconds after the first of them: leave the port of generation 0. Once.
    assert_eq!(watch.check(0, 59, 302, at(base + 2000), silence), Some(0));
    assert!(!watch.outstanding());
    assert_eq!(watch.check(0, 59, 302, at(base + 2100), silence), None);
    assert_eq!(watch.check(0, 59, 302, at(base + 9000), silence), None);
}

#[test]
fn the_acknowledgement_rule_starts_afresh_on_a_new_port_and_on_an_acknowledgement() {
    let start = Instant::now();
    let at = |millis: u64| start + Duration::from_millis(millis);
    let silence = Duration::from_secs(2);
    let mut watch = AckWatch::new(0, 0, 0);
    assert_eq!(watch.check(0, 0, 5, at(0), silence), None);
    // An acknowledgement just in time.
    assert_eq!(watch.check(0, 1, 6, at(1900), silence), None);
    assert!(!watch.outstanding());
    assert_eq!(watch.check(0, 1, 7, at(2000), silence), None);
    // The datagram rule changed the port meanwhile: the new port gets its own time.
    assert_eq!(watch.check(1, 1, 8, at(3900), silence), None);
    assert!(!watch.outstanding());
    assert_eq!(watch.check(1, 1, 9, at(4000), silence), None);
    assert_eq!(watch.check(1, 1, 9, at(5999), silence), None);
    assert_eq!(watch.check(1, 1, 9, at(6000), silence), Some(1));
    // The request was taken (generation 2); the port after it is dead as well.
    assert_eq!(watch.check(2, 1, 10, at(6100), silence), None);
    assert_eq!(watch.check(2, 1, 11, at(6200), silence), None);
    assert_eq!(watch.check(2, 1, 11, at(8200), silence), Some(2));
}

#[test]
fn a_probe_is_due_when_data_arrived_and_nothing_asked_for_an_acknowledgement() {
    let start = Instant::now();
    let at = |millis: u64| start + Duration::from_millis(millis);
    let pause = || Duration::from_millis(1200);
    let mut watch = ProbeWatch::new(7, at(0));
    // A tunnel that never carried relay data sends nothing, whatever it sends itself.
    for millis in (0..60_000).step_by(100) {
        assert!(!watch.check(0, 7 + millis / 20_000, false, at(millis), pause));
    }
    // Data arrives while the client's last frame that asked for an acknowledgement
    // is long ago: a probe at once. (The first pause is the longest of the range.)
    assert!(watch.check(5, 9, false, at(60_000), pause));
    // The probe is such a frame. More data keeps arriving: one probe per pause length.
    assert!(!watch.check(6, 10, false, at(60_100), pause));
    for millis in (60_200..61_300).step_by(100) {
        assert!(!watch.check(6 + millis, 10, false, at(millis), pause));
    }
    assert!(watch.check(70_000, 10, false, at(61_300), pause));
    assert!(!watch.check(70_001, 11, false, at(61_400), pause));
    // The data stops: one more probe, for what arrived after the last one.
    assert!(!watch.check(70_001, 11, false, at(62_500), pause));
    assert!(watch.check(70_001, 11, false, at(62_600), pause));
    for millis in (62_700..120_000).step_by(100) {
        assert!(!watch.check(70_001, 12, false, at(millis), pause));
    }
    // A client that sends by itself needs none: every frame of its own that asks for
    // an acknowledgement puts the probe off.
    for millis in (120_000..130_000).step_by(100) {
        assert!(!watch.check(
            80_000 + millis,
            13 + millis / 1000,
            false,
            at(millis),
            pause
        ));
    }
    // Nor while something of the client's is waiting for its acknowledgement anyway.
    assert!(!watch.check(300_000, 142, true, at(132_000), pause));
    assert!(!watch.check(300_000, 142, true, at(133_000), pause));
    assert!(watch.check(300_000, 142, false, at(133_100), pause));
    assert!(!watch.check(300_000, 142, false, at(133_200), pause));
}

#[test]
fn a_port_set_is_checked_with_the_configuration() {
    use crate::ports::PortSet;
    let config = |server: &str| {
        BudClientConfig::new(
            Endpoint::new(server, 443),
            crate::ServerKeys::generate().public_key(),
            UserKey::generate(),
        )
    };
    let mut hopping = config("server.example");
    hopping.hop = Some(HopConfig::new(PortSet::parse("443,20000-20003").unwrap()));
    assert!(hopping.validate().is_ok());
    // The server's port has to be one of the set, for every address given.
    hopping.server_addresses = vec!["192.0.2.1:443".parse().unwrap()];
    assert!(hopping.validate().is_ok());
    hopping
        .server_addresses
        .push("192.0.2.2:444".parse().unwrap());
    assert!(hopping.validate().is_err());
    let mut outside = config("server.example");
    outside.hop = Some(HopConfig::new(PortSet::parse("20000-20003").unwrap()));
    assert!(outside.validate().is_err());
    let mut single = config("server.example");
    single.hop = Some(HopConfig::new(PortSet::parse("443").unwrap()));
    assert!(single.validate().is_err());
    assert_eq!(crate::udp::probe().as_ref(), [0x03, 0x03]);
}
