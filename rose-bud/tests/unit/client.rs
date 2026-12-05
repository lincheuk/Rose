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
