use super::*;

#[test]
fn default_windows_fit_the_fixed_zero_rtt_parameters() {
    for transport in [
        BudTransport::server_default(),
        BudTransport::client_default(),
    ] {
        transport.validate_server().unwrap();
        transport.build().unwrap();
        // The largest window a stream opened with 0-RTT can grow into: a stream is
        // limited to one window per round trip, so it should not be smaller.
        assert_eq!(
            transport.stream_receive_window,
            ZERO_RTT_STREAM_WINDOW_FACTOR * ZERO_RTT_MAX_STREAM_DATA
        );
        assert_eq!(transport.initial_rtt, Some(Duration::from_millis(100)));
    }
    let mut transport = BudTransport::server_default();
    transport.stream_receive_window += 8;
    assert!(transport.validate_server().is_err());
}

/// Brutal's pacer has to be told of every datagram, which quinn only does when it sends
/// them one by one.
#[test]
fn brutal_connections_send_without_segmentation_offload() {
    let offload = |transport: &BudTransport| {
        let built = format!("{:?}", transport.build().unwrap());
        match (
            built.contains("enable_segmentation_offload: true"),
            built.contains("enable_segmentation_offload: false"),
        ) {
            (true, false) => true,
            (false, true) => false,
            _ => panic!("no segmentation offload setting in {built}"),
        }
    };
    for mut transport in [
        BudTransport::server_default(),
        BudTransport::client_default(),
    ] {
        // quinn's default and the other controllers keep it.
        assert!(offload(&transport));
        transport.congestion = Some(crate::congestion::bbr_factory());
        assert!(offload(&transport));
        transport.congestion = Some(crate::congestion::cubic_factory());
        assert!(offload(&transport));
        transport.congestion = Some(crate::BrutalFactory::new(1_000_000));
        assert!(!offload(&transport));
        // The hook runs last and can still change anything else.
        transport.tune = Some(Arc::new(|config| {
            config.initial_rtt(Duration::from_millis(7));
        }));
        assert!(!offload(&transport));
        assert!(format!("{:?}", transport.build().unwrap()).contains("initial_rtt: 7ms"));
    }
}

/// A stream whose reader stopped holds one stream window of the connection window, and
/// credit comes back in steps of an eighth. With 8 MiB per stream and 20 MiB per
/// connection, three paused downloads stopped every other stream of the tunnel.
#[test]
fn a_few_stalled_streams_do_not_use_up_the_connection_window() {
    for transport in [
        BudTransport::server_default(),
        BudTransport::client_default(),
    ] {
        let stream = u64::from(transport.stream_receive_window);
        let connection = u64::from(transport.receive_window);
        let tolerated = (connection - connection / 8) / stream;
        assert!(
            tolerated >= 7,
            "only {tolerated} stalled streams are tolerated"
        );
        // What is in flight for one connection fits the send buffer several times.
        assert!(transport.send_window >= 4 * stream);
    }
}

#[test]
fn windows_towards_a_declared_rate_are_those_of_hysteria() {
    let capped = BudTransport::client_default().towards_declared_rate();
    assert_eq!(capped.stream_receive_window, 8 << 20);
    assert_eq!(capped.receive_window, 20 << 20);
    // A server may offer them to 0-RTT clients.
    let server = BudTransport::server_default().towards_declared_rate();
    assert!(server.validate_server().is_ok());
    assert_eq!(
        server.stream_receive_window,
        DECLARED_RATE_STREAM_RECEIVE_WINDOW
    );

    // Smaller windows stay, and the cap can be switched off.
    let mut small = BudTransport::client_default();
    (small.stream_receive_window, small.receive_window) = (4 << 20, 16 << 20);
    let small = small.towards_declared_rate();
    assert_eq!(
        (small.stream_receive_window, small.receive_window),
        (4 << 20, 16 << 20)
    );
    let mut free = BudTransport::client_default();
    free.cap_windows_for_declared_rates = false;
    let free = free.towards_declared_rate();
    assert_eq!(
        (free.stream_receive_window, free.receive_window),
        (16 << 20, 128 << 20)
    );
}

#[test]
fn an_acknowledgement_threshold_builds() {
    let mut transport = BudTransport::server_default();
    transport.ack_eliciting_threshold = Some(10);
    assert!(transport.build().is_ok());
    assert!(format!("{transport:?}").contains("ack_eliciting_threshold: Some(10)"));
    for (threshold, good) in [(0, false), (1, true), (100, true), (101, false)] {
        transport.ack_eliciting_threshold = Some(threshold);
        assert_eq!(transport.build().is_ok(), good, "{threshold}");
    }
}

#[test]
fn a_number_too_large_for_a_varint_is_written_as_the_largest() {
    let mut out = Vec::new();
    put_varint(&mut out, u64::MAX);
    assert_eq!(out, [0xff; 8]);
    assert_eq!(get_varint(&out), Some((MAX_VARINT, 8)));
    out.clear();
    put_varint(&mut out, MAX_VARINT + 1);
    assert_eq!(get_varint(&out), Some((MAX_VARINT, 8)));
}
