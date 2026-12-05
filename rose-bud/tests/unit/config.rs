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
