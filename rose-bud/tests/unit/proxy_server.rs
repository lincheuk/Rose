use super::*;

#[test]
fn brutal_rate_is_the_declared_rate_under_the_limits() {
    // The client's declared receive rate alone.
    assert_eq!(brutal_send_rate(5_000_000, None, None), Some(5_000_000));
    // Capped by the server-wide and the per-user limit.
    assert_eq!(
        brutal_send_rate(5_000_000, Some(2_000_000), None),
        Some(2_000_000)
    );
    assert_eq!(
        brutal_send_rate(5_000_000, Some(2_000_000), Some(1_000_000)),
        Some(1_000_000)
    );
    assert_eq!(
        brutal_send_rate(500_000, Some(2_000_000), Some(1_000_000)),
        Some(500_000)
    );
    // A zero limit is no limit.
    assert_eq!(
        brutal_send_rate(5_000_000, Some(0), Some(0)),
        Some(5_000_000)
    );
    // Whatever a client declares and whatever the limits say, never more than 10 Gbit/s.
    assert_eq!(
        brutal_send_rate(u64::MAX, None, None),
        Some(MAX_BRUTAL_RATE)
    );
    assert_eq!(
        brutal_send_rate(u64::MAX, Some(u64::MAX), Some(2_000_000_000)),
        Some(1_250_000_000)
    );
}

/// A limit says what a connection may get, not what its path carries: a client that
/// declared no rate is not sent to at the limit, it gets no fixed rate at all.
#[test]
fn limits_are_not_targets_for_clients_that_declared_nothing() {
    assert_eq!(brutal_send_rate(0, Some(2_000_000), None), None);
    assert_eq!(brutal_send_rate(0, None, Some(1_000_000)), None);
    assert_eq!(brutal_send_rate(0, Some(2_000_000), Some(1_000_000)), None);
    assert_eq!(brutal_send_rate(0, None, None), None);
    assert_eq!(brutal_send_rate(0, Some(0), Some(0)), None);
}

#[test]
fn configuration_is_validated() {
    let keys = ServerKeys::generate();
    let listen = Endpoint::new("127.0.0.1", 0);
    let user = BudUser::new("alice", crate::UserKey::generate());
    assert!(matches!(
        BudServer::new(BudServerConfig::new(
            listen.clone(),
            keys.clone(),
            Vec::new()
        )),
        Err(Error::MissingUsers)
    ));
    let mut config = BudServerConfig::new(listen.clone(), keys.clone(), vec![user.clone()]);
    config.flow_table_size = MAX_FLOW_TABLE_SIZE + 1;
    assert!(matches!(BudServer::new(config), Err(Error::Config(_))));
    let mut config = BudServerConfig::new(listen.clone(), keys.clone(), vec![user.clone()]);
    config.max_udp_sessions = 0;
    assert!(matches!(BudServer::new(config), Err(Error::Config(_))));
    let mut config = BudServerConfig::new(listen.clone(), keys.clone(), vec![user.clone()]);
    config.response_padding = 4096;
    assert!(BudServer::new(config).is_ok());
    let mut config = BudServerConfig::new(listen.clone(), keys.clone(), vec![user.clone()]);
    config.response_padding = 4097;
    assert!(matches!(BudServer::new(config), Err(Error::Config(_))));
    // The same user twice, at the start and later.
    assert!(matches!(
        BudServer::new(BudServerConfig::new(
            listen.clone(),
            keys.clone(),
            vec![user.clone(), user.clone()]
        )),
        Err(Error::DuplicateUser)
    ));
    // A port set next to a port the system is to pick: no client could know the set.
    let ports = crate::PortSet::parse("20000-20002").unwrap();
    let config = BudServerConfig::new(listen.clone(), keys.clone(), vec![user.clone()])
        .with_hop_ports(Some(ports.clone()));
    assert!(matches!(BudServer::new(config), Err(Error::Config(_))));
    let config = BudServerConfig::new(
        Endpoint::new("127.0.0.1", 4433),
        keys.clone(),
        vec![user.clone()],
    )
    .with_hop_ports(Some(ports));
    assert!(BudServer::new(config).is_ok());

    let server = BudServer::new(BudServerConfig::new(listen, keys, vec![user.clone()])).unwrap();
    assert!(matches!(
        server.update_users(Vec::new()),
        Err(Error::MissingUsers)
    ));
    // Also without a listener that would check.
    assert!(matches!(
        server.update_users(vec![user.clone(), user.clone()]),
        Err(Error::DuplicateUser)
    ));
    assert!(server.update_users(vec![user]).is_ok());
}

#[test]
fn rates_below_the_lowest_brutal_rate_are_rejected() {
    let config = || {
        BudServerConfig::new(
            Endpoint::new("127.0.0.1", 0),
            ServerKeys::generate(),
            vec![BudUser::new("alice", crate::UserKey::generate())],
        )
    };
    let lowest = crate::MIN_BRUTAL_RATE;
    // No cap, a cap of zero (no cap either) and the lowest rate are fine.
    for max_send in [None, Some(0), Some(lowest), Some(12_500_000)] {
        assert!(BudServer::new(config().with_max_send_rate(max_send)).is_ok());
    }
    for recv in [0, lowest, 12_500_000] {
        assert!(BudServer::new(config().with_recv_rate(recv)).is_ok());
    }
    for rate in [1, 62_500, lowest - 1] {
        for config in [
            config().with_max_send_rate(Some(rate)),
            config().with_recv_rate(rate),
            // Whether the server runs Brutal or not: the receive rate is for the
            // clients' Brutal.
            config()
                .with_congestion(CongestionControl::Brutal)
                .with_max_send_rate(Some(rate)),
        ] {
            let Err(Error::Config(message)) = BudServer::new(config) else {
                panic!("{rate} was accepted");
            };
            assert!(
                message.ends_with("the lowest rate is 0.525 Mbit/s (65536 bytes per second)"),
                "{message}"
            );
        }
    }
    // A user's limit can change while the server runs and is not refused: Brutal
    // paces such a connection at the lowest rate.
    let mut limited = config();
    limited.users[0].send_rate_limit = Some(1000);
    assert!(BudServer::new(limited).is_ok());
    assert_eq!(brutal_send_rate(5_000_000, None, Some(1000)), Some(1000));
}

#[test]
fn settings_reflect_the_configuration() {
    let config = BudServerConfig::new(
        Endpoint::new("127.0.0.1", 0),
        ServerKeys::generate(),
        vec![BudUser::new("alice", crate::UserKey::generate())],
    )
    .with_udp_enabled(false)
    .with_recv_rate(7_000_000)
    .with_quic_advice(QuicPolicy::Block);
    let server = BudServer::new(config).unwrap();
    assert_eq!(
        server.settings(),
        Settings {
            udp: false,
            rx_rate: 7_000_000,
            flow_table_size: DEFAULT_FLOW_TABLE_SIZE,
            quic: QuicPolicy::Block,
        }
    );
}
