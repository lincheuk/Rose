//! Connection establishment on real loopback sockets: handshake, echo over streams and
//! datagrams, handshake payloads, and the clients a server must not answer.

mod common;

use bytes::Bytes;
use common::*;
use rose_bud::{
    BudCipher, BudConnector, BudConnectorConfig, BudHandshakeData, BudStats, BudUser, Error,
    ServerKeys, ServerSettings, UserKey,
};
use std::sync::Arc;
use std::time::Duration;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn handshake_then_stream_echo() {
    let server = EchoServer::start();
    let client = connect(server.client_config(server.addr)).await;

    assert_eq!(echo(&client.connection, b"hello bud").await, b"hello bud");
    let big = pattern(2 << 20, 7);
    assert_eq!(echo(&client.connection, &big).await, big);

    let accepted = server.accepted();
    assert_eq!(accepted.len(), 1);
    assert_eq!(accepted[0].user, "alice");
    assert!(accepted[0].client_hello.is_empty());
    assert!(accepted[0].zero_rtt);
    assert!(client.zero_rtt_accepted);
    assert!(client.server_settings.is_empty());

    let stats = server.listener.stats();
    assert_eq!(stats.flights_accepted, 1);
    assert_eq!(stats.datagrams_unmaskable, 0);
    assert_eq!(stats.incoming_ignored, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn datagram_echo() {
    let server = EchoServer::start();
    let client = connect(server.client_config(server.addr)).await;
    let connection = &client.connection;

    let max = connection.max_datagram_size().expect("datagrams enabled");
    assert!(max >= 1100, "datagram budget too small: {max}");
    for (i, len) in [1usize, 17, 500, 1100].into_iter().enumerate() {
        let payload = Bytes::from(pattern(len, i as u8));
        connection
            .send_datagram(payload.clone())
            .expect("send datagram");
        let back = within("datagram echo", connection.read_datagram())
            .await
            .expect("read datagram");
        assert_eq!(back, payload);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn both_ciphers_and_handshake_payloads() {
    let server = EchoServer::start_with(|config| {
        config.settings = ServerSettings::Dynamic(Arc::new(|user: &BudUser, hello: &[u8]| {
            let mut settings = user.name.as_bytes().to_vec();
            settings.push(b'/');
            settings.extend_from_slice(&hello[..hello.len().min(16)]);
            settings
        }));
    });
    for (cipher, hello) in [
        (BudCipher::Aes128Gcm, b"first hello".to_vec()),
        (
            BudCipher::ChaCha20Poly1305,
            pattern(rose_bud::MAX_CLIENT_HELLO, 3),
        ),
    ] {
        let mut config = server.client_config(server.addr);
        config.cipher = cipher;
        config.client_hello = hello.clone();
        let client = connect(config).await;

        let mut expected = b"alice/".to_vec();
        expected.extend_from_slice(&hello[..hello.len().min(16)]);
        assert_eq!(client.server_settings, expected);
        let data = pattern(100_000, 9);
        assert_eq!(echo(&client.connection, &data).await, data);

        let data = client
            .connection
            .handshake_data()
            .expect("handshake data")
            .downcast::<BudHandshakeData>()
            .expect("BudHandshakeData");
        assert_eq!(data.cipher, cipher);
        assert_eq!(data.peer_payload, expected);
        assert!(data.zero_rtt);
    }
    let accepted = server.accepted();
    assert_eq!(accepted.len(), 2);
    assert_eq!(accepted[0].client_hello, b"first hello");
    assert_eq!(
        accepted[1].client_hello,
        pattern(rose_bud::MAX_CLIENT_HELLO, 3)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn largest_handshake_payloads() {
    let settings = pattern(rose_bud::MAX_SERVER_SETTINGS, 5);
    let server = EchoServer::start_with(|config| {
        config.settings = ServerSettings::Static(settings.clone());
    });
    let mut config = server.client_config(server.addr);
    config.client_hello = pattern(rose_bud::MAX_CLIENT_HELLO, 6);
    let client = connect(config).await;
    assert_eq!(client.server_settings, settings);
    assert_eq!(echo(&client.connection, b"ping").await, b"ping");

    // Settings that do not fit make the server drop the attempt without an answer.
    let server = EchoServer::start_with(|config| {
        config.settings = ServerSettings::Dynamic(Arc::new(|_: &BudUser, _: &[u8]| {
            vec![0; rose_bud::MAX_SERVER_SETTINGS + 1]
        }));
    });
    let mut config = server.client_config(server.addr);
    config.handshake_timeout = Duration::from_millis(1500);
    let connecting = BudConnector::connect(config).await.expect("connect");
    assert!(matches!(
        connecting.established().await,
        Err(Error::HandshakeTimeout)
    ));
    assert_eq!(server.sent(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn several_connections_and_users() {
    let bob = UserKey::from_secret("0b9c3c0e-5f0a-4b53-9d7e-6d9f3d1a2b4c");
    let server = EchoServer::start_with(|config| {
        config.users.push(BudUser::new("bob", bob.clone()));
    });

    let first = connect(server.client_config(server.addr)).await;
    let second = connect(server.client_config(server.addr)).await;
    let third = connect(BudConnectorConfig::new(
        server.addr,
        server.public_key,
        bob.clone(),
    ))
    .await;
    // All three stay usable side by side.
    for (i, client) in [&first, &second, &third].into_iter().enumerate() {
        let data = pattern(10_000, i as u8);
        assert_eq!(echo(&client.connection, &data).await, data);
    }
    let users: Vec<String> = server.accepted().into_iter().map(|a| a.user).collect();
    assert_eq!(users, ["alice", "alice", "bob"]);

    // Both ends derive the same exporter output, and it differs between connections.
    let mut a = [0u8; 48];
    let mut b = [0u8; 48];
    first
        .connection
        .export_keying_material(&mut a, b"label", b"context")
        .expect("export");
    second
        .connection
        .export_keying_material(&mut b, b"label", b"context")
        .expect("export");
    assert_ne!(a, b);
    assert_ne!(a, [0u8; 48]);

    // Removing a user stops new connections, not existing ones.
    server
        .listener
        .set_users(vec![BudUser::new("alice", server.user_key.clone())])
        .expect("set users");
    assert_eq!(echo(&third.connection, b"still here").await, b"still here");
    let before = server.settled_sent(Duration::from_millis(300)).await;
    let mut config = BudConnectorConfig::new(server.addr, server.public_key, bob);
    config.handshake_timeout = Duration::from_millis(1500);
    let connecting = BudConnector::connect(config).await.expect("connect");
    assert!(matches!(
        connecting.established().await,
        Err(Error::HandshakeTimeout)
    ));
    // The remaining connections are idle, so anything sent would be an answer to bob.
    assert_eq!(server.sent(), before);
}

/// Runs a connection attempt that must fail, and checks that the server did not send a
/// single datagram in response.
async fn expect_silence(server: &EchoServer, mut config: BudConnectorConfig) {
    let before = server.listener.stats();
    assert_eq!(before.datagrams_sent, 0);
    config.handshake_timeout = Duration::from_millis(2500);
    let connecting = BudConnector::connect(config).await.expect("connect");
    // Give the attempt something to send besides the handshake.
    let _ = connecting.connection().open_bi().await;
    match connecting.established().await {
        Err(Error::HandshakeTimeout) => {}
        other => panic!("expected a handshake timeout, got {other:?}"),
    }
    let after = server.listener.stats();
    assert!(
        after.datagrams_received >= 2,
        "the client should have retransmitted its first flight: {after:?}"
    );
    assert_eq!(after.datagrams_sent, 0, "{after:?}");
    assert_eq!(after.flights_accepted, 0);
    assert!(server.accepted().is_empty());
}

/// The server's counters once every datagram it received has also been dropped.
///
/// A datagram is counted as received before the filter looks at it and as dropped
/// after, and the failed client may still be sending when its attempt is torn down, so
/// a snapshot can catch one datagram in between. The wait is bounded: a datagram that
/// was let through never becomes "dropped", and the caller's assertion then fails.
async fn settled_stats(server: &EchoServer) -> BudStats {
    let mut stats = server.listener.stats();
    for _ in 0..100 {
        if stats.datagrams_dropped == stats.datagrams_received {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
        stats = server.listener.stats();
    }
    stats
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unknown_user_gets_no_answer() {
    let server = EchoServer::start();
    let config = BudConnectorConfig::new(server.addr, server.public_key, UserKey::generate());
    expect_silence(&server, config).await;
    let stats = settled_stats(&server).await;
    assert!(stats.flights_unauthenticated >= 2, "{stats:?}");
    assert_eq!(
        stats.datagrams_dropped, stats.datagrams_received,
        "{stats:?}"
    );
    assert_eq!(stats.datagrams_sent, 0, "{stats:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wrong_server_key_gets_no_answer() {
    let server = EchoServer::start();
    let other = ServerKeys::generate().public_key();
    let config = BudConnectorConfig::new(server.addr, other, server.user_key.clone());
    expect_silence(&server, config).await;
    let stats = settled_stats(&server).await;
    // With the wrong public key even the mask and the Initial keys are wrong.
    assert_eq!(stats.flights_unauthenticated, 0, "{stats:?}");
    assert_eq!(
        stats.datagrams_dropped, stats.datagrams_received,
        "{stats:?}"
    );
    assert_eq!(stats.datagrams_sent, 0, "{stats:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn removed_user_gets_no_answer() {
    let server = EchoServer::start();
    server
        .listener
        .set_users(vec![BudUser::new("carol", UserKey::generate())])
        .expect("set users");
    let config = server.client_config(server.addr);
    expect_silence(&server, config).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn configuration_errors() {
    let keys = ServerKeys::generate();
    let user = UserKey::generate();
    let addr = "127.0.0.1:9".parse().unwrap();

    let mut config = BudConnectorConfig::new(addr, keys.public_key(), user.clone());
    config.client_hello = vec![0; rose_bud::MAX_CLIENT_HELLO + 1];
    assert!(matches!(
        BudConnector::connect(config).await,
        Err(Error::Config(_))
    ));

    // A low-order point can never complete a handshake.
    let low_order = rose_bud::ServerPublicKey::from_bytes([0u8; 32]);
    let config = BudConnectorConfig::new(addr, low_order, user.clone());
    assert!(matches!(
        BudConnector::connect(config).await,
        Err(Error::InvalidKey)
    ));

    let bind = "127.0.0.1:0".parse().unwrap();
    let no_users = rose_bud::BudListenerConfig::new(ServerKeys::generate(), Vec::new());
    assert!(matches!(
        rose_bud::BudListener::bind(bind, no_users),
        Err(Error::MissingUsers)
    ));
    let twice = vec![
        BudUser::new("a", user.clone()),
        BudUser::new("b", user.clone()),
    ];
    assert!(matches!(
        rose_bud::BudListener::bind(
            bind,
            rose_bud::BudListenerConfig::new(ServerKeys::generate(), twice)
        ),
        Err(Error::DuplicateUser)
    ));
    let mut small =
        rose_bud::BudListenerConfig::new(ServerKeys::generate(), vec![BudUser::new("a", user)]);
    small.transport.max_concurrent_bidi_streams = 1;
    assert!(matches!(
        rose_bud::BudListener::bind(bind, small),
        Err(Error::Config(_))
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn connection_survives_a_new_client_address() {
    let server = EchoServer::start();
    let relay = Relay::transparent(server.addr).await;
    let client = connect(server.client_config(relay.addr)).await;
    assert_eq!(echo(&client.connection, b"before").await, b"before");
    let server_side = server.connection(0);
    let old_address = server_side.remote_address();

    // The client's packets now reach the server from another port. The server recognises
    // the connection by its connection id and follows it (QUIC connection migration).
    relay.rebind();
    tokio::time::sleep(Duration::from_millis(50)).await;
    let data = pattern(200_000, 4);
    assert_eq!(echo(&client.connection, &data).await, data);
    within("migration", async {
        while server_side.remote_address() == old_address {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    assert_eq!(echo(&client.connection, b"after").await, b"after");
    assert_eq!(server.accepted().len(), 1);
    assert_eq!(server.listener.stats().datagrams_unmaskable, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ipv6_loopback_if_available() {
    let keys = ServerKeys::generate();
    let public_key = keys.public_key();
    let user = UserKey::generate();
    let config = rose_bud::BudListenerConfig::new(keys, vec![BudUser::new("alice", user.clone())]);
    let listener = match rose_bud::BudListener::bind("[::1]:0".parse().unwrap(), config) {
        Ok(listener) => Arc::new(listener),
        Err(error) => {
            // Shown with `--nocapture`. Without IPv6 on this machine there is nothing to test.
            println!("SKIPPED: no IPv6 loopback here ({error})");
            return;
        }
    };
    let server = tokio::spawn({
        let listener = listener.clone();
        async move {
            let incoming = listener.accept().await.expect("incoming");
            let (mut send, mut recv) = incoming.connection.accept_bi().await.expect("stream");
            let data = recv.read_to_end(1 << 20).await.expect("read");
            send.write_all(&data).await.expect("write");
            send.finish().expect("finish");
            incoming.connection.closed().await;
        }
    });
    let client = connect(BudConnectorConfig::new(
        listener.local_addr(),
        public_key,
        user,
    ))
    .await;
    assert!(client.connection.remote_address().is_ipv6());
    let data = pattern(100_000, 8);
    assert_eq!(echo(&client.connection, &data).await, data);
    client.connection.close(0u32.into(), b"");
    within("server task", server).await.expect("server task");
}

/// How often a client was asked for another acknowledgement frequency while it
/// exchanged `len` bytes with a server that has the given threshold.
async fn frequency_requests(threshold: Option<u32>, len: usize) -> u64 {
    let server = EchoServer::start_with(|config| {
        config.transport.ack_eliciting_threshold = threshold;
    });
    let client = connect(server.client_config(server.addr)).await;
    let data = pattern(len, 7);
    assert_eq!(echo(&client.connection, &data).await, data);
    client.connection.stats().frame_rx.ack_frequency
}

/// The threshold reaches the peer as an ACK_FREQUENCY frame, and only when it is set.
/// What the peer then saves in acknowledgements depends on how packets arrive (on
/// loopback they come in batches that are acknowledged once each anyway), so that is
/// measured on a paced link by the benchmark and not here.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_acknowledgement_threshold_is_sent_to_the_peer() {
    assert_eq!(frequency_requests(None, 256 << 10).await, 0);
    assert!(frequency_requests(Some(10), 256 << 10).await >= 1);
}
