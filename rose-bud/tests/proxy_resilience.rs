//! What the client does when things go wrong around it: a server that falls silent,
//! an address that does not answer, a server that refuses the first flight, and what
//! happens to the outer connection when nobody uses the client any more.

mod common;

use common::proxy::*;
use common::*;
use rose_bud::rose_core::Destination;
use rose_bud::{BudClient, Error};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
use tokio::io::AsyncReadExt;

/// Sends `data`, closes the sending side and returns everything that comes back.
async fn round_trip(client: &BudClient, destination: &Destination, data: &[u8]) -> Vec<u8> {
    let mut stream = within("connect_tcp", client.connect_tcp(destination))
        .await
        .expect("connect_tcp");
    within("established", stream.established())
        .await
        .expect("established");
    let (mut send, mut recv) = stream.into_split();
    send.write_all(data).await.expect("write");
    send.finish().expect("finish");
    let mut back = Vec::new();
    within("read to end", recv.read_to_end(&mut back))
        .await
        .expect("read");
    back
}

/// A relay that forwards nothing in either direction while the flag is set.
async fn cuttable_relay(server: &ProxyServer) -> (Relay, Arc<AtomicBool>) {
    let cut = Arc::new(AtomicBool::new(false));
    let relay = Relay::start(server.addr, {
        let cut = cut.clone();
        move |_, _, _| !cut.load(Ordering::SeqCst)
    })
    .await;
    (relay, cut)
}

/// A server that lost its state (a restart) does not answer the old connection, and
/// QUIC's idle timer does not notice for as long as the client itself keeps sending:
/// keep-alives restart it. Without the watchdog every request of the next three
/// minutes went into the void.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_server_that_fell_silent_is_given_up() {
    let server = ProxyServer::start().await;
    let target = TcpTarget::start(TargetMode::Echo).await;
    let (relay, cut) = cuttable_relay(&server).await;
    let mut config = server.client_config_via(relay.addr);
    config.keep_alive = Some((Duration::from_secs(1), Duration::from_secs(1)));
    config.dead_peer_timeout = Some(Duration::from_secs(2));
    let client = BudClient::new(config).expect("client");
    let mut failures = client.failures();
    assert_eq!(
        round_trip(&client, &target.destination(), b"one").await,
        b"one"
    );
    assert!(failures.borrow_and_update().is_none());

    // The path goes dark. A request made now gets no answer; it must fail when the
    // tunnel is given up, not hang until QUIC's idle timeout (180 s).
    cut.store(true, Ordering::SeqCst);
    let started = Instant::now();
    let mut stream = client
        .connect_tcp(&target.destination())
        .await
        .expect("the tunnel still looks alive");
    let outcome = tokio::time::timeout(Duration::from_secs(8), stream.established()).await;
    let waited = started.elapsed();
    assert!(
        matches!(outcome, Ok(Err(_))),
        "the request neither failed nor succeeded within {waited:?}: {outcome:?}"
    );
    assert!(
        waited >= Duration::from_secs(1),
        "given up after {waited:?}"
    );
    assert!(client.connection().is_none(), "the tunnel is still current");
    // And it is reported as a connection that was there and broke.
    within("the report", failures.changed())
        .await
        .expect("a report");
    let failure = failures.borrow_and_update().clone().expect("a failure");
    assert!(failure.lost && !failure.timed_out, "{failure:?}");
    assert_eq!(failure.server, Some(relay.addr));
    assert_eq!(failure.ports, 1);
    assert!(failure.reason.contains("stopped answering"), "{failure:?}");

    // The path is back: the next request opens a new connection.
    cut.store(false, Ordering::SeqCst);
    assert_eq!(
        round_trip(&client, &target.destination(), b"two").await,
        b"two"
    );
    assert_eq!(client.connections_opened(), 2);

    // An idle client notices as well, through its keep-alives.
    cut.store(true, Ordering::SeqCst);
    let started = Instant::now();
    tokio::time::timeout(Duration::from_secs(8), async {
        while client.connection().is_some() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the idle tunnel was not given up");
    assert!(started.elapsed() >= Duration::from_secs(2));
    cut.store(false, Ordering::SeqCst);
    assert_eq!(
        round_trip(&client, &target.destination(), b"three").await,
        b"three"
    );
    assert_eq!(client.connections_opened(), 3);
}

/// A live but idle path must not trip the watchdog, with or without keep-alives.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_idle_tunnel_is_not_given_up() {
    let server = ProxyServer::start().await;
    let target = TcpTarget::start(TargetMode::Echo).await;
    for keep_alive in [
        Some((Duration::from_millis(500), Duration::from_millis(500))),
        None,
    ] {
        let mut config = server.client_config();
        config.keep_alive = keep_alive;
        config.transport.keep_alive_interval = None;
        config.dead_peer_timeout = Some(Duration::from_secs(1));
        let client = BudClient::new(config).expect("client");
        assert_eq!(
            round_trip(&client, &target.destination(), b"one").await,
            b"one"
        );
        tokio::time::sleep(Duration::from_secs(3)).await;
        assert!(client.connection().is_some(), "keep_alive {keep_alive:?}");
        assert_eq!(
            round_trip(&client, &target.destination(), b"two").await,
            b"two"
        );
        assert_eq!(client.connections_opened(), 1);
    }
}

/// Waits for the `index`-th server-side connection to end and returns why.
async fn closed_within(
    server: &ProxyServer,
    index: usize,
    limit: Duration,
) -> Option<quinn::ConnectionError> {
    let connection = server.connection(index).await;
    tokio::time::timeout(limit, connection.closed()).await.ok()
}

/// The tasks of a tunnel used to hold the client itself, so a client nobody had a
/// handle of any more kept its connection, and with keep-alives kept it forever.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_connection_closes_with_the_last_handle() {
    let server = ProxyServer::start().await;
    let target = TcpTarget::start(TargetMode::Echo).await;
    let config = || {
        let mut config = server.client_config();
        config.keep_alive = Some((Duration::from_secs(1), Duration::from_secs(1)));
        config.transport.max_idle_timeout = Duration::from_secs(4);
        config
    };

    // The client and its clone.
    let client = BudClient::new(config()).expect("client");
    within("handshake", client.connect())
        .await
        .expect("handshake");
    let clone = client.clone();
    drop(client);
    assert!(
        closed_within(&server, 0, Duration::from_millis(1500))
            .await
            .is_none()
    );
    drop(clone);
    let reason = closed_within(&server, 0, Duration::from_secs(2)).await;
    assert!(
        matches!(reason, Some(quinn::ConnectionError::ApplicationClosed(_))),
        "{reason:?}"
    );

    // A UDP session is a handle too: it can still send.
    let client = BudClient::new(config()).expect("client");
    within("handshake", client.connect())
        .await
        .expect("handshake");
    let session = client.udp_session();
    drop(client);
    assert!(
        closed_within(&server, 1, Duration::from_millis(1500))
            .await
            .is_none()
    );
    drop(session);
    let reason = closed_within(&server, 1, Duration::from_secs(2)).await;
    assert!(
        matches!(reason, Some(quinn::ConnectionError::ApplicationClosed(_))),
        "{reason:?}"
    );

    // And so is a relayed TCP connection, as a whole and in halves.
    let client = BudClient::new(config()).expect("client");
    let mut stream = client
        .connect_tcp(&target.destination())
        .await
        .expect("connect_tcp");
    drop(client);
    within("established", stream.established())
        .await
        .expect("established");
    let (mut send, mut recv) = stream.into_split();
    send.write_all(b"still here").await.expect("write");
    let mut echo = [0u8; 10];
    within("echo", recv.read_exact(&mut echo))
        .await
        .expect("read");
    assert_eq!(&echo, b"still here");
    drop(send);
    assert!(
        closed_within(&server, 2, Duration::from_millis(1500))
            .await
            .is_none()
    );
    drop(recv);
    let reason = closed_within(&server, 2, Duration::from_secs(2)).await;
    assert!(
        matches!(reason, Some(quinn::ConnectionError::ApplicationClosed(_))),
        "{reason:?}"
    );
}

/// A name may resolve to an address the server does not answer on (an AAAA record
/// for a server that listens on IPv4 only). The client used to try the first address
/// and nothing else, forever.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_next_address_is_tried_when_one_does_not_answer() {
    let server = ProxyServer::start().await;
    let target = TcpTarget::start(TargetMode::Echo).await;
    // An address that takes datagrams and never answers.
    let deaf = tokio::net::UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let deaf_addr = deaf.local_addr().unwrap();

    let mut config = server.client_config();
    config.server_addresses = vec![deaf_addr, server.addr];
    config.handshake_timeout = Duration::from_millis(300);
    let client = BudClient::new(config).expect("client");
    let mut failures = client.failures();
    assert!(failures.borrow_and_update().is_none());

    // The first attempt goes to the first address and times out...
    let first = within("first attempt", client.connect()).await;
    assert!(matches!(first, Err(Error::HandshakeTimeout)), "{first:?}");
    let failure = failures.borrow_and_update().clone().expect("a failure");
    assert_eq!(failure.server, Some(deaf_addr));
    assert!(failure.timed_out);
    // ...the next one goes to the next address.
    within("second attempt", client.connect())
        .await
        .expect("second attempt");
    assert_eq!(client.server_address(), Some(server.addr));
    assert_eq!(
        round_trip(&client, &target.destination(), b"hello").await,
        b"hello"
    );

    // The address that worked is the one that is used from now on.
    client.close();
    assert_eq!(
        round_trip(&client, &target.destination(), b"again").await,
        b"again"
    );
    assert_eq!(client.server_address(), Some(server.addr));
    assert_eq!(client.connections_opened(), 3);
    assert!(!failures.has_changed().unwrap(), "no further failure");

    // With the request in the first flight the application sees one failed request,
    // not a client that is stuck.
    let mut config = server.client_config();
    config.server_addresses = vec![deaf_addr, server.addr];
    config.handshake_timeout = Duration::from_millis(300);
    let client = BudClient::new(config).expect("client");
    let mut stream = client
        .connect_tcp(&target.destination())
        .await
        .expect("queued");
    assert!(within("first request", stream.established()).await.is_err());
    assert_eq!(
        round_trip(&client, &target.destination(), b"hello").await,
        b"hello"
    );
}

/// A wrong key gets no answer from a Bud server. The client reports what it tried and
/// that nothing came back, and the server counts what it turned away.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn failed_attempts_are_reported_on_both_sides() {
    let server = ProxyServer::start().await;
    let other = ProxyServer::start().await;
    assert_eq!(server.server.stats().flights_accepted, 0);

    // The key of another server.
    let mut config = server.client_config();
    config.server_public_key = other.public_key;
    config.handshake_timeout = Duration::from_millis(300);
    let client = BudClient::new(config).expect("client");
    let mut failures = client.failures();
    let outcome = within("attempt", client.connect()).await;
    assert!(
        matches!(outcome, Err(Error::HandshakeTimeout)),
        "{outcome:?}"
    );
    let failure = failures.borrow_and_update().clone().expect("a failure");
    assert_eq!(failure.server, Some(server.addr));
    assert!(failure.timed_out);
    assert!(!failure.reason.is_empty());
    let stats = server.server.stats();
    assert_eq!(stats.flights_accepted, 0);
    // With another deployment's key not even the mask comes off.
    assert!(stats.datagrams_dropped >= 1, "{stats:?}");
    assert_eq!(stats.datagrams_sent, 0, "a wrong key gets no answer");

    // A user the server does not know.
    let config = {
        let mut config = server.client_config_for(server.addr, rose_bud::UserKey::generate());
        config.handshake_timeout = Duration::from_millis(300);
        config
    };
    let stranger = BudClient::new(config).expect("client");
    assert!(within("attempt", stranger.connect()).await.is_err());
    let stats = server.server.stats();
    assert!(stats.flights_unauthenticated >= 1, "{stats:?}");
    assert_eq!(stats.datagrams_sent, 0);

    // The server's counters are those of its listeners.
    let good = BudClient::new(server.client_config()).expect("client");
    within("handshake", good.connect())
        .await
        .expect("handshake");
    let stats = server.server.stats();
    assert_eq!(stats.flights_accepted, 1);
    assert_eq!(stats, server.listener.stats());
    // A name that does not resolve is reported without an address.
    let mut config = server.client_config();
    config.server = rose_bud::rose_core::Endpoint::new("no-such-host.invalid", 443);
    let lost = BudClient::new(config).expect("client");
    let mut failures = lost.failures();
    assert!(within("attempt", lost.connect()).await.is_err());
    let failure = failures.borrow_and_update().clone().expect("a failure");
    assert_eq!(failure.server, None);
    assert!(!failure.timed_out);
}

/// A server may refuse the data of a first flight. Everything that was sent in it is
/// then sent again after the handshake: the application sees a request that took one
/// round trip longer, not one that failed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn requests_of_a_refused_first_flight_are_sent_again() {
    let server = ProxyServer::start_with(|config| config.accept_zero_rtt = false).await;
    let echo = TcpTarget::start(TargetMode::Echo).await;
    // A round trip of 100 ms, so that everything below is written before the server's
    // verdict arrives.
    let relay = DelayRelay::start(server.addr, Duration::from_millis(50)).await;

    // A request with early data, more data behind it, and the end of the stream.
    let client = BudClient::new(server.client_config_via(relay.addr)).expect("client");
    let stream = client
        .connect_tcp_with(&echo.destination(), b"early bytes")
        .await
        .expect("connect_tcp");
    let (mut send, mut recv) = stream.into_split();
    let more = pattern(200_000, 9);
    send.write_all(&more).await.expect("write");
    send.finish().expect("finish");
    let mut back = Vec::new();
    within("echo", recv.read_to_end(&mut back))
        .await
        .expect("read");
    assert_eq!(back.len(), 11 + more.len());
    assert_eq!(&back[..11], b"early bytes");
    assert_eq!(hash(&back[11..]), hash(&more));
    assert!(
        !within("handshake", client.connect())
            .await
            .expect("handshake"),
        "the server was meant to refuse the first flight"
    );
    // The destination was reached once: the first attempt never got that far.
    assert_eq!(echo.accepted(), 1);
    assert_eq!(client.connections_opened(), 1);
    // Later requests on the same connection are not affected.
    assert_eq!(
        round_trip(&client, &echo.destination(), b"later").await,
        b"later"
    );

    // Several requests in one first flight, one of them still being written to when
    // the verdict arrives, one abandoned before it.
    // A relay of its own: a `DelayRelay` answers to whoever sent last, and the client
    // above is still alive.
    let relay = DelayRelay::start(server.addr, Duration::from_millis(50)).await;
    let client = BudClient::new(server.client_config_via(relay.addr)).expect("client");
    let counting = TcpTarget::start(TargetMode::AnswerAfterFin).await;
    let mut finished = Vec::new();
    for index in 0..4usize {
        let stream = client
            .connect_tcp_with(&counting.destination(), &pattern(1000 + index, 1))
            .await
            .expect("connect_tcp");
        let (mut send, recv) = stream.into_split();
        send.finish().expect("finish");
        finished.push((index, send, recv));
    }
    let slow = client
        .connect_tcp(&echo.destination())
        .await
        .expect("connect_tcp");
    let (mut slow_send, mut slow_recv) = slow.into_split();
    let abandoned = client
        .connect_tcp_with(&echo.destination(), b"never mind")
        .await
        .expect("connect_tcp");
    let (mut abandoned_send, abandoned_recv) = abandoned.into_split();
    abandoned_send.reset();
    drop(abandoned_recv);
    let writer = tokio::spawn(async move {
        for round in 0..20u8 {
            slow_send.write_all(&[round; 500]).await.expect("write");
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        slow_send.finish().expect("finish");
    });
    for (index, _send, mut recv) in finished {
        let mut answer = Vec::new();
        within("answer", recv.read_to_end(&mut answer))
            .await
            .expect("read");
        assert_eq!(
            answer,
            format!("received {} bytes", 1000 + index).as_bytes()
        );
    }
    let mut back = Vec::new();
    within("slow echo", slow_recv.read_to_end(&mut back))
        .await
        .expect("read");
    writer.await.expect("writer");
    let expected: Vec<u8> = (0..20u8).flat_map(|round| [round; 500]).collect();
    assert_eq!(back, expected);
    assert!(!client.connect().await.expect("handshake"));
    assert_eq!(counting.accepted(), 4);

    // UDP: the first packet of a session travels in the first flight too.
    let udp = UdpEcho::start().await;
    let relay = DelayRelay::start(server.addr, Duration::from_millis(50)).await;
    let client = BudClient::new(server.client_config_via(relay.addr)).expect("client");
    let mut session = client.udp_session();
    session
        .send_to(b"first packet", &udp.destination())
        .await
        .expect("send_to");
    let (answer, _) = tokio::time::timeout(Duration::from_secs(3), session.recv_from())
        .await
        .expect("the packet of the refused first flight was not sent again")
        .expect("session");
    assert_eq!(&answer[..], b"first packet");
    assert_eq!(client.connections_opened(), 1);
}
