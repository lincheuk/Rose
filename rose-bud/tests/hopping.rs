//! Port hopping: a client that changes between the ports of a server's set, and leaves
//! a port that stopped answering, without QUIC noticing either.

mod common;

use common::hoprelay::*;
use common::proxy::*;
use common::*;
use rose_bud::{BudClient, BudConnector, HopConfig, HopStats};
use std::collections::HashSet;
use std::time::{Duration, Instant};
use tokio::io::AsyncReadExt;

/// One-way delay of the relay.
const DELAY: Duration = Duration::from_millis(5);

fn millis(millis: u64) -> Duration {
    Duration::from_millis(millis)
}

/// A hop configuration for the ports of `relay`: no schedule, `silence` as threshold.
fn hop(relay: &HopRelay, silence: Duration) -> HopConfig {
    let mut hop = HopConfig::new(relay.ports());
    hop.interval = None;
    hop.silence = Some(silence);
    hop
}

async fn changes_are_invisible(nat: Nat) {
    let server = EchoServer::start_ports(8, |_| {});
    assert_eq!(server.listener.stats().ports, 8);
    let relay = HopRelay::start(server.ports.clone(), nat, DELAY).await;
    let mut config = server.client_config(relay.addr);
    let mut hop = HopConfig::new(relay.ports());
    hop.interval = Some((millis(200), millis(300)));
    config.hop = Some(hop);
    let client = connect(config).await;

    let data = pattern(64 << 10, 1);
    let started = Instant::now();
    let mut echoed = 0;
    while client.hop_stats().unwrap().scheduled < 10 || echoed < (4 << 20) {
        assert_eq!(echo(&client.connection, &data).await, data);
        echoed += data.len();
        tokio::time::sleep(millis(5)).await;
        assert!(started.elapsed() < Duration::from_secs(60), "{nat:?}");
    }

    let stats = client.hop_stats().unwrap();
    assert_eq!((stats.silence, stats.unacked), (0, 0), "{nat:?}: {stats:?}");
    assert!(relay.ports().contains(stats.current_port));
    // The server saw one client address and never had a path to validate.
    let server_side = server.connection(0);
    assert_eq!(server_side.remote_address(), server.accepted()[0].remote);
    assert_eq!(server_side.stats().frame_tx.path_challenge, 0, "{nat:?}");
    assert_eq!(client.connection.stats().frame_tx.path_challenge, 0);
    assert_eq!(server.accepted().len(), 1);
    // Data went over several ports, in both directions.
    assert!(relay.ports_used(Way::Up).len() >= 3, "{nat:?}");
    assert!(relay.ports_used(Way::Down).len() >= 3, "{nat:?}");
    // A change of port costs next to nothing: no burst of losses around it.
    let path = client.connection.stats().path;
    assert!(
        path.lost_packets * 100 <= path.sent_packets,
        "{nat:?}: {} of {} packets lost",
        path.lost_packets,
        path.sent_packets
    );
    // Clients on another port than the first are remembered, and only those.
    assert!(server.listener.stats().reply_ports <= 1);
    assert_eq!(server.listener.stats().reply_ports_evicted, 0);
}

/// The server listens on eight ports and the client changes port every 200 to 300 ms
/// under traffic: QUIC sees one path on both sides.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn port_changes_are_invisible_to_quic() {
    changes_are_invisible(Nat::Plain).await;
}

/// The same behind an address mapping that only admits server ports the client has
/// sent to: the server never answers from a port the client did not use.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn port_changes_pass_a_port_restricted_mapping() {
    changes_are_invisible(Nat::Restricted).await;
}

/// Once the client moved to a port, the server's datagrams come from that port.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn replies_leave_from_the_port_last_heard() {
    let server = EchoServer::start_ports(6, |_| {});
    let relay = HopRelay::start(server.ports.clone(), Nat::Plain, DELAY).await;
    let mut config = server.client_config(relay.addr);
    let mut hop = HopConfig::new(relay.ports());
    hop.interval = Some((millis(900), millis(1100)));
    config.hop = Some(hop);
    let client = connect(config).await;
    let data = pattern(8 << 10, 2);
    let started = Instant::now();
    while client.hop_stats().unwrap().scheduled < 4 {
        assert_eq!(echo(&client.connection, &data).await, data);
        tokio::time::sleep(millis(10)).await;
        assert!(started.elapsed() < Duration::from_secs(30));
    }

    // A datagram from the server is judged when everything the client sent in the
    // 300 ms before it went to one port: then it came from that port.
    let log = relay.log();
    let window = millis(300);
    let (mut judged, mut ports) = (0, HashSet::new());
    for down in log.iter().filter(|seen| seen.way == Way::Down) {
        let mut before = log.iter().filter(|seen| {
            seen.way == Way::Up && seen.at <= down.at && seen.at + window >= down.at
        });
        let Some(first) = before.next() else {
            continue;
        };
        if before.all(|seen| seen.port == first.port) {
            assert_eq!(down.port, first.port, "at {:?}", down.at);
            judged += 1;
            ports.insert(down.port);
        }
    }
    assert!(judged > 100, "only {judged} datagrams could be judged");
    assert!(ports.len() >= 2, "replies were only seen on {ports:?}");
}

/// The port in use is blocked in mid-conversation. The client leaves it, traffic goes
/// on in the same connection, and the port is not gone back to.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_dead_port_is_left() {
    let silence = Duration::from_secs(1);
    let server = EchoServer::start_ports(4, |_| {});
    let relay = HopRelay::start(server.ports.clone(), Nat::Plain, DELAY).await;
    let mut config = server.client_config(relay.addr);
    config.hop = Some(hop(&relay, silence));
    let client = connect(config).await;
    let data = pattern(2000, 3);
    assert_eq!(echo(&client.connection, &data).await, data);
    assert_eq!(client.hop_stats().unwrap().changes(), 0);

    let dead = relay.block_current(Block::Both);
    let blocked_at = relay.elapsed();
    let started = Instant::now();
    assert_eq!(echo(&client.connection, &data).await, data);
    let resumed = started.elapsed();
    assert!(resumed >= silence, "resumed after {resumed:?}");
    assert!(resumed < 5 * silence, "resumed after {resumed:?}");
    let stats = client.hop_stats().unwrap();
    assert_eq!(
        (stats.silence, stats.unacked, stats.scheduled),
        (1, 0, 0),
        "{stats:?}"
    );
    assert_ne!(relay.index_of(stats.current_port), dead);

    // From here on the dead port gets nothing.
    let left_at = relay.elapsed();
    for _ in 0..20 {
        assert_eq!(echo(&client.connection, &data).await, data);
    }
    assert_eq!(client.hop_stats().unwrap().changes(), 1);
    let late = relay
        .log()
        .iter()
        .filter(|seen| seen.way == Way::Up && seen.port == dead && seen.at > left_at)
        .count();
    assert_eq!(late, 0);
    assert!(
        relay
            .log()
            .iter()
            .any(|seen| seen.port == dead && !seen.forwarded && seen.at >= blocked_at)
    );
    // The connection is the one that was there before.
    assert_eq!(server.accepted().len(), 1);
    assert!(client.connection.close_reason().is_none());
}

async fn pauses_are_not_silence(nat: Nat) {
    let silence = Duration::from_secs(1);
    let server = EchoServer::start_ports(4, |_| {});
    let relay = HopRelay::start(server.ports.clone(), nat, DELAY).await;
    let mut config = server.client_config(relay.addr);
    config.hop = Some(hop(&relay, silence));
    let client = connect(config).await;
    for round in 0..5u8 {
        // Longer than the threshold: what was sent last before the pause (the
        // client's acknowledgement) is never answered.
        tokio::time::sleep(silence * 2 + millis(200)).await;
        let requests = (0..5u8).map(|index| {
            let connection = client.connection.clone();
            async move {
                let data = pattern(900, round * 5 + index);
                assert_eq!(echo(&connection, &data).await, data);
            }
        });
        for request in requests.map(tokio::spawn).collect::<Vec<_>>() {
            request.await.expect("request");
        }
    }
    let stats = client.hop_stats().unwrap();
    assert_eq!(stats.changes(), 0, "{nat:?}: {stats:?}");
    assert_eq!(server.connection(0).stats().frame_tx.path_challenge, 0);
}

/// Request and response traffic with pauses in between leaves a healthy port alone.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_pause_is_not_silence() {
    pauses_are_not_silence(Nat::Plain).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_pause_is_not_silence_behind_a_symmetric_mapping() {
    pauses_are_not_silence(Nat::Symmetric).await;
}

/// The first port the client picks does not answer. The first flight is sent again to
/// another port and the handshake completes, with the request of the first flight
/// served once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_dead_first_port_does_not_fail_the_handshake() {
    for early_data in [false, true] {
        let server = EchoServer::start_ports(4, |_| {});
        let relay = HopRelay::start(server.ports.clone(), Nat::Plain, DELAY).await;
        relay.block(2, Block::Both);
        let mut config = server.client_config(relay.addr);
        let mut hop = HopConfig::new(relay.ports());
        hop.interval = None;
        hop.first_port = Some(relay.front[2]);
        config.hop = Some(hop);

        let started = Instant::now();
        let connecting = BudConnector::connect(config).await.expect("connect");
        let request = pattern(600, 4);
        let early = if early_data {
            let (mut send, recv) = connecting.connection().open_bi().await.expect("open");
            send.write_all(&request).await.expect("write");
            send.finish().expect("finish");
            Some(recv)
        } else {
            None
        };
        let client = within("handshake", connecting.established())
            .await
            .expect("handshake");
        let took = started.elapsed();
        assert!(
            took < Duration::from_secs(6),
            "early data {early_data}: {took:?}"
        );
        assert!(
            took >= Duration::from_secs(2),
            "early data {early_data}: {took:?}"
        );
        let stats = client.hop_stats().unwrap();
        assert_eq!((stats.silence, stats.scheduled), (1, 0), "{stats:?}");
        assert_ne!(stats.current_port, relay.front[2]);

        if let Some(mut recv) = early {
            let response = within("early response", recv.read_to_end(1 << 20))
                .await
                .expect("read");
            assert_eq!(response, request);
            assert!(client.zero_rtt_accepted);
        }
        let data = pattern(3000, 5);
        assert_eq!(echo(&client.connection, &data).await, data);
        // The first flight that arrived was the first one the server saw.
        let stats = server.listener.stats();
        assert_eq!(stats.flights_accepted, 1);
        assert_eq!(stats.flights_replayed, 0);
        assert_eq!(server.accepted().len(), 1);
    }
}

/// Behind a mapping that gives the client another source port for every server port
/// (or a redirect rule on the server's host), every change of port is a migration for
/// the server. It costs a path validation and works.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_symmetric_mapping_turns_changes_into_migrations() {
    let server = EchoServer::start_ports(4, |_| {});
    let relay = HopRelay::start(server.ports.clone(), Nat::Symmetric, DELAY).await;
    let mut config = server.client_config(relay.addr);
    let mut hop = HopConfig::new(relay.ports());
    hop.interval = Some((millis(500), millis(700)));
    config.hop = Some(hop);
    let client = connect(config).await;
    let server_side = server.connection(0);
    let data = pattern(16 << 10, 6);
    let mut addresses = HashSet::new();
    let started = Instant::now();
    while client.hop_stats().unwrap().scheduled < 5 {
        assert_eq!(echo(&client.connection, &data).await, data);
        addresses.insert(server_side.remote_address());
        tokio::time::sleep(millis(20)).await;
        assert!(started.elapsed() < Duration::from_secs(30));
    }
    assert_eq!(echo(&client.connection, &data).await, data);
    addresses.insert(server_side.remote_address());
    assert!(addresses.len() >= 2, "{addresses:?}");
    assert!(server_side.stats().frame_tx.path_challenge > 0);
    assert_eq!(server.accepted().len(), 1);
}

/// The same client against one listening port that all ports of the set are
/// redirected to.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_client_hops_against_a_redirect_to_one_port() {
    let server = EchoServer::start();
    let relay = HopRelay::start_funnel(server.addr, 4, Nat::Symmetric, DELAY).await;
    let mut config = server.client_config(relay.addr);
    let mut hop = HopConfig::new(relay.ports());
    hop.interval = Some((millis(500), millis(700)));
    config.hop = Some(hop);
    let client = connect(config).await;
    let data = pattern(16 << 10, 7);
    let started = Instant::now();
    while client.hop_stats().unwrap().scheduled < 4 {
        assert_eq!(echo(&client.connection, &data).await, data);
        tokio::time::sleep(millis(20)).await;
        assert!(started.elapsed() < Duration::from_secs(30));
    }
    assert_eq!(echo(&client.connection, &data).await, data);
    assert!(relay.ports_used(Way::Up).len() >= 2);
    assert_eq!(server.listener.stats().ports, 1);
    assert_eq!(server.accepted().len(), 1);
}

/// The server answers nothing it cannot authenticate on any of its ports, and a
/// client with a port set takes nothing from a port outside the set.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_port_is_silent() {
    let server = EchoServer::start_ports(3, |_| {});
    let probe = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut lcg = Lcg(7);
    for port in &server.ports {
        for len in [1, 20, 64, 1200, 1350] {
            probe.send_to(&lcg.bytes(len), port).await.unwrap();
        }
    }
    tokio::time::sleep(millis(300)).await;
    let stats = server.listener.stats();
    assert_eq!(stats.datagrams_received, 15);
    assert_eq!(stats.datagrams_dropped, 15);
    assert_eq!(stats.datagrams_sent, 0);
    assert_eq!(stats.reply_ports, 0);
    let mut buf = [0u8; 64];
    assert!(
        tokio::time::timeout(millis(200), probe.recv_from(&mut buf))
            .await
            .is_err(),
        "a port answered"
    );

    // A connected client: what its own server sends from a port that is not in the
    // client's set does not reach QUIC. The client's set is the first two ports; the
    // datagram is a copy of a real one of this connection.
    let relay = HopRelay::start(server.ports.clone(), Nat::Plain, DELAY).await;
    let mut config = server.client_config(relay.addr);
    let two = format!("{},{}", relay.front[0], relay.front[1]);
    let mut hop = HopConfig::new(rose_bud::PortSet::parse(&two).unwrap());
    hop.interval = Some((millis(200), millis(300)));
    config.hop = Some(hop);
    let client = connect(config).await;
    let data = pattern(4000, 8);
    let started = Instant::now();
    while client.hop_stats().unwrap().scheduled < 3 {
        assert_eq!(echo(&client.connection, &data).await, data);
        tokio::time::sleep(millis(20)).await;
        assert!(started.elapsed() < Duration::from_secs(30));
    }
    // The third port of the relay never carried anything.
    assert_eq!(relay.ports_used(Way::Up), [0, 1]);
}

fn rule_changes(stats: Option<HopStats>) -> u64 {
    stats.map_or(0, |stats| stats.silence + stats.unacked)
}

/// A relayed TCP transfer of ten seconds whose port is blocked after two: the transfer
/// completes in the same tunnel with the right content, whichever direction of the
/// port was blocked.
async fn transfer_survives_a_block(upload: bool, block: Block, silence: Duration) {
    transfer_survives(upload, block, silence, false).await;
}

/// With `rebind`, the server sees the client at another address from the first second
/// on, as after a new address mapping on the client's path.
async fn transfer_survives(upload: bool, block: Block, silence: Duration, rebind: bool) {
    let what = format!("upload {upload}, {block:?}, silence {silence:?}, rebind {rebind}");
    let rate = 600 << 10;
    let total: usize = 4 << 20;
    let server = ProxyServer::start_ports(4, |_| {}).await;
    let relay =
        HopRelay::start_limited(server.ports.clone(), Nat::Restricted, millis(10), rate).await;
    let target = TcpTarget::start(if upload {
        TargetMode::Sink
    } else {
        TargetMode::Source(total)
    })
    .await;
    let mut config = server.client_config_via(relay.addr);
    config.hop = Some(hop(&relay, silence));
    let client = BudClient::new(config).expect("client");
    let stream = within("connect_tcp", client.connect_tcp(&target.destination()))
        .await
        .expect("connect_tcp");
    let (mut send, mut recv) = stream.into_split();

    // Block the port in use when a quarter went through, and watch for the longest
    // time without progress.
    let blocker = async {
        tokio::time::sleep(Duration::from_secs(1)).await;
        if rebind {
            relay.rebind();
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
        (relay.block_current(block), relay.elapsed())
    };
    let transfer = async {
        let mut longest = Duration::ZERO;
        let mut last = Instant::now();
        if upload {
            let chunk = pattern(16 << 10, 9);
            let mut sent = 0;
            while sent < total {
                within("write", send.write_all(&chunk))
                    .await
                    .expect("write");
                sent += chunk.len();
                longest = longest.max(last.elapsed());
                last = Instant::now();
            }
            send.finish().expect("finish");
            within("the target has everything", async {
                while target.connection(0).total < total as u64 {
                    tokio::time::sleep(millis(20)).await;
                }
            })
            .await;
        } else {
            send.finish().expect("finish");
            let expected = pattern(64 << 10, 11);
            let mut buffer = vec![0u8; 16 << 10];
            let mut received = 0;
            while received < total {
                let len = within("read", recv.read(&mut buffer)).await.expect("read");
                let Some(len) = len else {
                    panic!("{what}: the stream ended after {received} bytes");
                };
                for (offset, byte) in buffer[..len].iter().enumerate() {
                    assert_eq!(*byte, expected[(received + offset) % expected.len()]);
                }
                received += len;
                longest = longest.max(last.elapsed());
                last = Instant::now();
            }
        }
        longest
    };
    let ((dead, blocked_at), longest) = tokio::join!(blocker, transfer);
    // The longest time the relay carried nothing in the direction of the data. (What
    // the application sees says less about an upload: its writes complete whenever
    // the server extends the stream's credit, megabytes at a time.)
    let way = if upload { Way::Up } else { Way::Down };
    let mut stall = Duration::ZERO;
    let mut last = blocked_at;
    for seen in relay.log() {
        if seen.way == way && seen.forwarded && seen.at >= blocked_at {
            stall = stall.max(seen.at - last);
            last = seen.at;
        }
    }

    let stats = client.hop_stats();
    // Shown with `--nocapture`.
    println!("{what}: nothing carried for {stall:?}, no progress for {longest:?}, {stats:?}");
    assert_eq!(client.connections_opened(), 1, "{what}");
    assert!(rule_changes(stats) >= 1, "{what}: {stats:?}");
    assert!(rule_changes(stats) <= 2, "{what}: {stats:?}");
    assert_ne!(relay.index_of(stats.unwrap().current_port), dead, "{what}");
    // A sender is back after the silence it waits for, one look of the acknowledgement
    // rule and a round trip. A receiver first has to send the probe that nothing
    // answers: up to a second and a half more.
    let bound = silence + Duration::from_millis(if upload { 1500 } else { 3000 });
    assert!(stall < bound, "{what}: nothing carried for {stall:?}");
    // The server noticed the move and said so with a probe of its own (no UDP is
    // relayed here, so every datagram is a probe).
    let received = client.connection().expect("tunnel").stats().frame_rx;
    assert!(received.datagram >= 1, "{what}: no probe from the server");
    assert_eq!(server.connection_count(), 1, "{what}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_download_survives_a_blocked_port() {
    transfer_survives_a_block(false, Block::Both, millis(600)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_download_survives_a_port_blocked_towards_the_server() {
    transfer_survives_a_block(false, Block::Up, millis(600)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_download_survives_a_port_blocked_towards_the_client() {
    transfer_survives_a_block(false, Block::Down, millis(600)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_upload_survives_a_blocked_port() {
    transfer_survives_a_block(true, Block::Both, millis(600)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_upload_survives_a_port_blocked_towards_the_server() {
    transfer_survives_a_block(true, Block::Up, millis(600)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_upload_survives_a_port_blocked_towards_the_client() {
    transfer_survives_a_block(true, Block::Down, millis(600)).await;
}

/// A client whose address changed during a transfer opens no stream that would tell
/// the server so. The server follows it all the same: when the port is blocked
/// afterwards, the transfer continues as fast as without the change of address, and
/// the server's probe says that it noticed the change of port.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_download_survives_a_blocked_port_after_a_change_of_address() {
    transfer_survives(false, Block::Both, millis(600), true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_upload_survives_a_blocked_port_after_a_change_of_address() {
    transfer_survives(true, Block::Both, millis(600), true).await;
}

/// Once with the thresholds a client has by default.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_blocked_port_does_not_end_the_tunnel() {
    transfer_survives_a_block(false, Block::Up, Duration::from_secs(2)).await;
}

/// Sends `data` through the proxy to an echo target and returns what comes back.
async fn round_trip(client: &BudClient, target: &TcpTarget, data: &[u8]) -> Vec<u8> {
    let mut stream = within("connect_tcp", client.connect_tcp(&target.destination()))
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

/// A server that is gone is not a dead port: the client tries other ports for a
/// while, then gives the tunnel up as it does without a port set, and the next request
/// opens a new one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_dead_server_is_still_given_up() {
    let server = ProxyServer::start_ports(4, |_| {}).await;
    let relay = HopRelay::start(server.ports.clone(), Nat::Plain, DELAY).await;
    let target = TcpTarget::start(TargetMode::Echo).await;
    let mut config = server.client_config_via(relay.addr);
    config.hop = Some(hop(&relay, millis(500)));
    config.dead_peer_timeout = Some(Duration::from_secs(3));
    let client = BudClient::new(config).expect("client");
    assert_eq!(round_trip(&client, &target, b"one").await, b"one");

    relay.cut(true);
    let cut_at = relay.elapsed();
    let started = Instant::now();
    let mut stream = client
        .connect_tcp(&target.destination())
        .await
        .expect("the tunnel still looks alive");
    let outcome = tokio::time::timeout(Duration::from_secs(10), stream.established()).await;
    let waited = started.elapsed();
    assert!(
        matches!(outcome, Ok(Err(_))),
        "the request neither failed nor succeeded within {waited:?}: {outcome:?}"
    );
    assert!(
        waited >= Duration::from_secs(3),
        "given up after {waited:?}"
    );
    assert!(waited < Duration::from_secs(6), "given up after {waited:?}");
    assert!(client.connection().is_none(), "the tunnel is still current");
    // In those seconds the client went over several ports.
    let tried: HashSet<usize> = relay
        .log()
        .iter()
        .filter(|seen| seen.way == Way::Up && seen.at > cut_at)
        .map(|seen| seen.port)
        .collect();
    assert!(tried.len() >= 2, "{tried:?}");

    relay.cut(false);
    assert_eq!(round_trip(&client, &target, b"two").await, b"two");
    assert_eq!(client.connections_opened(), 2);
}

/// A client with a port set sends one probe per pause in the data it receives, so that
/// a port that died while it was only listening is noticed: not a heartbeat, and
/// nothing on a tunnel that never carried data.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_probe_per_pause() {
    for udp_enabled in [true, false] {
        let server = ProxyServer::start_ports(3, |config| config.udp_enabled = udp_enabled).await;
        let relay = HopRelay::start(server.ports.clone(), Nat::Plain, DELAY).await;
        let target = TcpTarget::start(TargetMode::Echo).await;
        let mut config = server.client_config_via(relay.addr);
        config.hop = Some(hop(&relay, Duration::from_secs(2)));
        let client = BudClient::new(config).expect("client");

        // A stream that stays open keeps the tunnel in use.
        let mut held = within("connect_tcp", client.connect_tcp(&target.destination()))
            .await
            .expect("connect_tcp");
        within("established", held.established())
            .await
            .expect("established");
        let (mut send, mut recv) = held.into_split();
        send.write_all(b"ping").await.expect("write");
        let mut back = [0u8; 4];
        within("echo", recv.read_exact(&mut back))
            .await
            .expect("read");
        let connection = client.connection().expect("tunnel");
        assert_eq!(connection.stats().frame_tx.datagram, 0);

        // The pause is 2 to 3 seconds; then one probe, and no second one.
        tokio::time::sleep(Duration::from_secs(7)).await;
        let stats = client.hop_stats().unwrap();
        assert_eq!(stats.probes, 1, "udp {udp_enabled}: {stats:?}");
        assert_eq!(connection.stats().frame_tx.datagram, 1, "udp {udp_enabled}");
        assert_eq!(stats.changes(), 0, "udp {udp_enabled}: {stats:?}");
        assert!(connection.close_reason().is_none());

        // Data moves again, pauses again: one more.
        send.write_all(b"pong").await.expect("write");
        within("echo", recv.read_exact(&mut back))
            .await
            .expect("read");
        tokio::time::sleep(Duration::from_secs(4)).await;
        assert_eq!(client.hop_stats().unwrap().probes, 2, "udp {udp_enabled}");
        assert_eq!(client.connections_opened(), 1);
        // The server took the probes for nothing.
        assert_eq!(server.connection_count(), 1);
    }
}

/// Without a port set nothing of all this happens.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_client_without_a_port_set_sends_no_probe() {
    let server = ProxyServer::start().await;
    let target = TcpTarget::start(TargetMode::Echo).await;
    let client = BudClient::new(server.client_config()).expect("client");
    assert_eq!(round_trip(&client, &target, b"one").await, b"one");
    assert!(client.hop_stats().is_none());
    tokio::time::sleep(Duration::from_secs(4)).await;
    let connection = client.connection().expect("tunnel");
    assert_eq!(connection.stats().frame_tx.datagram, 0);
    assert_eq!(server.listener.stats().ports, 1);
    assert_eq!(server.listener.stats().reply_ports, 0);
}
