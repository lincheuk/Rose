use super::*;
use crate::protocol::Hello;
#[cfg(feature = "h3")]
use crate::session::ResetKey;
use crate::{BudServer, BudServerConfig, BudUser, CongestionControl, ServerKeys, UserKey};
#[cfg(feature = "h3")]
use bytes::Bytes;
#[cfg(feature = "h3")]
use quinn::{Connection, Endpoint, EndpointConfig, RecvStream, SendStream, TransportConfig};
#[cfg(feature = "h3")]
use rose_core::TlsConfig;
#[cfg(feature = "h3")]
use std::net::UdpSocket;
#[cfg(feature = "h3")]
use std::time::Duration;

#[cfg(feature = "h3")]
const TEST_CERT_PEM: &str = "\
-----BEGIN CERTIFICATE-----
MIIBijCCATygAwIBAgIUWnHhMH6sWO4Sx4tPIgxoG6IzdtkwBQYDK2VwMBYxFDAS
BgNVBAMMC0J1ZCB0ZXN0IENBMCAXDTI2MTIwODE3MzkwM1oYDzIxMjYxMTE0MTcz
OTAzWjATMREwDwYDVQQDDAhidWQudGVzdDAqMAUGAytlcAMhAJS5f4AeRLBYQXzz
gX4vuZHcj2GGk6S/vxq0Tzqrbbrjo4GcMIGZMCQGA1UdEQQdMBuCCGJ1ZC50ZXN0
gglsb2NhbGhvc3SHBH8AAAEwDAYDVR0TAQH/BAIwADAOBgNVHQ8BAf8EBAMCB4Aw
EwYDVR0lBAwwCgYIKwYBBQUHAwEwHQYDVR0OBBYEFN0SFsZJVPvgUAU8nSRdtbGO
QqxoMB8GA1UdIwQYMBaAFFxCFNJrYV46Qvcneu/4gfK9p1h/MAUGAytlcANBAOOb
E8eIGYwd0YzJNRibGyU3/DXXy3Y5ZqJCj1sOddDDg8yPyhVbv08dFRRfnRddNh8L
YVY7k/+kB5fIZkAlbw4=
-----END CERTIFICATE-----
";

#[cfg(feature = "h3")]
const TEST_KEY_PEM: &str = "\
-----BEGIN PRIVATE KEY-----
MC4CAQAwBQYDK2VwBCIEIGjmxWJdvAzktZVtxmgTpjRKJ9TS65eKLXNCn8Pfw4pV
-----END PRIVATE KEY-----
";

#[cfg(feature = "h3")]
fn test_tls() -> TlsConfig {
    TlsConfig::from_pem(TEST_CERT_PEM, TEST_KEY_PEM).unwrap()
}

#[cfg(feature = "h3")]
fn new_udp_endpoint(server_config: Option<quinn::ServerConfig>) -> Endpoint {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    // The default ~200 kB receive buffer drops the bursts these flow-control tests send.
    let state = quinn::udp::UdpSocketState::new((&socket).into()).unwrap();
    let _ = state.set_recv_buffer_size((&socket).into(), 8 << 20);
    let _ = state.set_send_buffer_size((&socket).into(), 8 << 20);
    Endpoint::new(
        EndpointConfig::new(Arc::new(ResetKey::random())),
        server_config,
        socket,
        Arc::new(quinn::TokioRuntime),
    )
    .unwrap()
}

fn credit_headroom(transport: &BudTransport) -> u64 {
    let stream = u64::from(transport.stream_receive_window);
    let connection = u64::from(transport.receive_window);
    (connection - connection / 8) / stream
}

#[test]
fn default_windows_fit_the_fixed_zero_rtt_parameters() {
    {
        let transport = BudTransport::server_default();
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
    {
        let mut transport = BudTransport::server_default();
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

/// A stream whose reader stopped holds one stream window of shared upload `STREAM`
/// credit, and credit comes back in steps of an eighth. Both the server defaults
/// (16 / 128 MiB) and the declared-rate defaults (4 / 32 MiB) keep headroom at >= 7.
#[test]
fn a_few_stalled_streams_do_not_use_up_the_connection_window() {
    for transport in [
        BudTransport::server_default(),
        BudTransport::server_default().towards_declared_rate(),
    ] {
        let stream = u64::from(transport.stream_receive_window);
        let tolerated = credit_headroom(&transport);
        assert!(
            tolerated >= 7,
            "only {tolerated} stalled upload streams are tolerated ({}/{} MiB)",
            transport.stream_receive_window >> 20,
            transport.receive_window >> 20,
        );
        // What is in flight for one connection fits the send buffer several times.
        assert!(transport.send_window >= 4 * stream);
    }
}

#[test]
fn windows_towards_a_declared_rate_balance_headroom_and_bounds() {
    assert_eq!(DECLARED_RATE_STREAM_RECEIVE_WINDOW, 4 << 20);
    assert_eq!(DECLARED_RATE_RECEIVE_WINDOW, 32 << 20);

    let capped = BudTransport::server_default().towards_declared_rate();
    assert_eq!(capped.stream_receive_window, 4 << 20);
    assert_eq!(capped.receive_window, 32 << 20);
    assert_eq!(credit_headroom(&capped), 7);
    // A server may offer 4 / 32 MiB to 0-RTT clients (4 MiB >= 2 MiB, 32 MiB >= 1 MiB).
    assert!(capped.validate_server().is_ok());
    assert!(capped.build().is_ok());

    // 0-RTT lower bounds remain enforced.
    let mut low_stream = capped.clone();
    low_stream.stream_receive_window = ZERO_RTT_MAX_STREAM_DATA - 1;
    assert!(low_stream.validate_server().is_err());

    let mut low_conn = capped.clone();
    low_conn.receive_window = ZERO_RTT_MAX_DATA - 1;
    assert!(low_conn.validate_server().is_err());

    // Custom smaller windows are preserved via `.min()`.
    let mut small = BudTransport::server_default();
    (small.stream_receive_window, small.receive_window) = (4 << 20, 16 << 20);
    let small = small.towards_declared_rate();
    assert_eq!(
        (small.stream_receive_window, small.receive_window),
        (4 << 20, 16 << 20)
    );
    assert_eq!(credit_headroom(&small), 3);

    // Caller connection window of 20 MiB caps stream window to 4 MiB while keeping 20 MiB
    // connection window (headroom = floor((20 - 2.5) / 4) = 4).
    let mut custom_20 = BudTransport::server_default();
    (custom_20.stream_receive_window, custom_20.receive_window) = (16 << 20, 20 << 20);
    let custom_20 = custom_20.towards_declared_rate();
    assert_eq!(
        (custom_20.stream_receive_window, custom_20.receive_window),
        (4 << 20, 20 << 20)
    );
    assert_eq!(credit_headroom(&custom_20), 4);

    // Opt-out leaves configured windows untouched.
    let mut free = BudTransport::server_default();
    free.cap_windows_for_declared_rates = false;
    let free = free.towards_declared_rate();
    assert_eq!(
        (free.stream_receive_window, free.receive_window),
        (16 << 20, 128 << 20)
    );

    // A Brutal listener still applies declared-rate receive windows (4 / 32 MiB) even
    // for connections whose client declares no rx_rate and therefore falls back to BBR
    // on the server's sending side.
    let keys = ServerKeys::generate();
    let user = BudUser::new("alice", UserKey::generate());
    let server_cfg = BudServerConfig::new(
        rose_core::Endpoint::new("127.0.0.1", 0),
        keys,
        vec![user.clone()],
    )
    .with_congestion(CongestionControl::Brutal);
    let server = BudServer::new(server_cfg).unwrap();
    let listener_cfg = server.listener_config();
    assert_eq!(listener_cfg.transport.stream_receive_window, 4 << 20);
    assert_eq!(listener_cfg.transport.receive_window, 32 << 20);
    let selector = listener_cfg
        .congestion_selector
        .expect("Brutal server installs congestion_selector");
    let no_rate_hello = encode_hello(&Hello::default());
    assert!(
        selector(&user, &no_rate_hello).is_none(),
        "client declaring rx_rate=0 falls back to listener's BBR controller"
    );
    let rated_hello = encode_hello(&Hello {
        rx_rate: 10_000_000,
        ..Hello::default()
    });
    assert!(
        selector(&user, &rated_hello).is_some(),
        "client declaring rx_rate>0 selects Brutal"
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

// ---------------------------------------------------------------------------
// Real quinn flow-control credit headroom & direction/datagram isolation
// ---------------------------------------------------------------------------

#[cfg(feature = "h3")]
async fn quic_pair_with_server_windows(
    stream_win: u32,
    conn_win: u32,
) -> (Endpoint, Connection, Endpoint, Connection) {
    let mut server_bud = BudTransport::server_default();
    server_bud.stream_receive_window = stream_win;
    server_bud.receive_window = conn_win;
    server_bud.initial_rtt = Some(Duration::from_millis(5));
    let server_transport = server_bud.build().unwrap();
    let server_cfg = rose_core::quic::build_server_config_with_options(
        &test_tls(),
        Some(&["h3"]),
        server_transport,
        0,
    )
    .unwrap();
    let server_ep = new_udp_endpoint(Some(server_cfg));
    let addr = server_ep.local_addr().unwrap();

    let mut client_transport = TransportConfig::default();
    client_transport
        .initial_rtt(Duration::from_millis(5))
        .stream_receive_window(VarInt::from_u32(16 << 20))
        .receive_window(VarInt::from_u32(64 << 20))
        .send_window(64 << 20)
        .datagram_receive_buffer_size(Some(1 << 20))
        .datagram_send_buffer_size(1 << 20);
    let client_ep = new_udp_endpoint(None);
    let client_cfg =
        rose_core::quic::build_insecure_client_config_for_test(&["h3"], client_transport).unwrap();

    let accept = tokio::spawn({
        let server_ep = server_ep.clone();
        async move { server_ep.accept().await.unwrap().await.unwrap() }
    });
    let client_conn = client_ep
        .connect_with(client_cfg, addr, "bud.test")
        .unwrap()
        .await
        .unwrap();
    let server_conn = accept.await.unwrap();
    (server_ep, server_conn, client_ep, client_conn)
}

/// Opens a client->server upload stream, optionally consumes `partial_progress` bytes on
/// the server first (pass `0` for an untouched stream or `>= stream_window / 8` so the
/// server emits `MAX_STREAM_DATA` before stalling), and then writes `pin_bytes` unread
/// bytes. When `allow_exhaustion` is `false`, every byte of `pin_bytes` must fit in the
/// peer's flow-control window; when `true`, the write stops once connection credit hits 0.
#[cfg(feature = "h3")]
async fn open_stalled_upload(
    client: &Connection,
    server: &Connection,
    partial_progress: usize,
    pin_bytes: usize,
    allow_exhaustion: bool,
) -> (SendStream, RecvStream) {
    let (mut c_send, _c_recv) = client.open_bi().await.unwrap();
    let accept_task = tokio::spawn({
        let server = server.clone();
        async move {
            let (_s_send, mut s_recv) = server.accept_bi().await.unwrap();
            if partial_progress > 0 {
                let mut buf = vec![0u8; partial_progress];
                s_recv.read_exact(&mut buf).await.unwrap();
            }
            s_recv
        }
    });

    if partial_progress > 0 {
        c_send
            .write_all(&vec![0xAA; partial_progress])
            .await
            .unwrap();
    }

    // Fill the stream's receive window (leaving `s_recv` unread). For `partial_progress == 0`,
    // the first write below emits the STREAM frame that delivers the stream to `accept_bi()`.
    let chunk = vec![0xBB; 64 << 10];
    let mut written = 0usize;
    while written < pin_bytes {
        let step = chunk.len().min(pin_bytes - written);
        if allow_exhaustion {
            let write =
                tokio::time::timeout(Duration::from_millis(300), c_send.write_all(&chunk[..step]))
                    .await;
            match write {
                Ok(result) => result.unwrap(),
                Err(_) => break,
            }
        } else {
            tokio::time::timeout(Duration::from_secs(5), c_send.write_all(&chunk[..step]))
                .await
                .expect("pinning write should fit available flow-control credit")
                .unwrap();
        }
        written += step;
    }
    let s_recv = accept_task.await.unwrap();
    (c_send, s_recv)
}

/// Transfers `total_bytes` on a healthy client->server upload stream while the server
/// actively reads and echoes a 1-byte completion marker.
#[cfg(feature = "h3")]
async fn run_healthy_upload(client: &Connection, server: &Connection, total_bytes: usize) {
    let (mut c_send, mut c_recv) = client.open_bi().await.unwrap();
    let srv = tokio::spawn({
        let server = server.clone();
        async move {
            let (mut s_send, mut s_recv) = server.accept_bi().await.unwrap();
            let mut read = 0usize;
            let mut buf = [0u8; 64 << 10];
            while let Some(n) = s_recv.read(&mut buf).await.unwrap() {
                read += n;
            }
            assert_eq!(read, total_bytes);
            s_send.write_all(b"!").await.unwrap();
            s_send.finish().unwrap();
            let _ = s_send.stopped().await;
        }
    });

    let chunk = vec![0xCC; 64 << 10];
    let mut sent = 0usize;
    while sent < total_bytes {
        let step = chunk.len().min(total_bytes - sent);
        tokio::time::timeout(Duration::from_secs(5), c_send.write_all(&chunk[..step]))
            .await
            .expect("healthy upload must not stall")
            .unwrap();
        sent += step;
    }
    c_send.finish().unwrap();
    let mut done = [0u8; 1];
    tokio::time::timeout(Duration::from_secs(15), c_recv.read_exact(&mut done))
        .await
        .expect("healthy upload ack timed out")
        .unwrap();
    assert_eq!(&done, b"!");
    srv.await.unwrap();
}

/// Real-quinn flow-control tests under an unoptimised build are bounded by crypto speed,
/// so they run at 1/`SCALE` of the real windows. Headroom, the 1/8 update threshold and
/// the window ratios are scale-invariant; the real constants are asserted separately.
#[cfg(feature = "h3")]
const SCALE: usize = 16;
#[cfg(feature = "h3")]
const MIB: usize = (1 << 20) / SCALE;

#[cfg(feature = "h3")]
#[tokio::test]
async fn stalled_upload_streams_credit_headroom_and_isolation() {
    // 1. Contrast baseline 8 / 20 MiB: tolerates 2 stalled upload streams, stalls at 3.
    {
        let (server_ep, server_conn, client_ep, client_conn) =
            quic_pair_with_server_windows(8 * MIB as u32, 20 * MIB as u32).await;
        let mut stalled = Vec::new();
        for _ in 0..2 {
            stalled.push(open_stalled_upload(&client_conn, &server_conn, 0, 8 * MIB, false).await);
        }
        // At N = 2 (16 MiB pinned, 4 MiB >= 2.5 MiB free), healthy upload progresses.
        run_healthy_upload(&client_conn, &server_conn, 6 * MIB).await;

        // Adding a 3rd stalled stream exhausts the remaining connection credit -> 0 B left.
        stalled.push(open_stalled_upload(&client_conn, &server_conn, 0, 8 * MIB, true).await);
        let (mut blocked_send, _r) = client_conn.open_bi().await.unwrap();
        let blocked = tokio::time::timeout(
            Duration::from_millis(150),
            blocked_send.write_all(&vec![0xDD; 64 << 10]),
        )
        .await;
        assert!(
            blocked.is_err(),
            "8 / 20 MiB must stall a parallel upload once 3 stalled streams exhaust 20 MiB"
        );
        drop(stalled);
        client_conn.close(VarInt::from_u32(0), b"done");
        server_ep.wait_idle().await;
        client_ep.wait_idle().await;
    }

    // 2. New declared-rate windows 4 / 32 MiB: verify N = 0, 2, 3, 6 (threshold-1),
    //    7 (== threshold, with partial progress), and 8 (> threshold, with healthy
    //    reverse download & bidirectional QUIC DATAGRAM isolation).
    {
        let (server_ep, server_conn, client_ep, client_conn) = quic_pair_with_server_windows(
            DECLARED_RATE_STREAM_RECEIVE_WINDOW / SCALE as u32,
            DECLARED_RATE_RECEIVE_WINDOW / SCALE as u32,
        )
        .await;

        // N = 0 stalled streams.
        run_healthy_upload(&client_conn, &server_conn, 6 * MIB).await;

        let mut stalled = Vec::new();
        // Partial progress = 1 * MIB (25% of the 4 * MIB stream window, > 1/8) triggers
        // MAX_STREAM_DATA so each stalled stream still pins a full 4 * MIB afterwards.
        let partial = MIB;

        // N = 2 stalled streams (with partial progress before stalling).
        for _ in 0..2 {
            stalled.push(
                open_stalled_upload(&client_conn, &server_conn, partial, 4 * MIB, false).await,
            );
        }
        run_healthy_upload(&client_conn, &server_conn, 6 * MIB).await;

        // N = 3 stalled streams (where 8/20 stalled, 4/32 keeps running freely).
        stalled
            .push(open_stalled_upload(&client_conn, &server_conn, partial, 4 * MIB, false).await);
        run_healthy_upload(&client_conn, &server_conn, 6 * MIB).await;

        // N = 6 (threshold - 1: 24 MiB pinned, 8 MiB free).
        for _ in 0..3 {
            stalled.push(
                open_stalled_upload(&client_conn, &server_conn, partial, 4 * MIB, false).await,
            );
        }
        assert_eq!(stalled.len(), 6);
        run_healthy_upload(&client_conn, &server_conn, 10 * MIB).await;

        // N = 7 (== threshold: 28 MiB pinned, exactly 4 MiB == 32/8 free).
        // Uploading 10 MiB (> 2.5x remaining credit) proves MAX_DATA replenishes continuously.
        stalled
            .push(open_stalled_upload(&client_conn, &server_conn, partial, 4 * MIB, false).await);
        assert_eq!(stalled.len(), 7);
        run_healthy_upload(&client_conn, &server_conn, 10 * MIB).await;

        // N = 8 (> threshold: 8th stream consumes the remaining credit -> 0 B left).
        stalled.push(open_stalled_upload(&client_conn, &server_conn, 0, 4 * MIB, true).await);
        assert_eq!(stalled.len(), 8);

        let (mut blocked_send, mut blocked_c_recv) = client_conn.open_bi().await.unwrap();
        let blocked_srv = tokio::spawn({
            let server_conn = server_conn.clone();
            async move {
                let (mut s_send, mut s_recv) = server_conn.accept_bi().await.unwrap();
                let data = s_recv.read_to_end(1 << 20).await.unwrap();
                s_send.write_all(&data).await.unwrap();
                s_send.finish().unwrap();
                let _ = s_send.stopped().await;
            }
        });
        let write_attempt = tokio::time::timeout(
            Duration::from_millis(150),
            blocked_send.write_all(&vec![0xEE; 64 << 10]),
        )
        .await;
        assert!(
            write_attempt.is_err(),
            "at N=8 stalled upload streams (32 MiB pinned), a 9th upload STREAM must wait on flow control"
        );

        // Reverse download (server -> client) is NOT blocked by saturated upload credit.
        let dl_payload = vec![0x55; 512 << 10];
        let dl_srv = tokio::spawn({
            let server_conn = server_conn.clone();
            let dl_payload = dl_payload.clone();
            async move {
                let mut s = server_conn.open_uni().await.unwrap();
                s.write_all(&dl_payload).await.unwrap();
                s.finish().unwrap();
                let _ = s.stopped().await;
            }
        });
        let mut dl_recv = tokio::time::timeout(Duration::from_secs(3), client_conn.accept_uni())
            .await
            .expect("reverse download stream must open during upload credit exhaustion")
            .unwrap();
        let got_dl = tokio::time::timeout(Duration::from_secs(3), dl_recv.read_to_end(1 << 20))
            .await
            .expect("reverse download must complete during upload credit exhaustion")
            .unwrap();
        assert_eq!(got_dl, dl_payload);
        dl_srv.await.unwrap();

        // QUIC DATAGRAM frames in both directions are NOT blocked by upload STREAM credit.
        client_conn
            .send_datagram(Bytes::from_static(b"c2s-dgram"))
            .unwrap();
        let got_c2s = tokio::time::timeout(Duration::from_secs(2), server_conn.read_datagram())
            .await
            .expect("client->server DATAGRAM must arrive during upload credit exhaustion")
            .unwrap();
        assert_eq!(got_c2s.as_ref(), b"c2s-dgram");

        server_conn
            .send_datagram(Bytes::from_static(b"s2c-dgram"))
            .unwrap();
        let got_s2c = tokio::time::timeout(Duration::from_secs(2), client_conn.read_datagram())
            .await
            .expect("server->client DATAGRAM must arrive during upload credit exhaustion")
            .unwrap();
        assert_eq!(got_s2c.as_ref(), b"s2c-dgram");

        // Draining one of the fully-pinned upload streams releases a full 4 * MIB (== W/8)
        // of credit, emitting MAX_DATA and immediately unblocking the 9th upload stream.
        let (mut freed_c_send, mut freed_s_recv) = stalled.remove(0);
        freed_c_send.finish().unwrap();
        let drained = tokio::spawn(async move { freed_s_recv.read_to_end(8 << 20).await.unwrap() });
        assert_eq!(drained.await.unwrap().len(), 4 * MIB);

        tokio::time::timeout(
            Duration::from_secs(3),
            blocked_send.write_all(&vec![0xEE; 64 << 10]),
        )
        .await
        .expect("9th upload must unblock once one stalled stream drains")
        .unwrap();
        blocked_send.finish().unwrap();
        let echoed =
            tokio::time::timeout(Duration::from_secs(3), blocked_c_recv.read_to_end(1 << 20))
                .await
                .unwrap()
                .unwrap();
        assert_eq!(echoed.len(), 64 << 10);
        blocked_srv.await.unwrap();

        drop(stalled);
        client_conn.close(VarInt::from_u32(0), b"done");
        server_ep.wait_idle().await;
        client_ep.wait_idle().await;
    }
}

// ---------------------------------------------------------------------------
// H3 two-stage receive windows under Brutal (1 MiB pre-auth -> 32 MiB handoff,
// per-stream fixed at 4 MiB)
// ---------------------------------------------------------------------------

#[cfg(feature = "h3")]
fn build_h3_auth_message1(
    server_public: &crate::ServerPublicKey,
    user_key: &UserKey,
    ekm: &[u8; 32],
    path: &[u8],
    client_hello: &[u8],
) -> Vec<u8> {
    use crate::crypto::{self, HASH_LEN};
    use crate::keys::UID_LEN;
    use crate::noise::MSG1_FIXED_LEN;

    let spub = server_public.as_bytes();
    let ck = crypto::hash(&[b"Bud_NKhpsk_25519_ChaChaPoly_BLAKE2s"]);
    let mut h = crypto::hash(&[
        &ck,
        b"bud h3 prologue",
        spub,
        &ekm[..],
        &(path.len() as u16).to_be_bytes(),
        path,
    ]);
    h = crypto::hash(&[&h, spub]);

    let eph_secret: [u8; 32] = crypto::random_array();
    let eph_public = crypto::public_key(&eph_secret);
    h = crypto::hash(&[&h, &eph_public]);
    let ck = crypto::kdf1(&ck, &[&eph_public]);
    let shared = crypto::dh(&eph_secret, spub).unwrap();
    let (ck, k1) = crypto::kdf2(&ck, &shared);

    let uid = user_key.uid(server_public);
    let mut hint_plain = [0u8; UID_LEN + 2];
    hint_plain[..UID_LEN].copy_from_slice(&uid);
    // flags = 0 (u16)
    let hint = crypto::seal(&k1, &h, &hint_plain);
    h = crypto::hash(&[&h, &hint]);
    let (_ck, temp_h, k2): ([u8; HASH_LEN], [u8; HASH_LEN], [u8; HASH_LEN]) =
        crypto::kdf3(&ck, user_key.as_bytes());
    h = crypto::hash(&[&h, &temp_h]);
    let sealed = crypto::seal(&k2, &h, client_hello);

    let mut msg = Vec::with_capacity(MSG1_FIXED_LEN + sealed.len());
    msg.extend_from_slice(&0u32.to_be_bytes()); // timestamp = 0 for H3 binding
    msg.extend_from_slice(&eph_public);
    msg.extend_from_slice(&hint);
    msg.extend_from_slice(&(sealed.len() as u16).to_be_bytes());
    msg.extend_from_slice(&sealed);
    msg
}

#[cfg(feature = "h3")]
#[tokio::test]
async fn h3_two_stage_receive_window_under_brutal() {
    use crate::h3::codec::{
        FRAME_DATA, STREAM_QPACK_DECODER, STREAM_QPACK_ENCODER, control_stream_preface,
        frame_header, headers_frame,
    };
    use crate::h3::{H3ServerConfig, PRE_AUTH_RECEIVE_WINDOW, server::pre_auth_transport};
    use crate::{BudListener, ServerAppearance};

    let site_dir =
        std::env::temp_dir().join(format!("rose-bud-h3-brutal-win-{}", std::process::id()));
    std::fs::create_dir_all(&site_dir).unwrap();
    std::fs::write(site_dir.join("index.html"), b"<html>ok</html>").unwrap();

    let keys = ServerKeys::generate();
    let user_key = UserKey::generate();
    let mut h3_cfg = H3ServerConfig::new(test_tls(), &site_dir, "/sync");
    h3_cfg.tcp_fallback = false;
    let server_cfg = BudServerConfig::new(
        rose_core::Endpoint::new("127.0.0.1", 0),
        keys.clone(),
        vec![BudUser::new("alice", user_key.clone())],
    )
    .with_appearance(ServerAppearance::H3(h3_cfg))
    .with_congestion(CongestionControl::Brutal);
    let server = BudServer::new(server_cfg).unwrap();
    let listener_cfg = server.listener_config();

    // Stage 1 check: Brutal server transport has 4 / 32 MiB; H3 pre-auth caps the
    // connection receive window at 1 MiB while fixing per-stream window at 4 MiB.
    assert_eq!(listener_cfg.transport.stream_receive_window, 4 << 20);
    assert_eq!(listener_cfg.transport.receive_window, 32 << 20);
    let pre_auth = pre_auth_transport(&listener_cfg.transport);
    assert_eq!(pre_auth.receive_window, PRE_AUTH_RECEIVE_WINDOW);
    assert_eq!(pre_auth.receive_window, 1 << 20);
    assert_eq!(
        pre_auth.stream_receive_window,
        DECLARED_RATE_STREAM_RECEIVE_WINDOW
    );
    assert_eq!(pre_auth.stream_receive_window, 4 << 20);

    // Bind live H3 listener and authenticate a client to verify Stage 2 handoff raises
    // the connection window from 1 MiB to 32 MiB while keeping per-stream window at 4 MiB.
    let listener = BudListener::bind("127.0.0.1:0".parse().unwrap(), listener_cfg).unwrap();
    let addr = listener.local_addr();

    let mut client_transport = TransportConfig::default();
    client_transport
        .initial_rtt(Duration::from_millis(5))
        .stream_receive_window(VarInt::from_u32(16 << 20))
        .receive_window(VarInt::from_u32(64 << 20))
        .send_window(64 << 20);
    let client_ep = new_udp_endpoint(None);
    let client_cfg =
        rose_core::quic::build_insecure_client_config_for_test(&["h3"], client_transport).unwrap();
    let client_conn = client_ep
        .connect_with(client_cfg, addr, "bud.test")
        .unwrap()
        .await
        .unwrap();

    // Open client's H3 critical unidirectional streams.
    let mut ctrl = client_conn.open_uni().await.unwrap();
    ctrl.write_all(&control_stream_preface()).await.unwrap();
    let mut enc = client_conn.open_uni().await.unwrap();
    enc.write_all(&[STREAM_QPACK_ENCODER as u8]).await.unwrap();
    let mut dec = client_conn.open_uni().await.unwrap();
    dec.write_all(&[STREAM_QPACK_DECODER as u8]).await.unwrap();

    // Authenticate via POST /sync carrying Noise message 1 bound to TLS EKM.
    let mut ekm = [0u8; 32];
    client_conn
        .export_keying_material(&mut ekm, crate::noise::H3_EXPORTER_LABEL, b"")
        .unwrap();
    let hello = encode_hello(&Hello {
        rx_rate: 10_000_000,
        ..Hello::default()
    });
    let msg1 = build_h3_auth_message1(&keys.public_key(), &user_key, &ekm, b"/sync", &hello);
    let (mut auth_send, mut auth_recv) = client_conn.open_bi().await.unwrap();
    let mut req = headers_frame(&[
        (":method", "POST"),
        (":scheme", "https"),
        (":authority", "bud.test"),
        (":path", "/sync"),
    ]);
    req.extend_from_slice(&frame_header(FRAME_DATA, msg1.len() as u64));
    req.extend_from_slice(&msg1);
    auth_send.write_all(&req).await.unwrap();
    auth_send.finish().unwrap();

    let incoming = tokio::time::timeout(Duration::from_secs(3), listener.accept())
        .await
        .expect("H3 handoff timed out")
        .expect("H3 listener yielded authenticated BudIncoming");
    let auth_resp = auth_recv.read_to_end(64 << 10).await.unwrap();
    assert!(!auth_resp.is_empty());
    let server_conn = incoming.connection;

    // On the handed-off tunnel connection: pin two stalled 4 MiB upload streams (8 MiB,
    // far past the 1 MiB pre-auth connection window and the 4 MiB per-stream window
    // staying fixed from connect time) and confirm a further healthy 1 MiB upload still
    // progresses. Exact thresholds are covered at reduced scale by the plain-QUIC test
    // above; this one is bounded by unoptimised crypto speed.
    let mut stalled = Vec::new();
    for _ in 0..2 {
        stalled.push(open_stalled_upload(&client_conn, &server_conn, 0, 4 << 20, false).await);
    }
    // Attempting to push past 4 MiB on an unread stream must stall on the per-stream window
    // (confirming the stream window stayed at 4 MiB from connect time, not 8 or 16 MiB).
    let over_stream_cap = tokio::time::timeout(
        Duration::from_millis(150),
        stalled[0].0.write_all(&vec![0xCC; 64 << 10]),
    )
    .await;
    assert!(
        over_stream_cap.is_err(),
        "per-stream window on H3 Brutal handoff must stay capped at 4 MiB"
    );
    run_healthy_upload(&client_conn, &server_conn, 1 << 20).await;

    drop((ctrl, enc, dec, stalled));
    client_conn.close(VarInt::from_u32(0), b"done");
    client_ep.wait_idle().await;
    listener.close(VarInt::from_u32(0), b"done");
    let _ = std::fs::remove_dir_all(&site_dir);
}

/// Test-local Hello encoder matching the TLV layout `Hello::decode` reads.
fn encode_hello(hello: &Hello) -> Vec<u8> {
    fn tlv(out: &mut Vec<u8>, ty: u64, value: u64) {
        let mut v = Vec::new();
        put_varint(&mut v, value);
        put_varint(out, ty);
        put_varint(out, v.len() as u64);
        out.extend_from_slice(&v);
    }
    let mut body = Vec::new();
    tlv(&mut body, 1, hello.rx_rate);
    tlv(&mut body, 2, hello.features);
    tlv(&mut body, 3, u64::from(hello.flow_table_size));
    let mut out = vec![0x01];
    put_varint(&mut out, body.len() as u64);
    out.extend_from_slice(&body);
    out
}
