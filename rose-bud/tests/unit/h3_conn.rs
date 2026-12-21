use super::*;
use crate::h3::codec::{
    FRAME_DATA, FRAME_HEADERS, H3_CLOSED_CRITICAL_STREAM, H3_FRAME_ERROR, H3_STREAM_CREATION_ERROR,
    STREAM_CONTROL, STREAM_QPACK_DECODER, STREAM_QPACK_ENCODER, control_stream_preface,
    frame_header, headers_frame,
};
use crate::session::ResetKey;
use crate::{
    BudListener, BudListenerConfig, BudUser, H3ServerConfig, ServerAppearance, ServerKeys, UserKey,
};
use quinn::{ConnectionError, Endpoint, EndpointConfig, TransportConfig};
use rose_core::TlsConfig;
use std::net::{SocketAddr, UdpSocket};
use std::sync::atomic::AtomicBool;
use std::time::Duration;
use tokio::task::JoinHandle;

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

const TEST_KEY_PEM: &str = "\
-----BEGIN PRIVATE KEY-----
MC4CAQAwBQYDK2VwBCIEIGjmxWJdvAzktZVtxmgTpjRKJ9TS65eKLXNCn8Pfw4pV
-----END PRIVATE KEY-----
";

fn test_tls() -> TlsConfig {
    TlsConfig::from_pem(TEST_CERT_PEM, TEST_KEY_PEM).unwrap()
}

fn new_udp_endpoint(server_config: Option<quinn::ServerConfig>) -> Endpoint {
    Endpoint::new(
        EndpointConfig::new(Arc::new(ResetKey::random())),
        server_config,
        UdpSocket::bind("127.0.0.1:0").unwrap(),
        Arc::new(quinn::TokioRuntime),
    )
    .unwrap()
}

/// Establishes a direct loopback QUIC pair (`h3` ALPN) with configurable idle timeout.
async fn quic_pair(
    server_idle_timeout: Option<Duration>,
    relay_drop: Option<Arc<AtomicBool>>,
) -> (
    Endpoint,
    Connection,
    Endpoint,
    Connection,
    Option<JoinHandle<()>>,
) {
    let mut server_transport = TransportConfig::default();
    if let Some(idle) = server_idle_timeout {
        server_transport.max_idle_timeout(Some(idle.try_into().unwrap()));
    }
    let server_cfg = rose_core::quic::build_server_config_with_options(
        &test_tls(),
        Some(&["h3"]),
        server_transport,
        0,
    )
    .unwrap();
    let server_ep = new_udp_endpoint(Some(server_cfg));
    let server_addr = server_ep.local_addr().unwrap();

    let (connect_addr, relay_task) = if let Some(drop_flag) = relay_drop {
        let (addr, task) = spawn_drop_relay(server_addr, drop_flag).await;
        (addr, Some(task))
    } else {
        (server_addr, None)
    };

    let client_ep = new_udp_endpoint(None);
    let mut client_transport = TransportConfig::default();
    if let Some(idle) = server_idle_timeout {
        // Keep client idle timeout longer than server so server times out first.
        client_transport.max_idle_timeout(Some((idle * 10).try_into().unwrap()));
    }
    let client_cfg =
        rose_core::quic::build_insecure_client_config_for_test(&["h3"], client_transport).unwrap();

    let accept = tokio::spawn({
        let server_ep = server_ep.clone();
        async move { server_ep.accept().await.unwrap().await.unwrap() }
    });
    let client_conn = client_ep
        .connect_with(client_cfg, connect_addr, "bud.test")
        .unwrap()
        .await
        .unwrap();
    let server_conn = accept.await.unwrap();
    (server_ep, server_conn, client_ep, client_conn, relay_task)
}

async fn spawn_drop_relay(
    server_addr: SocketAddr,
    drop_all: Arc<AtomicBool>,
) -> (SocketAddr, JoinHandle<()>) {
    let relay = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let relay_addr = relay.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let mut client_addr: Option<SocketAddr> = None;
        let mut buf = vec![0u8; 65_536];
        loop {
            let Ok((n, from)) = relay.recv_from(&mut buf).await else {
                break;
            };
            if from != server_addr {
                client_addr = Some(from);
            }
            if drop_all.load(Ordering::Acquire) {
                continue;
            }
            if from == server_addr {
                if let Some(caddr) = client_addr {
                    let _ = relay.send_to(&buf[..n], caddr).await;
                }
            } else {
                let _ = relay.send_to(&buf[..n], server_addr).await;
            }
        }
    });
    (relay_addr, task)
}

/// Opens the three HTTP/3 critical unidirectional streams from the client and keeps
/// them alive while returning their handles.
async fn open_client_critical_streams(client: &Connection) -> (SendStream, SendStream, SendStream) {
    let mut ctrl = client.open_uni().await.unwrap();
    ctrl.write_all(&control_stream_preface()).await.unwrap();
    let mut enc = client.open_uni().await.unwrap();
    enc.write_all(&[STREAM_QPACK_ENCODER as u8]).await.unwrap();
    let mut dec = client.open_uni().await.unwrap();
    dec.write_all(&[STREAM_QPACK_DECODER as u8]).await.unwrap();
    (ctrl, enc, dec)
}

/// Round-trips a small bidi stream so the caller knows prior stream writes have been
/// delivered and processed by the peer's QUIC stack.
async fn sync_roundtrip(client: &Connection, server: &Connection) {
    let srv = tokio::spawn({
        let server = server.clone();
        async move {
            let (mut s, mut r) = server.accept_bi().await.unwrap();
            let msg = r.read_to_end(64).await.unwrap();
            s.write_all(&msg).await.unwrap();
            s.finish().unwrap();
            let _ = s.stopped().await;
        }
    });
    let (mut s, mut r) = client.open_bi().await.unwrap();
    s.write_all(b"sync").await.unwrap();
    s.finish().unwrap();
    let echoed = r.read_to_end(64).await.unwrap();
    assert_eq!(echoed, b"sync");
    srv.await.unwrap();
}

async fn assert_app_closed(conn: &Connection, expected_code: u32) {
    let err = tokio::time::timeout(Duration::from_secs(3), conn.closed())
        .await
        .expect("connection did not close in time");
    match err {
        ConnectionError::ApplicationClosed(close) => {
            assert_eq!(
                close.error_code,
                VarInt::from_u32(expected_code),
                "unexpected application close error code: {close:?}"
            );
        }
        other => panic!("expected ApplicationClosed({expected_code:#x}), got {other:?}"),
    }
}

// ---------------------------------------------------------------------------
// 1. Exhaustive classification of all 5 quinn::ReadError variants
// ---------------------------------------------------------------------------

#[test]
fn map_read_error_classifies_all_five_variants() {
    assert_eq!(
        map_read_error(ReadError::Reset(VarInt::from_u32(0))),
        ReadFailure::Reset
    );
    assert_eq!(
        map_read_error(ReadError::ConnectionLost(ConnectionError::TimedOut)),
        ReadFailure::ConnectionLost
    );
    assert_eq!(
        map_read_error(ReadError::ClosedStream),
        ReadFailure::ClosedStream
    );
    assert_eq!(
        map_read_error(ReadError::IllegalOrderedRead),
        ReadFailure::IllegalOrderedRead
    );
    assert_eq!(
        map_read_error(ReadError::ZeroRttRejected),
        ReadFailure::ZeroRttRejected
    );
}

#[tokio::test]
async fn illegal_ordered_read_on_critical_stream_does_not_close_connection() {
    let (server_ep, server_conn, client_ep, client_conn, _) = quic_pair(None, None).await;

    let mut ctrl = client_conn.open_uni().await.unwrap();
    // Write control stream type + empty SETTINGS, plus an extra byte at an offset
    // we will read unordered so subsequent ordered reads yield IllegalOrderedRead.
    ctrl.write_all(&[STREAM_CONTROL as u8, 0x04, 0x00, 0x21, 0x01, 0xaa])
        .await
        .unwrap();

    let mut recv = server_conn.accept_uni().await.unwrap();
    // Trigger an unordered read on quinn::RecvStream so the next ordered read in
    // FrameReader::fill returns ReadError::IllegalOrderedRead.
    let first_chunk = recv.read_chunk(1, false).await.unwrap();
    assert!(first_chunk.is_some());

    let peer = Arc::new(PeerStreams::default());
    let mut reader = FrameReader::new(&mut recv);
    assert_eq!(
        control_stream(&mut reader).await,
        Err(ReadFailure::IllegalOrderedRead),
        "IllegalOrderedRead inside control_stream must not map to H3_CLOSED_CRITICAL_STREAM"
    );
    // Passing through read_peer_stream must exit quietly without closing connection.
    read_peer_stream(server_conn.clone(), recv, peer).await;
    assert!(
        server_conn.close_reason().is_none(),
        "IllegalOrderedRead must not close the connection"
    );

    drop(ctrl);
    client_conn.close(VarInt::from_u32(0), b"done");
    server_ep.wait_idle().await;
    client_ep.wait_idle().await;
}

// ---------------------------------------------------------------------------
// 2. Underlying connection loss preserves original close_reason()
// ---------------------------------------------------------------------------

#[tokio::test]
async fn peer_connection_close_preserves_original_close_reason() {
    let (server_ep, server_conn, client_ep, client_conn, _) = quic_pair(None, None).await;
    let _control = start_streams(&server_conn);
    let (_ctrl, _enc, _dec) = open_client_critical_streams(&client_conn).await;
    sync_roundtrip(&client_conn, &server_conn).await;
    // Allow read_peer_stream tasks to park on recv.read() for all 3 critical streams.
    tokio::time::sleep(Duration::from_millis(30)).await;

    client_conn.close(VarInt::from_u32(0x1337), b"peer-shutdown");
    let closed_err = tokio::time::timeout(Duration::from_secs(3), server_conn.closed())
        .await
        .expect("server should observe peer CONNECTION_CLOSE");
    // Give all woken read_peer_stream tasks plenty of time to finish; none may call close().
    tokio::time::sleep(Duration::from_millis(50)).await;

    let reason = server_conn
        .close_reason()
        .expect("server close_reason must be populated");
    for observed in [closed_err, reason] {
        match observed {
            ConnectionError::ApplicationClosed(close) => {
                assert_eq!(close.error_code, VarInt::from_u32(0x1337));
                assert_eq!(close.reason.as_ref(), b"peer-shutdown");
            }
            other => panic!("expected ApplicationClosed(0x1337), got {other:?}"),
        }
    }

    server_ep.wait_idle().await;
    client_ep.wait_idle().await;
}

#[tokio::test]
async fn idle_timeout_preserves_timed_out_close_reason() {
    let drop_all = Arc::new(AtomicBool::new(false));
    let (server_ep, server_conn, client_ep, client_conn, relay_task) =
        quic_pair(Some(Duration::from_millis(150)), Some(drop_all.clone())).await;
    let _control = start_streams(&server_conn);
    let (_ctrl, _enc, _dec) = open_client_critical_streams(&client_conn).await;
    sync_roundtrip(&client_conn, &server_conn).await;
    tokio::time::sleep(Duration::from_millis(20)).await;

    // Blackhole the path so the server hits QUIC idle timeout while all 3 critical
    // stream readers are parked on recv.read().
    drop_all.store(true, Ordering::Release);

    let closed_err = tokio::time::timeout(Duration::from_secs(3), server_conn.closed())
        .await
        .expect("server should time out");
    tokio::time::sleep(Duration::from_millis(50)).await;

    assert!(
        matches!(closed_err, ConnectionError::TimedOut),
        "expected TimedOut from closed(), got {closed_err:?}"
    );
    assert!(
        matches!(server_conn.close_reason(), Some(ConnectionError::TimedOut)),
        "close_reason() must stay TimedOut and not be overwritten with LocallyClosed, got {:?}",
        server_conn.close_reason()
    );

    if let Some(task) = relay_task {
        task.abort();
    }
    client_conn.close(VarInt::from_u32(0), b"cleanup");
    server_ep.wait_idle().await;
    client_ep.wait_idle().await;
}

// ---------------------------------------------------------------------------
// 3. Active connection: peer FIN or RESET_STREAM on critical streams ->
//    H3_CLOSED_CRITICAL_STREAM
// ---------------------------------------------------------------------------

#[tokio::test]
async fn critical_stream_fin_and_reset_close_with_h3_closed_critical_stream() {
    #[derive(Clone, Copy)]
    enum Kind {
        Control,
        QpackEncoder,
        QpackDecoder,
    }
    #[derive(Clone, Copy)]
    enum Action {
        Fin,
        Reset,
    }

    for kind in [Kind::Control, Kind::QpackEncoder, Kind::QpackDecoder] {
        for action in [Action::Fin, Action::Reset] {
            let (server_ep, server_conn, client_ep, client_conn, _) = quic_pair(None, None).await;
            let _control = start_streams(&server_conn);

            let mut s = client_conn.open_uni().await.unwrap();
            match kind {
                Kind::Control => s.write_all(&control_stream_preface()).await.unwrap(),
                Kind::QpackEncoder => s.write_all(&[STREAM_QPACK_ENCODER as u8]).await.unwrap(),
                Kind::QpackDecoder => s.write_all(&[STREAM_QPACK_DECODER as u8]).await.unwrap(),
            }
            sync_roundtrip(&client_conn, &server_conn).await;

            match action {
                Action::Fin => s.finish().unwrap(),
                Action::Reset => s.reset(VarInt::from_u32(0x42)).unwrap(),
            }

            assert_app_closed(&client_conn, H3_CLOSED_CRITICAL_STREAM).await;
            server_ep.wait_idle().await;
            client_ep.wait_idle().await;
        }
    }
}

// ---------------------------------------------------------------------------
// 4. Unknown uni streams, incomplete stream-type headers, and reset request
//    streams do not close the connection
// ---------------------------------------------------------------------------

#[tokio::test]
async fn unknown_uni_stream_and_incomplete_stream_type_do_not_close_connection() {
    let (server_ep, server_conn, client_ep, client_conn, _) = quic_pair(None, None).await;
    let _control = start_streams(&server_conn);
    let (_ctrl, _enc, _dec) = open_client_critical_streams(&client_conn).await;

    // (a) Unknown uni stream type (GREASE 0x21): stopped with H3_STREAM_CREATION_ERROR.
    let mut unknown = client_conn.open_uni().await.unwrap();
    unknown.write_all(&[0x21, 0x01, 0x02]).await.unwrap();
    let stopped = tokio::time::timeout(Duration::from_secs(2), unknown.stopped())
        .await
        .expect("unknown uni stream should receive STOP_SENDING")
        .expect("connection must stay open");
    assert_eq!(stopped, Some(VarInt::from_u32(H3_STREAM_CREATION_ERROR)));

    // (b) Uni stream closed cleanly with 0 bytes (FIN before type varint).
    let mut empty_fin = client_conn.open_uni().await.unwrap();
    empty_fin.finish().unwrap();

    // (c) Uni stream closed cleanly mid-varint (1 byte of 2-byte varint + FIN, RFC 9114 §6.2).
    let mut partial_fin = client_conn.open_uni().await.unwrap();
    partial_fin.write_all(&[0x40]).await.unwrap();
    partial_fin.finish().unwrap();

    // (d) Uni stream reset before any bytes.
    let mut empty_reset = client_conn.open_uni().await.unwrap();
    empty_reset.reset(VarInt::from_u32(0)).unwrap();

    // (e) Uni stream reset mid-varint (1 byte of 2-byte varint + RESET_STREAM).
    let mut partial_reset = client_conn.open_uni().await.unwrap();
    partial_reset.write_all(&[0x40]).await.unwrap();
    partial_reset.reset(VarInt::from_u32(0)).unwrap();

    // Confirm server processed all of them without closing the connection.
    tokio::time::sleep(Duration::from_millis(50)).await;
    sync_roundtrip(&client_conn, &server_conn).await;
    assert!(
        server_conn.close_reason().is_none(),
        "server must keep connection open, got {:?}",
        server_conn.close_reason()
    );

    client_conn.close(VarInt::from_u32(0), b"done");
    server_ep.wait_idle().await;
    client_ep.wait_idle().await;
}

#[tokio::test]
async fn ordinary_request_stream_reset_does_not_close_h3_connection() {
    let site_dir =
        std::env::temp_dir().join(format!("rose-bud-h3-conn-req-reset-{}", std::process::id()));
    std::fs::create_dir_all(&site_dir).unwrap();
    std::fs::write(site_dir.join("index.html"), b"<html>ok</html>").unwrap();

    let keys = ServerKeys::generate();
    let user = UserKey::generate();
    let mut h3_cfg = H3ServerConfig::new(test_tls(), &site_dir, "/sync");
    h3_cfg.tcp_fallback = false;
    let mut listener_cfg = BudListenerConfig::new(keys, vec![BudUser::new("alice", user)]);
    listener_cfg.appearance = ServerAppearance::H3(h3_cfg);
    let listener = BudListener::bind("127.0.0.1:0".parse().unwrap(), listener_cfg).unwrap();
    let addr = listener.local_addr();

    let client_ep = new_udp_endpoint(None);
    let client_cfg =
        rose_core::quic::build_insecure_client_config_for_test(&["h3"], TransportConfig::default())
            .unwrap();
    let conn = client_ep
        .connect_with(client_cfg, addr, "bud.test")
        .unwrap()
        .await
        .unwrap();
    let (_ctrl, _enc, _dec) = open_client_critical_streams(&conn).await;

    // 1. Reset an empty request stream.
    let (mut s1, _r1) = conn.open_bi().await.unwrap();
    s1.reset(VarInt::from_u32(0x10c)).unwrap();

    // 2. Reset mid-HEADERS frame on a request stream.
    let (mut s2, _r2) = conn.open_bi().await.unwrap();
    s2.write_all(&[FRAME_HEADERS as u8, 0x10, 0x00, 0x00])
        .await
        .unwrap();
    s2.reset(VarInt::from_u32(0x10c)).unwrap();

    // 3. Reset mid-DATA frame after valid HEADERS.
    let (mut s3, _r3) = conn.open_bi().await.unwrap();
    let post_headers = headers_frame(&[
        (":method", "POST"),
        (":scheme", "https"),
        (":authority", "bud.test"),
        (":path", "/echo"),
    ]);
    s3.write_all(&post_headers).await.unwrap();
    s3.write_all(&frame_header(FRAME_DATA, 32)).await.unwrap();
    s3.write_all(b"partial").await.unwrap();
    s3.reset(VarInt::from_u32(0x10c)).unwrap();

    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(conn.close_reason().is_none());

    // 4. A normal GET / request on the same connection still gets 200 OK.
    let (mut s4, mut r4) = conn.open_bi().await.unwrap();
    let get_req = headers_frame(&[
        (":method", "GET"),
        (":scheme", "https"),
        (":authority", "bud.test"),
        (":path", "/"),
    ]);
    s4.write_all(&get_req).await.unwrap();
    s4.finish().unwrap();
    let resp = r4.read_to_end(64 << 10).await.unwrap();
    assert!(
        resp.windows(b"<html>ok</html>".len())
            .any(|w| w == b"<html>ok</html>"),
        "expected static site response after reset request streams"
    );

    conn.close(VarInt::from_u32(0), b"done");
    client_ep.wait_idle().await;
    listener.close(VarInt::from_u32(0), b"done");
    let _ = std::fs::remove_dir_all(&site_dir);
}

// ---------------------------------------------------------------------------
// 5. Truncated varints and truncated frames still reliably trigger H3_FRAME_ERROR
// ---------------------------------------------------------------------------

#[tokio::test]
async fn truncated_varint_and_frame_on_control_stream_trigger_h3_frame_error() {
    let cases: &[(&str, Vec<u8>)] = &[
        // Truncated frame-type varint after SETTINGS.
        (
            "truncated frame-type varint",
            vec![STREAM_CONTROL as u8, 0x04, 0x00, 0x40],
        ),
        // Truncated frame-length varint after SETTINGS.
        (
            "truncated frame-length varint",
            vec![STREAM_CONTROL as u8, 0x04, 0x00, 0x07, 0x40],
        ),
        // Frame type without length before FIN.
        (
            "missing frame length",
            vec![STREAM_CONTROL as u8, 0x04, 0x00, 0x07],
        ),
        // Truncated SETTINGS payload.
        (
            "truncated SETTINGS payload",
            vec![STREAM_CONTROL as u8, 0x04, 0x04, 0x01],
        ),
        // Truncated unknown/GOAWAY frame payload.
        (
            "truncated skipped frame payload",
            vec![STREAM_CONTROL as u8, 0x04, 0x00, 0x07, 0x04, 0x01],
        ),
    ];

    for (label, bytes) in cases {
        let (server_ep, server_conn, client_ep, client_conn, _) = quic_pair(None, None).await;
        let _control = start_streams(&server_conn);

        let mut ctrl = client_conn.open_uni().await.unwrap();
        ctrl.write_all(bytes).await.unwrap();
        ctrl.finish().unwrap();

        let err = tokio::time::timeout(Duration::from_secs(3), client_conn.closed())
            .await
            .unwrap_or_else(|_| panic!("{label}: connection did not close"));
        match err {
            ConnectionError::ApplicationClosed(close) => {
                assert_eq!(
                    close.error_code,
                    VarInt::from_u32(H3_FRAME_ERROR),
                    "{label}: expected H3_FRAME_ERROR, got {close:?}"
                );
            }
            other => panic!("{label}: expected ApplicationClosed(H3_FRAME_ERROR), got {other:?}"),
        }

        server_ep.wait_idle().await;
        client_ep.wait_idle().await;
    }
}

#[tokio::test]
async fn truncated_varint_and_frame_on_request_stream_trigger_h3_frame_error() {
    let site_dir =
        std::env::temp_dir().join(format!("rose-bud-h3-conn-req-trunc-{}", std::process::id()));
    std::fs::create_dir_all(&site_dir).unwrap();
    std::fs::write(site_dir.join("index.html"), b"<html>ok</html>").unwrap();

    let keys = ServerKeys::generate();
    let user = UserKey::generate();
    let mut h3_cfg = H3ServerConfig::new(test_tls(), &site_dir, "/sync");
    h3_cfg.tcp_fallback = false;
    let mut listener_cfg = BudListenerConfig::new(keys, vec![BudUser::new("alice", user)]);
    listener_cfg.appearance = ServerAppearance::H3(h3_cfg);
    let listener = BudListener::bind("127.0.0.1:0".parse().unwrap(), listener_cfg).unwrap();
    let addr = listener.local_addr();

    let valid_headers = headers_frame(&[
        (":method", "POST"),
        (":scheme", "https"),
        (":authority", "bud.test"),
        (":path", "/"),
    ]);
    let mut truncated_data = valid_headers.clone();
    truncated_data.extend_from_slice(&frame_header(FRAME_DATA, 8));
    truncated_data.extend_from_slice(b"ab");

    let cases: &[(&str, Vec<u8>)] = &[
        ("truncated request frame-type varint", vec![0x40]),
        (
            "truncated request frame-length varint",
            vec![FRAME_HEADERS as u8, 0x40],
        ),
        (
            "truncated HEADERS payload",
            vec![FRAME_HEADERS as u8, 0x08, 0x00, 0x00],
        ),
        ("truncated DATA payload", truncated_data),
    ];

    for (label, bytes) in cases {
        let client_ep = new_udp_endpoint(None);
        let client_cfg = rose_core::quic::build_insecure_client_config_for_test(
            &["h3"],
            TransportConfig::default(),
        )
        .unwrap();
        let conn = client_ep
            .connect_with(client_cfg, addr, "bud.test")
            .unwrap()
            .await
            .unwrap();
        let (mut send, _recv) = conn.open_bi().await.unwrap();
        send.write_all(bytes).await.unwrap();
        send.finish().unwrap();

        let err = tokio::time::timeout(Duration::from_secs(3), conn.closed())
            .await
            .unwrap_or_else(|_| panic!("{label}: connection did not close"));
        match err {
            ConnectionError::ApplicationClosed(close) => {
                assert_eq!(
                    close.error_code,
                    VarInt::from_u32(H3_FRAME_ERROR),
                    "{label}: expected H3_FRAME_ERROR, got {close:?}"
                );
            }
            other => panic!("{label}: expected ApplicationClosed(H3_FRAME_ERROR), got {other:?}"),
        }
        client_ep.wait_idle().await;
    }

    listener.close(VarInt::from_u32(0), b"done");
    let _ = std::fs::remove_dir_all(&site_dir);
}

// ---------------------------------------------------------------------------
// 6. Timing scenario: stream buffer still holds unread bytes when connection
//    terminates (must return ConnectionLost and preserve close_reason())
// ---------------------------------------------------------------------------

#[tokio::test]
async fn buffered_data_followed_by_connection_close_preserves_close_reason() {
    // Sub-case A: Control stream holds buffered preface + partial frame (no FIN),
    // connection closes before reader drains it.
    {
        let (server_ep, server_conn, client_ep, client_conn, _) = quic_pair(None, None).await;

        let mut ctrl = client_conn.open_uni().await.unwrap();
        // Buffered bytes: STREAM_CONTROL + empty SETTINGS + partial GOAWAY (1 of 4 bytes), no FIN.
        ctrl.write_all(&[STREAM_CONTROL as u8, 0x04, 0x00, 0x07, 0x04, 0xaa])
            .await
            .unwrap();
        let mut recv = server_conn.accept_uni().await.unwrap();
        // Ensure the STREAM frame has arrived and sits buffered before closing.
        sync_roundtrip(&client_conn, &server_conn).await;

        client_conn.close(VarInt::from_u32(0x2468), b"ctrl-buffered");
        server_conn.closed().await;

        // First assert exact ReadFailure classification on peer_stream().
        let peer = Arc::new(PeerStreams::default());
        assert_eq!(
            peer_stream(&mut recv, &peer).await,
            Err(ReadFailure::ConnectionLost),
            "buffered partial control frame followed by connection close must yield ConnectionLost, not H3_FRAME_ERROR or H3_CLOSED_CRITICAL_STREAM"
        );
        // Verify close_reason() was never overwritten with LocallyClosed.
        match server_conn.close_reason() {
            Some(ConnectionError::ApplicationClosed(close)) => {
                assert_eq!(close.error_code, VarInt::from_u32(0x2468));
                assert_eq!(close.reason.as_ref(), b"ctrl-buffered");
            }
            other => panic!("expected ApplicationClosed(0x2468), got {other:?}"),
        }

        server_ep.wait_idle().await;
        client_ep.wait_idle().await;
    }

    // Sub-case B: Control stream holds buffered preface + partial varint (no FIN) and
    // is handed to read_peer_stream() after peer CONNECTION_CLOSE.
    {
        let (server_ep, server_conn, client_ep, client_conn, _) = quic_pair(None, None).await;

        let mut ctrl = client_conn.open_uni().await.unwrap();
        ctrl.write_all(&[STREAM_CONTROL as u8, 0x04, 0x00, 0x40])
            .await
            .unwrap();
        let recv = server_conn.accept_uni().await.unwrap();
        sync_roundtrip(&client_conn, &server_conn).await;

        client_conn.close(VarInt::from_u32(0x2469), b"ctrl-varint-buffered");
        server_conn.closed().await;

        let peer = Arc::new(PeerStreams::default());
        read_peer_stream(server_conn.clone(), recv, peer).await;
        match server_conn.close_reason() {
            Some(ConnectionError::ApplicationClosed(close)) => {
                assert_eq!(close.error_code, VarInt::from_u32(0x2469));
                assert_eq!(close.reason.as_ref(), b"ctrl-varint-buffered");
            }
            other => panic!("expected ApplicationClosed(0x2469), got {other:?}"),
        }

        server_ep.wait_idle().await;
        client_ep.wait_idle().await;
    }

    // Sub-case C: QPACK encoder stream holds buffered bytes (no FIN) when connection closes.
    {
        let (server_ep, server_conn, client_ep, client_conn, _) = quic_pair(None, None).await;

        let mut enc = client_conn.open_uni().await.unwrap();
        enc.write_all(&[STREAM_QPACK_ENCODER as u8, 0x01, 0x02, 0x03])
            .await
            .unwrap();
        let mut recv = server_conn.accept_uni().await.unwrap();
        sync_roundtrip(&client_conn, &server_conn).await;

        client_conn.close(VarInt::from_u32(0x3579), b"qpack-buffered");
        server_conn.closed().await;

        let peer = Arc::new(PeerStreams::default());
        assert_eq!(
            peer_stream(&mut recv, &peer).await,
            Err(ReadFailure::ConnectionLost),
            "buffered QPACK stream followed by connection close must yield ConnectionLost"
        );
        match server_conn.close_reason() {
            Some(ConnectionError::ApplicationClosed(close)) => {
                assert_eq!(close.error_code, VarInt::from_u32(0x3579));
                assert_eq!(close.reason.as_ref(), b"qpack-buffered");
            }
            other => panic!("expected ApplicationClosed(0x3579), got {other:?}"),
        }

        server_ep.wait_idle().await;
        client_ep.wait_idle().await;
    }

    // Sub-case D: Buffered FrameReader::bytes on an ordinary bidi stream followed by
    // connection close returns ConnectionLost (not H3_FRAME_ERROR).
    {
        let (server_ep, server_conn, client_ep, client_conn, _) = quic_pair(None, None).await;

        let (mut send, _r) = client_conn.open_bi().await.unwrap();
        send.write_all(&[FRAME_HEADERS as u8, 0x10, 0x00, 0x00])
            .await
            .unwrap();
        let (_s, mut recv) = server_conn.accept_bi().await.unwrap();
        sync_roundtrip(&client_conn, &server_conn).await;

        client_conn.close(VarInt::from_u32(0x4680), b"bidi-buffered");
        server_conn.closed().await;

        let mut reader = FrameReader::new(&mut recv);
        assert_eq!(reader.varint().await, Ok(Some(FRAME_HEADERS)));
        assert_eq!(reader.varint().await, Ok(Some(0x10)));
        assert_eq!(reader.bytes(0x10).await, Err(ReadFailure::ConnectionLost));
        match server_conn.close_reason() {
            Some(ConnectionError::ApplicationClosed(close)) => {
                assert_eq!(close.error_code, VarInt::from_u32(0x4680));
                assert_eq!(close.reason.as_ref(), b"bidi-buffered");
            }
            other => panic!("expected ApplicationClosed(0x4680), got {other:?}"),
        }

        server_ep.wait_idle().await;
        client_ep.wait_idle().await;
    }

    // Sub-case E: Uni stream holds buffered incomplete stream-type varint (no FIN)
    // when connection closes.
    {
        let (server_ep, server_conn, client_ep, client_conn, _) = quic_pair(None, None).await;

        let mut uni = client_conn.open_uni().await.unwrap();
        uni.write_all(&[0x40]).await.unwrap();
        let mut recv = server_conn.accept_uni().await.unwrap();
        sync_roundtrip(&client_conn, &server_conn).await;

        client_conn.close(VarInt::from_u32(0x5791), b"uni-type-buffered");
        server_conn.closed().await;

        let peer = Arc::new(PeerStreams::default());
        assert_eq!(
            peer_stream(&mut recv, &peer).await,
            Err(ReadFailure::ConnectionLost)
        );
        match server_conn.close_reason() {
            Some(ConnectionError::ApplicationClosed(close)) => {
                assert_eq!(close.error_code, VarInt::from_u32(0x5791));
                assert_eq!(close.reason.as_ref(), b"uni-type-buffered");
            }
            other => panic!("expected ApplicationClosed(0x5791), got {other:?}"),
        }

        server_ep.wait_idle().await;
        client_ep.wait_idle().await;
    }

    // Sub-case F: Control stream holds buffered data (no FIN) and server hits idle
    // timeout before read_peer_stream drains it; close_reason() must stay TimedOut.
    {
        let drop_all = Arc::new(AtomicBool::new(false));
        let (server_ep, server_conn, client_ep, client_conn, relay_task) =
            quic_pair(Some(Duration::from_millis(150)), Some(drop_all.clone())).await;

        let mut ctrl = client_conn.open_uni().await.unwrap();
        ctrl.write_all(&[STREAM_CONTROL as u8, 0x04, 0x00, 0x07, 0x04, 0xaa])
            .await
            .unwrap();
        let recv = server_conn.accept_uni().await.unwrap();
        sync_roundtrip(&client_conn, &server_conn).await;

        drop_all.store(true, Ordering::Release);
        let closed_err = tokio::time::timeout(Duration::from_secs(3), server_conn.closed())
            .await
            .expect("server should time out");
        assert!(matches!(closed_err, ConnectionError::TimedOut));

        let peer = Arc::new(PeerStreams::default());
        read_peer_stream(server_conn.clone(), recv, peer).await;
        assert!(
            matches!(server_conn.close_reason(), Some(ConnectionError::TimedOut)),
            "close_reason() must remain TimedOut after draining buffered control data, got {:?}",
            server_conn.close_reason()
        );

        if let Some(task) = relay_task {
            task.abort();
        }
        client_conn.close(VarInt::from_u32(0), b"cleanup");
        server_ep.wait_idle().await;
        client_ep.wait_idle().await;
    }
}
