use super::*;
use crate::config::{
    BUD_VERSION, ZERO_RTT_MAX_BIDI_STREAMS, ZERO_RTT_MAX_DATA, ZERO_RTT_MAX_DATAGRAM_FRAME,
    ZERO_RTT_MAX_STREAM_DATA, put_varint,
};
use crate::crypto::{HASH_LEN, TAG_LEN};
use crate::noise::{FINISH_LEN, MAX_PAYLOAD_LEN, MSG1_FIXED_LEN, MSG2_FIXED_LEN};
use bytes::BytesMut;
use quinn::crypto::{
    self as qcrypto, ExportKeyingMaterialError, HeaderKey, KeyPair, Keys, PacketKey, Session,
};
use quinn_proto::{ConnectionId, ConnectionIdGenerator, DatagramEvent, TransportError};
use std::any::Any;
use std::net::UdpSocket;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use zeroize::Zeroize;

const PROTOCOL_NAME: &[u8] = b"Bud_NKhpsk_25519_ChaChaPoly_BLAKE2s";
const LABEL_PROLOGUE: &[u8] = b"bud prologue";
const LABEL_EARLY: &[u8] = b"bud 0rtt";
const LABEL_HS_CLIENT: &[u8] = b"bud hs c";
const LABEL_HS_SERVER: &[u8] = b"bud hs s";
const LABEL_APP_CLIENT: &[u8] = b"bud app c";
const LABEL_APP_SERVER: &[u8] = b"bud app s";
const LABEL_EXPORTER: &[u8] = b"bud exp";
const LABEL_FINISH_CLIENT: &[u8] = b"bud fin c";
const LABEL_FINISH_SERVER: &[u8] = b"bud fin s";
const SERVER_FLAG_EARLY_DATA: u8 = 0x01;

// ---------------------------------------------------------------------------
// Minimal test-only Bud Stealth client (protocol mirror for loopback tests)
// ---------------------------------------------------------------------------

struct AcceptAll;

impl Admission for AcceptAll {
    fn admit(&self, _shape: Shape, _datagram: &[u8], _remote: SocketAddr) -> Admit {
        Admit::Accept
    }
}

struct EmptyCidGenerator;

impl ConnectionIdGenerator for EmptyCidGenerator {
    fn generate_cid(&mut self) -> ConnectionId {
        ConnectionId::new(&[])
    }

    fn cid_len(&self) -> usize {
        0
    }

    fn cid_lifetime(&self) -> Option<Duration> {
        None
    }
}

#[derive(Clone)]
struct TestSym {
    h: [u8; HASH_LEN],
    ck: [u8; HASH_LEN],
}

impl TestSym {
    fn new(server_public: &[u8; 32], timestamp: u32) -> Self {
        let ck = crypto::hash(&[PROTOCOL_NAME]);
        let h = crypto::hash(&[
            &ck,
            LABEL_PROLOGUE,
            &BUD_VERSION.to_be_bytes(),
            server_public,
            &timestamp.to_be_bytes(),
        ]);
        let mut sym = Self { h, ck };
        sym.mix_hash(server_public);
        sym
    }

    fn mix_hash(&mut self, data: &[u8]) {
        self.h = crypto::hash(&[&self.h, data]);
    }

    fn mix_chain(&mut self, input: &[u8]) {
        self.ck = crypto::kdf1(&self.ck, &[input]);
    }

    fn mix_key(&mut self, input: &[u8]) -> [u8; HASH_LEN] {
        let (ck, key) = crypto::kdf2(&self.ck, input);
        self.ck = ck;
        key
    }

    fn mix_key_and_hash(&mut self, input: &[u8]) -> [u8; HASH_LEN] {
        let (ck, temp_h, key) = crypto::kdf3(&self.ck, input);
        self.ck = ck;
        self.mix_hash(&temp_h);
        key
    }

    fn derive(&self, label: &[u8]) -> [u8; HASH_LEN] {
        crypto::kdf1(&self.ck, &[&self.h, label])
    }
}

struct TestClientSecrets {
    hs_client: [u8; HASH_LEN],
    hs_server: [u8; HASH_LEN],
    app_client: [u8; HASH_LEN],
    app_server: [u8; HASH_LEN],
    exporter: [u8; HASH_LEN],
    fin_client: [u8; FINISH_LEN],
    fin_server: [u8; FINISH_LEN],
}

struct TestClientHandshake {
    sym: TestSym,
    ephemeral_secret: [u8; 32],
    early_secret: [u8; HASH_LEN],
}

impl TestClientHandshake {
    fn start(
        server_public: &ServerPublicKey,
        user_key: &UserKey,
        cipher_id: u16,
        timestamp: u32,
        payload: &[u8],
    ) -> (Self, Vec<u8>) {
        assert!(payload.len() <= MAX_PAYLOAD_LEN);
        let ephemeral_secret: [u8; 32] = crypto::random_array();
        let ephemeral_public = crypto::public_key(&ephemeral_secret);
        let uid = user_key.uid(server_public);
        let spub = server_public.as_bytes();
        let mut sym = TestSym::new(spub, timestamp);
        sym.mix_hash(&ephemeral_public);
        sym.mix_chain(&ephemeral_public);
        let shared = crypto::dh(&ephemeral_secret, spub).unwrap();
        let k1 = sym.mix_key(&shared);
        let mut hint_plain = [0u8; UID_LEN + 2];
        hint_plain[..UID_LEN].copy_from_slice(&uid);
        hint_plain[UID_LEN..].copy_from_slice(&cipher_id.to_be_bytes());
        let hint = crypto::seal(&k1, &sym.h, &hint_plain);
        sym.mix_hash(&hint);
        let k2 = sym.mix_key_and_hash(user_key.as_bytes());
        let sealed = crypto::seal(&k2, &sym.h, payload);
        sym.mix_hash(&sealed);
        let early_secret = sym.derive(LABEL_EARLY);

        let mut msg = Vec::with_capacity(MSG1_FIXED_LEN + sealed.len());
        msg.extend_from_slice(&timestamp.to_be_bytes());
        msg.extend_from_slice(&ephemeral_public);
        msg.extend_from_slice(&hint);
        msg.extend_from_slice(&(sealed.len() as u16).to_be_bytes());
        msg.extend_from_slice(&sealed);
        (
            Self {
                sym,
                ephemeral_secret,
                early_secret,
            },
            msg,
        )
    }

    fn finish(mut self, message: &[u8]) -> Result<(Vec<u8>, TestClientSecrets)> {
        if message.len() < MSG2_FIXED_LEN {
            return Err(Error::MalformedHandshake);
        }
        let sealed_len = u16::from_be_bytes([message[32], message[33]]) as usize;
        if message.len() != MSG2_FIXED_LEN + sealed_len {
            return Err(Error::MalformedHandshake);
        }
        let mut ephemeral = [0u8; 32];
        ephemeral.copy_from_slice(&message[..32]);
        let sealed = &message[MSG2_FIXED_LEN..];
        self.sym.mix_hash(&ephemeral);
        self.sym.mix_chain(&ephemeral);
        let shared = crypto::dh(&self.ephemeral_secret, &ephemeral).ok_or(Error::HandshakeAuth)?;
        let k3 = self.sym.mix_key(&shared);
        let payload = crypto::open(&k3, &self.sym.h, sealed).ok_or(Error::HandshakeAuth)?;
        self.sym.mix_hash(sealed);
        let mut fin_c = [0u8; FINISH_LEN];
        fin_c.copy_from_slice(&self.sym.derive(LABEL_FINISH_CLIENT)[..FINISH_LEN]);
        let mut fin_s = [0u8; FINISH_LEN];
        fin_s.copy_from_slice(&self.sym.derive(LABEL_FINISH_SERVER)[..FINISH_LEN]);
        Ok((
            payload,
            TestClientSecrets {
                hs_client: self.sym.derive(LABEL_HS_CLIENT),
                hs_server: self.sym.derive(LABEL_HS_SERVER),
                app_client: self.sym.derive(LABEL_APP_CLIENT),
                app_server: self.sym.derive(LABEL_APP_SERVER),
                exporter: self.sym.derive(LABEL_EXPORTER),
                fin_client: fin_c,
                fin_server: fin_s,
            },
        ))
    }
}

fn zero_rtt_parameters() -> Vec<u8> {
    let mut out = Vec::with_capacity(48);
    let mut put = |id: u64, value: u64| {
        let mut encoded = Vec::with_capacity(8);
        put_varint(&mut encoded, value);
        put_varint(&mut out, id);
        put_varint(&mut out, encoded.len() as u64);
        out.extend_from_slice(&encoded);
    };
    put(0x04, u64::from(ZERO_RTT_MAX_DATA));
    put(0x05, u64::from(ZERO_RTT_MAX_STREAM_DATA));
    put(0x06, u64::from(ZERO_RTT_MAX_STREAM_DATA));
    put(0x08, u64::from(ZERO_RTT_MAX_BIDI_STREAMS));
    put(0x20, u64::from(ZERO_RTT_MAX_DATAGRAM_FRAME));
    out
}

fn msg2_len(buf: &[u8]) -> Result<Option<usize>> {
    if buf.len() < MSG2_FIXED_LEN {
        return Ok(None);
    }
    let sealed_len = u16::from_be_bytes([buf[32], buf[33]]) as usize;
    if !(TAG_LEN..=MAX_PAYLOAD_LEN + TAG_LEN).contains(&sealed_len) {
        return Err(Error::MalformedHandshake);
    }
    Ok(Some(MSG2_FIXED_LEN + sealed_len))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ClientStage {
    Hello,
    HandshakeKeys,
    DataKeys,
    Done,
}

struct TestClientCrypto {
    server_public: ServerPublicKey,
    deployment: Deployment,
    user_key: UserKey,
    cipher: BudCipher,
    client_hello: Vec<u8>,
}

impl qcrypto::ClientConfig for TestClientCrypto {
    fn start_session(
        self: Arc<Self>,
        version: u32,
        _server_name: &str,
        params: &TransportParameters,
    ) -> std::result::Result<Box<dyn Session>, quinn::ConnectError> {
        if version != BUD_VERSION {
            return Err(quinn::ConnectError::UnsupportedVersion);
        }
        let mut raw_params = Vec::new();
        params.write(&mut raw_params);
        let mut payload = Vec::with_capacity(2 + raw_params.len() + self.client_hello.len());
        payload.extend_from_slice(&(raw_params.len() as u16).to_be_bytes());
        payload.extend_from_slice(&raw_params);
        payload.extend_from_slice(&self.client_hello);
        let cipher_id = match self.cipher {
            BudCipher::Aes128Gcm | BudCipher::Aes256Gcm => 0,
            BudCipher::ChaCha20Poly1305 => 1,
        };
        let timestamp = unix_now().expect("system clock after epoch");
        let (handshake, first_message) = TestClientHandshake::start(
            &self.server_public,
            &self.user_key,
            cipher_id,
            timestamp,
            &payload,
        );
        let fixed_params =
            TransportParameters::read(Side::Client, &mut zero_rtt_parameters().as_slice()).unwrap();
        Ok(Box::new(TestClientSession {
            deployment: self.deployment.clone(),
            cipher: self.cipher,
            stage: ClientStage::Hello,
            first_message: Some(first_message),
            handshake: Some(handshake),
            fixed_params: Box::new(fixed_params),
            incoming: Vec::new(),
            secrets: None,
            next_secrets: None,
            exporter: None,
            handshake_seen: Arc::new(AtomicBool::new(false)),
            peer_finish: None,
            finish_received: Vec::new(),
            peer_finished: false,
            peer_params: None,
            zero_rtt: false,
        }))
    }
}

struct TestClientSession {
    deployment: Deployment,
    cipher: BudCipher,
    stage: ClientStage,
    first_message: Option<Vec<u8>>,
    handshake: Option<TestClientHandshake>,
    fixed_params: Box<TransportParameters>,
    incoming: Vec<u8>,
    secrets: Option<TestClientSecrets>,
    next_secrets: Option<([u8; HASH_LEN], [u8; HASH_LEN])>,
    exporter: Option<[u8; HASH_LEN]>,
    handshake_seen: Arc<AtomicBool>,
    peer_finish: Option<[u8; FINISH_LEN]>,
    finish_received: Vec<u8>,
    peer_finished: bool,
    peer_params: Option<TransportParameters>,
    zero_rtt: bool,
}

fn proto_err(reason: &'static str) -> TransportError {
    TransportError {
        code: quinn_proto::TransportErrorCode::PROTOCOL_VIOLATION,
        frame: None,
        reason: reason.to_owned(),
    }
}

impl Session for TestClientSession {
    fn initial_keys(&self, dst_cid: &ConnectionId, side: Side) -> Keys {
        packet::initial_keys(&self.deployment, dst_cid, side)
    }

    fn handshake_data(&self) -> Option<Box<dyn Any>> {
        if self.stage == ClientStage::Hello {
            return None;
        }
        Some(Box::new(self.zero_rtt))
    }

    fn peer_identity(&self) -> Option<Box<dyn Any>> {
        None
    }

    fn early_crypto(&self) -> Option<(Box<dyn HeaderKey>, Box<dyn PacketKey>)> {
        let hs = self.handshake.as_ref()?;
        Some(packet::early_keys(
            self.cipher,
            Side::Client,
            &hs.early_secret,
        ))
    }

    fn early_data_accepted(&self) -> Option<bool> {
        (self.stage != ClientStage::Hello).then_some(self.zero_rtt)
    }

    fn is_handshaking(&self) -> bool {
        !self.peer_finished
    }

    fn read_handshake(&mut self, buf: &[u8]) -> std::result::Result<bool, TransportError> {
        match self.stage {
            ClientStage::Hello => {
                self.incoming.extend_from_slice(buf);
                let expected = msg2_len(&self.incoming).map_err(|_| proto_err("bad msg2"))?;
                let Some(expected) = expected.filter(|len| self.incoming.len() >= *len) else {
                    return Ok(false);
                };
                let hs = self.handshake.take().ok_or_else(|| proto_err("no hs"))?;
                let (payload, secrets) = hs
                    .finish(&self.incoming[..expected])
                    .map_err(|_| proto_err("msg2 auth failed"))?;
                let (&flags, rest) = payload
                    .split_first()
                    .ok_or_else(|| proto_err("empty msg2"))?;
                let (raw_params, _settings) =
                    decode_payload(rest).ok_or_else(|| proto_err("bad msg2 payload"))?;
                let params = TransportParameters::read(Side::Client, &mut &*raw_params)
                    .map_err(TransportError::from)?;
                self.peer_params = Some(params);
                self.zero_rtt = flags & SERVER_FLAG_EARLY_DATA != 0;
                self.peer_finish = Some(secrets.fin_server);
                self.secrets = Some(secrets);
                self.stage = ClientStage::HandshakeKeys;
                self.incoming.clear();
                Ok(true)
            }
            ClientStage::HandshakeKeys | ClientStage::DataKeys | ClientStage::Done => {
                if !self.handshake_seen.load(Ordering::Acquire) {
                    return Ok(false);
                }
                if self.peer_finished {
                    return Err(proto_err("extra finish"));
                }
                self.finish_received.extend_from_slice(buf);
                if self.finish_received.len() > FINISH_LEN {
                    return Err(proto_err("finish too long"));
                }
                if self.finish_received.len() < FINISH_LEN {
                    return Ok(false);
                }
                let expected = self
                    .peer_finish
                    .take()
                    .ok_or_else(|| proto_err("no finish"))?;
                if !crypto::ct_eq(&self.finish_received, &expected) {
                    return Err(proto_err("bad finish"));
                }
                self.peer_finished = true;
                self.finish_received.zeroize();
                Ok(false)
            }
        }
    }

    fn transport_parameters(
        &self,
    ) -> std::result::Result<Option<TransportParameters>, TransportError> {
        match self.peer_params {
            Some(params) => Ok(Some(params)),
            None => Ok(Some(*self.fixed_params)),
        }
    }

    fn write_handshake(&mut self, buf: &mut Vec<u8>) -> Option<Keys> {
        if let Some(msg) = self.first_message.take() {
            buf.extend_from_slice(&msg);
            return None;
        }
        match self.stage {
            ClientStage::Hello | ClientStage::Done => None,
            ClientStage::HandshakeKeys => {
                let secrets = self.secrets.as_ref()?;
                self.stage = ClientStage::DataKeys;
                Some(packet::handshake_keys(
                    self.cipher,
                    Side::Client,
                    &secrets.hs_client,
                    &secrets.hs_server,
                    self.handshake_seen.clone(),
                ))
            }
            ClientStage::DataKeys => {
                if !self.peer_finished {
                    return None;
                }
                let secrets = self.secrets.take()?;
                buf.extend_from_slice(&secrets.fin_client);
                self.stage = ClientStage::Done;
                self.next_secrets = Some((
                    packet::next_secret(&secrets.app_client),
                    packet::next_secret(&secrets.app_server),
                ));
                self.exporter = Some(secrets.exporter);
                Some(packet::keys(
                    self.cipher,
                    Side::Client,
                    packet::Level::Short,
                    &secrets.app_client,
                    &secrets.app_server,
                ))
            }
        }
    }

    fn next_1rtt_keys(&mut self) -> Option<KeyPair<Box<dyn PacketKey>>> {
        let (client, server) = self.next_secrets.as_mut()?;
        let keys = packet::packet_keys(self.cipher, Side::Client, client, server);
        *client = packet::next_secret(client);
        *server = packet::next_secret(server);
        Some(keys)
    }

    fn is_valid_retry(&self, _orig: &ConnectionId, _header: &[u8], _payload: &[u8]) -> bool {
        false
    }

    fn export_keying_material(
        &self,
        _output: &mut [u8],
        _label: &[u8],
        _context: &[u8],
    ) -> std::result::Result<(), ExportKeyingMaterialError> {
        Err(ExportKeyingMaterialError)
    }
}

fn make_stealth_client(
    server_public: &ServerPublicKey,
    user_key: &UserKey,
) -> (Endpoint, quinn::ClientConfig) {
    let deployment = Deployment::new(server_public);
    let mask = Mask::new(deployment.mask_key());
    let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
    let socket = Arc::new(
        BudSocket::listening(
            vec![udp],
            None,
            mask,
            Arc::new(AcceptAll),
            Arc::new(SocketCounters::default()),
        )
        .unwrap(),
    );
    let mut ep_cfg = EndpointConfig::new(Arc::new(ResetKey::random()));
    ep_cfg
        .supported_versions(vec![BUD_VERSION])
        .grease_quic_bit(false)
        .cid_generator(|| Box::new(EmptyCidGenerator));
    let endpoint =
        Endpoint::new_with_abstract_socket(ep_cfg, None, socket, Arc::new(quinn::TokioRuntime))
            .unwrap();
    let mut client_cfg = quinn::ClientConfig::new(Arc::new(TestClientCrypto {
        server_public: *server_public,
        deployment,
        user_key: user_key.clone(),
        cipher: BudCipher::Aes128Gcm,
        client_hello: b"test-hello".to_vec(),
    }));
    client_cfg
        .version(BUD_VERSION)
        .initial_dst_cid_provider(Arc::new(|| {
            ConnectionId::new(&crypto::random_array::<INITIAL_DCID_LEN>())
        }))
        .token_store(Arc::new(quinn::NoneTokenStore));
    let mut transport = BudTransport::server_default();
    transport.initial_rtt = Some(Duration::from_millis(20));
    client_cfg.transport_config(Arc::new(transport.build().unwrap()));
    (endpoint, client_cfg)
}

/// Builds a client Initial packet carrying valid QUIC packet protection for `dcid`.
fn make_initial_datagram(
    deployment: &Deployment,
    dcid: &[u8],
    number: u32,
    crypto_payload: &[u8],
    padded_len: usize,
) -> Vec<u8> {
    let mut frames = vec![0x06, 0x00];
    put_varint(&mut frames, crypto_payload.len() as u64);
    frames.extend_from_slice(crypto_payload);
    frames.resize(padded_len, 0);
    crate::packet::tests::client_initial(deployment, BUD_VERSION, dcid, &[], number, &frames).0
}

/// Builds a simple long-header Initial/Handshake-shaped packet addressed to `dcid`
/// (exact length `total_len`, >= 1200 for Initial).
fn make_subsequent_datagram(
    deployment: &Deployment,
    dcid: &[u8],
    number: u32,
    len: usize,
) -> Vec<u8> {
    // Frame padding sized so the total QUIC packet equals `len` bytes:
    // header = 1 (first) + 4 (ver) + 1 (dcid_len) + dcid.len() + 1 (scid_len=0)
    //        + 1 (token_len=0) + 2 (2-byte varint length) + 4 (pn) = 14 + dcid.len()
    // trailer = 16 (AEAD tag)
    let overhead = 14 + dcid.len() + TAG_LEN;
    let frames = vec![0u8; len - overhead];
    let pkt =
        crate::packet::tests::client_initial(deployment, BUD_VERSION, dcid, &[], number, &frames).0;
    assert_eq!(pkt.len(), len);
    pkt
}

async fn echo_on_server(incoming: BudIncoming) -> bool {
    let mut incoming = incoming;
    let conn = incoming.connection.clone();
    let (mut send, mut recv) = conn.accept_bi().await.expect("accept_bi");
    let data = recv.read_to_end(1 << 20).await.expect("read_to_end");
    send.write_all(&data).await.expect("write_all");
    send.finish().expect("finish");
    let confirmed = incoming.handshake_confirmed().await;
    let _ = conn.closed().await;
    confirmed
}

async fn echo_on_client(conn: &quinn::Connection, payload: &[u8]) {
    let (mut send, mut recv) = conn.open_bi().await.expect("open_bi");
    send.write_all(payload).await.expect("write_all");
    send.finish().expect("finish");
    let echoed = recv.read_to_end(1 << 20).await.expect("read_to_end");
    assert_eq!(echoed, payload);
}

// ---------------------------------------------------------------------------
// 1. Calibration, defaults & API struct-literal compatibility
// ---------------------------------------------------------------------------

#[test]
fn stealth_incoming_limits_calibration_and_api_compatibility() {
    // Verify quinn-proto 0.11.19 defaults before Stealth tightens them.
    let keys = ServerKeys::generate();
    let user = UserKey::generate();
    let deployment = Deployment::new(&keys.public_key());
    let shared = Arc::new(ServerShared {
        keys: keys.clone(),
        deployment,
        cache: ReplayCache::new(1024, 16),
        accept_zero_rtt: true,
        users: RwLock::new(
            build_user_table(
                vec![BudUser::new("alice", user.clone())],
                &keys.public_key(),
            )
            .unwrap(),
        ),
        settings: ServerSettings::Static(Vec::new()),
        cid: CidAuthenticator::random(),
        stand_in: Zeroizing::new(crypto::random_array()),
        replies: None,
        counters: FilterCounters::default(),
        closed: AtomicBool::new(false),
    });
    let mut cfg = quinn::ServerConfig::new(
        Arc::new(ServerCrypto { shared }),
        Arc::new(TokenKey::random()),
    );
    let default_dbg = format!("{cfg:?}");
    assert!(
        default_dbg.contains("max_incoming: 65536"),
        "expected quinn-proto default max_incoming 65536, got {default_dbg}"
    );
    assert!(
        default_dbg.contains("incoming_buffer_size: 10485760"),
        "expected quinn-proto default incoming_buffer_size 10 MiB, got {default_dbg}"
    );
    assert!(
        default_dbg.contains("incoming_buffer_size_total: 104857600"),
        "expected quinn-proto default incoming_buffer_size_total 100 MiB, got {default_dbg}"
    );

    // Verify Stealth calibration across small, default, and extreme backlogs.
    assert_eq!(stealth_incoming_limits(1), (2, 64 << 10, 64 << 10));
    assert_eq!(stealth_incoming_limits(4), (8, 64 << 10, 64 << 10));
    assert_eq!(stealth_incoming_limits(128), (256, 64 << 10, 1 << 20));
    assert_eq!(stealth_incoming_limits(1024), (2048, 64 << 10, 8 << 20));
    assert_eq!(stealth_incoming_limits(2048), (4096, 64 << 10, 8 << 20));
    assert_eq!(
        stealth_incoming_limits(100_000),
        (STEALTH_MAX_INCOMING_CAP, 64 << 10, 8 << 20)
    );

    apply_stealth_incoming_limits(&mut cfg, 1024);
    let tuned_dbg = format!("{cfg:?}");
    assert!(tuned_dbg.contains("max_incoming: 2048"), "{tuned_dbg}");
    assert!(
        tuned_dbg.contains("incoming_buffer_size: 65536"),
        "{tuned_dbg}"
    );
    assert!(
        tuned_dbg.contains("incoming_buffer_size_total: 8388608"),
        "{tuned_dbg}"
    );

    // Public struct literal compatibility for BudListenerConfig and BudServerConfig.
    let _listener_cfg = BudListenerConfig {
        appearance: ServerAppearance::Stealth,
        keys: keys.clone(),
        users: vec![BudUser::new("alice", user.clone())],
        transport: BudTransport::server_default(),
        settings: ServerSettings::Static(Vec::new()),
        accept_zero_rtt: true,
        replay_cache_capacity: 1024,
        accept_backlog: 64,
        congestion_selector: None,
        reply_ports_capacity: REPLY_PORTS_CAPACITY,
    };
    let _server_cfg = crate::BudServerConfig {
        listen: rose_core::Endpoint::new("127.0.0.1", 0),
        hop_ports: None,
        appearance: ServerAppearance::Stealth,
        keys,
        users: vec![BudUser::new("alice", user)],
        transport: BudTransport::server_default(),
        accept_zero_rtt: true,
        congestion: crate::CongestionControl::Bbr,
        max_send_rate: None,
        recv_rate: 0,
        udp_enabled: true,
        flow_table_size: 1024,
        quic_advice: crate::QuicPolicy::Auto,
        dial_timeout: Some(Duration::from_secs(10)),
        handshake_timeout: Duration::from_secs(10),
        udp_idle_timeout: Duration::from_secs(60),
        max_udp_sessions: 256,
        response_padding: 0,
        replay_cache_capacity: 1024,
    };
}

// ---------------------------------------------------------------------------
// 2. Deterministic quinn-proto enforcement of max_incoming & buffer caps
//    (including exact proof that first datagrams are excluded from buffer caps)
// ---------------------------------------------------------------------------

#[test]
fn quinn_proto_incoming_limits_bound_queue_and_buffers_excluding_first_packet() {
    let keys = ServerKeys::generate();
    let user = UserKey::generate();
    let deployment = Deployment::new(&keys.public_key());
    let cid_auth = CidAuthenticator::random();
    let make_endpoint = |accept_backlog: usize| {
        let shared = Arc::new(ServerShared {
            keys: keys.clone(),
            deployment: deployment.clone(),
            cache: ReplayCache::new(1024, accept_backlog.saturating_mul(2)),
            accept_zero_rtt: true,
            users: RwLock::new(
                build_user_table(
                    vec![BudUser::new("alice", user.clone())],
                    &keys.public_key(),
                )
                .unwrap(),
            ),
            settings: ServerSettings::Static(Vec::new()),
            cid: cid_auth.clone(),
            stand_in: Zeroizing::new(crypto::random_array()),
            replies: None,
            counters: FilterCounters::default(),
            closed: AtomicBool::new(false),
        });
        let mut ep_cfg = EndpointConfig::new(Arc::new(ResetKey::random()));
        let cid_clone = cid_auth.clone();
        ep_cfg
            .supported_versions(vec![BUD_VERSION])
            .grease_quic_bit(false)
            .cid_generator(move || Box::new(BudCidGenerator::new(cid_clone.clone())));
        let mut srv_cfg = quinn::ServerConfig::new(
            Arc::new(ServerCrypto {
                shared: shared.clone(),
            }),
            Arc::new(TokenKey::random()),
        );
        srv_cfg.transport_config(Arc::new(BudTransport::server_default().build().unwrap()));
        srv_cfg.validation_token.sent(0);
        apply_stealth_incoming_limits(&mut srv_cfg, accept_backlog);
        let endpoint =
            quinn_proto::Endpoint::new(Arc::new(ep_cfg), Some(Arc::new(srv_cfg)), false, None);
        (endpoint, shared)
    };

    // Part A: max_incoming cap (`accept_backlog = 4` -> `max_incoming = 8`).
    let (mut ep, _shared) = make_endpoint(4);
    let now = Instant::now();
    let mut response_buf = Vec::new();
    let mut queued = Vec::new();
    let mut dropped_silently = 0usize;
    let mut cid_gen = BudCidGenerator::new(cid_auth.clone());

    for i in 0..16u16 {
        // Mix 16-byte client DCIDs and 8-byte server-issued CIDs (issue #16 pattern).
        let dcid: Vec<u8> = if i % 2 == 0 {
            let mut d = [0u8; INITIAL_DCID_LEN];
            d[..2].copy_from_slice(&i.to_be_bytes());
            d.to_vec()
        } else {
            cid_gen.generate_cid().to_vec()
        };
        let pkt = make_initial_datagram(&deployment, &dcid, 0, b"probe", 1200);
        let remote: SocketAddr = format!("192.0.2.1:{}", 40_000 + i).parse().unwrap();
        match ep.handle(
            now,
            remote,
            None,
            None,
            BytesMut::from(pkt.as_slice()),
            &mut response_buf,
        ) {
            Some(DatagramEvent::NewConnection(inc)) => queued.push(inc),
            None => dropped_silently += 1,
            Some(_) => panic!("unexpected non-NewConnection event under saturation"),
        }
    }
    assert_eq!(queued.len(), 8, "queue must cap strictly at max_incoming=8");
    assert_eq!(
        dropped_silently, 8,
        "excess initials must be dropped silently"
    );

    // Draining queued incomings frees capacity immediately.
    for inc in queued.drain(..) {
        ep.ignore(inc);
    }
    let after_drain = make_initial_datagram(&deployment, &[0x99; INITIAL_DCID_LEN], 0, b"ok", 1200);
    let event = ep.handle(
        now,
        "192.0.2.2:50000".parse().unwrap(),
        None,
        None,
        BytesMut::from(after_drain.as_slice()),
        &mut response_buf,
    );
    match event {
        Some(DatagramEvent::NewConnection(inc)) => ep.ignore(inc),
        _ => panic!("expected NewConnection admission after drain"),
    }

    // Part B: incoming_buffer_size (64 KiB) and incoming_buffer_size_total (256 KiB)
    // at accept_backlog = 32 (max_incoming = 64), verifying first datagram exclusion.
    let (mut ep, _shared) = make_endpoint(32);
    let dgram_size = 1_232usize;
    // 65,536 / 1,232 = 53 subsequent datagrams = 65,296 bytes (first datagram NOT counted).
    let expected_per_incoming = (STEALTH_INCOMING_BUFFER_SIZE as usize) / dgram_size;
    assert_eq!(expected_per_incoming, 53);

    // Queue 4 Incomings and fill each to its 64 KiB subsequent-datagram cap:
    // 4 * 53 * 1232 = 261,184 B <= 262,144 B (256 KiB total), leaving only 960 B headroom.
    let mut holders = Vec::new();
    for slot in 0..4u8 {
        let mut dcid = [0xA0 + slot; INITIAL_DCID_LEN];
        dcid[0] = slot;
        let first = make_subsequent_datagram(&deployment, &dcid, 0, dgram_size);
        let remote: SocketAddr = format!("192.0.2.10:{}", 50_000 + u16::from(slot))
            .parse()
            .unwrap();
        let inc = match ep.handle(
            now,
            remote,
            None,
            None,
            BytesMut::from(first.as_slice()),
            &mut response_buf,
        ) {
            Some(DatagramEvent::NewConnection(inc)) => inc,
            _ => panic!("expected NewConnection for slot {slot}"),
        };
        // Send 60 subsequent datagrams; only 53 fit in incoming_buffer_size (64 KiB).
        for pn in 1..=60u32 {
            let sub = make_subsequent_datagram(&deployment, &dcid, pn, dgram_size);
            assert!(
                ep.handle(
                    now,
                    remote,
                    None,
                    None,
                    BytesMut::from(sub.as_slice()),
                    &mut response_buf,
                )
                .is_none()
            );
        }
        holders.push(inc);
    }

    // Queue Incoming #5 (first datagram STILL admitted because max_incoming=64 and
    // first datagram is excluded from incoming_buffer_size_total!).
    let dcid5 = [0x55; INITIAL_DCID_LEN];
    let remote5: SocketAddr = "192.0.2.10:50005".parse().unwrap();
    let first5 = make_subsequent_datagram(&deployment, &dcid5, 0, dgram_size);
    let inc5 = match ep.handle(
        now,
        remote5,
        None,
        None,
        BytesMut::from(first5.as_slice()),
        &mut response_buf,
    ) {
        Some(DatagramEvent::NewConnection(inc)) => inc,
        _ => panic!("expected NewConnection for slot 5"),
    };
    // Total buffer has only 960 B left (262,144 - 261,184), so a 1,232 B subsequent
    // datagram for slot 5 must be dropped by incoming_buffer_size_total!
    for pn in 1..=5u32 {
        let sub = make_subsequent_datagram(&deployment, &dcid5, pn, dgram_size);
        assert!(
            ep.handle(
                now,
                remote5,
                None,
                None,
                BytesMut::from(sub.as_slice()),
                &mut response_buf,
            )
            .is_none()
        );
    }

    // Accept holder #0: quinn-proto handles the first datagram directly in
    // `handle_first_packet` (not counted in `udp_rx`) and replays the buffered
    // subsequent datagrams via `ConnectionEventInner::Datagram` (counted in `udp_rx`).
    // Seeing all 53 subsequent datagrams (65,296 B <= 64 KiB) in addition to the
    // already-held 1,232 B first datagram (total 66,528 B > 64 KiB) proves
    // `incoming_buffer_size` excludes the first datagram.
    let inc0 = holders.remove(0);
    let (_ch0, conn0) = ep
        .accept(inc0, now, &mut response_buf, None)
        .expect("accept holder 0");
    assert_eq!(
        conn0.stats().udp_rx.datagrams,
        expected_per_incoming as u64,
        "holder 0 must replay exactly 53 buffered subsequent datagrams"
    );
    assert_eq!(
        conn0.stats().udp_rx.bytes,
        (expected_per_incoming * dgram_size) as u64
    );

    // Accept slot 5: its first datagram was admitted despite total buffer being at
    // 261,184 / 262,144 B (only 960 B left), proving first datagrams are excluded from
    // `incoming_buffer_size_total`, while all 5 of its subsequent 1,232 B datagrams
    // were dropped by `incoming_buffer_size_total`.
    let (_ch5, conn5) = ep
        .accept(inc5, now, &mut response_buf, None)
        .expect("accept slot 5");
    assert_eq!(
        conn5.stats().udp_rx.datagrams,
        0,
        "slot 5 subsequent datagrams must have been dropped by incoming_buffer_size_total"
    );
    assert_eq!(conn5.stats().udp_rx.bytes, 0);

    // Accepting holder #0 freed 65,296 B from total; slot 6 can now buffer all 53 again.
    let dcid6 = [0x66; INITIAL_DCID_LEN];
    let remote6: SocketAddr = "192.0.2.10:50006".parse().unwrap();
    let first6 = make_subsequent_datagram(&deployment, &dcid6, 0, dgram_size);
    let inc6 = match ep.handle(
        now,
        remote6,
        None,
        None,
        BytesMut::from(first6.as_slice()),
        &mut response_buf,
    ) {
        Some(DatagramEvent::NewConnection(inc)) => inc,
        _ => panic!("expected NewConnection for slot 6"),
    };
    for pn in 1..=60u32 {
        let sub = make_subsequent_datagram(&deployment, &dcid6, pn, dgram_size);
        let _ = ep.handle(
            now,
            remote6,
            None,
            None,
            BytesMut::from(sub.as_slice()),
            &mut response_buf,
        );
    }
    let (_ch6, conn6) = ep
        .accept(inc6, now, &mut response_buf, None)
        .expect("accept slot 6");
    assert_eq!(conn6.stats().udp_rx.datagrams, expected_per_incoming as u64);
    assert_eq!(
        conn6.stats().udp_rx.bytes,
        (expected_per_incoming * dgram_size) as u64
    );

    eprintln!(
        "[metrics] max_incoming_cap=8 queued=8 dropped=8 | per_incoming_buffered={}B ({} dgrams, excl. 1st {}B) | total_cap=262144B saturated_at={}B slot5_subsequent_buffered={}B",
        conn0.stats().udp_rx.bytes,
        conn0.stats().udp_rx.datagrams,
        dgram_size,
        4 * expected_per_incoming * dgram_size,
        conn5.stats().udp_rx.bytes,
    );

    for inc in holders {
        ep.ignore(inc);
    }
}

// ---------------------------------------------------------------------------
// 3. Real Stealth handshake, 0-RTT burst, coalesced & split Initial/Handshake,
//    and packet-loss recovery
// ---------------------------------------------------------------------------

#[derive(Default)]
struct RelayStats {
    coalesced_split: AtomicUsize,
    dropped: AtomicUsize,
}

fn split_masked_datagram(
    mask: &Mask,
    raw: &[u8],
    protect_client_initial: bool,
) -> Option<Vec<Vec<u8>>> {
    let mut plain = raw.to_vec();
    mask.unmask(&mut plain)?;
    let mut rest = &plain[..];
    let mut pieces: Vec<Vec<u8>> = Vec::new();
    while !rest.is_empty() {
        if rest[0] & 0x80 != 0
            && let Some(header) = LongHeader::parse(rest)
        {
            pieces.push(rest[..header.packet_len].to_vec());
            rest = &rest[header.packet_len..];
        } else {
            pieces.push(rest.to_vec());
            break;
        }
    }
    if pieces.len() <= 1 {
        return None;
    }
    if protect_client_initial
        && pieces.first().is_some_and(|p| {
            (p[0] & 0x80) != 0 && ((p[0] & 0x30) >> 4) == 0 && p.len() < MIN_FIRST_DATAGRAM
        })
    {
        // RFC 9000 §14.1 requires client Initial datagrams to be >= 1200 bytes.
        return None;
    }
    let mut masked = Vec::with_capacity(pieces.len());
    for mut piece in pieces {
        if !mask.mask(&mut piece) {
            return None;
        }
        masked.push(piece);
    }
    Some(masked)
}

/// Loopback UDP relay that unmasks datagrams to optionally split coalesced QUIC packets
/// into separate masked datagrams (both directions) and/or drop chosen client packets.
async fn spawn_impairment_relay(
    server_addr: SocketAddr,
    mask: Mask,
    split_coalesced: bool,
    drop_client_indices: Vec<usize>,
) -> (SocketAddr, Arc<RelayStats>, JoinHandle<()>) {
    let relay = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let relay_addr = relay.local_addr().unwrap();
    let stats = Arc::new(RelayStats::default());
    let stats_clone = stats.clone();
    let task = tokio::spawn(async move {
        let mut client_addr: Option<SocketAddr> = None;
        let mut buf = vec![0u8; 65_536];
        let mut client_packets = 0usize;
        loop {
            let Ok((n, from)) = relay.recv_from(&mut buf).await else {
                break;
            };
            if from == server_addr {
                let Some(caddr) = client_addr else {
                    continue;
                };
                if split_coalesced
                    && let Some(pieces) = split_masked_datagram(&mask, &buf[..n], false)
                {
                    stats_clone.coalesced_split.fetch_add(1, Ordering::Relaxed);
                    for piece in pieces {
                        let _ = relay.send_to(&piece, caddr).await;
                    }
                } else {
                    let _ = relay.send_to(&buf[..n], caddr).await;
                }
                continue;
            }
            client_addr = Some(from);
            let idx = client_packets;
            client_packets += 1;
            if drop_client_indices.contains(&idx) {
                stats_clone.dropped.fetch_add(1, Ordering::Relaxed);
                continue;
            }
            if split_coalesced && let Some(pieces) = split_masked_datagram(&mask, &buf[..n], true) {
                stats_clone.coalesced_split.fetch_add(1, Ordering::Relaxed);
                for piece in pieces {
                    let _ = relay.send_to(&piece, server_addr).await;
                }
            } else {
                let _ = relay.send_to(&buf[..n], server_addr).await;
            }
        }
    });
    (relay_addr, stats, task)
}

#[tokio::test]
async fn stealth_handshake_0rtt_burst_coalesced_split_and_loss_recovery() {
    let keys = ServerKeys::generate();
    let user = UserKey::generate();
    let listener = BudListener::bind(
        "127.0.0.1:0".parse().unwrap(),
        BudListenerConfig::new(keys.clone(), vec![BudUser::new("alice", user.clone())]),
    )
    .unwrap();
    let server_addr = listener.local_addr();
    let server_pub = keys.public_key();
    let deployment = Deployment::new(&server_pub);
    let mask = Mask::new(deployment.mask_key());

    // (a) Normal handshake + latency measurement + bidirectional stream echo.
    let (client_ep, client_cfg) = make_stealth_client(&server_pub, &user);
    let t0 = Instant::now();
    let connecting = client_ep
        .connect_with(client_cfg.clone(), server_addr, "bud.test")
        .unwrap();
    let server_task = tokio::spawn(async move {
        let incoming = listener.accept().await.expect("accept normal");
        let confirmed = echo_on_server(incoming).await;
        (listener, confirmed)
    });
    let conn = connecting.await.expect("client handshake");
    let handshake_latency = t0.elapsed();
    assert!(
        handshake_latency < Duration::from_secs(2),
        "normal Stealth handshake took {handshake_latency:?}"
    );
    echo_on_client(&conn, b"hello stealth").await;
    conn.close(VarInt::from_u32(0), b"done");
    let (listener, confirmed) = server_task.await.unwrap();
    assert!(confirmed, "server must confirm normal handshake");
    client_ep.wait_idle().await;

    // (b) 0-RTT burst across 4 concurrent streams (32 KiB total, well inside 64 KiB cap).
    let (client_ep, client_cfg) = make_stealth_client(&server_pub, &user);
    let connecting = client_ep
        .connect_with(client_cfg, server_addr, "bud.test")
        .unwrap();
    let (conn, zero_rtt_accepted) = connecting.into_0rtt().expect("0-RTT available");
    let burst_payload = vec![0x5Au8; 8 << 10];
    let mut client_streams = Vec::new();
    for _ in 0..4 {
        let (mut send, recv) = conn.open_bi().await.expect("open 0-RTT stream");
        send.write_all(&burst_payload)
            .await
            .expect("write 0-RTT burst");
        send.finish().expect("finish 0-RTT stream");
        client_streams.push(recv);
    }
    let server_task = tokio::spawn(async move {
        let mut incoming = listener.accept().await.expect("accept 0-RTT");
        assert!(incoming.zero_rtt);
        let c = incoming.connection.clone();
        let mut echoed_bytes = 0usize;
        for _ in 0..4 {
            let (mut send, mut recv) = c.accept_bi().await.expect("accept 0-RTT bi");
            let data = recv.read_to_end(1 << 20).await.expect("read 0-RTT");
            echoed_bytes += data.len();
            send.write_all(&data).await.expect("echo 0-RTT");
            send.finish().expect("finish echo");
        }
        let confirmed = incoming.handshake_confirmed().await;
        let _ = c.closed().await;
        (listener, confirmed, echoed_bytes)
    });
    for mut recv in client_streams {
        let echoed = recv.read_to_end(1 << 20).await.expect("read 0-RTT echo");
        assert_eq!(echoed, burst_payload);
    }
    assert!(zero_rtt_accepted.await, "0-RTT must be accepted");
    conn.close(VarInt::from_u32(0), b"done");
    let (listener, confirmed, echoed_bytes) = server_task.await.unwrap();
    assert!(confirmed);
    assert_eq!(echoed_bytes, 32 << 10);
    client_ep.wait_idle().await;

    // (c) Verify RFC 9000 §12.2 / RFC 9001 §4.9.1 coalesced 8B-CID Initial + Handshake
    //     is NOT dropped by admission filter (16-A forbidden), and test split datagrams.
    {
        #[cfg_attr(not(feature = "h3"), allow(clippy::infallible_destructuring_match))]
        let shared = match &listener.flavor {
            Flavor::Stealth(shared) => shared,
            #[cfg(feature = "h3")]
            Flavor::H3(_) => unreachable!(),
        };
        let mut cid_gen = BudCidGenerator::new(shared.cid.clone());
        let issued_cid = cid_gen.generate_cid();
        let mut coalesced = make_initial_datagram(&deployment, &issued_cid, 0, b"init", 1200);
        // Append a Handshake long-header packet addressed to the same 8-byte issued CID.
        let mut hs_pkt = vec![0xE0 | 0x03]; // Long header, Handshake (type 2), 4-byte PN
        hs_pkt.extend_from_slice(&BUD_VERSION.to_be_bytes());
        hs_pkt.push(issued_cid.len() as u8);
        hs_pkt.extend_from_slice(&issued_cid);
        hs_pkt.push(0); // empty SCID
        put_varint(&mut hs_pkt, 20); // 4B PN + 16B tag
        hs_pkt.extend_from_slice(&[0u8; 20]);
        coalesced.extend_from_slice(&hs_pkt);
        assert_eq!(
            shared.admit(Shape::Long, &coalesced, "192.0.2.5:12345".parse().unwrap()),
            Admit::Accept,
            "valid coalesced 8B-CID Initial + Handshake must be preserved"
        );
    }

    // Split coalesced datagrams (Initial + Handshake) through relay.
    let (relay_addr, split_stats, relay_task) =
        spawn_impairment_relay(server_addr, mask.clone(), true, vec![]).await;
    let (client_ep, client_cfg) = make_stealth_client(&server_pub, &user);
    let connecting = client_ep
        .connect_with(client_cfg, relay_addr, "bud.test")
        .unwrap();
    let server_task = tokio::spawn(async move {
        let incoming = listener.accept().await.expect("accept split");
        let confirmed = echo_on_server(incoming).await;
        (listener, confirmed)
    });
    let conn = connecting.await.expect("split handshake");
    echo_on_client(&conn, b"split-coalesced-ok").await;
    conn.close(VarInt::from_u32(0), b"done");
    let (listener, confirmed) = server_task.await.unwrap();
    assert!(confirmed);
    let split_count = split_stats.coalesced_split.load(Ordering::Relaxed);
    assert!(
        split_count > 0,
        "relay must have split at least one coalesced Initial/Handshake datagram"
    );
    relay_task.abort();
    client_ep.wait_idle().await;

    // (d) Packet-loss recovery: drop first client datagram (packet 0) and packet 2.
    let (relay_addr, loss_stats, relay_task) =
        spawn_impairment_relay(server_addr, mask, false, vec![0, 2]).await;
    let (client_ep, client_cfg) = make_stealth_client(&server_pub, &user);
    let connecting = client_ep
        .connect_with(client_cfg, relay_addr, "bud.test")
        .unwrap();
    let server_task = tokio::spawn(async move {
        let incoming = listener.accept().await.expect("accept after loss");
        let confirmed = echo_on_server(incoming).await;
        (listener, confirmed)
    });
    let t_loss = Instant::now();
    let conn = tokio::time::timeout(Duration::from_secs(5), connecting)
        .await
        .expect("loss-recovery timeout")
        .expect("loss-recovery handshake");
    let loss_latency = t_loss.elapsed();
    echo_on_client(&conn, b"recovered-after-loss").await;
    conn.close(VarInt::from_u32(0), b"done");
    let (listener, confirmed) = server_task.await.unwrap();
    assert!(confirmed);
    let dropped_count = loss_stats.dropped.load(Ordering::Relaxed);
    assert_eq!(dropped_count, 2, "expected 2 dropped client datagrams");
    relay_task.abort();
    client_ep.wait_idle().await;

    // (e) Concurrent handshake burst: 16 simultaneous Stealth clients, zero false drops.
    const CONCURRENT: usize = 16;
    let accept_burst = tokio::spawn(async move {
        let mut workers = Vec::with_capacity(CONCURRENT);
        for _ in 0..CONCURRENT {
            let inc = listener.accept().await.expect("accept concurrent");
            workers.push(tokio::spawn(echo_on_server(inc)));
        }
        let mut confirmed = 0usize;
        for w in workers {
            if w.await.unwrap() {
                confirmed += 1;
            }
        }
        (listener, confirmed)
    });
    let mut client_tasks = Vec::with_capacity(CONCURRENT);
    for i in 0..CONCURRENT {
        let spub = server_pub;
        let ukey = user.clone();
        client_tasks.push(tokio::spawn(async move {
            let (ep, cfg) = make_stealth_client(&spub, &ukey);
            let t = Instant::now();
            let conn = ep
                .connect_with(cfg, server_addr, "bud.test")
                .unwrap()
                .await
                .expect("concurrent stealth handshake");
            let lat = t.elapsed();
            let payload = format!("concurrent-{i}");
            echo_on_client(&conn, payload.as_bytes()).await;
            conn.close(VarInt::from_u32(0), b"done");
            ep.wait_idle().await;
            lat
        }));
    }
    let mut max_concurrent_lat = Duration::ZERO;
    for task in client_tasks {
        max_concurrent_lat = max_concurrent_lat.max(task.await.unwrap());
    }
    let (listener, burst_confirmed) = accept_burst.await.unwrap();
    assert_eq!(
        burst_confirmed, CONCURRENT,
        "all 16 concurrent Stealth handshakes must confirm with zero false drops"
    );
    listener.close(VarInt::from_u32(0), b"done");

    eprintln!(
        "[metrics] normal_stealth_handshake={handshake_latency:?} | zero_rtt_burst_echoed={echoed_bytes}B | coalesced_split={split_count} | loss_recovery_dropped={dropped_count} latency={loss_latency:?} | concurrent_16_confirmed={burst_confirmed} max_latency={max_concurrent_lat:?}"
    );
}

// ---------------------------------------------------------------------------
// 4. Established connection survives incoming saturation (8B-CID Initial flood)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn established_connection_survives_incoming_saturation() {
    let keys = ServerKeys::generate();
    let user = UserKey::generate();
    let mut cfg = BudListenerConfig::new(keys.clone(), vec![BudUser::new("alice", user.clone())]);
    cfg.accept_backlog = 4; // max_incoming = 8, incoming_buffer_size_total = 64 KiB
    let listener = BudListener::bind("127.0.0.1:0".parse().unwrap(), cfg).unwrap();
    let server_addr = listener.local_addr();
    let server_pub = keys.public_key();
    let deployment = Deployment::new(&server_pub);
    let mask = Mask::new(deployment.mask_key());

    // Extract the server's CID authenticator to craft valid server-issued 8B CIDs
    // (simulating an adversary holding S_pub replaying closed-connection 8B CIDs).
    #[cfg_attr(not(feature = "h3"), allow(clippy::infallible_destructuring_match))]
    let cid_auth = match &listener.flavor {
        Flavor::Stealth(shared) => shared.cid.clone(),
        #[cfg(feature = "h3")]
        Flavor::H3(_) => unreachable!(),
    };

    // Establish a legitimate active connection first.
    let (client_ep, client_cfg) = make_stealth_client(&server_pub, &user);
    let connecting = client_ep
        .connect_with(client_cfg, server_addr, "bud.test")
        .unwrap();
    let mut server_inc = listener.accept().await.expect("accept active");
    let active_server = server_inc.connection.clone();
    let active_client = connecting.await.expect("active client connected");
    assert!(server_inc.handshake_confirmed().await);

    // Spawn echo loop on the active server connection, keeping the handle alive until
    // the client closes so final FINs are never aborted early.
    let server_echo = tokio::spawn(async move {
        let mut count = 0usize;
        while let Ok((mut send, mut recv)) = active_server.accept_bi().await {
            let data = recv.read_to_end(1 << 20).await.unwrap();
            send.write_all(&data).await.unwrap();
            send.finish().unwrap();
            count += 1;
            if count == 5 {
                break;
            }
        }
        let _ = active_server.closed().await;
        count
    });

    // Flood 200 masked Initial datagrams addressed to distinct issued 8-byte CIDs
    // (25x max_incoming = 8) while concurrently running traffic on active_client.
    let flooder = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let flood_sent = Arc::new(AtomicUsize::new(0));
    let flood_sent_clone = flood_sent.clone();
    let flood_task = tokio::spawn(async move {
        let mut cid_gen = BudCidGenerator::new(cid_auth);
        for i in 0..200u32 {
            let issued_cid = cid_gen.generate_cid();
            let mut pkt = make_initial_datagram(&deployment, &issued_cid, i, b"closed-cid", 1200);
            assert!(mask.mask(&mut pkt));
            flooder.send_to(&pkt, server_addr).await.unwrap();
            flood_sent_clone.fetch_add(1, Ordering::Relaxed);
        }
    });

    for round in 0..5u8 {
        echo_on_client(&active_client, &[round; 4096]).await;
    }
    flood_task.await.unwrap();
    assert_eq!(flood_sent.load(Ordering::Relaxed), 200);
    assert!(
        active_client.close_reason().is_none(),
        "established connection must not be closed during incoming saturation"
    );

    // Poll accept_loop stats until ignored 8B-CID initials are observed, avoiding
    // fixed-sleep flakiness on slow or single-core hosts.
    let deadline = Instant::now() + Duration::from_secs(1);
    let stats = loop {
        let stats = listener.stats();
        if stats.incoming_ignored > 0 || Instant::now() >= deadline {
            break stats;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    };
    assert!(
        stats.incoming_ignored > 0,
        "8B-CID Initial flood should hit accept_loop ignore path (stats: {stats:?})"
    );

    let (client2_ep, client2_cfg) = make_stealth_client(&server_pub, &user);
    let t_post = Instant::now();
    let connecting2 = client2_ep
        .connect_with(client2_cfg, server_addr, "bud.test")
        .unwrap();
    let accept2 = tokio::spawn(async move {
        let inc = listener.accept().await.expect("accept post-flood");
        let confirmed = echo_on_server(inc).await;
        (listener, confirmed)
    });
    let conn2 = tokio::time::timeout(Duration::from_secs(3), connecting2)
        .await
        .expect("post-flood handshake timeout")
        .expect("post-flood handshake");
    let post_flood_latency = t_post.elapsed();
    echo_on_client(&conn2, b"post-flood-ok").await;
    conn2.close(VarInt::from_u32(0), b"done");
    active_client.close(VarInt::from_u32(0), b"done");
    assert_eq!(server_echo.await.unwrap(), 5);
    let (listener, confirmed) = accept2.await.unwrap();
    assert!(confirmed);
    client_ep.wait_idle().await;
    client2_ep.wait_idle().await;
    listener.close(VarInt::from_u32(0), b"done");

    eprintln!(
        "[metrics] flood_8b_cid_sent=200 incoming_ignored={} active_echo_rounds=5 post_flood_handshake={post_flood_latency:?}",
        stats.incoming_ignored
    );
}

// ---------------------------------------------------------------------------
// 5. Mode isolation: Stealth admission limits do not disturb H3 H3Limits
// ---------------------------------------------------------------------------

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
#[tokio::test]
async fn mode_isolation_stealth_and_h3_independent() {
    let keys = ServerKeys::generate();
    let user = UserKey::generate();
    let deployment = Deployment::new(&keys.public_key());
    let mask = Mask::new(deployment.mask_key());

    // Start a Stealth listener with tight accept_backlog = 4 (max_incoming = 8).
    let mut stealth_cfg =
        BudListenerConfig::new(keys.clone(), vec![BudUser::new("alice", user.clone())]);
    stealth_cfg.accept_backlog = 4;
    let stealth = BudListener::bind("127.0.0.1:0".parse().unwrap(), stealth_cfg).unwrap();
    let stealth_addr = stealth.local_addr();
    let stealth_cid_auth = match &stealth.flavor {
        Flavor::Stealth(shared) => shared.cid.clone(),
        Flavor::H3(_) => unreachable!(),
    };

    // Start an H3 listener with its own H3Limits (max_unauthenticated_per_ip = 2,
    // Retry at >= 1, Refuse at >= 2).
    let site_dir =
        std::env::temp_dir().join(format!("rose-bud-h3-isolation-{}", std::process::id()));
    std::fs::create_dir_all(&site_dir).unwrap();
    std::fs::write(site_dir.join("index.html"), b"<html>ok</html>").unwrap();

    let tls = rose_core::TlsConfig::from_pem(TEST_CERT_PEM, TEST_KEY_PEM).unwrap();
    let mut h3_cfg = crate::H3ServerConfig::new(tls, &site_dir, "/sync");
    h3_cfg.tcp_fallback = false;
    h3_cfg.limits.max_unauthenticated = 4;
    h3_cfg.limits.max_unauthenticated_per_ip = 2;
    let mut h3_listener_cfg =
        BudListenerConfig::new(keys.clone(), vec![BudUser::new("alice", user.clone())]);
    h3_listener_cfg.appearance = ServerAppearance::H3(h3_cfg);
    h3_listener_cfg.accept_backlog = 4;
    let h3 = BudListener::bind("127.0.0.1:0".parse().unwrap(), h3_listener_cfg).unwrap();
    let h3_addr = h3.local_addr();

    // (1) Saturate H3's per-IP unauthenticated limit:
    // #1 accepted directly (1/2 per-IP), #2 retried then accepted (2/2 per-IP), #3 refused.
    let h3_client = Endpoint::new(
        EndpointConfig::new(Arc::new(ResetKey::random())),
        None,
        UdpSocket::bind("127.0.0.1:0").unwrap(),
        Arc::new(quinn::TokioRuntime),
    )
    .unwrap();
    let h3_client_cfg = rose_core::quic::build_insecure_client_config_for_test(
        &["h3"],
        quinn::TransportConfig::default(),
    )
    .unwrap();
    let c1 = h3_client
        .connect_with(h3_client_cfg.clone(), h3_addr, "bud.test")
        .unwrap()
        .await
        .expect("h3 visitor 1 connects");
    let c2 = h3_client
        .connect_with(h3_client_cfg.clone(), h3_addr, "bud.test")
        .unwrap()
        .await
        .expect("h3 visitor 2 connects via Retry");
    let c3 = h3_client
        .connect_with(h3_client_cfg.clone(), h3_addr, "bud.test")
        .unwrap()
        .await;
    assert!(
        c3.is_err(),
        "h3 visitor 3 must be refused by H3Limits::max_unauthenticated_per_ip=2"
    );

    let h3_stats = h3.stats();
    assert_eq!(h3_stats.h3_unauthenticated, 2);
    assert!(h3_stats.h3_retried >= 1, "expected H3 Retry: {h3_stats:?}");
    assert!(
        h3_stats.h3_refused >= 1,
        "expected H3 refusal: {h3_stats:?}"
    );

    // While H3 is at its per-IP unauthenticated limit, Stealth still accepts and
    // confirms a normal handshake cleanly without any interference.
    let (stealth_client, stealth_client_cfg) = make_stealth_client(&keys.public_key(), &user);
    let t_stealth = Instant::now();
    let connecting = stealth_client
        .connect_with(stealth_client_cfg, stealth_addr, "bud.test")
        .unwrap();
    let accept_stealth = tokio::spawn(async move {
        let inc = stealth.accept().await.expect("accept stealth");
        let confirmed = echo_on_server(inc).await;
        (stealth, confirmed)
    });
    let sconn = connecting.await.expect("stealth handshake");
    let stealth_latency = t_stealth.elapsed();
    echo_on_client(&sconn, b"stealth-isolated-ok").await;
    sconn.close(VarInt::from_u32(0), b"done");
    let (stealth, confirmed) = accept_stealth.await.unwrap();
    assert!(confirmed);

    // (2) Saturate Stealth with 8B-CID Initials while freeing one H3 slot and connecting
    //     a fresh H3 visitor: Stealth's admission bounds do not affect H3 either.
    c1.close(VarInt::from_u32(0), b"done");
    let slot_deadline = Instant::now() + Duration::from_secs(1);
    while h3.stats().h3_unauthenticated >= 2 && Instant::now() < slot_deadline {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert!(
        h3.stats().h3_unauthenticated < 2,
        "closing c1 should release an H3 unauthenticated slot (stats: {:?})",
        h3.stats()
    );
    let flooder = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut cid_gen = BudCidGenerator::new(stealth_cid_auth);
    for i in 0..64u32 {
        let issued_cid = cid_gen.generate_cid();
        let mut pkt = make_initial_datagram(&deployment, &issued_cid, i, b"flood", 1200);
        assert!(mask.mask(&mut pkt));
        flooder.send_to(&pkt, stealth_addr).await.unwrap();
    }
    let t_h3 = Instant::now();
    let c4 = h3_client
        .connect_with(h3_client_cfg, h3_addr, "bud.test")
        .unwrap()
        .await
        .expect("fresh H3 visitor connects cleanly during Stealth flood");
    let h3_latency = t_h3.elapsed();

    eprintln!(
        "[metrics] isolation: h3_unauth={} h3_retried={} h3_refused={} | stealth_during_h3_cap={stealth_latency:?} | h3_during_stealth_flood={h3_latency:?}",
        h3_stats.h3_unauthenticated, h3_stats.h3_retried, h3_stats.h3_refused
    );

    c2.close(VarInt::from_u32(0), b"done");
    c4.close(VarInt::from_u32(0), b"done");
    stealth_client.wait_idle().await;
    h3_client.wait_idle().await;
    stealth.close(VarInt::from_u32(0), b"done");
    h3.close(VarInt::from_u32(0), b"done");
    let _ = std::fs::remove_dir_all(&site_dir);
}
