use super::*;
use crate::config::{
    ZERO_RTT_MAX_BIDI_STREAMS, ZERO_RTT_MAX_DATA, ZERO_RTT_MAX_DATAGRAM_FRAME,
    ZERO_RTT_MAX_STREAM_DATA, put_varint,
};
use crate::crypto::HASH_LEN;
use crate::flight::{DEFAULT_ACTIVE_LIFETIME, FlightState, MAX_ACTIVE_LIFETIME};
use crate::noise::{FINISH_LEN, MAX_PAYLOAD_LEN};
use crate::protocol::CMD_TCP_CONNECT;
use crate::udp::FORM_FULL;
use crate::{BudServer, BudServerConfig};
use bytes::Bytes;
use quinn::crypto::{
    self as qcrypto, ExportKeyingMaterialError, HeaderKey, KeyPair, Keys, PacketKey, Session,
};
use quinn_proto::{ConnectionId, ConnectionIdGenerator, TransportError};
use rose_core::address::encode_socks5_destination;
use rose_core::{Address, Destination};
use std::any::Any;
use std::net::UdpSocket;
use std::sync::Barrier;
use std::sync::atomic::AtomicUsize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use zeroize::Zeroize;

const PROTOCOL_NAME: &[u8] = b"Bud_NKhpsk_25519_ChaChaPoly_BLAKE2s";
const LABEL_PROLOGUE: &[u8] = b"bud prologue";
#[cfg(feature = "h3")]
const LABEL_PROLOGUE_H3: &[u8] = b"bud h3 prologue";
const LABEL_EARLY: &[u8] = b"bud 0rtt";
const LABEL_HS_CLIENT: &[u8] = b"bud hs c";
const LABEL_HS_SERVER: &[u8] = b"bud hs s";
const LABEL_APP_CLIENT: &[u8] = b"bud app c";
const LABEL_APP_SERVER: &[u8] = b"bud app s";
const LABEL_EXPORTER: &[u8] = b"bud exp";
const LABEL_FINISH_CLIENT: &[u8] = b"bud fin c";
const LABEL_FINISH_SERVER: &[u8] = b"bud fin s";
const MSG1_FIXED_LEN: usize = 4 + 32 + 10 + 16 + 2;
const MSG2_FIXED_LEN: usize = 32 + 2;
const TAG_LEN: usize = 16;
const SERVER_FLAG_EARLY_DATA: u8 = 0x01;

#[cfg(feature = "h3")]
const TEST_CERT_PEM: &str = "-----BEGIN CERTIFICATE-----\n\
MIIBijCCATygAwIBAgIUWnHhMH6sWO4Sx4tPIgxoG6IzdtkwBQYDK2VwMBYxFDAS\n\
BgNVBAMMC0J1ZCB0ZXN0IENBMCAXDTI2MTIwODE3MzkwM1oYDzIxMjYxMTE0MTcz\n\
OTAzWjATMREwDwYDVQQDDAhidWQudGVzdDAqMAUGAytlcAMhAJS5f4AeRLBYQXzz\n\
gX4vuZHcj2GGk6S/vxq0Tzqrbbrjo4GcMIGZMCQGA1UdEQQdMBuCCGJ1ZC50ZXN0\n\
gglsb2NhbGhvc3SHBH8AAAEwDAYDVR0TAQH/BAIwADAOBgNVHQ8BAf8EBAMCB4Aw\n\
EwYDVR0lBAwwCgYIKwYBBQUHAwEwHQYDVR0OBBYEFN0SFsZJVPvgUAU8nSRdtbGO\n\
QqxoMB8GA1UdIwQYMBaAFFxCFNJrYV46Qvcneu/4gfK9p1h/MAUGAytlcANBAOOb\n\
E8eIGYwd0YzJNRibGyU3/DXXy3Y5ZqJCj1sOddDDg8yPyhVbv08dFRRfnRddNh8L\n\
YVY7k/+kB5fIZkAlbw4=\n\
-----END CERTIFICATE-----\n";

#[cfg(feature = "h3")]
const TEST_KEY_PEM: &str = "-----BEGIN PRIVATE KEY-----\n\
MC4CAQAwBQYDK2VwBCIEIGjmxWJdvAzktZVtxmgTpjRKJ9TS65eKLXNCn8Pfw4pV\n\
-----END PRIVATE KEY-----\n";

// --- Private #[cfg(test)] compliant Stealth client peer (no public client API) ---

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

    fn mix_chain(&mut self, data: &[u8]) {
        self.ck = crypto::kdf1(&self.ck, &[data]);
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
    ) -> (Self, Vec<u8>, [u8; 32]) {
        let ephemeral_secret: [u8; 32] = crypto::random_array();
        let ephemeral_public = crypto::public_key(&ephemeral_secret);
        let mut sym = TestSym::new(server_public.as_bytes(), timestamp);
        sym.mix_hash(&ephemeral_public);
        sym.mix_chain(&ephemeral_public);
        let shared = crypto::dh(&ephemeral_secret, server_public.as_bytes()).unwrap();
        let k1 = sym.mix_key(&shared);

        let uid = user_key.uid(server_public);
        let mut hint_plain = [0u8; 10];
        hint_plain[..8].copy_from_slice(&uid);
        hint_plain[8..10].copy_from_slice(&cipher_id.to_be_bytes());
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
            ephemeral_public,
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

#[derive(Clone)]
enum ClientMode {
    /// Normal protocol-compliant handshake (RFC 9000 + PROTOCOL.md section 4.6).
    Complete,
    /// Sends message 1 and ignores message 2 (never upgrades to Handshake keys).
    StallAfterMessage1,
    /// Upgrades to Handshake keys (so server authenticates a Handshake packet and sets
    /// `confirmed = true`), but never emits the 16-byte client finish tag.
    StallAfterHandshakeWithoutFinish,
}

struct TestClientCrypto {
    server_public: ServerPublicKey,
    deployment: Deployment,
    user_key: UserKey,
    cipher: BudCipher,
    client_hello: Vec<u8>,
    mode: ClientMode,
    last_ephemeral: Arc<std::sync::Mutex<Option<[u8; 32]>>>,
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
        let (handshake, first_message, ephemeral_pub) = TestClientHandshake::start(
            &self.server_public,
            &self.user_key,
            cipher_id,
            timestamp,
            &payload,
        );
        *self.last_ephemeral.lock().unwrap() = Some(ephemeral_pub);
        let fixed_params =
            TransportParameters::read(Side::Client, &mut zero_rtt_parameters().as_slice()).unwrap();
        Ok(Box::new(TestClientSession {
            deployment: self.deployment.clone(),
            cipher: self.cipher,
            mode: self.mode.clone(),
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
    mode: ClientMode,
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
        if self.stage == ClientStage::Hello {
            None
        } else {
            Some(self.zero_rtt)
        }
    }

    fn is_handshaking(&self) -> bool {
        !self.peer_finished
    }

    fn read_handshake(&mut self, buf: &[u8]) -> std::result::Result<bool, TransportError> {
        match self.stage {
            ClientStage::Hello => {
                if matches!(self.mode, ClientMode::StallAfterMessage1) {
                    return Ok(false);
                }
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
                if matches!(self.mode, ClientMode::StallAfterHandshakeWithoutFinish) {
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

fn make_stealth_client_with_mode(
    server_public: &ServerPublicKey,
    user_key: &UserKey,
    mode: ClientMode,
) -> (
    Endpoint,
    quinn::ClientConfig,
    Arc<std::sync::Mutex<Option<[u8; 32]>>>,
) {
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
    let last_ephemeral = Arc::new(std::sync::Mutex::new(None));
    let mut client_cfg = quinn::ClientConfig::new(Arc::new(TestClientCrypto {
        server_public: *server_public,
        deployment,
        user_key: user_key.clone(),
        cipher: BudCipher::Aes128Gcm,
        client_hello: Vec::new(),
        mode,
        last_ephemeral: last_ephemeral.clone(),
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
    (endpoint, client_cfg, last_ephemeral)
}

/// Builds a single masked raw Initial datagram carrying a valid Bud message 1, so tests
/// requiring strictly zero follow-up packets can transmit it from a plain `UdpSocket`.
fn build_raw_first_flight(
    server_public: &ServerPublicKey,
    user_key: &UserKey,
    dcid: &[u8; INITIAL_DCID_LEN],
    full_pn: u64,
    pn_len: usize,
) -> (Vec<u8>, [u8; 32], Vec<u8>) {
    let deployment = Deployment::new(server_public);
    let mask = Mask::new(deployment.mask_key());
    let mut raw_params = Vec::new();
    let transport_params =
        TransportParameters::read(Side::Client, &mut zero_rtt_parameters().as_slice()).unwrap();
    // Ensure initial_source_connection_id (0x0f) is present with length 0 as required by Bud.
    transport_params.write(&mut raw_params);
    put_varint(&mut raw_params, 0x0f);
    put_varint(&mut raw_params, 0);
    assert!(crate::config::has_empty_initial_source_cid(&raw_params));
    let mut payload = Vec::with_capacity(2 + raw_params.len());
    payload.extend_from_slice(&(raw_params.len() as u16).to_be_bytes());
    payload.extend_from_slice(&raw_params);
    let timestamp = unix_now().unwrap();
    let (_hs, msg1, ephemeral) =
        TestClientHandshake::start(server_public, user_key, 0, timestamp, &payload);
    let pkt = build_masked_initial_from_msg1(&deployment, &mask, dcid, full_pn, pn_len, &msg1);
    (pkt, ephemeral, msg1)
}

fn build_masked_initial_from_msg1(
    deployment: &Deployment,
    mask: &Mask,
    dcid: &[u8; INITIAL_DCID_LEN],
    full_pn: u64,
    pn_len: usize,
    msg1: &[u8],
) -> Vec<u8> {
    let mut frames = vec![0x06, 0x00];
    put_varint(&mut frames, msg1.len() as u64);
    frames.extend_from_slice(msg1);
    let min_frames = 1200usize.saturating_sub(40);
    if frames.len() < min_frames {
        frames.resize(min_frames, 0);
    }
    let (mut pkt, _) = crate::packet::tests::client_initial_with_pn_len(
        deployment,
        BUD_VERSION,
        dcid,
        &[],
        full_pn,
        pn_len,
        &frames,
    );
    assert!(pkt.len() >= MIN_FIRST_DATAGRAM);
    assert!(mask.mask(&mut pkt));
    pkt
}

async fn poll_until(timeout: Duration, mut pred: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if pred() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    pred()
}

/// Loopback UDP relay that forwards the client's first flight and server replies immediately,
/// then holds subsequent client-to-server packets (including the client Handshake finish tag)
/// until `release` fires, flushing them immediately thereafter.
async fn spawn_post_msg1_gate(
    server_addr: SocketAddr,
) -> (SocketAddr, tokio::sync::oneshot::Sender<()>, JoinHandle<()>) {
    let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let relay_addr = sock.local_addr().unwrap();
    let (release_tx, mut release_rx) = tokio::sync::oneshot::channel::<()>();
    let task = tokio::spawn(async move {
        let mut client_addr: Option<SocketAddr> = None;
        let mut server_replied = false;
        let mut released = false;
        let mut held: Vec<Vec<u8>> = Vec::new();
        let mut buf = [0u8; 65536];
        loop {
            tokio::select! {
                _ = &mut release_rx, if !released => {
                    released = true;
                    for pkt in held.drain(..) {
                        let _ = sock.send_to(&pkt, server_addr).await;
                    }
                }
                res = sock.recv_from(&mut buf) => {
                    let Ok((n, src)) = res else { break };
                    if src == server_addr {
                        server_replied = true;
                        if let Some(client) = client_addr {
                            let _ = sock.send_to(&buf[..n], client).await;
                        }
                    } else {
                        client_addr = Some(src);
                        if !server_replied || released {
                            let _ = sock.send_to(&buf[..n], server_addr).await;
                        } else {
                            held.push(buf[..n].to_vec());
                        }
                    }
                }
            }
        }
    });
    (relay_addr, release_tx, task)
}

async fn echo_bi_client(conn: &quinn::Connection, payload: &[u8]) {
    let (mut send, mut recv) = conn.open_bi().await.expect("client open_bi");
    send.write_all(payload).await.expect("client write");
    send.finish().expect("client finish");
    let got = recv.read_to_end(1024).await.expect("client read");
    assert_eq!(got, payload);
}

async fn echo_bi_server(conn: &quinn::Connection) {
    let (mut send, mut recv) = conn.accept_bi().await.expect("server accept_bi");
    let data = recv.read_to_end(1024).await.expect("server read");
    send.write_all(&data).await.expect("server write");
    send.finish().expect("server finish");
}

fn dest_from_addr(addr: SocketAddr) -> Destination {
    match addr.ip() {
        IpAddr::V4(ip) => Destination::new(Address::Ipv4(ip), addr.port()),
        IpAddr::V6(ip) => Destination::new(Address::Ipv6(ip), addr.port()),
    }
}

fn encode_bud_tcp_request(dest: SocketAddr) -> Vec<u8> {
    let mut req = vec![CMD_TCP_CONNECT];
    encode_socks5_destination(&dest_from_addr(dest), &mut req).unwrap();
    put_varint(&mut req, 0); // zero padding
    req
}

fn encode_bud_udp_full(session_id: u64, dest: SocketAddr, payload: &[u8]) -> Bytes {
    let mut out = Vec::with_capacity(32 + payload.len());
    put_varint(&mut out, (session_id << 2) | FORM_FULL);
    put_varint(&mut out, 0); // do not bind compact flow
    encode_socks5_destination(&dest_from_addr(dest), &mut out).unwrap();
    out.extend_from_slice(payload);
    Bytes::from(out)
}

async fn spawn_tcp_echo_counter() -> (SocketAddr, Arc<AtomicUsize>, JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let bytes_seen = Arc::new(AtomicUsize::new(0));
    let counter = bytes_seen.clone();
    let task = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let counter = counter.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                while let Ok(n) = stream.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    counter.fetch_add(n, Ordering::SeqCst);
                    if stream.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    (addr, bytes_seen, task)
}

async fn spawn_udp_echo_counter() -> (SocketAddr, Arc<AtomicUsize>, JoinHandle<()>) {
    let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = sock.local_addr().unwrap();
    let packets_seen = Arc::new(AtomicUsize::new(0));
    let counter = packets_seen.clone();
    let task = tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        while let Ok((n, from)) = sock.recv_from(&mut buf).await {
            counter.fetch_add(1, Ordering::SeqCst);
            let _ = sock.send_to(&buf[..n], from).await;
        }
    });
    (addr, packets_seen, task)
}

async fn roundtrip_bud_tcp_and_udp(
    client_conn: &quinn::Connection,
    tcp_echo: SocketAddr,
    udp_echo: SocketAddr,
    tcp_msg: &[u8],
    udp_msg: &[u8],
) {
    // TCP stream through BudServer::serve_connection.
    let (mut send, mut recv) = client_conn.open_bi().await.expect("open tcp proxy stream");
    let mut req = encode_bud_tcp_request(tcp_echo);
    req.extend_from_slice(tcp_msg);
    send.write_all(&req).await.expect("write tcp request");
    send.finish().expect("finish tcp request");
    let mut hdr = [0u8; 2];
    recv.read_exact(&mut hdr)
        .await
        .expect("read tcp response hdr");
    assert_eq!(hdr[0], 0, "expected Status::Ok");
    let pad = usize::from(hdr[1]);
    if pad > 0 {
        let mut discard = vec![0u8; pad];
        recv.read_exact(&mut discard).await.unwrap();
    }
    let mut echoed = vec![0u8; tcp_msg.len()];
    recv.read_exact(&mut echoed).await.expect("read tcp echo");
    assert_eq!(echoed, tcp_msg);

    // UDP datagram through BudServer::serve_connection.
    let dgram = encode_bud_udp_full(1, udp_echo, udp_msg);
    client_conn
        .send_datagram(dgram)
        .expect("send udp full datagram");
    let reply = tokio::time::timeout(Duration::from_secs(2), client_conn.read_datagram())
        .await
        .expect("udp echo timed out")
        .expect("udp echo datagram");
    assert!(
        reply.ends_with(udp_msg),
        "expected UDP echo ending with {udp_msg:?}, got {reply:?}"
    );
}

// --- T2: External listener + BudServer::serve_connection ---

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t2_external_listener_server_timeout_blocks_tcp_and_udp_forwarding() {
    let keys = ServerKeys::generate();
    let user_key = UserKey::generate();
    let users = vec![BudUser::new("alice", user_key.clone())];

    let (tcp_echo, tcp_bytes, tcp_task) = spawn_tcp_echo_counter().await;
    let (udp_echo, udp_pkts, udp_task) = spawn_udp_echo_counter().await;

    // External listener with long 30 s active_lifetime.
    let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
    let listener_cfg = BudListenerConfig::new(keys.clone(), users.clone());
    let listener = BudListener::from_sockets_with_active_lifetime(
        vec![udp],
        listener_cfg,
        Some(Duration::from_secs(30)),
    )
    .unwrap();
    let addr = listener.local_addr();
    let shared = listener.stealth_shared().unwrap();

    // Server with tighter 200 ms handshake_timeout.
    let mut srv_cfg = BudServerConfig::new(
        rose_core::Endpoint::new("127.0.0.1", 0),
        keys.clone(),
        users,
    );
    srv_cfg.handshake_timeout = Duration::from_millis(200);
    srv_cfg.response_padding = 0;
    let server = BudServer::new(srv_cfg).unwrap();

    let (client_ep, client_cfg, last_ep) = make_stealth_client_with_mode(
        &keys.public_key(),
        &user_key,
        ClientMode::StallAfterMessage1,
    );
    let (client_conn, _established) = client_ep
        .connect_with(client_cfg, addr, "bud.test")
        .unwrap()
        .into_0rtt()
        .expect("0-RTT client access");

    // Send unconfirmed 0-RTT TCP payload and UDP datagram before handshake completes.
    let (mut send, _recv) = client_conn.open_bi().await.unwrap();
    let mut req = encode_bud_tcp_request(tcp_echo);
    req.extend_from_slice(b"unconfirmed-tcp-data");
    let _ = send.write_all(&req).await;
    let _ = client_conn.send_datagram(encode_bud_udp_full(1, udp_echo, b"unconfirmed-udp-data"));

    let incoming = tokio::time::timeout(Duration::from_secs(2), listener.accept())
        .await
        .expect("accept timeout")
        .expect("incoming");
    let server_conn = incoming.connection.clone();
    let ep = last_ep.lock().unwrap().expect("client ephemeral recorded");

    let serve_task = tokio::spawn(async move { server.serve_connection(incoming).await });

    // Server's 200 ms deadline must close the connection and clear cache well before 30 s.
    assert!(
        poll_until(Duration::from_secs(1), || {
            server_conn.close_reason().is_some()
                && shared
                    .cache
                    .inspect_raw(&ep)
                    .is_some_and(|s| s.state == FlightState::Finished && !s.has_flight)
        })
        .await,
        "server 200 ms timeout must close connection and clean cache"
    );
    let _ = tokio::time::timeout(Duration::from_secs(1), serve_task).await;

    // Neither TCP nor UDP unconfirmed payloads may pass forwarding checks.
    assert_eq!(tcp_bytes.load(Ordering::SeqCst), 0);
    assert_eq!(udp_pkts.load(Ordering::SeqCst), 0);

    tcp_task.abort();
    udp_task.abort();
    listener.close(0u32.into(), b"done");
    client_ep.close(0u32.into(), b"done");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t2_committed_completed_with_delayed_watch_delivers_tcp_and_udp() {
    let keys = ServerKeys::generate();
    let user_key = UserKey::generate();
    let users = vec![BudUser::new("alice", user_key.clone())];

    let (tcp_echo, _tcp_bytes, tcp_task) = spawn_tcp_echo_counter().await;
    let (udp_echo, _udp_pkts, udp_task) = spawn_udp_echo_counter().await;

    let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
    let listener = BudListener::from_sockets_with_active_lifetime(
        vec![udp],
        BudListenerConfig::new(keys.clone(), users.clone()),
        Some(Duration::from_secs(30)),
    )
    .unwrap();
    let addr = listener.local_addr();

    let mut srv_cfg = BudServerConfig::new(
        rose_core::Endpoint::new("127.0.0.1", 0),
        keys.clone(),
        users,
    );
    srv_cfg.handshake_timeout = Duration::from_millis(120);
    srv_cfg.response_padding = 0;
    let server = BudServer::new(srv_cfg).unwrap();

    // Case A: Post-takeover Completed before 120 ms, while watch stays Pending past 120 ms.
    let (relay_addr, release_tx, relay_task) = spawn_post_msg1_gate(addr).await;
    let (client_ep, client_cfg, _last_ep) =
        make_stealth_client_with_mode(&keys.public_key(), &user_key, ClientMode::Complete);
    let connecting = client_ep
        .connect_with(client_cfg, relay_addr, "bud.test")
        .unwrap();
    let (client_conn, established) = connecting.into_0rtt().unwrap();

    let mut incoming = tokio::time::timeout(Duration::from_secs(2), listener.accept())
        .await
        .unwrap()
        .unwrap();
    let server_conn = incoming.connection.clone();
    let flight = incoming.stealth.as_ref().unwrap().flight.clone();
    assert_eq!(flight.outcome(), TerminalOutcome::Pending);
    // Replace watch receiver with a held Pending channel so handshake_confirmed() stays pending
    // past the 120 ms outer timeout, exercising the delayed-watch deadline expiry branch.
    let (_held_tx, held_rx) = watch::channel(HandshakeState::Pending);
    incoming.state = held_rx;

    let srv = server.clone();
    let serve_task = tokio::spawn(async move { srv.serve_connection(incoming).await });

    // Wait briefly so serve_connection has completed takeover_by_server (Active { 120 ms }).
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert_eq!(flight.outcome(), TerminalOutcome::Pending);
    // Release the client's held Handshake packet carrying finish_client.
    let _ = release_tx.send(());
    assert!(
        poll_until(Duration::from_millis(90), || {
            flight.outcome() == TerminalOutcome::Completed
        })
        .await,
        "client must commit Completed before 120 ms server deadline"
    );
    let _ = tokio::time::timeout(Duration::from_secs(1), established).await;

    // Wait past the 120 ms outer timeout while _held_tx keeps watch Pending.
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert!(
        server_conn.close_reason().is_none(),
        "outer timeout must NOT close an already-Completed connection"
    );
    // Verify BOTH TCP and UDP downstream tasks actually received Some(true).
    roundtrip_bud_tcp_and_udp(
        &client_conn,
        tcp_echo,
        udp_echo,
        b"delayed-watch-tcp",
        b"delayed-watch-udp",
    )
    .await;
    client_conn.close(0u32.into(), b"done");
    let _ = tokio::time::timeout(Duration::from_secs(1), serve_task).await;
    relay_task.abort();

    // Case B: Pre-takeover Completed with held watch -> AlreadyCompleted branch delivers TCP+UDP.
    let (client_ep2, client_cfg2, _) =
        make_stealth_client_with_mode(&keys.public_key(), &user_key, ClientMode::Complete);
    let client_conn2 = client_ep2
        .connect_with(client_cfg2, addr, "bud.test")
        .unwrap()
        .await
        .unwrap();
    let mut incoming2 = listener.accept().await.unwrap();
    let flight2 = incoming2.stealth.as_ref().unwrap().flight.clone();
    assert!(
        poll_until(Duration::from_secs(1), || {
            flight2.outcome() == TerminalOutcome::Completed
        })
        .await
    );
    let (_held_tx2, held_rx2) = watch::channel(HandshakeState::Pending);
    incoming2.state = held_rx2;
    let srv2 = server.clone();
    let serve_task2 = tokio::spawn(async move { srv2.serve_connection(incoming2).await });
    roundtrip_bud_tcp_and_udp(
        &client_conn2,
        tcp_echo,
        udp_echo,
        b"pre-takeover-tcp",
        b"pre-takeover-udp",
    )
    .await;
    client_conn2.close(0u32.into(), b"done");
    let _ = tokio::time::timeout(Duration::from_secs(1), serve_task2).await;

    tcp_task.abort();
    udp_task.abort();
    listener.close(0u32.into(), b"done");
    client_ep.close(0u32.into(), b"done");
    client_ep2.close(0u32.into(), b"done");
}

// --- T3: Observer active_lifetime cleanup & close isolated from Quinn idle timer + control group ---

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t3_active_cleanup_isolated_from_idle_with_control_group() {
    let keys = ServerKeys::generate();
    let user_key = UserKey::generate();
    let users = vec![BudUser::new("alice", user_key.clone())];

    let make_listener = |active: Duration| {
        let mut cfg = BudListenerConfig::new(keys.clone(), users.clone());
        cfg.transport.max_idle_timeout = Duration::from_secs(30);
        let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
        BudListener::from_sockets_with_active_lifetime(vec![udp], cfg, Some(active)).unwrap()
    };

    // Experimental group: 30 s idle, 200 ms active_lifetime, zero follow-up packets, unread.
    let exp = make_listener(Duration::from_millis(200));
    let exp_shared = exp.stealth_shared().unwrap();
    let dcid_exp = [0x11u8; INITIAL_DCID_LEN];
    let (pkt_exp, ep_exp, msg_exp) =
        build_raw_first_flight(&keys.public_key(), &user_key, &dcid_exp, 0, 4);
    let sender_exp = UdpSocket::bind("127.0.0.1:0").unwrap();
    let sender_exp_addr = sender_exp.local_addr().unwrap();
    sender_exp.send_to(&pkt_exp, exp.local_addr()).unwrap();

    // Control group: 30 s idle, 30 s active_lifetime, zero follow-up packets, unread.
    let ctrl = make_listener(Duration::from_secs(30));
    let ctrl_shared = ctrl.stealth_shared().unwrap();
    let dcid_ctrl = [0x22u8; INITIAL_DCID_LEN];
    let (pkt_ctrl, ep_ctrl, _) =
        build_raw_first_flight(&keys.public_key(), &user_key, &dcid_ctrl, 0, 4);
    let sender_ctrl = UdpSocket::bind("127.0.0.1:0").unwrap();
    sender_ctrl.send_to(&pkt_ctrl, ctrl.local_addr()).unwrap();

    // Step 1: Confirm BOTH targets are enqueued (try_send::Ok event) AND Active in raw snapshot.
    assert!(
        poll_until(Duration::from_secs(1), || {
            exp_shared
                .events
                .lock()
                .enqueued
                .iter()
                .any(|&(_, ep)| ep == ep_exp)
                && exp_shared
                    .cache
                    .inspect_raw(&ep_exp)
                    .is_some_and(|s| s.state == FlightState::Active && s.has_flight)
                && ctrl_shared
                    .events
                    .lock()
                    .enqueued
                    .iter()
                    .any(|&(_, ep)| ep == ep_ctrl)
                && ctrl_shared
                    .cache
                    .inspect_raw(&ep_ctrl)
                    .is_some_and(|s| s.state == FlightState::Active && s.has_flight)
        })
        .await,
        "both experimental and control attempts must enqueue and reach Active"
    );
    let exp_id = exp_shared.cache.inspect_raw(&ep_exp).unwrap().id;
    let ctrl_id = ctrl_shared.cache.inspect_raw(&ep_ctrl).unwrap().id;

    // Step 2: Wait for experimental active cleanup; check NON-SETTLING inspect_raw FIRST,
    // plus observer cleanup event and active close trigger count.
    assert!(
        poll_until(Duration::from_secs(1), || {
            exp_shared.cache.inspect_raw(&ep_exp).is_some_and(|s| {
                s.id == exp_id
                    && s.state == FlightState::Finished
                    && !s.has_verified
                    && !s.has_flight
                    && s.has_dcid_index
            }) && exp_shared
                .events
                .lock()
                .observer_cleanups
                .get(&exp_id)
                .copied()
                == Some(1)
                && exp_shared
                    .events
                    .lock()
                    .active_close_triggers
                    .get(&exp_id)
                    .copied()
                    == Some(1)
        })
        .await,
        "experimental observer must actively clean cache and close well before 30 s idle"
    );

    // Step 3: Assert local close reason & failed watch state on the queued experimental item.
    let mut exp_inc = exp.accept().await.expect("queued experimental item");
    assert_eq!(
        exp_inc.connection.close_reason(),
        Some(quinn::ConnectionError::LocallyClosed)
    );
    assert!(!exp_inc.handshake_confirmed().await);
    assert_eq!(
        exp_inc.stealth.as_ref().unwrap().flight.outcome(),
        TerminalOutcome::Failed
    );

    // Step 4: Only LAST call settling cache entries.
    assert!(!exp_shared.cache.begun_by(&dcid_exp, sender_exp_addr));
    assert_eq!(
        exp_shared
            .cache
            .check(&ep_exp, &dcid_exp, sender_exp_addr, &msg_exp, 1),
        Seen::Replay
    );

    // Step 5: Control group in the same observation window (~400 ms) must STILL be Active & open.
    tokio::time::sleep(Duration::from_millis(200)).await;
    let ctrl_snap = ctrl_shared.cache.inspect_raw(&ep_ctrl).unwrap();
    assert_eq!(ctrl_snap.id, ctrl_id);
    assert_eq!(ctrl_snap.state, FlightState::Active);
    assert!(ctrl_snap.has_flight);
    assert_eq!(
        ctrl_shared
            .events
            .lock()
            .observer_cleanups
            .get(&ctrl_id)
            .copied()
            .unwrap_or(0),
        0
    );
    let ctrl_inc = ctrl.accept().await.expect("control item");
    assert!(ctrl_inc.connection.close_reason().is_none());

    exp.close(0u32.into(), b"done");
    ctrl.close(0u32.into(), b"done");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t3_peer_close_preserves_original_reason_without_active_close() {
    let keys = ServerKeys::generate();
    let user_key = UserKey::generate();
    let users = vec![BudUser::new("alice", user_key.clone())];

    let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
    let listener = BudListener::from_sockets_with_active_lifetime(
        vec![udp],
        BudListenerConfig::new(keys.clone(), users),
        Some(Duration::from_secs(30)),
    )
    .unwrap();
    let shared = listener.stealth_shared().unwrap();

    let (client_ep, client_cfg, last_ep) = make_stealth_client_with_mode(
        &keys.public_key(),
        &user_key,
        ClientMode::StallAfterHandshakeWithoutFinish,
    );
    let (client_conn, _est) = client_ep
        .connect_with(client_cfg, listener.local_addr(), "bud.test")
        .unwrap()
        .into_0rtt()
        .unwrap();

    let mut incoming = listener.accept().await.unwrap();
    let ep = last_ep.lock().unwrap().unwrap();
    let attempt_id = incoming.stealth.as_ref().unwrap().attempt_id;

    // Wait until client upgraded to Handshake keys (server sees confirmed) so client can
    // deliver an application CONNECTION_CLOSE or transport close cleanly; wait briefly then close.
    tokio::time::sleep(Duration::from_millis(50)).await;
    client_conn.close(VarInt::from_u32(42), b"peer-bye");

    assert!(
        poll_until(Duration::from_secs(2), || {
            shared
                .events
                .lock()
                .observer_cleanups
                .get(&attempt_id)
                .copied()
                == Some(1)
                && shared
                    .cache
                    .inspect_raw(&ep)
                    .is_some_and(|s| s.state == FlightState::Finished && !s.has_flight)
        })
        .await,
        "observer must clean cache when peer closes unconfirmed connection"
    );
    assert!(!incoming.handshake_confirmed().await);
    // Bud observer must NOT have triggered active close (established branch won).
    assert_eq!(
        shared
            .events
            .lock()
            .active_close_triggers
            .get(&attempt_id)
            .copied()
            .unwrap_or(0),
        0
    );
    // Close reason must NOT be overwritten with LocallyClosed.
    let reason = incoming.connection.close_reason().expect("closed");
    assert!(
        !matches!(reason, quinn::ConnectionError::LocallyClosed),
        "peer close must preserve original reason, got {reason:?}"
    );

    listener.close(0u32.into(), b"done");
    client_ep.close(0u32.into(), b"done");
}

// --- T4: Full / ClosedFlag / ClosedChannel synchronous rejection ---

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t4_queue_full_synchronous_close_and_zero_observer() {
    let keys = ServerKeys::generate();
    let user_key = UserKey::generate();
    let users = vec![BudUser::new("alice", user_key.clone())];

    let mut cfg = BudListenerConfig::new(keys.clone(), users);
    cfg.accept_backlog = 1;
    let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
    let listener = BudListener::from_sockets_with_active_lifetime(
        vec![udp],
        cfg,
        Some(Duration::from_secs(30)),
    )
    .unwrap();
    let shared = listener.stealth_shared().unwrap();

    // Attempt 1 (compliant client) fills the single backlog slot; do not call accept() yet.
    let (c1_ep, c1_cfg, c1_ephem) =
        make_stealth_client_with_mode(&keys.public_key(), &user_key, ClientMode::Complete);
    let c1_connecting = c1_ep
        .connect_with(c1_cfg, listener.local_addr(), "bud.test")
        .unwrap();
    assert!(
        poll_until(Duration::from_secs(1), || {
            shared.events.lock().enqueued.len() == 1
        })
        .await
    );
    let ep1 = c1_ephem.lock().unwrap().unwrap();
    let _ = ep1;

    // Attempt 2 hits Full while queue holds Attempt 1.
    let (c2_ep, c2_cfg, c2_ephem) = make_stealth_client_with_mode(
        &keys.public_key(),
        &user_key,
        ClientMode::StallAfterMessage1,
    );
    let (c2_conn, _) = c2_ep
        .connect_with(c2_cfg, listener.local_addr(), "bud.test")
        .unwrap()
        .into_0rtt()
        .unwrap();

    assert!(
        poll_until(Duration::from_secs(1), || {
            !shared.events.lock().rejected_full.is_empty()
        })
        .await,
        "second attempt must hit Full rejection branch"
    );
    let (id2, close_reason2) = shared.events.lock().rejected_full[0].clone();
    let ep2 = c2_ephem.lock().unwrap().unwrap();

    // Primary server-side assertions: exact branch, zero observer spawned, local close,
    // non-settling cache snapshot is Finished with cleared refs.
    assert_eq!(close_reason2, Some(quinn::ConnectionError::LocallyClosed));
    assert_eq!(
        shared
            .events
            .lock()
            .observer_spawns
            .get(&id2)
            .copied()
            .unwrap_or(0),
        0
    );
    let snap2 = shared.cache.inspect_raw(&ep2).unwrap();
    assert_eq!(snap2.id, id2);
    assert_eq!(snap2.state, FlightState::Finished);
    assert!(!snap2.has_flight);
    assert!(!snap2.has_verified);

    // Auxiliary best-effort client observation (non-flaky bound).
    let _ = tokio::time::timeout(Duration::from_millis(500), c2_conn.closed()).await;

    // First queued connection is unaffected and completes normally.
    let mut inc1 = listener.accept().await.unwrap();
    let c1_conn = c1_connecting.await.unwrap();
    assert!(inc1.handshake_confirmed().await);
    let srv_conn = inc1.connection.clone();
    let srv_echo = tokio::spawn(async move { echo_bi_server(&srv_conn).await });
    echo_bi_client(&c1_conn, b"slot1-intact").await;
    srv_echo.await.unwrap();
    drop(inc1);

    listener.close(0u32.into(), b"done");
    c1_ep.close(0u32.into(), b"done");
    c2_ep.close(0u32.into(), b"done");
}

async fn run_component_closed_branch(use_flag: bool) {
    let keys = ServerKeys::generate();
    let user_key = UserKey::generate();
    let users = vec![BudUser::new("alice", user_key.clone())];
    let config = BudListenerConfig::new(keys.clone(), users);
    let transport = Arc::new(config.transport.build_stealth().unwrap());
    let users_table = build_user_table(config.users, &config.keys.public_key()).unwrap();
    let deployment = Deployment::new(&config.keys.public_key());
    let mask = Mask::new(deployment.mask_key());
    let cid = CidAuthenticator::random();

    let shared = Arc::new(ServerShared {
        keys: config.keys,
        deployment,
        cache: ReplayCache::new(64, 64, Duration::from_secs(30)),
        accept_zero_rtt: true,
        users: RwLock::new(users_table),
        settings: config.settings,
        cid: cid.clone(),
        stand_in: Zeroizing::new(crypto::random_array()),
        replies: None,
        counters: FilterCounters::default(),
        closed: AtomicBool::new(false),
        delivery_closed: std::sync::Mutex::new(false),
        events: TestListenerEvents::default(),
    });
    let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
    let socket = Arc::new(
        BudSocket::listening(
            vec![udp],
            None,
            mask,
            shared.clone(),
            Arc::new(SocketCounters::default()),
        )
        .unwrap(),
    );
    let addr = quinn::AsyncUdpSocket::local_addr(&*socket).unwrap();
    let mut ep_cfg = EndpointConfig::new(Arc::new(ResetKey::random()));
    ep_cfg
        .supported_versions(vec![BUD_VERSION])
        .grease_quic_bit(false)
        .cid_generator(move || Box::new(BudCidGenerator::new(cid.clone())));
    let mut srv_cfg = quinn::ServerConfig::new(
        Arc::new(ServerCrypto {
            shared: shared.clone(),
        }),
        Arc::new(TokenKey::random()),
    );
    srv_cfg.transport_config(transport);
    srv_cfg.validation_token.sent(0);
    let endpoint = Endpoint::new_with_abstract_socket(
        ep_cfg,
        Some(srv_cfg),
        socket,
        Arc::new(quinn::TokioRuntime),
    )
    .unwrap();

    let (sender, receiver) = mpsc::channel(4);
    // Keep accept_loop running (do NOT abort it!).
    let accept_task = tokio::spawn(accept_loop(endpoint.clone(), shared.clone(), sender, None));

    let _keep_rx;
    if use_flag {
        _keep_rx = Some(receiver);
        *shared.delivery_closed.lock().unwrap() = true;
    } else {
        _keep_rx = None;
        drop(receiver);
    }

    let dcid = [0x44u8; INITIAL_DCID_LEN];
    let (pkt, ep, _) = build_raw_first_flight(&keys.public_key(), &user_key, &dcid, 0, 4);
    let client_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    client_sock.send_to(&pkt, addr).unwrap();

    // accept_loop must exit cleanly via `break` on the Closed branch.
    tokio::time::timeout(Duration::from_secs(1), accept_task)
        .await
        .expect("accept_loop must break on Closed")
        .unwrap();

    let (id, close_reason) = if use_flag {
        let locked = shared.events.lock();
        assert_eq!(locked.rejected_closed_flag.len(), 1);
        assert!(locked.rejected_closed_channel.is_empty());
        locked.rejected_closed_flag[0].clone()
    } else {
        let locked = shared.events.lock();
        assert_eq!(locked.rejected_closed_channel.len(), 1);
        assert!(locked.rejected_closed_flag.is_empty());
        locked.rejected_closed_channel[0].clone()
    };
    assert_eq!(close_reason, Some(quinn::ConnectionError::LocallyClosed));
    assert_eq!(
        shared
            .events
            .lock()
            .observer_spawns
            .get(&id)
            .copied()
            .unwrap_or(0),
        0
    );
    let snap = shared.cache.inspect_raw(&ep).unwrap();
    assert_eq!(snap.id, id);
    assert_eq!(snap.state, FlightState::Finished);
    assert!(!snap.has_flight);
    assert!(!snap.has_verified);

    endpoint.close(0u32.into(), b"done");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t4_closed_channel_and_closed_flag_component_tests() {
    run_component_closed_branch(false).await;
    run_component_closed_branch(true).await;
}

// --- T5: Delivery gate serialization, listener drop unread vs accepted, post-accept drop ---

#[test]
fn t5_delivery_gate_serializes_in_flight_send_against_drop() {
    // Models the exact Tokio A-X-R-W window on a capacity-1 channel guarded by delivery_closed:
    // both orderings must assign an unambiguous cleaner with zero leaked items.
    let gate = Arc::new(std::sync::Mutex::new(false));

    // Order 1: Producer acquires gate first and pauses between checking flag and finishing send;
    // Dropper thread blocks on the same gate, then closes receiver and drains the published item.
    {
        let (tx, mut rx) = mpsc::channel::<u64>(1);
        let entered_gate = Arc::new(Barrier::new(2));
        let release_send = Arc::new(Barrier::new(2));
        let dropper_started = Arc::new(AtomicBool::new(false));

        let g1 = gate.clone();
        let b1 = entered_gate.clone();
        let b2 = release_send.clone();
        let producer = std::thread::spawn(move || {
            let closed = g1.lock().unwrap();
            assert!(!*closed);
            b1.wait();
            b2.wait();
            tx.try_send(99).is_ok()
        });

        entered_gate.wait();
        let g2 = gate.clone();
        let started = dropper_started.clone();
        let dropper = std::thread::spawn(move || {
            started.store(true, Ordering::Release);
            {
                let mut closed = g2.lock().unwrap();
                *closed = true;
                rx.close();
            }
            let mut drained = Vec::new();
            while let Ok(item) = rx.try_recv() {
                drained.push(item);
            }
            drained
        });

        while !dropper_started.load(Ordering::Acquire) {
            std::thread::yield_now();
        }
        std::thread::sleep(Duration::from_millis(10));
        release_send.wait();

        assert!(producer.join().unwrap(), "producer succeeded inside gate");
        assert_eq!(
            dropper.join().unwrap(),
            vec![99],
            "dropper MUST drain the in-flight item (A-X-R-W impossible)"
        );
    }

    // Order 2: Dropper acquires gate first, sets closed + rx.close(); producer observes flag
    // and takes ownership of synchronous cleanup.
    {
        let gate2 = Arc::new(std::sync::Mutex::new(false));
        let (tx, mut rx) = mpsc::channel::<u64>(1);
        {
            let mut closed = gate2.lock().unwrap();
            *closed = true;
            rx.close();
        }
        let mut drained = Vec::new();
        while let Ok(item) = rx.try_recv() {
            drained.push(item);
        }
        assert!(drained.is_empty());

        let closed = gate2.lock().unwrap();
        assert!(
            *closed,
            "producer sees closed flag and cleans synchronously"
        );
        drop(tx);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t5_listener_drop_closes_unread_preserves_accepted() {
    let keys = ServerKeys::generate();
    let user_key = UserKey::generate();
    let users = vec![BudUser::new("alice", user_key.clone())];

    let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
    let listener = BudListener::from_sockets_with_active_lifetime(
        vec![udp],
        BudListenerConfig::new(keys.clone(), users),
        Some(Duration::from_secs(30)),
    )
    .unwrap();
    let addr = listener.local_addr();
    let shared = listener.stealth_shared().unwrap();

    // Conn 1: already handed out to the application before drop(listener).
    let (c1_ep, c1_cfg, _) =
        make_stealth_client_with_mode(&keys.public_key(), &user_key, ClientMode::Complete);
    let c1_conn = c1_ep
        .connect_with(c1_cfg, addr, "bud.test")
        .unwrap()
        .await
        .unwrap();
    let mut inc1 = listener.accept().await.unwrap();
    assert!(inc1.handshake_confirmed().await);

    // Conn 2: enqueued unread in mpsc queue when listener drops.
    let dcid2 = [0x55u8; INITIAL_DCID_LEN];
    let (pkt2, ep2, _) = build_raw_first_flight(&keys.public_key(), &user_key, &dcid2, 0, 4);
    let sock2 = UdpSocket::bind("127.0.0.1:0").unwrap();
    sock2.send_to(&pkt2, addr).unwrap();
    assert!(
        poll_until(Duration::from_secs(1), || {
            shared
                .events
                .lock()
                .enqueued
                .iter()
                .any(|&(_, ep)| ep == ep2)
                && shared
                    .cache
                    .inspect_raw(&ep2)
                    .is_some_and(|s| s.state == FlightState::Active && s.has_flight)
        })
        .await
    );
    let id2 = shared.cache.inspect_raw(&ep2).unwrap().id;

    // Drop listener: Conn 2 must be abandoned & cleaned synchronously; Conn 1 must keep working.
    drop(listener);

    assert!(shared.events.lock().abandoned_in_drop.contains(&id2));
    let snap2 = shared.cache.inspect_raw(&ep2).unwrap();
    assert_eq!(snap2.state, FlightState::Finished);
    assert!(!snap2.has_flight);
    assert!(!snap2.has_verified);

    // Already-handed-out Conn 1 continues working normally after drop(listener).
    let srv_conn = inc1.connection.clone();
    let srv_echo = tokio::spawn(async move { echo_bi_server(&srv_conn).await });
    echo_bi_client(&c1_conn, b"accepted-survives-drop").await;
    srv_echo.await.unwrap();
    drop(inc1);
    c1_ep.close(0u32.into(), b"done");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t5_partial_move_and_post_accept_drop() {
    let keys = ServerKeys::generate();
    let user_key = UserKey::generate();
    let users = vec![BudUser::new("alice", user_key.clone())];

    // D1: Partial move `let conn = incoming.connection;` dropping all other fields mid-handshake
    // must NOT kill the connection.
    {
        let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
        let listener = BudListener::from_sockets_with_active_lifetime(
            vec![udp],
            BudListenerConfig::new(keys.clone(), users.clone()),
            Some(Duration::from_secs(30)),
        )
        .unwrap();
        let (relay_addr, release_tx, relay_task) =
            spawn_post_msg1_gate(listener.local_addr()).await;
        let (c_ep, c_cfg, _) =
            make_stealth_client_with_mode(&keys.public_key(), &user_key, ClientMode::Complete);
        let (c_conn, est) = c_ep
            .connect_with(c_cfg, relay_addr, "bud.test")
            .unwrap()
            .into_0rtt()
            .unwrap();
        let incoming = listener.accept().await.unwrap();
        assert_eq!(
            incoming.stealth.as_ref().unwrap().flight.outcome(),
            TerminalOutcome::Pending
        );
        // Move only `connection` out, dropping `state`, `stealth`, `user`, etc. mid-handshake.
        let moved_conn = incoming.connection;
        let _ = release_tx.send(());
        tokio::time::timeout(Duration::from_secs(2), est)
            .await
            .unwrap();
        assert!(moved_conn.close_reason().is_none());
        let srv_conn = moved_conn.clone();
        let srv = tokio::spawn(async move { echo_bi_server(&srv_conn).await });
        echo_bi_client(&c_conn, b"partial-move-ok").await;
        srv.await.unwrap();
        drop(moved_conn);
        relay_task.abort();
        listener.close(0u32.into(), b"done");
        c_ep.close(0u32.into(), b"done");
    }

    // D2: Accepted then dropped unconfirmed BudIncoming on stalled peer -> bounded by 200 ms.
    {
        let mut cfg = BudListenerConfig::new(keys.clone(), users.clone());
        cfg.transport.max_idle_timeout = Duration::from_secs(30);
        let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
        let listener = BudListener::from_sockets_with_active_lifetime(
            vec![udp],
            cfg,
            Some(Duration::from_millis(200)),
        )
        .unwrap();
        let shared = listener.stealth_shared().unwrap();
        let dcid = [0x56u8; INITIAL_DCID_LEN];
        let (pkt, ep, _) = build_raw_first_flight(&keys.public_key(), &user_key, &dcid, 0, 4);
        let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        sock.send_to(&pkt, listener.local_addr()).unwrap();
        let incoming = listener.accept().await.unwrap();
        let id = incoming.stealth.as_ref().unwrap().attempt_id;
        drop(incoming);

        assert!(
            poll_until(Duration::from_secs(1), || {
                shared
                    .cache
                    .inspect_raw(&ep)
                    .is_some_and(|s| s.state == FlightState::Finished && !s.has_flight)
                    && shared.events.lock().active_close_triggers.get(&id).copied() == Some(1)
            })
            .await,
            "dropped unconfirmed BudIncoming must be bounded by 200 ms active_lifetime"
        );
        listener.close(0u32.into(), b"done");
    }

    // D3: With long 30 s active_lifetime:
    // (i) live peer completes after drop(incoming) -> observer exits, ref_count hits 0 -> implicit_close;
    // (ii) explicit close() before drop(incoming) on stalled peer -> immediate observer exit.
    {
        let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
        let listener = BudListener::from_sockets_with_active_lifetime(
            vec![udp],
            BudListenerConfig::new(keys.clone(), users),
            Some(Duration::from_secs(30)),
        )
        .unwrap();
        let shared = listener.stealth_shared().unwrap();

        // (i) Live completing peer
        let (relay_addr, release_tx, relay_task) =
            spawn_post_msg1_gate(listener.local_addr()).await;
        let (c_ep, c_cfg, c_ephem) =
            make_stealth_client_with_mode(&keys.public_key(), &user_key, ClientMode::Complete);
        let (c_conn, _) = c_ep
            .connect_with(c_cfg, relay_addr, "bud.test")
            .unwrap()
            .into_0rtt()
            .unwrap();
        let incoming = listener.accept().await.unwrap();
        let ep_live = c_ephem.lock().unwrap().unwrap();
        assert_eq!(
            incoming.stealth.as_ref().unwrap().flight.outcome(),
            TerminalOutcome::Pending
        );
        drop(incoming);
        let _ = release_tx.send(());
        assert!(
            poll_until(Duration::from_secs(2), || {
                shared
                    .cache
                    .inspect_raw(&ep_live)
                    .is_some_and(|s| s.state == FlightState::Finished && !s.has_flight)
            })
            .await
        );
        // Once observer exits and drops its clone, Quinn ref_count hits 0 and closes connection.
        tokio::time::timeout(Duration::from_secs(2), c_conn.closed())
            .await
            .expect("live peer must observe implicit_close after observer exits");
        relay_task.abort();
        c_ep.close(0u32.into(), b"done");

        // (ii) Explicit connection.close() before drop(incoming) on stalled peer
        let dcid = [0x57u8; INITIAL_DCID_LEN];
        let (pkt, ep_closed, _) =
            build_raw_first_flight(&keys.public_key(), &user_key, &dcid, 0, 4);
        let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        sock.send_to(&pkt, listener.local_addr()).unwrap();
        let incoming2 = listener.accept().await.unwrap();
        incoming2.connection.close(0u32.into(), b"reject-early");
        drop(incoming2);
        assert!(
            poll_until(Duration::from_millis(500), || {
                shared
                    .cache
                    .inspect_raw(&ep_closed)
                    .is_some_and(|s| s.state == FlightState::Finished && !s.has_flight)
            })
            .await,
            "explicit close() must wake observer and clean cache promptly"
        );
        listener.close(0u32.into(), b"done");
    }
}

// --- T6: Construction paths, zero idle timeout (accept & accept_with), zero handshake_timeout rejection, H3 ---

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t6_stealth_zero_idle_accept_and_accept_with() {
    let keys = ServerKeys::generate();
    let user_key = UserKey::generate();
    let users = vec![BudUser::new("alice", user_key.clone())];

    for use_accept_with in [false, true] {
        let mut cfg = BudListenerConfig::new(keys.clone(), users.clone());
        cfg.transport.max_idle_timeout = Duration::ZERO;
        let sockets = if use_accept_with {
            // Multi-port + congestion_selector forces PerConnection::server_config -> accept_with().
            cfg.congestion_selector = Some(Arc::new(|_, _| Some(crate::congestion::bbr_factory())));
            vec![
                UdpSocket::bind("127.0.0.1:0").unwrap(),
                UdpSocket::bind("127.0.0.1:0").unwrap(),
            ]
        } else {
            vec![UdpSocket::bind("127.0.0.1:0").unwrap()]
        };

        // Direct listener default active_lifetime for max_idle_timeout == 0 must be 60 s.
        let direct = BudListener::from_sockets(sockets, cfg.clone()).unwrap();
        assert_eq!(
            direct.stealth_shared().unwrap().cache.active_lifetime(),
            DEFAULT_ACTIVE_LIFETIME
        );
        // Normal handshake MUST succeed (not rejected by quinn Endpoint::accept at 0 ms!).
        let (c_ep, c_cfg, _) =
            make_stealth_client_with_mode(&keys.public_key(), &user_key, ClientMode::Complete);
        let c_conn = c_ep
            .connect_with(c_cfg, direct.local_addr(), "bud.test")
            .unwrap()
            .await
            .expect("zero idle timeout handshake must succeed");
        let mut inc = direct.accept().await.unwrap();
        assert!(inc.handshake_confirmed().await);
        let srv_conn = inc.connection.clone();
        let srv = tokio::spawn(async move { echo_bi_server(&srv_conn).await });
        echo_bi_client(&c_conn, b"zero-idle-ok").await;
        srv.await.unwrap();
        drop(inc);
        direct.close(0u32.into(), b"done");
        c_ep.close(0u32.into(), b"done");

        // Stalled unconfirmed connection under zero idle timeout MUST be created and then
        // closed by the observer's active_lifetime (200 ms).
        let sockets2 = if use_accept_with {
            vec![
                UdpSocket::bind("127.0.0.1:0").unwrap(),
                UdpSocket::bind("127.0.0.1:0").unwrap(),
            ]
        } else {
            vec![UdpSocket::bind("127.0.0.1:0").unwrap()]
        };
        let bounded = BudListener::from_sockets_with_active_lifetime(
            sockets2,
            cfg,
            Some(Duration::from_millis(200)),
        )
        .unwrap();
        let shared = bounded.stealth_shared().unwrap();
        let dcid = [if use_accept_with { 0x61 } else { 0x60 }; INITIAL_DCID_LEN];
        let (pkt, ep, _) = build_raw_first_flight(&keys.public_key(), &user_key, &dcid, 0, 4);
        let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        sock.send_to(&pkt, bounded.local_addr()).unwrap();
        assert!(
            poll_until(Duration::from_secs(1), || {
                shared.events.lock().enqueued.iter().any(|&(_, e)| e == ep)
            })
            .await,
            "connection must be created and enqueued under zero idle timeout (accept_with={use_accept_with})"
        );
        let id = shared.cache.inspect_raw(&ep).unwrap().id;
        assert!(
            poll_until(Duration::from_secs(1), || {
                shared
                    .cache
                    .inspect_raw(&ep)
                    .is_some_and(|s| s.state == FlightState::Finished && !s.has_flight)
                    && shared.events.lock().active_close_triggers.get(&id).copied() == Some(1)
            })
            .await,
            "observer must actively close stalled zero-idle connection (accept_with={use_accept_with})"
        );
        bounded.close(0u32.into(), b"done");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t6_server_construction_paths_and_active_lifetime_caps() {
    let keys = ServerKeys::generate();
    let user_key = UserKey::generate();
    let users = vec![BudUser::new("alice", user_key.clone())];

    // Direct listener derives min(local_idle, 60 s).
    {
        let mut cfg = BudListenerConfig::new(keys.clone(), users.clone());
        cfg.transport.max_idle_timeout = Duration::from_secs(5);
        let l = BudListener::bind("127.0.0.1:0".parse().unwrap(), cfg).unwrap();
        assert_eq!(
            l.stealth_shared().unwrap().cache.active_lifetime(),
            Duration::from_secs(5)
        );
        l.close(0u32.into(), b"done");
    }

    // BudServer bind / bind_socket / bind_sockets across 10 s, 285 s, and > 285 s cap.
    for (timeout, expected) in [
        (Duration::from_secs(10), Duration::from_secs(10)),
        (MAX_ACTIVE_LIFETIME, MAX_ACTIVE_LIFETIME),
        (Duration::from_secs(400), MAX_ACTIVE_LIFETIME),
    ] {
        let mut srv_cfg = BudServerConfig::new(
            rose_core::Endpoint::new("127.0.0.1", 0),
            keys.clone(),
            users.clone(),
        );
        srv_cfg.handshake_timeout = timeout;
        let server = BudServer::new(srv_cfg).unwrap();

        let l_bind = server.bind().await.unwrap();
        assert_eq!(
            l_bind.stealth_shared().unwrap().cache.active_lifetime(),
            expected
        );
        l_bind.close(0u32.into(), b"done");

        let l_sock = server
            .bind_socket(UdpSocket::bind("127.0.0.1:0").unwrap())
            .unwrap();
        assert_eq!(
            l_sock.stealth_shared().unwrap().cache.active_lifetime(),
            expected
        );
        l_sock.close(0u32.into(), b"done");

        let l_socks = server
            .bind_sockets(vec![
                UdpSocket::bind("127.0.0.1:0").unwrap(),
                UdpSocket::bind("127.0.0.1:0").unwrap(),
            ])
            .unwrap();
        assert_eq!(
            l_socks.stealth_shared().unwrap().cache.active_lifetime(),
            expected
        );
        l_socks.close(0u32.into(), b"done");
    }

    // Real multi-port BudServer::bind with hop_ports using non-zero loopback ports (bounded retry).
    let mut multi_bound = None;
    for _ in 0..8 {
        let p1 = UdpSocket::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let p2 = UdpSocket::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        if p1 == 0 || p2 == 0 || p1 == p2 {
            continue;
        }
        let mut srv_cfg = BudServerConfig::new(
            rose_core::Endpoint::new("127.0.0.1", p1),
            keys.clone(),
            users.clone(),
        );
        srv_cfg.hop_ports = Some(PortSet::single(p2));
        srv_cfg.handshake_timeout = Duration::from_secs(400);
        let server = BudServer::new(srv_cfg).unwrap();
        if let Ok(listener) = server.bind().await {
            multi_bound = Some(listener);
            break;
        }
    }
    let multi = multi_bound.expect("multi-port BudServer::bind on non-zero loopback ports");
    assert_eq!(
        multi.stealth_shared().unwrap().cache.active_lifetime(),
        MAX_ACTIVE_LIFETIME
    );
    multi.close(0u32.into(), b"done");

    // Verify queue wait time counts against begin_accept's active_lifetime on BudServer-owned listener.
    let mut q_cfg = BudServerConfig::new(
        rose_core::Endpoint::new("127.0.0.1", 0),
        keys.clone(),
        users,
    );
    q_cfg.handshake_timeout = Duration::from_millis(200);
    let q_server = BudServer::new(q_cfg).unwrap();
    let q_listener = q_server
        .bind_socket(UdpSocket::bind("127.0.0.1:0").unwrap())
        .unwrap();
    let q_shared = q_listener.stealth_shared().unwrap();
    let dcid = [0x66u8; INITIAL_DCID_LEN];
    let (pkt, ep, _) = build_raw_first_flight(&keys.public_key(), &user_key, &dcid, 0, 4);
    let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    sock.send_to(&pkt, q_listener.local_addr()).unwrap();
    assert!(
        poll_until(Duration::from_secs(1), || {
            q_shared
                .cache
                .inspect_raw(&ep)
                .is_some_and(|s| s.state == FlightState::Finished)
        })
        .await,
        "queue wait time alone must expire BudServer-owned Stealth attempt at handshake_timeout"
    );
    let mut inc = q_listener.accept().await.unwrap();
    assert!(!inc.handshake_confirmed().await);
    assert_eq!(
        inc.connection.close_reason(),
        Some(quinn::ConnectionError::LocallyClosed)
    );
    q_listener.close(0u32.into(), b"done");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t6_zero_handshake_timeout_config_rejection_and_h3_regression() {
    let keys = ServerKeys::generate();
    let user_key = UserKey::generate();
    let users = vec![BudUser::new("alice", user_key.clone())];

    // 1. BudServer::with_dialer rejects zero server handshake_timeout.
    let mut zero_srv = BudServerConfig::new(
        rose_core::Endpoint::new("127.0.0.1", 0),
        keys.clone(),
        users.clone(),
    );
    zero_srv.handshake_timeout = Duration::ZERO;
    let err = BudServer::with_dialer(zero_srv, rose_core::DefaultDialer::new(None)).unwrap_err();
    assert!(
        matches!(err, Error::Config(msg) if msg.contains("handshake_timeout")),
        "expected server handshake_timeout rejection, got {err:?}"
    );

    // 2. Under feature = "h3": keep server handshake_timeout positive and set H3Limits::handshake_timeout = 0
    //    to exercise the distinct H3 validation path via public BudServer::with_dialer.
    #[cfg(feature = "h3")]
    {
        let site_dir = std::env::temp_dir().join(format!("rose-bud-t6-h3-{}", std::process::id()));
        std::fs::create_dir_all(&site_dir).unwrap();
        std::fs::write(site_dir.join("index.html"), b"<html>ok</html>").unwrap();

        let tls = rose_core::TlsConfig::from_pem(TEST_CERT_PEM, TEST_KEY_PEM).unwrap();
        let mut bad_h3 = crate::H3ServerConfig::new(tls.clone(), &site_dir, "/sync");
        bad_h3.tcp_fallback = false;
        bad_h3.limits.handshake_timeout = Duration::ZERO;
        let mut bad_srv = BudServerConfig::new(
            rose_core::Endpoint::new("127.0.0.1", 0),
            keys.clone(),
            users.clone(),
        );
        bad_srv.handshake_timeout = Duration::from_secs(10); // positive!
        bad_srv.appearance = ServerAppearance::H3(bad_h3);
        let h3_err =
            BudServer::with_dialer(bad_srv, rose_core::DefaultDialer::new(None)).unwrap_err();
        assert!(
            matches!(h3_err, Error::Config(msg) if msg.contains("h3 limits")),
            "expected H3Limits zero timeout rejection, got {h3_err:?}"
        );

        // 3. Normal H3 listener + BudServer::serve_connection with valid positive handshake_timeout.
        let mut good_h3 = crate::H3ServerConfig::new(tls, &site_dir, "/sync");
        good_h3.tcp_fallback = false;
        let mut srv_cfg = BudServerConfig::new(
            rose_core::Endpoint::new("127.0.0.1", 0),
            keys.clone(),
            users,
        );
        srv_cfg.handshake_timeout = Duration::from_secs(5);
        srv_cfg.response_padding = 0;
        srv_cfg.appearance = ServerAppearance::H3(good_h3);
        let server = BudServer::new(srv_cfg).unwrap();
        let listener = server
            .bind_h3_sockets(UdpSocket::bind("127.0.0.1:0").unwrap(), None)
            .unwrap();
        let h3_addr = listener.local_addr();

        let (tcp_echo, _cnt, tcp_task) = spawn_tcp_echo_counter().await;
        let srv_clone = server.clone();
        let l_clone = listener.clone();
        let serve_task = tokio::spawn(async move {
            let mut inc = l_clone.accept().await.expect("h3 accepted");
            assert!(inc.handshake_confirmed().await);
            assert!(inc.stealth.is_none());
            let _ = srv_clone.serve_connection(inc).await;
        });

        let client_ep = Endpoint::new(
            EndpointConfig::new(Arc::new(ResetKey::random())),
            None,
            UdpSocket::bind("127.0.0.1:0").unwrap(),
            Arc::new(quinn::TokioRuntime),
        )
        .unwrap();
        let client_cfg = rose_core::quic::build_insecure_client_config_for_test(
            &["h3"],
            quinn::TransportConfig::default(),
        )
        .unwrap();
        let client_conn = client_ep
            .connect_with(client_cfg, h3_addr, "bud.test")
            .unwrap()
            .await
            .unwrap();

        let mut ctrl = client_conn.open_uni().await.unwrap();
        ctrl.write_all(&crate::h3::codec::control_stream_preface())
            .await
            .unwrap();
        let mut enc = client_conn.open_uni().await.unwrap();
        enc.write_all(&[crate::h3::codec::STREAM_QPACK_ENCODER as u8])
            .await
            .unwrap();
        let mut dec = client_conn.open_uni().await.unwrap();
        dec.write_all(&[crate::h3::codec::STREAM_QPACK_DECODER as u8])
            .await
            .unwrap();

        // Build H3-bound Noise message 1 for POST /sync.
        let mut ekm = [0u8; 32];
        client_conn
            .export_keying_material(&mut ekm, crate::noise::H3_EXPORTER_LABEL, b"")
            .unwrap();
        let h3_msg1 = build_h3_msg1(&keys.public_key(), &user_key, &ekm, b"/sync");
        let (mut auth_send, mut auth_recv) = client_conn.open_bi().await.unwrap();
        let mut req = crate::h3::codec::headers_frame(&[
            (":method", "POST"),
            (":scheme", "https"),
            (":authority", "bud.test"),
            (":path", "/sync"),
        ]);
        req.extend_from_slice(&crate::h3::codec::frame_header(
            crate::h3::codec::FRAME_DATA,
            h3_msg1.len() as u64,
        ));
        req.extend_from_slice(&h3_msg1);
        auth_send.write_all(&req).await.unwrap();
        auth_send.finish().unwrap();
        let auth_resp = auth_recv.read_to_end(16 << 10).await.unwrap();
        assert!(!auth_resp.is_empty());

        // Now proxy a real TCP echo stream over the authenticated H3 tunnel.
        let (mut s, mut r) = client_conn.open_bi().await.unwrap();
        let mut tcp_req = encode_bud_tcp_request(tcp_echo);
        tcp_req.extend_from_slice(b"h3-serve-ok");
        s.write_all(&tcp_req).await.unwrap();
        s.finish().unwrap();
        let mut hdr = [0u8; 2];
        r.read_exact(&mut hdr).await.unwrap();
        assert_eq!(hdr[0], 0);
        let mut got = vec![0u8; b"h3-serve-ok".len()];
        r.read_exact(&mut got).await.unwrap();
        assert_eq!(got, b"h3-serve-ok");

        drop((ctrl, enc, dec));
        client_conn.close(0u32.into(), b"done");
        let _ = tokio::time::timeout(Duration::from_secs(1), serve_task).await;
        tcp_task.abort();
        listener.close(0u32.into(), b"done");
        client_ep.close(0u32.into(), b"done");
        let _ = std::fs::remove_dir_all(&site_dir);
    }
}

#[cfg(feature = "h3")]
fn build_h3_msg1(
    server_public: &ServerPublicKey,
    user_key: &UserKey,
    ekm: &[u8; 32],
    path: &[u8],
) -> Vec<u8> {
    let ephemeral_secret: [u8; 32] = crypto::random_array();
    let ephemeral_public = crypto::public_key(&ephemeral_secret);
    let mut ck = crypto::hash(&[PROTOCOL_NAME]);
    let mut h = crypto::hash(&[
        &ck,
        LABEL_PROLOGUE_H3,
        server_public.as_bytes(),
        &ekm[..],
        &(path.len() as u16).to_be_bytes(),
        path,
    ]);
    let mix_hash = |h: &mut [u8; HASH_LEN], data: &[u8]| *h = crypto::hash(&[h, data]);
    mix_hash(&mut h, server_public.as_bytes());
    mix_hash(&mut h, &ephemeral_public);
    ck = crypto::kdf1(&ck, &[&ephemeral_public]);
    let shared = crypto::dh(&ephemeral_secret, server_public.as_bytes()).unwrap();
    let (new_ck, k1) = crypto::kdf2(&ck, &shared);
    ck = new_ck;
    let uid = user_key.uid(server_public);
    let mut hint_plain = [0u8; 10];
    hint_plain[..8].copy_from_slice(&uid);
    hint_plain[8..10].copy_from_slice(&0u16.to_be_bytes());
    let hint = crypto::seal(&k1, &h, &hint_plain);
    mix_hash(&mut h, &hint);
    let (new_ck, temp_h, k2) = crypto::kdf3(&ck, user_key.as_bytes());
    let _ = new_ck;
    mix_hash(&mut h, &temp_h);
    let sealed = crypto::seal(&k2, &h, &[]);
    let mut msg = Vec::with_capacity(MSG1_FIXED_LEN + sealed.len());
    msg.extend_from_slice(&0u32.to_be_bytes());
    msg.extend_from_slice(&ephemeral_public);
    msg.extend_from_slice(&hint);
    msg.extend_from_slice(&(sealed.len() as u16).to_be_bytes());
    msg.extend_from_slice(&sealed);
    msg
}

// --- T7: Synthetic u32::MAX -> 2^32 boundary (filter + Quinn CRYPTO frame parse + ReplyPorts)
//         and compliant full handshakes ---

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t7_synthetic_u32_max_to_2_32_filter_quinn_frame_and_reply_ports() {
    let keys = ServerKeys::generate();
    let user_key = UserKey::generate();
    let users = vec![BudUser::new("alice", user_key.clone())];

    let sock0 = UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr0 = sock0.local_addr().unwrap();
    let sock1 = UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr1 = sock1.local_addr().unwrap();

    let listener = BudListener::from_sockets_with_active_lifetime(
        vec![sock0, sock1],
        BudListenerConfig::new(keys.clone(), users),
        Some(Duration::from_secs(30)),
    )
    .unwrap();
    let shared = listener.stealth_shared().unwrap();
    let replies = listener.socket_replies().expect("multi-port ReplyPorts");
    let deployment = Deployment::new(&keys.public_key());
    let mask = Mask::new(deployment.mask_key());

    let dcid = [0x77u8; INITIAL_DCID_LEN];
    let (pkt1, ep, msg1) =
        build_raw_first_flight(&keys.public_key(), &user_key, &dcid, u64::from(u32::MAX), 4);

    let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
    let sender_addr = sender.local_addr().unwrap();
    sender.send_to(&pkt1, addr0).unwrap();

    let incoming = tokio::time::timeout(Duration::from_secs(2), listener.accept())
        .await
        .expect("accept synthetic packet 1")
        .expect("incoming");
    assert_eq!(
        shared.cache.inspect_raw(&ep).unwrap().largest_initial_pn,
        u64::from(u32::MAX)
    );
    assert_eq!(replies.get(sender_addr), 0);

    // Baseline Quinn frame stats after packet 1 (no other traffic on this connection).
    let before_crypto = incoming.connection.stats().frame_rx.crypto;

    // Synthetic packet 2: pn = 2^32 encoded as 1-byte truncated 0x00, carrying 1 CRYPTO frame
    // + PADDING, sent to port 1.
    let pkt2 = build_masked_initial_from_msg1(&deployment, &mask, &dcid, 1u64 << 32, 1, &msg1);
    sender.send_to(&pkt2, addr1).unwrap();

    // Verify all 3 layers independently:
    // (1) Filter expanded 2^32 and marked fresh;
    // (2) Quinn decrypted and parsed the 1 CRYPTO frame (frame_rx.crypto += 1) with no error;
    // (3) ReplyPorts updated from port 0 to port 1.
    assert!(
        poll_until(Duration::from_secs(1), || {
            shared.cache.inspect_raw(&ep).unwrap().largest_initial_pn == (1u64 << 32)
                && incoming.connection.stats().frame_rx.crypto == before_crypto + 1
                && replies.get(sender_addr) == 1
        })
        .await,
        "2^32 synthetic packet must advance filter PN, increment Quinn frame_rx.crypto by 1, and update ReplyPorts (pn={}, crypto_delta={}, port={})",
        shared.cache.inspect_raw(&ep).unwrap().largest_initial_pn,
        incoming.connection.stats().frame_rx.crypto - before_crypto,
        replies.get(sender_addr),
    );
    assert!(incoming.connection.close_reason().is_none());

    // Duplicate/stale packet (pn = u32::MAX) sent to port 0 must NOT move ReplyPorts back.
    sender.send_to(&pkt1, addr0).unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(
        shared.cache.inspect_raw(&ep).unwrap().largest_initial_pn,
        1u64 << 32
    );
    assert_eq!(replies.get(sender_addr), 1);

    // Once Handshake packet authenticates (`confirmed = true`), Initial retransmissions are closed:
    // (a) A 1-byte truncated packet at pn = 2^32 + 1 on port 0 fails Initial AEAD opening because
    //     `expected_initial_pn` stops tracking the closed entry and returns 0 (`flights_malformed`).
    // (b) A low-PN packet (pn = 1, openable from expected_pn = 0) is dropped as `Seen::Replay`
    //     (`flights_replayed`). Neither advances `largest_initial_pn` nor moves `ReplyPorts`.
    let flight = incoming.stealth.as_ref().unwrap().flight.clone();
    flight.confirmed_flag().store(true, Ordering::Release);
    let malformed_before = listener.stats().flights_malformed;
    let pkt3 =
        build_masked_initial_from_msg1(&deployment, &mask, &dcid, (1u64 << 32) + 1, 1, &msg1);
    sender.send_to(&pkt3, addr0).unwrap();
    assert!(
        poll_until(Duration::from_secs(1), || {
            listener.stats().flights_malformed > malformed_before
        })
        .await,
        "high-PN truncated Initial after confirmed must fail AEAD open as expected_initial_pn returns 0"
    );
    assert_eq!(
        shared.cache.inspect_raw(&ep).unwrap().largest_initial_pn,
        1u64 << 32
    );
    assert_eq!(replies.get(sender_addr), 1);

    let replayed_before = listener.stats().flights_replayed;
    let pkt4 = build_masked_initial_from_msg1(&deployment, &mask, &dcid, 1, 1, &msg1);
    sender.send_to(&pkt4, addr0).unwrap();
    assert!(
        poll_until(Duration::from_secs(1), || {
            listener.stats().flights_replayed > replayed_before
        })
        .await,
        "low-PN first flight after confirmed must be dropped as Replay"
    );
    assert_eq!(
        shared.cache.inspect_raw(&ep).unwrap().largest_initial_pn,
        1u64 << 32
    );
    assert_eq!(replies.get(sender_addr), 1);

    listener.close(0u32.into(), b"done");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t7_compliant_full_handshakes_single_multi_port_0rtt_and_early_handshake_progress() {
    let keys = ServerKeys::generate();
    let user_key = UserKey::generate();
    let users = vec![BudUser::new("alice", user_key.clone())];

    // 1. Single-port compliant handshakes with 0-RTT enabled and disabled.
    for accept_zero_rtt in [true, false] {
        let mut cfg = BudListenerConfig::new(keys.clone(), users.clone());
        cfg.accept_zero_rtt = accept_zero_rtt;
        let listener = BudListener::bind("127.0.0.1:0".parse().unwrap(), cfg).unwrap();
        let (c_ep, c_cfg, _) =
            make_stealth_client_with_mode(&keys.public_key(), &user_key, ClientMode::Complete);
        let c_conn = c_ep
            .connect_with(c_cfg, listener.local_addr(), "bud.test")
            .unwrap()
            .await
            .unwrap();
        let mut inc = listener.accept().await.unwrap();
        assert!(inc.handshake_confirmed().await);
        assert_eq!(inc.zero_rtt, accept_zero_rtt);
        let srv_conn = inc.connection.clone();
        let srv = tokio::spawn(async move { echo_bi_server(&srv_conn).await });
        echo_bi_client(&c_conn, b"compliant-single-port").await;
        srv.await.unwrap();
        drop(inc);
        listener.close(0u32.into(), b"done");
        c_ep.close(0u32.into(), b"done");
    }

    // 2. Multi-port compliant handshake confirms path and transfers data cleanly.
    {
        let sockets = vec![
            UdpSocket::bind("127.0.0.1:0").unwrap(),
            UdpSocket::bind("127.0.0.1:0").unwrap(),
        ];
        let listener =
            BudListener::from_sockets(sockets, BudListenerConfig::new(keys.clone(), users.clone()))
                .unwrap();
        let shared = listener.stealth_shared().unwrap();
        let (c_ep, c_cfg, _) =
            make_stealth_client_with_mode(&keys.public_key(), &user_key, ClientMode::Complete);
        let c_conn = c_ep
            .connect_with(c_cfg, listener.local_addr(), "bud.test")
            .unwrap()
            .await
            .unwrap();
        let mut inc = listener.accept().await.unwrap();
        let id = inc.stealth.as_ref().unwrap().attempt_id;
        assert!(inc.handshake_confirmed().await);
        assert_eq!(
            shared.events.lock().path_confirm_calls.get(&id).copied(),
            Some(1)
        );
        let srv_conn = inc.connection.clone();
        let srv = tokio::spawn(async move { echo_bi_server(&srv_conn).await });
        echo_bi_client(&c_conn, b"compliant-multi-port").await;
        srv.await.unwrap();
        drop(inc);
        listener.close(0u32.into(), b"done");
        c_ep.close(0u32.into(), b"done");
    }

    // 3. Handshake packet authenticated (`confirmed = true`) WITHOUT client finish tag must
    //    NEVER confirm handshake, and must fail & close at active_lifetime (250 ms).
    {
        let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
        let listener = BudListener::from_sockets_with_active_lifetime(
            vec![udp],
            BudListenerConfig::new(keys.clone(), users),
            Some(Duration::from_millis(250)),
        )
        .unwrap();
        let shared = listener.stealth_shared().unwrap();
        let (c_ep, c_cfg, last_ep) = make_stealth_client_with_mode(
            &keys.public_key(),
            &user_key,
            ClientMode::StallAfterHandshakeWithoutFinish,
        );
        let (_c_conn, _est) = c_ep
            .connect_with(c_cfg, listener.local_addr(), "bud.test")
            .unwrap()
            .into_0rtt()
            .unwrap();
        let mut inc = listener.accept().await.unwrap();
        let flight = inc.stealth.as_ref().unwrap().flight.clone();
        let ep = last_ep.lock().unwrap().unwrap();
        // Wait for Handshake packet to decrypt (setting confirmed = true) before 250 ms deadline.
        assert!(
            poll_until(Duration::from_millis(200), || flight.is_confirmed()).await,
            "client must deliver an authenticated Handshake packet setting confirmed = true"
        );
        assert_eq!(flight.outcome(), TerminalOutcome::Pending);

        // Without finish tag, handshake must expire to Failed and close.
        assert!(!inc.handshake_confirmed().await);
        assert_eq!(flight.outcome(), TerminalOutcome::Failed);
        assert!(inc.connection.close_reason().is_some());
        assert_eq!(
            shared.cache.inspect_raw(&ep).unwrap().state,
            FlightState::Finished
        );
        listener.close(0u32.into(), b"done");
        c_ep.close(0u32.into(), b"done");
    }
}
