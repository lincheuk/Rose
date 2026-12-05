//! Glue between the Bud handshake and quinn: implementations of
//! [`quinn::crypto::Session`], [`quinn::crypto::ClientConfig`] and
//! [`quinn::crypto::ServerConfig`].
//!
//! quinn requires keys to be upgraded Initial -> Handshake -> 1-RTT and requires each side
//! to receive at least one Handshake packet before it considers the handshake complete.
//! The two handshake messages therefore travel as Initial CRYPTO data, and each side adds
//! a single finish byte of Handshake CRYPTO data.

use crate::config::{BUD_VERSION, zero_rtt_parameters};
use crate::crypto::{self, HASH_LEN};
use crate::flight::Flight;
use crate::keys::{Deployment, ServerPublicKey, UserKey};
use crate::listener::ServerShared;
use crate::noise::{self, ClientHandshake, TrafficSecrets};
use crate::packet::{self, BudCipher, Level};
use chacha20poly1305::aead::AeadInOut;
use chacha20poly1305::{ChaCha20Poly1305, KeyInit};
use quinn::crypto::{
    self as qcrypto, AeadKey, CryptoError, ExportKeyingMaterialError, HandshakeTokenKey, HeaderKey,
    HmacKey, KeyPair, Keys, PacketKey, Session, UnsupportedVersion,
};
use quinn_proto::transport_parameters::TransportParameters;
use quinn_proto::{ConnectError, ConnectionId, Side, TransportError, TransportErrorCode};
use std::any::Any;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};
use zeroize::Zeroize;

/// The single byte of Handshake-level CRYPTO data each side sends.
pub(crate) const FINISH: u8 = 0x01;
/// Bit of the server flags byte in message 2: 0-RTT data was accepted.
const SERVER_FLAG_EARLY_DATA: u8 = 0x01;

/// Seconds since the Unix epoch, truncated to 32 bits.
pub(crate) fn unix_now() -> u32 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as u32)
        .unwrap_or(0)
}

/// Handshake results, available from [`quinn::Connection::handshake_data`] by downcasting.
#[derive(Clone, Debug)]
pub struct BudHandshakeData {
    /// The packet AEAD chosen by the client.
    pub cipher: BudCipher,
    /// The application bytes the peer sent in its handshake message: the client hello on
    /// the server, the server settings on the client.
    pub peer_payload: Vec<u8>,
    /// Whether the server accepted 0-RTT data on this connection.
    pub zero_rtt: bool,
}

/// Results of a client handshake, shared with the connection handle.
#[derive(Default)]
pub(crate) struct ClientOutcome {
    pub(crate) settings: OnceLock<Vec<u8>>,
    pub(crate) zero_rtt: OnceLock<bool>,
    /// The server's finish byte was accepted: the handshake is over and no Initial
    /// packet is of any use to this connection from here on.
    pub(crate) peer_finished: AtomicBool,
}

fn protocol_violation(reason: &str) -> TransportError {
    TransportError {
        code: TransportErrorCode::PROTOCOL_VIOLATION,
        frame: None,
        reason: reason.into(),
    }
}

/// `u16 length || transport parameters || application bytes`.
fn encode_payload(prefix: &[u8], transport_parameters: &[u8], application: &[u8]) -> Vec<u8> {
    let mut out =
        Vec::with_capacity(prefix.len() + 2 + transport_parameters.len() + application.len());
    out.extend_from_slice(prefix);
    out.extend_from_slice(&(transport_parameters.len() as u16).to_be_bytes());
    out.extend_from_slice(transport_parameters);
    out.extend_from_slice(application);
    out
}

/// Inverse of [`encode_payload`] without prefix: `(transport parameters, application bytes)`.
pub(crate) fn decode_payload(payload: &[u8]) -> Option<(&[u8], &[u8])> {
    if payload.len() < 2 {
        return None;
    }
    let len = u16::from_be_bytes([payload[0], payload[1]]) as usize;
    let rest = &payload[2..];
    if rest.len() < len {
        return None;
    }
    Some(rest.split_at(len))
}

/// Client-side crypto configuration: one instance per connection attempt.
pub(crate) struct ClientCrypto {
    pub(crate) server_public: ServerPublicKey,
    pub(crate) deployment: Deployment,
    pub(crate) user_key: UserKey,
    pub(crate) cipher: BudCipher,
    pub(crate) client_hello: Vec<u8>,
    pub(crate) outcome: Arc<ClientOutcome>,
}

impl qcrypto::ClientConfig for ClientCrypto {
    fn start_session(
        self: Arc<Self>,
        version: u32,
        _server_name: &str,
        params: &TransportParameters,
    ) -> Result<Box<dyn Session>, ConnectError> {
        if version != BUD_VERSION {
            return Err(ConnectError::UnsupportedVersion);
        }
        let mut raw_params = Vec::new();
        params.write(&mut raw_params);
        let payload = encode_payload(&[], &raw_params, &self.client_hello);
        let (handshake, first_message) = ClientHandshake::start(
            self.server_public.as_bytes(),
            &self.user_key,
            self.cipher.id(),
            unix_now(),
            &payload,
            crypto::random_array(),
        )
        // Unreachable after `BudConnector::connect` validated the configuration.
        .map_err(|e| ConnectError::InvalidServerName(format!("bud handshake setup: {e}")))?;
        let fixed_params =
            TransportParameters::read(Side::Client, &mut zero_rtt_parameters().as_slice())
                .expect("fixed 0-RTT transport parameters are well-formed");
        Ok(Box::new(BudSession {
            side: Side::Client,
            deployment: self.deployment.clone(),
            cipher: self.cipher,
            stage: Stage::Hello,
            incoming: Vec::new(),
            secrets: None,
            next_secrets: None,
            handshake_seen: Arc::new(AtomicBool::new(false)),
            peer_finished: false,
            peer_params: None,
            peer_payload: Vec::new(),
            zero_rtt: false,
            role: Role::Client {
                config: self,
                first_message: Some(first_message),
                handshake: Some(handshake),
                fixed_params: Box::new(fixed_params),
            },
        }))
    }
}

/// Server-side crypto configuration.
pub(crate) struct ServerCrypto {
    pub(crate) shared: Arc<ServerShared>,
}

impl qcrypto::ServerConfig for ServerCrypto {
    fn initial_keys(
        &self,
        version: u32,
        dst_cid: &ConnectionId,
    ) -> Result<Keys, UnsupportedVersion> {
        if version != BUD_VERSION {
            return Err(UnsupportedVersion);
        }
        Ok(packet::initial_keys(
            &self.shared.deployment,
            dst_cid,
            Side::Server,
        ))
    }

    fn retry_tag(&self, _version: u32, orig_dst_cid: &ConnectionId, packet: &[u8]) -> [u8; 16] {
        self.shared.deployment.retry_tag(orig_dst_cid, packet)
    }

    fn start_session(
        self: Arc<Self>,
        _version: u32,
        params: &TransportParameters,
    ) -> Box<dyn Session> {
        let mut local_params = Vec::new();
        params.write(&mut local_params);
        Box::new(BudSession {
            side: Side::Server,
            deployment: self.shared.deployment.clone(),
            // Replaced by the client's choice once message 1 is read.
            cipher: BudCipher::Aes128Gcm,
            stage: Stage::Hello,
            incoming: Vec::new(),
            secrets: None,
            next_secrets: None,
            handshake_seen: Arc::new(AtomicBool::new(false)),
            peer_finished: false,
            peer_params: None,
            peer_payload: Vec::new(),
            zero_rtt: false,
            role: Role::Server {
                shared: self.shared.clone(),
                local_params,
                reply: None,
                early_secret: None,
                flight: None,
            },
        })
    }
}

/// Progress of key hand-over to quinn.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stage {
    /// The two handshake messages have not both been processed yet.
    Hello,
    /// Secrets are ready; the next `write_handshake` yields the Handshake keys (and, on
    /// the server, message 2).
    HandshakeKeys,
    /// The next `write_handshake` writes the finish byte and yields the 1-RTT keys.
    DataKeys,
    /// All keys handed over.
    Done,
}

enum Role {
    Client {
        config: Arc<ClientCrypto>,
        first_message: Option<Vec<u8>>,
        handshake: Option<ClientHandshake>,
        fixed_params: Box<TransportParameters>,
    },
    Server {
        shared: Arc<ServerShared>,
        local_params: Vec<u8>,
        reply: Option<Vec<u8>>,
        early_secret: Option<[u8; HASH_LEN]>,
        flight: Option<Arc<Flight>>,
    },
}

struct BudSession {
    side: Side,
    deployment: Deployment,
    cipher: BudCipher,
    stage: Stage,
    /// Handshake message bytes received so far (CRYPTO data may arrive in pieces).
    incoming: Vec<u8>,
    secrets: Option<TrafficSecrets>,
    /// Client and server 1-RTT secrets of the next key phase.
    next_secrets: Option<([u8; HASH_LEN], [u8; HASH_LEN])>,
    /// A Handshake-level packet from the peer has been authenticated. Until then every
    /// CRYPTO byte after the handshake message is Initial-level data, which anyone holding
    /// the server public key can forge.
    handshake_seen: Arc<AtomicBool>,
    /// The peer's Handshake-level finish byte arrived.
    peer_finished: bool,
    peer_params: Option<TransportParameters>,
    peer_payload: Vec<u8>,
    zero_rtt: bool,
    role: Role,
}

impl BudSession {
    /// Client: processes a complete message 2.
    fn client_finish(&mut self, message_len: usize) -> Result<(), TransportError> {
        let Role::Client {
            config, handshake, ..
        } = &mut self.role
        else {
            unreachable!("client_finish on a server session");
        };
        let handshake = handshake
            .take()
            .ok_or_else(|| protocol_violation("unexpected handshake message"))?;
        let (payload, secrets) = handshake
            .finish(&self.incoming[..message_len])
            .map_err(|_| protocol_violation("server handshake message rejected"))?;
        let (&flags, rest) = payload
            .split_first()
            .ok_or_else(|| protocol_violation("empty server handshake payload"))?;
        let (raw_params, settings) = decode_payload(rest)
            .ok_or_else(|| protocol_violation("malformed server handshake payload"))?;
        let params = TransportParameters::read(Side::Client, &mut &*raw_params)
            .map_err(TransportError::from)?;
        self.peer_params = Some(params);
        self.peer_payload = settings.to_vec();
        self.zero_rtt = flags & SERVER_FLAG_EARLY_DATA != 0;
        let _ = config.outcome.settings.set(settings.to_vec());
        let _ = config.outcome.zero_rtt.set(self.zero_rtt);
        self.secrets = Some(secrets);
        self.stage = Stage::HandshakeKeys;
        Ok(())
    }

    /// Server: continues from the state the socket filter verified for this message 1.
    fn server_accept(&mut self) -> Result<(), TransportError> {
        let Role::Server {
            shared,
            local_params,
            reply,
            early_secret,
            flight,
        } = &mut self.role
        else {
            unreachable!("server_accept on a client session");
        };
        let mut ephemeral = [0u8; 32];
        ephemeral.copy_from_slice(&self.incoming[4..36]);
        // Only first flights the socket filter verified ever reach a session.
        let (verified, shared_flight) = shared
            .cache
            .take_verified(&ephemeral)
            .ok_or_else(|| protocol_violation("unverified first flight"))?;
        let verified = *verified;
        self.cipher = shared_flight.cipher;
        // The accept loop reads this flag to tell a live client from a replay.
        self.handshake_seen = shared_flight.confirmed_flag();
        self.peer_params = Some(verified.transport_parameters);
        self.peer_payload = shared_flight.client_hello.clone();
        self.zero_rtt = shared.accept_zero_rtt;
        if shared.accept_zero_rtt {
            *early_secret = Some(*verified.handshake.early_secret());
        }
        let flags = if shared.accept_zero_rtt {
            SERVER_FLAG_EARLY_DATA
        } else {
            0
        };
        let payload = encode_payload(&[flags], local_params, &verified.settings);
        let (message, secrets) = verified
            .handshake
            .respond(&payload, crypto::random_array())
            .map_err(|_| protocol_violation("cannot build handshake reply"))?;
        *reply = Some(message);
        *flight = Some(shared_flight);
        self.secrets = Some(secrets);
        self.stage = Stage::HandshakeKeys;
        Ok(())
    }

    /// Handles CRYPTO data that arrives after the handshake message.
    fn read_finish(&mut self, buf: &[u8]) -> Result<(), TransportError> {
        if !self.handshake_seen.load(Ordering::Acquire) {
            // No Handshake-level packet has been authenticated yet, so this is
            // Initial-level data and proves nothing: ignore it. (quinn stops accepting
            // Initial packets on the server once the first Handshake packet arrives.)
            return Ok(());
        }
        if self.peer_finished || buf != [FINISH] {
            return Err(protocol_violation("unexpected handshake data"));
        }
        self.peer_finished = true;
        if let Role::Client { config, .. } = &self.role {
            config.outcome.peer_finished.store(true, Ordering::Release);
        }
        Ok(())
    }
}

impl Session for BudSession {
    fn initial_keys(&self, dst_cid: &ConnectionId, side: Side) -> Keys {
        packet::initial_keys(&self.deployment, dst_cid, side)
    }

    fn handshake_data(&self) -> Option<Box<dyn Any>> {
        if self.stage == Stage::Hello {
            return None;
        }
        Some(Box::new(BudHandshakeData {
            cipher: self.cipher,
            peer_payload: self.peer_payload.clone(),
            zero_rtt: self.zero_rtt,
        }))
    }

    fn peer_identity(&self) -> Option<Box<dyn Any>> {
        match &self.role {
            Role::Server {
                flight: Some(flight),
                ..
            } => Some(Box::new(flight.user.clone())),
            _ => None,
        }
    }

    fn early_crypto(&self) -> Option<(Box<dyn HeaderKey>, Box<dyn PacketKey>)> {
        match &self.role {
            Role::Client { handshake, .. } => {
                let handshake = handshake.as_ref()?;
                Some(packet::early_keys(
                    self.cipher,
                    Side::Client,
                    handshake.early_secret(),
                ))
            }
            Role::Server { early_secret, .. } => {
                let secret = early_secret.as_ref()?;
                Some(packet::early_keys(self.cipher, Side::Server, secret))
            }
        }
    }

    fn early_data_accepted(&self) -> Option<bool> {
        match self.role {
            Role::Client { .. } if self.stage != Stage::Hello => Some(self.zero_rtt),
            _ => None,
        }
    }

    fn is_handshaking(&self) -> bool {
        !self.peer_finished
    }

    fn read_handshake(&mut self, buf: &[u8]) -> Result<bool, TransportError> {
        match self.stage {
            Stage::Hello => {
                self.incoming.extend_from_slice(buf);
                let expected = match self.side {
                    Side::Client => noise::message2_len(&self.incoming),
                    Side::Server => noise::message1_len(&self.incoming),
                }
                .map_err(|_| protocol_violation("malformed handshake message"))?;
                let Some(expected) = expected.filter(|len| self.incoming.len() >= *len) else {
                    return Ok(false);
                };
                match self.side {
                    Side::Client => self.client_finish(expected)?,
                    Side::Server => self.server_accept()?,
                }
                // Bytes past the message are unauthenticated Initial-level data: dropped.
                self.incoming = Vec::new();
                Ok(true)
            }
            Stage::HandshakeKeys | Stage::DataKeys | Stage::Done => {
                self.read_finish(buf)?;
                Ok(false)
            }
        }
    }

    fn transport_parameters(&self) -> Result<Option<TransportParameters>, TransportError> {
        match (&self.role, self.peer_params) {
            (_, Some(params)) => Ok(Some(params)),
            // Before the server's reply the client works from the fixed 0-RTT parameters.
            (Role::Client { fixed_params, .. }, None) => Ok(Some(**fixed_params)),
            (Role::Server { .. }, None) => Ok(None),
        }
    }

    fn write_handshake(&mut self, buf: &mut Vec<u8>) -> Option<Keys> {
        let first_message = match &mut self.role {
            Role::Client { first_message, .. } => first_message.take(),
            Role::Server { .. } => None,
        };
        if let Some(message) = first_message {
            buf.extend_from_slice(&message);
            return None;
        }
        match self.stage {
            Stage::Hello | Stage::Done => None,
            Stage::HandshakeKeys => {
                if let Role::Server { reply, .. } = &mut self.role {
                    buf.extend_from_slice(&reply.take()?);
                }
                let secrets = self.secrets.as_ref()?;
                self.stage = Stage::DataKeys;
                Some(packet::handshake_keys(
                    self.cipher,
                    self.side,
                    &secrets.handshake_client,
                    &secrets.handshake_server,
                    self.handshake_seen.clone(),
                ))
            }
            Stage::DataKeys => {
                // The client finishes only after the server did. The server treats the
                // client's finish byte as proof that its own Handshake flight arrived and
                // stops retransmitting it, exactly as with a TLS Finished message.
                if self.side.is_client() && !self.peer_finished {
                    return None;
                }
                let secrets = self.secrets.as_ref()?;
                buf.push(FINISH);
                self.stage = Stage::Done;
                self.next_secrets = Some((
                    packet::next_secret(&secrets.app_client),
                    packet::next_secret(&secrets.app_server),
                ));
                Some(packet::keys(
                    self.cipher,
                    self.side,
                    Level::Short,
                    &secrets.app_client,
                    &secrets.app_server,
                ))
            }
        }
    }

    fn next_1rtt_keys(&mut self) -> Option<KeyPair<Box<dyn PacketKey>>> {
        let (client, server) = self.next_secrets.as_mut()?;
        let keys = packet::packet_keys(self.cipher, self.side, client, server);
        let (next_client, next_server) = (packet::next_secret(client), packet::next_secret(server));
        client.zeroize();
        server.zeroize();
        *client = next_client;
        *server = next_server;
        Some(keys)
    }

    fn is_valid_retry(
        &self,
        _orig_dst_cid: &ConnectionId,
        _header: &[u8],
        _payload: &[u8],
    ) -> bool {
        // Retry is not part of this protocol version; Retry packets are ignored.
        false
    }

    fn export_keying_material(
        &self,
        output: &mut [u8],
        label: &[u8],
        context: &[u8],
    ) -> Result<(), ExportKeyingMaterialError> {
        let secrets = self.secrets.as_ref().ok_or(ExportKeyingMaterialError)?;
        if output.len() > 255 * HASH_LEN
            || label.len() > usize::from(u16::MAX)
            || context.len() > usize::from(u16::MAX)
        {
            return Err(ExportKeyingMaterialError);
        }
        for (index, chunk) in output.chunks_mut(HASH_LEN).enumerate() {
            let block = crypto::hmac(
                &secrets.exporter,
                &[
                    &(label.len() as u16).to_be_bytes(),
                    label,
                    &(context.len() as u16).to_be_bytes(),
                    context,
                    &[index as u8 + 1],
                ],
            );
            chunk.copy_from_slice(&block[..chunk.len()]);
        }
        Ok(())
    }
}

impl Drop for BudSession {
    fn drop(&mut self) {
        if let Some((client, server)) = self.next_secrets.as_mut() {
            client.zeroize();
            server.zeroize();
        }
        if let Role::Server {
            early_secret: Some(secret),
            ..
        } = &mut self.role
        {
            secret.zeroize();
        }
    }
}

/// Key for quinn's stateless reset tokens.
///
/// Bud never sends stateless resets, but quinn still derives a token for every connection
/// id it issues and sends it to the peer inside the encrypted transport parameters.
pub(crate) struct ResetKey([u8; HASH_LEN]);

impl ResetKey {
    pub(crate) fn random() -> Self {
        Self(crypto::random_array())
    }
}

impl HmacKey for ResetKey {
    fn sign(&self, data: &[u8], signature_out: &mut [u8]) {
        let mac = crypto::hmac(&self.0, &[data]);
        signature_out.copy_from_slice(&mac[..signature_out.len()]);
    }

    fn signature_len(&self) -> usize {
        HASH_LEN
    }

    fn verify(&self, data: &[u8], signature: &[u8]) -> Result<(), CryptoError> {
        let mac = crypto::hmac(&self.0, &[data]);
        if signature.len() == HASH_LEN && crypto::ct_eq(&mac, signature) {
            Ok(())
        } else {
            Err(CryptoError)
        }
    }
}

/// Key for quinn's address validation tokens.
///
/// Bud never issues Retry or NEW_TOKEN tokens, and its socket filter drops Initial packets
/// that carry one, but quinn's server configuration requires a token key.
pub(crate) struct TokenKey([u8; HASH_LEN]);

impl TokenKey {
    pub(crate) fn random() -> Self {
        Self(crypto::random_array())
    }
}

impl HandshakeTokenKey for TokenKey {
    fn aead_from_hkdf(&self, random_bytes: &[u8]) -> Box<dyn AeadKey> {
        let key = crypto::kdf1(&self.0, &[b"bud token", random_bytes]);
        Box::new(TokenAead(ChaCha20Poly1305::new((&key).into())))
    }
}

struct TokenAead(ChaCha20Poly1305);

impl AeadKey for TokenAead {
    fn seal(&self, data: &mut Vec<u8>, additional_data: &[u8]) -> Result<(), CryptoError> {
        let tag = self
            .0
            .encrypt_inout_detached(
                &[0u8; 12].into(),
                additional_data,
                data.as_mut_slice().into(),
            )
            .map_err(|_| CryptoError)?;
        data.extend_from_slice(&tag);
        Ok(())
    }

    fn open<'a>(
        &self,
        data: &'a mut [u8],
        additional_data: &[u8],
    ) -> Result<&'a mut [u8], CryptoError> {
        let plain_len = data.len().checked_sub(16).ok_or(CryptoError)?;
        let (plain, tag) = data.split_at_mut(plain_len);
        let tag: &[u8; 16] = (&*tag).try_into().map_err(|_| CryptoError)?;
        self.0
            .decrypt_inout_detached(&[0u8; 12].into(), additional_data, plain.into(), tag.into())
            .map_err(|_| CryptoError)?;
        Ok(plain)
    }
}
