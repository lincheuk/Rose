//! The Bud handshake: a custom Noise NK variant with an encrypted identity hint and a
//! per-user pre-shared key.
//!
//! ```text
//! <- s                                (pre-message: the client knows the server static key)
//! -> e, es, [hint], psk, payload      (message 1)
//! <- e, ee, payload                   (message 2)
//! ```
//!
//! This module is pure computation: no I/O, no clock, no randomness of its own. The byte
//! layouts and the key schedule are specified in `PROTOCOL.md`.

use crate::crypto::{self, HASH_LEN, TAG_LEN};
use crate::keys::{ServerKeys, ServerPublicKey, UID_LEN, UserKey};
use crate::users::Resolved;
use crate::{BUD_VERSION, Error, Result};
use zeroize::{Zeroize, Zeroizing};

const PROTOCOL_NAME: &[u8] = b"Bud_NKhpsk_25519_ChaChaPoly_BLAKE2s";
const LABEL_PROLOGUE: &[u8] = b"bud prologue";
const LABEL_PROLOGUE_H3: &[u8] = b"bud h3 prologue";
const LABEL_EARLY: &[u8] = b"bud 0rtt";
const LABEL_HS_CLIENT: &[u8] = b"bud hs c";
const LABEL_HS_SERVER: &[u8] = b"bud hs s";
const LABEL_APP_CLIENT: &[u8] = b"bud app c";
const LABEL_APP_SERVER: &[u8] = b"bud app s";
const LABEL_EXPORTER: &[u8] = b"bud exp";
const LABEL_FINISH_CLIENT: &[u8] = b"bud fin c";
const LABEL_FINISH_SERVER: &[u8] = b"bud fin s";

/// Length of a finish tag: what each side sends as its Handshake-level CRYPTO data.
pub(crate) const FINISH_LEN: usize = 16;

/// Accepted clock difference between client and server, in seconds.
pub const TIMESTAMP_WINDOW_SECS: u32 = 120;

const HINT_PLAIN_LEN: usize = UID_LEN + 2;
const HINT_LEN: usize = HINT_PLAIN_LEN + TAG_LEN;
/// Bytes of message 1 before its variable-length sealed payload:
/// timestamp, client ephemeral key, hint, payload length.
pub(crate) const MSG1_FIXED_LEN: usize = 4 + 32 + HINT_LEN + 2;
/// Bytes of message 2 before its sealed payload: server ephemeral key, payload length.
pub(crate) const MSG2_FIXED_LEN: usize = 32 + 2;
/// Upper bound on the plaintext carried by either handshake message.
pub(crate) const MAX_PAYLOAD_LEN: usize = 1024;

/// Whether `timestamp` (seconds, 32-bit wrapping) lies within the accepted window of `now`.
pub(crate) fn timestamp_fresh(timestamp: u32, now: u32) -> bool {
    let diff = now.wrapping_sub(timestamp) as i32;
    diff.unsigned_abs() <= TIMESTAMP_WINDOW_SECS
}

/// Whether `timestamp` lies before the accepted window of `now`: too old, and for good
/// on a clock that runs forward. A timestamp ahead of the window is not expired; it
/// has its time in the window still to come.
pub(crate) fn timestamp_expired(timestamp: u32, now: u32) -> bool {
    let diff = now.wrapping_sub(timestamp) as i32;
    diff > TIMESTAMP_WINDOW_SECS as i32
}

/// What a handshake is bound to besides the keys: it goes into the prologue, so two
/// ends that disagree about it derive different keys from the first message on.
#[derive(Clone, Copy)]
pub(crate) enum Binding<'a> {
    /// The handshake that takes the place of TLS in the QUIC handshake: the coarse
    /// time of message 1, which the message also carries in the clear.
    Stealth { timestamp: u32 },
    /// The handshake posted over HTTP/3 inside a TLS connection: keying material
    /// exported from that connection ([`H3_EXPORTER_LABEL`]) and the request path. A
    /// message 1 made for one TLS connection opens in no other, so it cannot be
    /// replayed or relayed, and needs no timestamp: the field is zero.
    #[cfg_attr(not(feature = "h3"), allow(dead_code))]
    H3 { ekm: &'a [u8; 32], path: &'a [u8] },
}

impl Binding<'_> {
    /// The timestamp field of a message 1 under this binding.
    fn timestamp(&self) -> u32 {
        match self {
            Self::Stealth { timestamp } => *timestamp,
            Self::H3 { .. } => 0,
        }
    }
}

/// The TLS exporter label of [`Binding::H3`]; the context is empty, the length 32.
#[cfg_attr(not(feature = "h3"), allow(dead_code))]
pub(crate) const H3_EXPORTER_LABEL: &[u8] = b"EXPORTER-bud-h3-auth-v1";

/// The longest request path [`Binding::H3`] takes.
#[cfg_attr(not(feature = "h3"), allow(dead_code))]
pub(crate) const MAX_H3_PATH: usize = 1024;

/// The running handshake hash and chaining key.
#[derive(Clone)]
struct Symmetric {
    h: [u8; HASH_LEN],
    ck: [u8; HASH_LEN],
}

impl Symmetric {
    fn new(server_public: &[u8; 32], binding: &Binding<'_>) -> Self {
        let ck = crypto::hash(&[PROTOCOL_NAME]);
        let h = match binding {
            // Prologue: binds the protocol label, the QUIC version, the server identity and
            // the coarse timestamp into every key derived afterwards.
            Binding::Stealth { timestamp } => crypto::hash(&[
                &ck,
                LABEL_PROLOGUE,
                &BUD_VERSION.to_be_bytes(),
                server_public,
                &timestamp.to_be_bytes(),
            ]),
            // Prologue of the HTTP/3 appearance: the server identity, the TLS connection
            // the messages travel in, and the path they are posted to. The hash takes its
            // parts end to end, so the one part without a fixed length comes last and
            // behind its length.
            Binding::H3 { ekm, path } => crypto::hash(&[
                &ck,
                LABEL_PROLOGUE_H3,
                server_public,
                &ekm[..],
                &(path.len() as u16).to_be_bytes(),
                path,
            ]),
        };
        let mut sym = Self { h, ck };
        // Pre-message `<- s`.
        sym.mix_hash(server_public);
        sym
    }

    fn mix_hash(&mut self, data: &[u8]) {
        self.h = crypto::hash(&[&self.h, data]);
    }

    /// `MixKey` without a cipher key output (used for the `e` tokens, as in Noise PSK modes).
    fn mix_chain(&mut self, input: &[u8]) {
        self.ck = crypto::kdf1(&self.ck, &[input]);
    }

    /// `MixKey`: returns the fresh cipher key.
    fn mix_key(&mut self, input: &[u8]) -> [u8; HASH_LEN] {
        let (ck, key) = crypto::kdf2(&self.ck, input);
        self.ck = ck;
        key
    }

    /// `MixKeyAndHash` (the `psk` token): returns the fresh cipher key.
    fn mix_key_and_hash(&mut self, input: &[u8]) -> [u8; HASH_LEN] {
        let (ck, mut temp_h, key) = crypto::kdf3(&self.ck, input);
        self.ck = ck;
        self.mix_hash(&temp_h);
        temp_h.zeroize();
        key
    }

    fn derive(&self, label: &[u8]) -> [u8; HASH_LEN] {
        crypto::kdf1(&self.ck, &[&self.h, label])
    }
}

impl Drop for Symmetric {
    fn drop(&mut self) {
        self.h.zeroize();
        self.ck.zeroize();
    }
}

/// Secrets produced by a completed handshake.
pub(crate) struct TrafficSecrets {
    pub(crate) handshake_client: [u8; HASH_LEN],
    pub(crate) handshake_server: [u8; HASH_LEN],
    pub(crate) app_client: [u8; HASH_LEN],
    pub(crate) app_server: [u8; HASH_LEN],
    pub(crate) exporter: [u8; HASH_LEN],
    /// The finish tag the client sends, and the server expects.
    pub(crate) finish_client: [u8; FINISH_LEN],
    /// The finish tag the server sends, and the client expects.
    pub(crate) finish_server: [u8; FINISH_LEN],
}

impl TrafficSecrets {
    fn new(sym: &Symmetric) -> Self {
        Self {
            handshake_client: sym.derive(LABEL_HS_CLIENT),
            handshake_server: sym.derive(LABEL_HS_SERVER),
            app_client: sym.derive(LABEL_APP_CLIENT),
            app_server: sym.derive(LABEL_APP_SERVER),
            exporter: sym.derive(LABEL_EXPORTER),
            finish_client: finish_tag(sym, LABEL_FINISH_CLIENT),
            finish_server: finish_tag(sym, LABEL_FINISH_SERVER),
        }
    }
}

/// The first [`FINISH_LEN`] bytes of the secret derived for `label`.
fn finish_tag(sym: &Symmetric, label: &[u8]) -> [u8; FINISH_LEN] {
    let mut secret = sym.derive(label);
    let mut tag = [0u8; FINISH_LEN];
    tag.copy_from_slice(&secret[..FINISH_LEN]);
    secret.zeroize();
    tag
}

impl Drop for TrafficSecrets {
    fn drop(&mut self) {
        self.handshake_client.zeroize();
        self.handshake_server.zeroize();
        self.app_client.zeroize();
        self.app_server.zeroize();
        self.exporter.zeroize();
        self.finish_client.zeroize();
        self.finish_server.zeroize();
    }
}

/// Client side, after message 1 has been produced.
pub(crate) struct ClientHandshake {
    sym: Symmetric,
    ephemeral_secret: [u8; 32],
    early_secret: [u8; HASH_LEN],
}

impl ClientHandshake {
    /// Builds message 1. `ephemeral_secret` must be 32 fresh random bytes.
    pub(crate) fn start(
        server_public: &ServerPublicKey,
        user_key: &UserKey,
        flags: u16,
        timestamp: u32,
        payload: &[u8],
        ephemeral_secret: [u8; 32],
    ) -> Result<(Self, Vec<u8>)> {
        Self::start_with(
            server_public,
            user_key,
            flags,
            Binding::Stealth { timestamp },
            payload,
            ephemeral_secret,
        )
    }

    /// [`ClientHandshake::start`] under any binding.
    pub(crate) fn start_with(
        server_public: &ServerPublicKey,
        user_key: &UserKey,
        flags: u16,
        binding: Binding<'_>,
        payload: &[u8],
        ephemeral_secret: [u8; 32],
    ) -> Result<(Self, Vec<u8>)> {
        let timestamp = binding.timestamp();
        // Wiped on every way out of here, the ones that fail included.
        let ephemeral_secret = Zeroizing::new(ephemeral_secret);
        if payload.len() > MAX_PAYLOAD_LEN {
            return Err(Error::PayloadTooLarge);
        }
        let uid = user_key.uid(server_public);
        let server_public = server_public.as_bytes();
        let ephemeral_public = crypto::public_key(&ephemeral_secret);
        let mut sym = Symmetric::new(server_public, &binding);

        // e
        sym.mix_hash(&ephemeral_public);
        sym.mix_chain(&ephemeral_public);
        // es
        let mut shared = crypto::dh(&ephemeral_secret, server_public).ok_or(Error::InvalidKey)?;
        let mut k1 = sym.mix_key(&shared);
        shared.zeroize();
        // hint
        let mut hint_plain = [0u8; HINT_PLAIN_LEN];
        hint_plain[..UID_LEN].copy_from_slice(&uid);
        hint_plain[UID_LEN..].copy_from_slice(&flags.to_be_bytes());
        let hint = crypto::seal(&k1, &sym.h, &hint_plain);
        k1.zeroize();
        sym.mix_hash(&hint);
        // psk
        let mut k2 = sym.mix_key_and_hash(user_key.as_bytes());
        let sealed = crypto::seal(&k2, &sym.h, payload);
        k2.zeroize();
        sym.mix_hash(&sealed);

        let early_secret = sym.derive(LABEL_EARLY);

        let mut message = Vec::with_capacity(MSG1_FIXED_LEN + sealed.len());
        message.extend_from_slice(&timestamp.to_be_bytes());
        message.extend_from_slice(&ephemeral_public);
        message.extend_from_slice(&hint);
        message.extend_from_slice(&(sealed.len() as u16).to_be_bytes());
        message.extend_from_slice(&sealed);

        Ok((
            Self {
                sym,
                ephemeral_secret: *ephemeral_secret,
                early_secret,
            },
            message,
        ))
    }

    /// The secret protecting 0-RTT packets.
    pub(crate) fn early_secret(&self) -> &[u8; HASH_LEN] {
        &self.early_secret
    }

    /// Processes a complete message 2, returning its payload and the traffic secrets.
    pub(crate) fn finish(mut self, message: &[u8]) -> Result<(Vec<u8>, TrafficSecrets)> {
        let (ephemeral, sealed) = split_message2(message)?;
        // e
        self.sym.mix_hash(&ephemeral);
        self.sym.mix_chain(&ephemeral);
        // ee
        let mut shared =
            crypto::dh(&self.ephemeral_secret, &ephemeral).ok_or(Error::HandshakeAuth)?;
        let mut k3 = self.sym.mix_key(&shared);
        shared.zeroize();
        let payload = crypto::open(&k3, &self.sym.h, sealed).ok_or(Error::HandshakeAuth)?;
        k3.zeroize();
        self.sym.mix_hash(sealed);
        Ok((payload, TrafficSecrets::new(&self.sym)))
    }
}

impl Drop for ClientHandshake {
    fn drop(&mut self) {
        self.ephemeral_secret.zeroize();
        self.early_secret.zeroize();
    }
}

/// Returns the total length of the message starting at `buf` once enough bytes are present
/// to know it, given the fixed prefix length of that message type.
fn framed_len(buf: &[u8], fixed_len: usize) -> Result<Option<usize>> {
    if buf.len() < fixed_len {
        return Ok(None);
    }
    let sealed_len = u16::from_be_bytes([buf[fixed_len - 2], buf[fixed_len - 1]]) as usize;
    if !(TAG_LEN..=MAX_PAYLOAD_LEN + TAG_LEN).contains(&sealed_len) {
        return Err(Error::MalformedHandshake);
    }
    Ok(Some(fixed_len + sealed_len))
}

/// Total length of message 1 once its fixed prefix is available.
pub(crate) fn message1_len(buf: &[u8]) -> Result<Option<usize>> {
    framed_len(buf, MSG1_FIXED_LEN)
}

/// Total length of message 2 once its fixed prefix is available.
pub(crate) fn message2_len(buf: &[u8]) -> Result<Option<usize>> {
    framed_len(buf, MSG2_FIXED_LEN)
}

fn split_message2(message: &[u8]) -> Result<([u8; 32], &[u8])> {
    if message2_len(message)? != Some(message.len()) {
        return Err(Error::MalformedHandshake);
    }
    let mut ephemeral = [0u8; 32];
    ephemeral.copy_from_slice(&message[..32]);
    Ok((ephemeral, &message[MSG2_FIXED_LEN..]))
}

/// A complete, not yet authenticated message 1.
pub(crate) struct Message1<'a> {
    pub(crate) timestamp: u32,
    pub(crate) ephemeral: [u8; 32],
    hint: &'a [u8],
    sealed: &'a [u8],
}

impl<'a> Message1<'a> {
    /// Splits a buffer holding exactly one message 1.
    pub(crate) fn parse(message: &'a [u8]) -> Result<Self> {
        if message1_len(message)? != Some(message.len()) {
            return Err(Error::MalformedHandshake);
        }
        let mut ephemeral = [0u8; 32];
        ephemeral.copy_from_slice(&message[4..36]);
        Ok(Self {
            timestamp: u32::from_be_bytes([message[0], message[1], message[2], message[3]]),
            ephemeral,
            hint: &message[36..36 + HINT_LEN],
            sealed: &message[MSG1_FIXED_LEN..],
        })
    }
}

/// Server side, after message 1 has been verified.
pub(crate) struct ServerHandshake {
    sym: Symmetric,
    client_ephemeral: [u8; 32],
    early_secret: [u8; HASH_LEN],
    /// The user id from the hint: a user's, since message 1 opened under that user's
    /// key. What the replay cache counts a flight against.
    pub(crate) uid: [u8; UID_LEN],
    /// The flags from the hint.
    pub(crate) flags: u16,
    /// The decrypted message 1 payload.
    pub(crate) payload: Vec<u8>,
}

impl ServerHandshake {
    /// Verifies message 1: one X25519 operation, then the hint and the payload AEADs.
    ///
    /// `lookup` maps the user id from the hint to that user's key. This function does not
    /// check the timestamp window or replays; the caller does that before paying for the
    /// X25519 operation.
    ///
    /// `stand_in` is the key that takes the place of a user's when `lookup` finds
    /// nobody, so that an unknown user id costs what a known one with a wrong key
    /// costs. It has to be a secret of the server: random, and never told to anybody.
    /// The AEAD checks the tag first and decrypts only when it is right, so under a
    /// key the sender knows (a constant, say) a message 1 could be made that opens for
    /// an id nobody has and fails for every id somebody has, and the time of the
    /// decryption would tell the two apart again.
    #[cfg(test)]
    pub(crate) fn read(
        server: &ServerKeys,
        message: &Message1<'_>,
        stand_in: &[u8; 32],
        lookup: impl FnOnce(&[u8; UID_LEN]) -> Option<UserKey>,
    ) -> Result<Self> {
        let binding = Binding::Stealth {
            timestamp: message.timestamp,
        };
        Self::read_with(server, message, stand_in, binding, lookup)
    }

    /// [`ServerHandshake::read`] under any binding. The timestamp field of the message
    /// is not looked at: under [`Binding::Stealth`] the caller passes it in the binding,
    /// under [`Binding::H3`] the caller checks that it is zero.
    #[cfg(test)]
    pub(crate) fn read_with(
        server: &ServerKeys,
        message: &Message1<'_>,
        stand_in: &[u8; 32],
        binding: Binding<'_>,
        lookup: impl FnOnce(&[u8; UID_LEN]) -> Option<UserKey>,
    ) -> Result<Self> {
        Self::read_resolved(server, message, binding, |uid| {
            let key = lookup(uid);
            Resolved::of(key.as_ref().map(UserKey::as_bytes), stand_in)
        })
        .map(|(handshake, _)| handshake)
    }

    /// Verifies message 1 under `binding`, as [`ServerHandshake::read`] describes,
    /// with the user key found by `resolve`: the key of the user id from the hint, or
    /// the stand-in for an id nobody has, chosen at the same cost
    /// ([`crate::users::UserIndex::resolve`]). Both are used the same way, and what
    /// `resolve` found is only looked at once the payload's AEAD has run. Returns the
    /// handshake and the user's index from `resolve`.
    pub(crate) fn read_resolved(
        server: &ServerKeys,
        message: &Message1<'_>,
        binding: Binding<'_>,
        resolve: impl FnOnce(&[u8; UID_LEN]) -> Resolved,
    ) -> Result<(Self, u32)> {
        let mut sym = Symmetric::new(server.public_bytes(), &binding);
        // e
        sym.mix_hash(&message.ephemeral);
        sym.mix_chain(&message.ephemeral);
        // es
        let mut shared =
            crypto::dh(server.secret_bytes(), &message.ephemeral).ok_or(Error::HandshakeAuth)?;
        let mut k1 = sym.mix_key(&shared);
        shared.zeroize();
        // hint
        let hint_plain = crypto::open(&k1, &sym.h, message.hint).ok_or(Error::HandshakeAuth)?;
        k1.zeroize();
        sym.mix_hash(message.hint);
        let mut uid = [0u8; UID_LEN];
        uid.copy_from_slice(&hint_plain[..UID_LEN]);
        let flags = u16::from_be_bytes([hint_plain[UID_LEN], hint_plain[UID_LEN + 1]]);
        // psk. For a user id nobody knows the same work is done with a key that opens
        // nothing the sender can make: what the answer to "is there such a user" costs
        // must not depend on the answer, or whoever holds the server public key reads
        // it off the time a server takes for a first flight.
        let resolved = resolve(&uid);
        let mut k2 = sym.mix_key_and_hash(&resolved.key_bytes()[..]);
        let payload = crypto::open(&k2, &sym.h, message.sealed);
        k2.zeroize();
        if !bool::from(resolved.found) {
            // Whatever the opening said: nobody has this id.
            return Err(Error::UnknownUser);
        }
        let payload = payload.ok_or(Error::HandshakeAuth)?;
        sym.mix_hash(message.sealed);

        let early_secret = sym.derive(LABEL_EARLY);
        let handshake = Self {
            sym,
            client_ephemeral: message.ephemeral,
            early_secret,
            uid,
            flags,
            payload,
        };
        Ok((handshake, resolved.user))
    }

    /// The client's ephemeral public key, which identifies this handshake attempt.
    pub(crate) fn client_ephemeral(&self) -> &[u8; 32] {
        &self.client_ephemeral
    }

    /// The secret protecting 0-RTT packets.
    pub(crate) fn early_secret(&self) -> &[u8; HASH_LEN] {
        &self.early_secret
    }

    /// Builds message 2. `ephemeral_secret` must be 32 fresh random bytes.
    pub(crate) fn respond(
        mut self,
        payload: &[u8],
        ephemeral_secret: [u8; 32],
    ) -> Result<(Vec<u8>, TrafficSecrets)> {
        // Wiped on every way out of here, the ones that fail included.
        let ephemeral_secret = Zeroizing::new(ephemeral_secret);
        if payload.len() > MAX_PAYLOAD_LEN {
            return Err(Error::PayloadTooLarge);
        }
        let ephemeral_public = crypto::public_key(&ephemeral_secret);
        // e
        self.sym.mix_hash(&ephemeral_public);
        self.sym.mix_chain(&ephemeral_public);
        // ee
        let shared = crypto::dh(&ephemeral_secret, &self.client_ephemeral);
        drop(ephemeral_secret);
        let mut shared = shared.ok_or(Error::HandshakeAuth)?;
        let mut k3 = self.sym.mix_key(&shared);
        shared.zeroize();
        let sealed = crypto::seal(&k3, &self.sym.h, payload);
        k3.zeroize();
        self.sym.mix_hash(&sealed);

        let mut message = Vec::with_capacity(MSG2_FIXED_LEN + sealed.len());
        message.extend_from_slice(&ephemeral_public);
        message.extend_from_slice(&(sealed.len() as u16).to_be_bytes());
        message.extend_from_slice(&sealed);
        Ok((message, TrafficSecrets::new(&self.sym)))
    }
}

impl Drop for ServerHandshake {
    fn drop(&mut self) {
        self.early_secret.zeroize();
    }
}

#[cfg(test)]
impl ServerHandshake {
    /// A handshake state of the user `uid` that comes from no message 1, for the
    /// tests of what keeps one.
    pub(crate) fn placeholder(uid: [u8; UID_LEN]) -> Self {
        Self {
            sym: Symmetric::new(&[0; 32], &Binding::Stealth { timestamp: 0 }),
            client_ephemeral: [0; 32],
            early_secret: [0; HASH_LEN],
            uid,
            flags: 0,
            payload: Vec::new(),
        }
    }
}

#[cfg(test)]
#[path = "../tests/unit/noise.rs"]
mod tests;
