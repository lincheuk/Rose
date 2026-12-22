//! QUIC packet protection and header protection keys derived from Bud secrets.
//!
//! The AEAD and header protection constructions are exactly those of RFC 9001 (nonce = IV
//! XOR packet number, header as associated data, AES-ECB or ChaCha20 header mask); only the
//! key schedule differs.

use crate::congestion::PathKick;
use crate::crypto::{self, HASH_LEN, TAG_LEN};
use crate::keys::Deployment;
use crate::socket::ReplyPorts;
use aes::Aes128;
use aes::cipher::{BlockCipherEncrypt, KeyInit as BlockKeyInit};
use aes_gcm::Aes128Gcm;
use aes_gcm::aead::AeadInOut;
use bytes::BytesMut;
use chacha20::cipher::{Block, KeyIvInit, StreamCipherCore};
use chacha20::variants::Ietf;
use chacha20::{ChaChaCore, R20};
use chacha20poly1305::ChaCha20Poly1305;
use quinn::crypto::{CryptoError, HeaderKey, KeyPair, Keys, PacketKey};
use quinn_proto::Side;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use zeroize::Zeroize;

const LABEL_KEY: &[u8] = b"bud key";
const LABEL_IV: &[u8] = b"bud iv";
const LABEL_HP: &[u8] = b"bud hp";
const LABEL_KEY_UPDATE: &[u8] = b"bud ku";
const LABEL_INITIAL_CLIENT: &[u8] = b"bud init c";
const LABEL_INITIAL_SERVER: &[u8] = b"bud init s";

/// Bytes sampled for header protection (RFC 9001 section 5.4.2).
const HP_SAMPLE_LEN: usize = 16;

/// Largest random amount added to the minimum packet size of a single packet.
const PAD_JITTER_MASK: u8 = 0x0f;

/// `sample_size()` reported to quinn for long-header packets and for short-header packets
/// sent to a peer with a zero-length connection id.
///
/// quinn pads every packet to `header_len - pn_len + 4 + sample_size` bytes. A Handshake
/// packet between an 8-byte and a 0-byte connection id has `header_len - pn_len = 17`, and
/// a short header without a connection id has `header_len - pn_len = 1`, so 27 yields the
/// 48 and 32 byte datagram minimums the mask requires.
const PAD_BASE_WIDE: usize = 27;
/// `sample_size()` reported for short-header packets carrying an 8-byte destination
/// connection id (`header_len - pn_len = 9`, so 19 yields the 32 byte minimum).
const PAD_BASE_CID8: usize = 19;

/// AEAD protecting 0-RTT, Handshake and 1-RTT packets, chosen by the client.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BudCipher {
    /// AES-128-GCM with AES-ECB header protection.
    Aes128Gcm,
    /// ChaCha20-Poly1305 with ChaCha20 header protection.
    ChaCha20Poly1305,
    /// AES-256-GCM, which only TLS has: a connection of the HTTP/3 appearance, whose
    /// packets are protected by the cipher suite TLS 1.3 negotiated, is reported with
    /// it when that suite is `TLS_AES_256_GCM_SHA384`. It is no cipher of the other
    /// appearance, where a configuration that names it is refused.
    Aes256Gcm,
}

impl BudCipher {
    /// AES-128-GCM when the CPU has instructions for both halves of it, the cipher and
    /// the carry-less multiplication of its authentication tag; ChaCha20-Poly1305
    /// otherwise. With only one of the two in hardware AES-GCM is the slower choice.
    /// These are the features the `aes` and `polyval` crates look for at run time.
    pub fn preferred() -> Self {
        #[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
        if std::arch::is_x86_feature_detected!("aes")
            && std::arch::is_x86_feature_detected!("pclmulqdq")
            && std::arch::is_x86_feature_detected!("avx")
        {
            return Self::Aes128Gcm;
        }
        #[cfg(target_arch = "aarch64")]
        if std::arch::is_aarch64_feature_detected!("aes")
            && std::arch::is_aarch64_feature_detected!("pmull")
        {
            return Self::Aes128Gcm;
        }
        Self::ChaCha20Poly1305
    }

    pub(crate) fn from_id(id: u16) -> Option<Self> {
        match id {
            0 => Some(Self::Aes128Gcm),
            1 => Some(Self::ChaCha20Poly1305),
            _ => None,
        }
    }
}

enum Aead {
    Aes(Box<Aes128Gcm>),
    ChaCha(Box<ChaCha20Poly1305>),
}

/// Packet protection key for one direction of one packet number space or key phase.
///
/// The ciphers wipe their keys as they are dropped (the `zeroize` feature of their
/// crates); the IV is wiped here.
pub(crate) struct BudPacketKey {
    aead: Aead,
    iv: [u8; 12],
}

impl Drop for BudPacketKey {
    fn drop(&mut self) {
        self.iv.zeroize();
    }
}

impl BudPacketKey {
    pub(crate) fn new(cipher: BudCipher, secret: &[u8; HASH_LEN]) -> Self {
        let mut key = crypto::kdf1(secret, &[LABEL_KEY]);
        let mut iv_full = crypto::kdf1(secret, &[LABEL_IV]);
        let mut iv = [0u8; 12];
        iv.copy_from_slice(&iv_full[..12]);
        iv_full.zeroize();
        let aead = match cipher {
            // See `BudCipher::id` on the cipher this appearance does not have.
            BudCipher::Aes128Gcm | BudCipher::Aes256Gcm => Aead::Aes(Box::new(
                <Aes128Gcm as aes_gcm::KeyInit>::new_from_slice(&key[..16]).expect("16-byte key"),
            )),
            BudCipher::ChaCha20Poly1305 => Aead::ChaCha(Box::new(
                <ChaCha20Poly1305 as chacha20poly1305::KeyInit>::new_from_slice(&key)
                    .expect("32-byte key"),
            )),
        };
        key.zeroize();
        Self { aead, iv }
    }

    fn nonce(&self, packet: u64) -> [u8; 12] {
        let mut nonce = self.iv;
        for (n, p) in nonce[4..].iter_mut().zip(packet.to_be_bytes()) {
            *n ^= p;
        }
        nonce
    }

    /// Seals `payload` in place and returns the tag.
    pub(crate) fn seal(&self, packet: u64, header: &[u8], payload: &mut [u8]) -> [u8; TAG_LEN] {
        let nonce = self.nonce(packet);
        let tag = match &self.aead {
            Aead::Aes(c) => c.encrypt_inout_detached(&nonce.into(), header, payload.into()),
            Aead::ChaCha(c) => c.encrypt_inout_detached(&nonce.into(), header, payload.into()),
        }
        .expect("QUIC packet within AEAD length limits");
        tag.into()
    }

    /// Opens `payload_and_tag` in place, returning the plaintext length.
    pub(crate) fn open(
        &self,
        packet: u64,
        header: &[u8],
        payload_and_tag: &mut [u8],
    ) -> Result<usize, CryptoError> {
        let plain_len = payload_and_tag
            .len()
            .checked_sub(TAG_LEN)
            .ok_or(CryptoError)?;
        let (payload, tag) = payload_and_tag.split_at_mut(plain_len);
        let nonce = self.nonce(packet);
        let tag: &[u8; TAG_LEN] = (&*tag).try_into().expect("tag length");
        match &self.aead {
            Aead::Aes(c) => {
                c.decrypt_inout_detached(&nonce.into(), header, payload.into(), tag.into())
            }
            Aead::ChaCha(c) => {
                c.decrypt_inout_detached(&nonce.into(), header, payload.into(), tag.into())
            }
        }
        .map_err(|_| CryptoError)?;
        Ok(plain_len)
    }
}

impl PacketKey for BudPacketKey {
    fn encrypt(&self, packet: u64, buf: &mut [u8], header_len: usize) {
        let (header, rest) = buf.split_at_mut(header_len);
        let (payload, tag_out) = rest.split_at_mut(rest.len() - TAG_LEN);
        let tag = self.seal(packet, header, payload);
        tag_out.copy_from_slice(&tag);
    }

    fn decrypt(
        &self,
        packet: u64,
        header: &[u8],
        payload: &mut BytesMut,
    ) -> Result<(), CryptoError> {
        let plain_len = self.open(packet, header, payload.as_mut())?;
        payload.truncate(plain_len);
        Ok(())
    }

    fn tag_len(&self) -> usize {
        TAG_LEN
    }

    fn confidentiality_limit(&self) -> u64 {
        match self.aead {
            // RFC 9001 section 6.6.
            Aead::Aes(_) => 1 << 23,
            Aead::ChaCha(_) => 1 << 62,
        }
    }

    fn integrity_limit(&self) -> u64 {
        match self.aead {
            Aead::Aes(_) => 1 << 52,
            Aead::ChaCha(_) => 1 << 36,
        }
    }
}

enum HeaderCipher {
    Aes(Box<Aes128>),
    ChaCha([u8; 32]),
}

impl Drop for HeaderCipher {
    fn drop(&mut self) {
        if let Self::ChaCha(key) = self {
            key.zeroize();
        }
    }
}

/// How large a packet this header key asks quinn to make.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Padding {
    /// Receive side: only the 16 bytes actually sampled are required.
    None,
    /// Send side, long headers and short headers without a destination connection id.
    Wide,
    /// Send side, short headers with an 8-byte destination connection id.
    Cid8,
}

/// Header protection key.
///
/// Besides protecting headers this key controls packet padding: quinn has no minimum
/// packet size setting, but it pads every outgoing packet so that `sample_size()` bytes
/// can be sampled. Send-side keys therefore report a value larger than the 16 bytes
/// really sampled, plus a per-packet random amount, so that every datagram is long enough
/// for the datagram mask and bare acknowledgements do not all share one length.
pub(crate) struct BudHeaderKey {
    cipher: HeaderCipher,
    pad_base: usize,
    /// `sample_size()` for the packet currently being built. Re-rolled after each
    /// `encrypt`, i.e. once per packet, because quinn reads the value both when it sizes
    /// the packet and when it asserts the size just before header protection.
    pad_current: AtomicUsize,
}

impl BudHeaderKey {
    pub(crate) fn new(cipher: BudCipher, secret: &[u8; HASH_LEN], padding: Padding) -> Self {
        let mut hp = crypto::kdf1(secret, &[LABEL_HP]);
        let cipher = match cipher {
            BudCipher::Aes128Gcm | BudCipher::Aes256Gcm => HeaderCipher::Aes(Box::new(
                Aes128::new_from_slice(&hp[..16]).expect("16-byte key"),
            )),
            BudCipher::ChaCha20Poly1305 => HeaderCipher::ChaCha(hp),
        };
        hp.zeroize();
        let pad_base = match padding {
            Padding::None => HP_SAMPLE_LEN,
            Padding::Wide => PAD_BASE_WIDE,
            Padding::Cid8 => PAD_BASE_CID8,
        };
        let jitter = match padding {
            Padding::None => 0,
            _ => usize::from(crypto::random_array::<1>()[0] & PAD_JITTER_MASK),
        };
        Self {
            cipher,
            pad_base,
            pad_current: AtomicUsize::new(pad_base + jitter),
        }
    }

    /// The 16-byte header protection mask for `sample`.
    fn mask(&self, sample: &[u8]) -> [u8; 16] {
        let mut mask = [0u8; 16];
        match &self.cipher {
            HeaderCipher::Aes(aes) => {
                mask.copy_from_slice(&sample[..HP_SAMPLE_LEN]);
                aes.encrypt_block((&mut mask).into());
            }
            HeaderCipher::ChaCha(key) => {
                // RFC 9001 section 5.4.4: counter = sample[0..4] (little endian),
                // nonce = sample[4..16]. The block comes from the cipher core: the stream
                // interface of the crate counts the key stream that is left and takes the
                // last block of the 32-bit counter for its end, so that it panics for a
                // sample that begins with `ff ff ff ff`, and those bytes are the peer's
                // (or anybody's, before the packet is authenticated).
                let counter = u32::from_le_bytes([sample[0], sample[1], sample[2], sample[3]]);
                let nonce: &[u8; 12] = sample[4..16].try_into().expect("12-byte nonce");
                let mut core = ChaChaCore::<R20, Ietf>::new(key.into(), nonce.into());
                core.set_block_pos(counter);
                let mut block = Block::<ChaChaCore<R20, Ietf>>::default();
                core.write_keystream_block(&mut block);
                mask.copy_from_slice(&block[..16]);
                block.zeroize();
            }
        }
        mask
    }

    fn apply(&self, pn_offset: usize, packet: &mut [u8], encrypting: bool) -> [u8; 16] {
        let sample_start = pn_offset + 4;
        let mask = self.mask(&packet[sample_start..sample_start + HP_SAMPLE_LEN]);
        let first_mask = if packet[0] & 0x80 != 0 { 0x0f } else { 0x1f };
        let pn_len = if encrypting {
            let len = usize::from(packet[0] & 0x03) + 1;
            packet[0] ^= mask[0] & first_mask;
            len
        } else {
            packet[0] ^= mask[0] & first_mask;
            usize::from(packet[0] & 0x03) + 1
        };
        for (byte, m) in packet[pn_offset..pn_offset + pn_len]
            .iter_mut()
            .zip(&mask[1..])
        {
            *byte ^= m;
        }
        mask
    }
}

impl HeaderKey for BudHeaderKey {
    fn decrypt(&self, pn_offset: usize, packet: &mut [u8]) {
        self.apply(pn_offset, packet, false);
    }

    fn encrypt(&self, pn_offset: usize, packet: &mut [u8]) {
        let mask = self.apply(pn_offset, packet, true);
        if self.pad_base != HP_SAMPLE_LEN {
            // The last mask byte never touches the packet, so it is free, secret
            // pseudo-random input for the next packet's padding amount.
            let jitter = usize::from(mask[15] & PAD_JITTER_MASK);
            self.pad_current
                .store(self.pad_base + jitter, Ordering::Relaxed);
        }
    }

    fn sample_size(&self) -> usize {
        self.pad_current.load(Ordering::Relaxed)
    }
}

/// Which kind of packets a key set protects, for choosing the send-side padding.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Level {
    /// Long-header packets (Initial, 0-RTT, Handshake).
    Long,
    /// Short-header (1-RTT) packets.
    Short,
}

fn local_padding(side: Side, level: Level) -> Padding {
    match (level, side) {
        // The client addresses the server by an 8-byte connection id.
        (Level::Short, Side::Client) => Padding::Cid8,
        // The server addresses the client by a zero-length connection id.
        (Level::Short, Side::Server) => Padding::Wide,
        (Level::Long, _) => Padding::Wide,
    }
}

/// Builds the full key set for one packet number space.
///
/// `client_secret` protects packets sent by the client, `server_secret` those sent by the
/// server; `side` says which of the two is local.
pub(crate) fn keys(
    cipher: BudCipher,
    side: Side,
    level: Level,
    client_secret: &[u8; HASH_LEN],
    server_secret: &[u8; HASH_LEN],
) -> Keys {
    let (local, remote) = match side {
        Side::Client => (client_secret, server_secret),
        Side::Server => (server_secret, client_secret),
    };
    Keys {
        header: KeyPair {
            local: Box::new(BudHeaderKey::new(cipher, local, local_padding(side, level))),
            remote: Box::new(BudHeaderKey::new(cipher, remote, Padding::None)),
        },
        packet: KeyPair {
            local: Box::new(BudPacketKey::new(cipher, local)),
            remote: Box::new(BudPacketKey::new(cipher, remote)),
        },
    }
}

/// A receive key that records the first packet it authenticates.
struct WitnessKey {
    inner: BudPacketKey,
    seen: Arc<AtomicBool>,
}

impl PacketKey for WitnessKey {
    fn encrypt(&self, packet: u64, buf: &mut [u8], header_len: usize) {
        self.inner.encrypt(packet, buf, header_len);
    }

    fn decrypt(
        &self,
        packet: u64,
        header: &[u8],
        payload: &mut BytesMut,
    ) -> Result<(), CryptoError> {
        self.inner.decrypt(packet, header, payload)?;
        self.seen.store(true, Ordering::Release);
        Ok(())
    }

    fn tag_len(&self) -> usize {
        self.inner.tag_len()
    }

    fn confidentiality_limit(&self) -> u64 {
        self.inner.confidentiality_limit()
    }

    fn integrity_limit(&self) -> u64 {
        self.inner.integrity_limit()
    }
}

/// The Handshake-level key set. `seen` is set as soon as one packet from the peer has
/// been authenticated with these keys, which proves that the peer completed the key
/// exchange: nobody else can derive the Handshake secrets.
pub(crate) fn handshake_keys(
    cipher: BudCipher,
    side: Side,
    client_secret: &[u8; HASH_LEN],
    server_secret: &[u8; HASH_LEN],
    seen: Arc<AtomicBool>,
) -> Keys {
    let remote = match side {
        Side::Client => server_secret,
        Side::Server => client_secret,
    };
    let mut keys = keys(cipher, side, Level::Long, client_secret, server_secret);
    keys.packet.remote = Box::new(WitnessKey {
        inner: BudPacketKey::new(cipher, remote),
        seen,
    });
    keys
}

/// Who is told where a datagram arrived once a packet of it was authenticated: the
/// hopping state of a client with a port set, or the reply table of a server on
/// several ports together with the handle of the packet's connection.
#[derive(Clone)]
pub(crate) enum Binding {
    Server {
        replies: Arc<ReplyPorts>,
        kick: Arc<PathKick>,
        /// The address the first flight of the connection came from.
        began: SocketAddr,
    },
}

impl Binding {
    /// A packet with the authentication tag `tag` was decrypted; see
    /// [`BoundKey::decrypt`] on `fresh`. `handshake`: it was a Handshake packet.
    fn authenticated(&self, tag: &[u8; TAG_LEN], fresh: bool, handshake: bool) {
        match self {
            Self::Server {
                replies,
                kick,
                began,
            } => replies.authenticated(tag, fresh, kick, handshake.then_some(*began)),
        }
    }
}

/// The receive keys of one connection that tell a [`Binding`] of what they
/// authenticate: the one of the Handshake space and every one of the 1-RTT space,
/// through all key updates. A connection of a client without a port set, or of a
/// server on one port, has none of this and the plain keys.
pub(crate) struct Bound {
    binding: Binding,
    /// One more than the highest packet number authenticated in the 1-RTT space,
    /// whatever the key phase; 0: none yet.
    data_next: Arc<AtomicU64>,
    data_phases: Arc<Phases>,
    made: Mutex<Made>,
}

/// The 1-RTT receive keys [`Bound::data_key`] made so far.
#[derive(Default)]
struct Made {
    /// How many: the number of the key phase of the next one.
    count: u64,
    /// The last one, and the one before it.
    last: [Option<Arc<BudPacketKey>>; 2],
}

/// Where the two ends of a connection are in the key phases of the 1-RTT space,
/// as its receive keys see it.
#[derive(Default)]
struct Phases {
    /// One more than the number of the latest key phase a packet of the peer
    /// opened in; 0: in none yet.
    heard: AtomicU64,
    /// The receive key of a phase this endpoint went on from before the peer was
    /// heard in a later one, with the number of that phase: the peer may still
    /// send under it ([`BoundKey::missed`]). Let go once the peer is heard in a
    /// later phase.
    left: Mutex<Option<(u64, Arc<BudPacketKey>)>>,
    /// Whether `left` holds a key.
    has_left: AtomicBool,
}

impl Phases {
    /// A packet of the peer opened in phase `phase`.
    fn heard_in(&self, phase: u64) {
        if self.heard.load(Ordering::Relaxed) > phase {
            return;
        }
        // The first packet of a phase: once per key update.
        self.heard.fetch_max(phase + 1, Ordering::Relaxed);
        let mut left = self.left.lock().unwrap_or_else(|e| e.into_inner());
        if left.as_ref().is_some_and(|(before, _)| *before < phase) {
            *left = None;
            self.has_left.store(false, Ordering::Relaxed);
        }
    }
}

impl Bound {
    pub(crate) fn new(binding: Binding) -> Self {
        Self {
            binding,
            data_next: Arc::default(),
            data_phases: Arc::default(),
            made: Mutex::default(),
        }
    }

    /// Whether the key of a phase this endpoint went on from is kept.
    #[cfg(test)]
    pub(crate) fn keeps_a_key(&self) -> bool {
        self.data_phases.has_left.load(Ordering::Relaxed)
    }

    /// The receive key of the Handshake space for `secret`; `seen` as for
    /// [`handshake_keys`].
    pub(crate) fn handshake_key(
        &self,
        cipher: BudCipher,
        secret: &[u8; HASH_LEN],
        seen: Arc<AtomicBool>,
    ) -> Box<dyn PacketKey> {
        Box::new(BoundKey {
            inner: Arc::new(BudPacketKey::new(cipher, secret)),
            seen: Some(seen),
            next: Arc::default(),
            later: Some(self.data_next.clone()),
            binding: self.binding.clone(),
            phase: 0,
            phases: Arc::default(),
        })
    }

    /// The receive key of the next key phase of the 1-RTT space, for `secret`: the
    /// keys are asked for in the order of their phases, the one of a phase when
    /// the phase before it begins.
    pub(crate) fn data_key(
        &self,
        cipher: BudCipher,
        secret: &[u8; HASH_LEN],
    ) -> Box<dyn PacketKey> {
        let inner = Arc::new(BudPacketKey::new(cipher, secret));
        let mut made = self.made.lock().unwrap_or_else(|e| e.into_inner());
        let phase = made.count;
        made.count += 1;
        let [last, before] = std::mem::take(&mut made.last);
        made.last = [Some(inner.clone()), last];
        // The keys of phase `n` are asked for when phase `n - 1` begins, and
        // phase `n - 2` ends. When that is not the peer's doing (it was not heard
        // in phase `n - 1` yet), the key of phase `n - 2` is kept.
        if let Some(before) = before
            && self.data_phases.heard.load(Ordering::Relaxed) < phase
        {
            let mut left = self
                .data_phases
                .left
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            *left = Some((phase - 2, before));
            self.data_phases.has_left.store(true, Ordering::Relaxed);
        }
        Box::new(BoundKey {
            inner,
            seen: None,
            next: self.data_next.clone(),
            later: None,
            binding: self.binding.clone(),
            phase,
            phases: self.data_phases.clone(),
        })
    }
}

/// A receive key that tells a [`Binding`] of every packet it authenticates.
struct BoundKey {
    inner: Arc<BudPacketKey>,
    /// Handshake key: set by the first packet, as [`WitnessKey`] does.
    seen: Option<Arc<AtomicBool>>,
    /// One more than the highest packet number this key's packet number space has
    /// authenticated; 0: none yet. Shared by the keys of the space.
    next: Arc<AtomicU64>,
    /// Handshake key: `next` of the 1-RTT space.
    later: Option<Arc<AtomicU64>>,
    binding: Binding,
    /// 1-RTT key: the number of its key phase.
    phase: u64,
    /// 1-RTT key: what the keys of the space know of the key phases.
    phases: Arc<Phases>,
}

impl BoundKey {
    /// A packet did not open under this key. Nearly always that is all: one load.
    ///
    /// Not so while this endpoint has changed its 1-RTT keys of its own accord and
    /// no packet of the peer under the new keys has arrived. The peer, who may
    /// not have heard of the change, goes on sending under the keys before, and
    /// quinn is meant to open such packets with the keys it kept for that. But
    /// quinn-proto 0.11.19 drops those on the timer that drops the 0-RTT keys of
    /// a server (`Timer::KeyDiscard`, set anew by every 1-RTT packet as long as
    /// the 0-RTT keys are there, and due three probe timeouts after the last of
    /// them), whether or not the peer acknowledged the change: a server whose
    /// first change of keys (after 10 to 1000 packets it sent) falls into a
    /// silence of its client opens none of the client's packets from then on,
    /// until the client has heard a packet under the new keys. quinn gives such a
    /// packet, whose key phase bit is not that of the keys in use, to the key of
    /// the phase after them: this one, and the keys the packet is under are those
    /// of two phases before this one.
    ///
    /// For quinn the packet is lost, and stays lost (it cannot be handed over as
    /// opened: quinn would take it for a change of keys by the peer). But where
    /// its datagram arrived is known all the same, and the client that leaves a
    /// dead port in that silence has to be answered at the port it went to: there
    /// the first packet under the new keys reaches it, and it changes its own.
    /// quinn acknowledges nothing for a packet it lost; that first packet is what
    /// the server sends of its own, such as the probe of the proxy layer for a
    /// client that changed port (`crate::server`).
    /// So the packet is opened here, in a copy, under the key of two phases ago
    /// that [`Phases`] kept, and counts like one that this key opened.
    fn missed(&self, packet: u64, header: &[u8], payload: &[u8], tag: Option<[u8; TAG_LEN]>) {
        if !self.phases.has_left.load(Ordering::Relaxed) {
            return;
        }
        let before = self
            .phases
            .left
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .filter(|(phase, _)| phase + 2 == self.phase)
            .map(|(_, key)| key.clone());
        let (Some(before), Some(tag)) = (before, tag) else {
            return;
        };
        let mut copy = payload.to_vec();
        if before.open(packet, header, &mut copy).is_ok() {
            let above = packet.saturating_add(1);
            let fresh = self.next.fetch_max(above, Ordering::Relaxed) < above;
            self.binding.authenticated(&tag, fresh, false);
            // A server is kicked for every such packet, not only for the one
            // that came to another port: the peer has still not heard of the
            // new keys, so whatever was sent to it under them was lost, the
            // probe of an earlier kick as well, and quinn sends again only
            // when its probe timer fires, which backs off. A kick is good for
            // one probe in 250 ms at most (`PathKick::kick`), and only the
            // peer makes packets that are new and open under the old key.
            if fresh && let Binding::Server { kick, .. } = &self.binding {
                kick.kick();
            }
        }
        copy.zeroize();
    }
}

impl PacketKey for BoundKey {
    fn encrypt(&self, packet: u64, buf: &mut [u8], header_len: usize) {
        self.inner.encrypt(packet, buf, header_len);
    }

    /// Nothing is touched before the packet opened: a packet that fails leaves no
    /// trace here, whoever sent it.
    ///
    /// What opened is *fresh* when its number is above every number this packet
    /// number space authenticated before. quinn-proto 0.11.19 decrypts first and
    /// looks for a duplicate after (`Connection::handle_packet`), so a recorded
    /// packet that is sent again opens here a second time; and a packet that was
    /// held back while later ones went through opens for the first time with a
    /// number below theirs. Neither says where the peer is now. A Handshake
    /// packet says it only until the first 1-RTT packet did: what was sent before
    /// must not undo what was sent after.
    fn decrypt(
        &self,
        packet: u64,
        header: &[u8],
        payload: &mut BytesMut,
    ) -> Result<(), CryptoError> {
        // The tag as it arrived: the header protection that was taken off before
        // changed the first byte and the packet number, which lie at least twenty
        // bytes before the end, and opening the packet cuts the tag off.
        let tag = payload.last_chunk::<TAG_LEN>().copied();
        if let Err(error) = self.inner.decrypt(packet, header, payload) {
            // The bytes are as they arrived: the tag is compared before anything
            // is decrypted.
            self.missed(packet, header, payload, tag);
            return Err(error);
        }
        if let Some(seen) = &self.seen {
            seen.store(true, Ordering::Release);
        }
        // A 1-RTT key: the peer is in this key phase, or was.
        if self.later.is_none() {
            self.phases.heard_in(self.phase);
        }
        let above = packet.saturating_add(1);
        let fresh = self.next.fetch_max(above, Ordering::Relaxed) < above
            && self
                .later
                .as_ref()
                .is_none_or(|later| later.load(Ordering::Relaxed) == 0);
        if let Some(tag) = tag {
            self.binding
                .authenticated(&tag, fresh, self.later.is_some());
        }
        Ok(())
    }

    fn tag_len(&self) -> usize {
        self.inner.tag_len()
    }

    fn confidentiality_limit(&self) -> u64 {
        self.inner.confidentiality_limit()
    }

    fn integrity_limit(&self) -> u64 {
        self.inner.integrity_limit()
    }
}

/// Packet keys only, as needed for 1-RTT key updates.
pub(crate) fn packet_keys(
    cipher: BudCipher,
    side: Side,
    client_secret: &[u8; HASH_LEN],
    server_secret: &[u8; HASH_LEN],
) -> KeyPair<Box<dyn PacketKey>> {
    let (local, remote) = match side {
        Side::Client => (client_secret, server_secret),
        Side::Server => (server_secret, client_secret),
    };
    KeyPair {
        local: Box::new(BudPacketKey::new(cipher, local)),
        remote: Box::new(BudPacketKey::new(cipher, remote)),
    }
}

/// The single-direction 0-RTT key pair (client sends, server receives).
pub(crate) fn early_keys(
    cipher: BudCipher,
    side: Side,
    early_secret: &[u8; HASH_LEN],
) -> (Box<dyn HeaderKey>, Box<dyn PacketKey>) {
    let padding = match side {
        Side::Client => Padding::Wide,
        Side::Server => Padding::None,
    };
    (
        Box::new(BudHeaderKey::new(cipher, early_secret, padding)),
        Box::new(BudPacketKey::new(cipher, early_secret)),
    )
}

/// The next generation of a 1-RTT traffic secret.
pub(crate) fn next_secret(secret: &[u8; HASH_LEN]) -> [u8; HASH_LEN] {
    crypto::kdf1(secret, &[LABEL_KEY_UPDATE])
}

/// The cipher of Initial packets, fixed because it is used before any negotiation.
pub(crate) const INITIAL_CIPHER: BudCipher = BudCipher::Aes128Gcm;

/// Client and server Initial secrets for a client-chosen destination connection id.
pub(crate) fn initial_secrets(
    deployment: &Deployment,
    dst_cid: &[u8],
) -> ([u8; HASH_LEN], [u8; HASH_LEN]) {
    let secret = deployment.initial_secret(dst_cid);
    (
        crypto::kdf1(&secret, &[LABEL_INITIAL_CLIENT]),
        crypto::kdf1(&secret, &[LABEL_INITIAL_SERVER]),
    )
}

/// Initial keys for `side`.
pub(crate) fn initial_keys(deployment: &Deployment, dst_cid: &[u8], side: Side) -> Keys {
    let (client, server) = initial_secrets(deployment, dst_cid);
    keys(INITIAL_CIPHER, side, Level::Long, &client, &server)
}

/// Largest valid QUIC packet number (RFC 9000 section 12.3: `2^62 - 1`).
pub(crate) const MAX_QUIC_PACKET_NUMBER: u64 = (1u64 << 62) - 1;

/// Reconstructs a full QUIC packet number from `truncated_pn` of `pn_len` bytes (1..=4)
/// around `expected_pn` (RFC 9000 appendix A.3), rejecting values outside `0..=2^62 - 1`.
///
/// `expected_pn` is already the caller's expected next number (not incremented here).
pub(crate) fn decode_packet_number(
    expected_pn: u64,
    truncated_pn: u32,
    pn_len: usize,
) -> Option<u64> {
    if !(1..=4).contains(&pn_len) || expected_pn > MAX_QUIC_PACKET_NUMBER + 1 {
        return None;
    }
    let pn_nbits = pn_len * 8;
    let pn_win = 1u64 << pn_nbits;
    let pn_hwin = pn_win >> 1;
    let pn_mask = pn_win - 1;
    let truncated = u64::from(truncated_pn);
    if truncated > pn_mask {
        return None;
    }
    let candidate = (expected_pn & !pn_mask) | truncated;
    let decoded = if expected_pn
        .checked_sub(pn_hwin)
        .is_some_and(|low| candidate <= low)
        && candidate < (1u64 << 62) - pn_win
    {
        candidate + pn_win
    } else if expected_pn
        .checked_add(pn_hwin)
        .is_some_and(|high| candidate > high)
        && candidate >= pn_win
    {
        candidate - pn_win
    } else {
        candidate
    };
    (decoded <= MAX_QUIC_PACKET_NUMBER).then_some(decoded)
}

/// Removes header protection from, and decrypts, a client Initial packet held in `packet`
/// (exactly one QUIC packet, starting at its first byte), expanding its truncated packet
/// number around `expected_pn` (RFC 9000 appendix A.3).
///
/// `pn_offset` is the offset of the packet number field. On success returns the full 62-bit
/// packet number and the range of the decrypted frames within `packet`.
pub(crate) fn open_client_initial_with_expected(
    deployment: &Deployment,
    dst_cid: &[u8],
    packet: &mut [u8],
    pn_offset: usize,
    expected_pn: u64,
) -> Option<(u64, std::ops::Range<usize>)> {
    if packet.len() < pn_offset + 4 + HP_SAMPLE_LEN {
        return None;
    }
    let (client_secret, _) = initial_secrets(deployment, dst_cid);
    let header_key = BudHeaderKey::new(INITIAL_CIPHER, &client_secret, Padding::None);
    header_key.apply(pn_offset, packet, false);
    // Reserved bits must be zero once header protection is removed.
    if packet[0] & 0x0c != 0 {
        return None;
    }
    let pn_len = usize::from(packet[0] & 0x03) + 1;
    let mut truncated = 0u32;
    for byte in &packet[pn_offset..pn_offset + pn_len] {
        truncated = (truncated << 8) | u32::from(*byte);
    }
    let number = decode_packet_number(expected_pn, truncated, pn_len)?;
    let header_len = pn_offset + pn_len;
    let packet_key = BudPacketKey::new(INITIAL_CIPHER, &client_secret);
    let (header, body) = packet.split_at_mut(header_len);
    let plain_len = packet_key.open(number, header, body).ok()?;
    Some((number, header_len..header_len + plain_len))
}

/// Removes header protection from, and decrypts, a client Initial packet with `expected_pn = 0`.
#[cfg(test)]
pub(crate) fn open_client_initial(
    deployment: &Deployment,
    dst_cid: &[u8],
    packet: &mut [u8],
    pn_offset: usize,
) -> Option<(u64, std::ops::Range<usize>)> {
    open_client_initial_with_expected(deployment, dst_cid, packet, pn_offset, 0)
}

#[cfg(test)]
#[path = "../tests/unit/packet.rs"]
pub(crate) mod tests;
