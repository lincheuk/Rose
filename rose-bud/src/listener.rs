//! The Bud server: socket filter, replay cache and accept loop.

use crate::cid::{BudCidGenerator, CidAuthenticator, SERVER_CID_LEN};
use crate::config::{
    BUD_VERSION, BudTransport, MAX_CLIENT_HELLO, MAX_SERVER_SETTINGS, has_empty_initial_source_cid,
};
use crate::congestion::{AckWitness, ClosePass, PathKick};
use crate::crypto;
use crate::flight::{
    Flight, INITIAL_DCID_LEN, Record, ReplayCache, Seen, ServerTakeover, TerminalOutcome, Verified,
    derive_listener_active_lifetime,
};
use crate::keys::{Deployment, ServerKeys, ServerPublicKey, UID_LEN, UserKey};
use crate::mask::{Mask, Shape};
use crate::noise::{self, Message1, ServerHandshake};
use crate::packet::{self, BudCipher};
use crate::ports::PortSet;
use crate::session::{ResetKey, ServerCrypto, TokenKey, decode_payload, unix_now};
use crate::socket::{
    Admission, Admit, BudSocket, REPLY_PORTS_CAPACITY, ReplyPorts, SocketCounters,
};
use crate::wire::{FIXED_BIT, LongHeader, LongType, first_flight_crypto};
use crate::{Error, Result};
use quinn::congestion::ControllerFactory;
use quinn::{Endpoint, EndpointConfig, VarInt};
use quinn_proto::Side;
use quinn_proto::transport_parameters::TransportParameters;
use std::collections::HashMap;
use std::fmt;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};
use tokio::sync::{Mutex, mpsc, watch};
use tokio::task::JoinHandle;
use zeroize::Zeroizing;

/// Smallest UDP datagram that may start a connection (RFC 9000 section 14.1).
const MIN_FIRST_DATAGRAM: usize = 1200;

/// A user allowed to connect.
#[derive(Clone, Debug)]
pub struct BudUser {
    /// Display name, for logs and accounting. Not sent on the wire.
    pub name: String,
    /// The user's key.
    pub key: UserKey,
    /// Upper bound in bytes per second for what the server sends to this user when a
    /// rate-based congestion controller is in use. `None` means no per-user limit. The
    /// transport does not enforce it; it is carried here for the proxy layer. Brutal
    /// does not pace below [`MIN_BRUTAL_RATE`](crate::MIN_BRUTAL_RATE): a lower limit
    /// is that rate.
    pub send_rate_limit: Option<u64>,
}

impl BudUser {
    pub fn new(name: impl Into<String>, key: UserKey) -> Self {
        Self {
            name: name.into(),
            key,
            send_rate_limit: None,
        }
    }

    /// Sets [`BudUser::send_rate_limit`].
    pub fn with_send_rate_limit(mut self, bytes_per_second: u64) -> Self {
        self.send_rate_limit = Some(bytes_per_second);
        self
    }
}

/// Produces the server settings for one connection from the authenticated user and the
/// client hello.
pub type SettingsProvider = Arc<dyn Fn(&BudUser, &[u8]) -> Vec<u8> + Send + Sync>;

/// Chooses the congestion controller of one connection from the authenticated user and
/// the client hello. Returning `None` keeps the controller of [`BudTransport::congestion`].
///
/// The function runs on the accept path, once per connection, and must return quickly.
/// In the HTTP/3 appearance the factory it returns may also be asked for a controller
/// that is only looked at (`controller_kind`) and never
/// runs: between the choice and the first packet sent under it.
pub type CongestionSelector = Arc<
    dyn Fn(&BudUser, &[u8]) -> Option<Arc<dyn ControllerFactory + Send + Sync + 'static>>
        + Send
        + Sync,
>;

/// Where the application bytes of handshake message 2 come from.
#[derive(Clone)]
pub enum ServerSettings {
    /// The same bytes for every connection.
    Static(Vec<u8>),
    /// Computed per connection.
    ///
    /// The function runs on the endpoint's receive path and must return quickly. A result
    /// longer than [`MAX_SERVER_SETTINGS`] makes the server drop the connection attempt.
    Dynamic(SettingsProvider),
}

impl fmt::Debug for ServerSettings {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Static(bytes) => write!(f, "Static({} bytes)", bytes.len()),
            Self::Dynamic(_) => f.write_str("Dynamic(..)"),
        }
    }
}

/// What a server looks like from outside.
// A listener has one of these: a box around the larger variant would save nothing
// and be in the way of everybody who writes a configuration.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug, Default)]
pub enum ServerAppearance {
    /// Nothing recognisable: the handshake of this crate in place of TLS, every
    /// datagram under the mask, and no answer to anybody who is not a user.
    #[default]
    Stealth,
    /// An HTTP/3 web server: standard QUIC with TLS 1.3 and a certificate, a static
    /// site for everybody, and the tunnel for whoever authenticates with a request.
    #[cfg(feature = "h3")]
    H3(crate::h3::H3ServerConfig),
}

/// Server configuration.
#[derive(Clone)]
pub struct BudListenerConfig {
    /// The appearance of the server. In the HTTP/3 appearance, 0-RTT data, the replay
    /// cache and listening on several ports do not exist, and
    /// [`BudListenerConfig::accept_zero_rtt`],
    /// [`BudListenerConfig::replay_cache_capacity`] and
    /// [`BudListenerConfig::reply_ports_capacity`] say nothing.
    pub appearance: ServerAppearance,
    /// The server's static key pair.
    pub keys: ServerKeys,
    /// The users allowed to connect.
    pub users: Vec<BudUser>,
    /// Transport tuning. Must not offer less than the fixed 0-RTT parameters.
    pub transport: BudTransport,
    /// Application bytes returned to the client in handshake message 2.
    pub settings: ServerSettings,
    /// Whether 0-RTT data is accepted. When `false` clients still connect, but data they
    /// sent before the handshake completed is discarded and must be re-sent by them.
    pub accept_zero_rtt: bool,
    /// Maximum number of first flights remembered by the replay cache. When the cache is
    /// full, new connection attempts are dropped until entries expire.
    pub replay_cache_capacity: usize,
    /// Connections queued for [`BudListener::accept`] before new ones are closed.
    ///
    /// Twice this number of verified first flights may wait for their connection at
    /// one time; while that many wait, new connection attempts are dropped. A flight
    /// waits a moment as a rule, and 15 seconds at most: the handshake state kept
    /// for it is wiped then. That bounds what first flights can make a server hold
    /// when their connections are not made (somebody with a user's key who sends
    /// first flights faster than connections are accepted).
    pub accept_backlog: usize,
    /// Per-connection choice of the congestion controller; see [`CongestionSelector`].
    pub congestion_selector: Option<CongestionSelector>,
    /// A listener on several ports remembers for this many client addresses which port
    /// they were last heard on (only for clients that are not on the first port). When
    /// the table is full, entries of addresses without a connection are evicted. The
    /// entry of a connected client is not, and a connected client always gets one: the
    /// number bounds the entries of other addresses, and the table can hold two more
    /// per connection (a client whose address changed a moment ago has two). A
    /// client without an entry is answered from the first port until its next
    /// datagram arrives.
    pub reply_ports_capacity: usize,
}

impl fmt::Debug for BudListenerConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BudListenerConfig")
            .field("appearance", &self.appearance)
            .field("keys", &self.keys)
            .field("users", &self.users)
            .field("transport", &self.transport)
            .field("settings", &self.settings)
            .field("accept_zero_rtt", &self.accept_zero_rtt)
            .field("replay_cache_capacity", &self.replay_cache_capacity)
            .field("accept_backlog", &self.accept_backlog)
            .field("congestion_selector", &self.congestion_selector.is_some())
            .field("reply_ports_capacity", &self.reply_ports_capacity)
            .finish()
    }
}

impl BudListenerConfig {
    pub fn new(keys: ServerKeys, users: Vec<BudUser>) -> Self {
        Self {
            appearance: ServerAppearance::Stealth,
            keys,
            users,
            transport: BudTransport::server_default(),
            settings: ServerSettings::Static(Vec::new()),
            accept_zero_rtt: true,
            replay_cache_capacity: 1 << 18,
            accept_backlog: 1024,
            congestion_selector: None,
            reply_ports_capacity: REPLY_PORTS_CAPACITY,
        }
    }
}

/// The most UDP ports one listener binds. A larger set is served by one port and a
/// redirect rule of the firewall.
pub const MAX_LISTEN_PORTS: u32 = 1024;

/// Counters of a listener, for metrics and for verifying that the server stays silent.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BudStats {
    /// UDP datagrams the server sent.
    pub datagrams_sent: u64,
    /// UDP datagrams the server received.
    pub datagrams_received: u64,
    /// Received datagrams dropped by the socket filter, for any reason.
    pub datagrams_dropped: u64,
    /// Outgoing datagrams discarded because they were too short to mask. Always zero
    /// unless the packet padding logic is broken.
    pub datagrams_unmaskable: u64,
    /// Reads from a UDP socket that failed with an error other than "nothing to
    /// read". The socket is read again; a number that keeps growing says that one of
    /// the sockets is broken.
    pub receive_errors: u64,
    /// First flights that passed every check and were handed to QUIC.
    pub flights_accepted: u64,
    /// First flights rejected because the Initial packet did not decrypt or parse.
    pub flights_malformed: u64,
    /// First flights rejected because of their timestamp.
    pub flights_stale: u64,
    /// First flights rejected as replays: seen before, and not the retransmission of a
    /// handshake that is still in progress from the address it began at.
    pub flights_replayed: u64,
    /// First flights rejected because the hint, the user id or the user key was wrong.
    pub flights_unauthenticated: u64,
    /// First flights dropped because the replay cache was full, or because too many
    /// verified flights waited for their connection.
    pub flights_overflow: u64,
    /// Connections QUIC offered that the accept loop ignored without a reply because no
    /// verified first flight stands behind them. This happens for Initial packets that
    /// are addressed to a connection id of a connection that no longer exists (late
    /// retransmissions, replays): quinn offers them before it has authenticated them.
    pub incoming_ignored: u64,
    /// Entries currently held by the replay cache.
    pub replay_cache_entries: u64,
    /// UDP ports the listener serves.
    pub ports: u64,
    /// Client addresses currently answered from a port other than the first.
    pub reply_ports: u64,
    /// Entries of that table evicted because it was full.
    pub reply_ports_evicted: u64,
    /// Datagrams from addresses without a connection that got no entry in that
    /// table, because it was full and nothing in it could go for them.
    pub reply_ports_refused: u64,
    /// Times a server on several ports looked at the address of a connection's
    /// client: when the connection's congestion controllers said that it may have
    /// changed, when the client changed port, and once per second for a while
    /// after a change. Nothing counts here for a connection whose client stays
    /// where it is: a number that grows with the connections' age and not with
    /// their changes says that something keeps waking those who follow them.
    pub address_looks: u64,
    /// HTTP/3 appearance: QUIC connections that have not authenticated, now. The
    /// counters above that speak of first flights, the replay cache and reply ports
    /// are zero in this appearance, and the ones below in the other.
    pub h3_unauthenticated: u64,
    /// HTTP/3 appearance: connections that authenticated and became tunnels.
    pub h3_authenticated: u64,
    /// HTTP/3 appearance: requests over QUIC that were neither GET nor HEAD and did
    /// not authenticate.
    pub h3_auth_failures: u64,
    /// HTTP/3 appearance: connection attempts refused because the places for
    /// connections that have not authenticated, or those of the attempt's address,
    /// were all taken.
    pub h3_refused: u64,
    /// HTTP/3 appearance: connection attempts that were sent a Retry packet, because
    /// half of those places were taken and their address was not validated.
    pub h3_retried: u64,
    /// HTTP/3 appearance: requests taken, over QUIC and over the TCP fallback.
    pub h3_requests: u64,
    /// HTTP/3 appearance: TCP connections the HTTPS fallback accepted.
    pub h3_tcp_connections: u64,
}

#[derive(Default)]
struct FilterCounters {
    accepted: AtomicU64,
    malformed: AtomicU64,
    stale: AtomicU64,
    replayed: AtomicU64,
    unauthenticated: AtomicU64,
    overflow: AtomicU64,
    ignored: AtomicU64,
}

type UserTable = HashMap<[u8; UID_LEN], Arc<BudUser>>;

/// The users by their id, which belongs to this server's key (`server_public`).
pub(crate) fn build_user_table(
    users: Vec<BudUser>,
    server_public: &ServerPublicKey,
) -> Result<UserTable> {
    if users.is_empty() {
        return Err(Error::MissingUsers);
    }
    let mut table = HashMap::with_capacity(users.len());
    for user in users {
        let uid = user.key.uid(server_public);
        if table.insert(uid, Arc::new(user)).is_some() {
            return Err(Error::DuplicateUser);
        }
    }
    Ok(table)
}

#[cfg(test)]
#[derive(Default)]
pub(crate) struct TestListenerEvents {
    inner: std::sync::Mutex<TestListenerEventsInner>,
}

#[cfg(test)]
#[derive(Default)]
struct TestListenerEventsInner {
    enqueued: Vec<(u64, [u8; 32])>,
    observer_spawns: HashMap<u64, usize>,
    observer_cleanups: HashMap<u64, usize>,
    active_close_triggers: HashMap<u64, usize>,
    path_confirm_calls: HashMap<u64, usize>,
    abandoned_in_drop: Vec<u64>,
    rejected_full: Vec<(u64, Option<quinn::ConnectionError>)>,
    rejected_closed_flag: Vec<(u64, Option<quinn::ConnectionError>)>,
    rejected_closed_channel: Vec<(u64, Option<quinn::ConnectionError>)>,
}

#[cfg(test)]
impl TestListenerEvents {
    fn lock(&self) -> std::sync::MutexGuard<'_, TestListenerEventsInner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn record_enqueued(&self, attempt_id: u64, ephemeral: [u8; 32]) {
        self.lock().enqueued.push((attempt_id, ephemeral));
    }

    fn record_observer_spawn(&self, attempt_id: u64) {
        *self.lock().observer_spawns.entry(attempt_id).or_default() += 1;
    }

    fn record_observer_cleanup(&self, attempt_id: u64) {
        *self.lock().observer_cleanups.entry(attempt_id).or_default() += 1;
    }

    fn record_active_close(&self, attempt_id: u64) {
        *self
            .lock()
            .active_close_triggers
            .entry(attempt_id)
            .or_default() += 1;
    }

    fn record_path_confirm(&self, attempt_id: u64) {
        *self
            .lock()
            .path_confirm_calls
            .entry(attempt_id)
            .or_default() += 1;
    }

    fn record_abandoned_in_drop(&self, attempt_id: u64) {
        self.lock().abandoned_in_drop.push(attempt_id);
    }

    fn record_rejected_full(&self, attempt_id: u64, close_reason: Option<quinn::ConnectionError>) {
        self.lock().rejected_full.push((attempt_id, close_reason));
    }

    fn record_rejected_closed_flag(
        &self,
        attempt_id: u64,
        close_reason: Option<quinn::ConnectionError>,
    ) {
        self.lock()
            .rejected_closed_flag
            .push((attempt_id, close_reason));
    }

    fn record_rejected_closed_channel(
        &self,
        attempt_id: u64,
        close_reason: Option<quinn::ConnectionError>,
    ) {
        self.lock()
            .rejected_closed_channel
            .push((attempt_id, close_reason));
    }
}

/// State shared by the socket filter, the handshake sessions and the accept loop.
pub(crate) struct ServerShared {
    pub(crate) keys: ServerKeys,
    pub(crate) deployment: Deployment,
    pub(crate) cache: ReplayCache,
    pub(crate) accept_zero_rtt: bool,
    users: RwLock<UserTable>,
    settings: ServerSettings,
    cid: CidAuthenticator,
    /// The key that message 1 of an unknown user id is opened under
    /// ([`ServerHandshake::read`]): random, of this listener alone, never sent or
    /// shown. Nobody outside can seal anything under it.
    stand_in: Zeroizing<[u8; 32]>,
    /// The reply table of a listener on several ports, for the sessions of its
    /// connections: their keys tell it where a client was heard (section 8.3 of
    /// `PROTOCOL.md`). `None` on one port.
    pub(crate) replies: Option<Arc<ReplyPorts>>,
    counters: FilterCounters,
    /// Set when the listener is closed or dropped: nothing that could start a connection
    /// is passed to quinn any more, because a closed quinn endpoint refuses new
    /// connections with a packet instead of ignoring them.
    closed: AtomicBool,
    /// Serializes `accept_loop`'s full `mpsc::Sender::try_send` (permit acquisition plus
    /// publish) with [`BudListener::drop`]'s `mpsc::Receiver::close`, so an in-flight send
    /// can never slip past the drain loop on drop. Never hold across `.await`, cache locks,
    /// or Quinn calls.
    delivery_closed: std::sync::Mutex<bool>,
    #[cfg(test)]
    pub(crate) events: TestListenerEvents,
}

impl ServerShared {
    fn lookup_user(&self, uid: &[u8; UID_LEN]) -> Option<Arc<BudUser>> {
        self.users
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(uid)
            .cloned()
    }

    /// The checks of section 8.1 for a datagram that would start a new connection, in
    /// order of increasing cost. Only a datagram that passes all of them reaches quinn,
    /// as a first flight ([`Admit::FirstFlight`]).
    fn admit_first_flight(
        &self,
        datagram: &[u8],
        header: &LongHeader<'_>,
        remote: SocketAddr,
    ) -> Admit {
        self.admit_first_flight_with_wall(datagram, header, remote, unix_now())
    }

    /// [`ServerShared::admit_first_flight`] with `wall` on the clock that timestamps are
    /// compared with (`None`: that clock gives no time). Cache consumption entries sample
    /// their monotonic clock inside the cache lock.
    fn admit_first_flight_with_wall(
        &self,
        datagram: &[u8],
        header: &LongHeader<'_>,
        remote: SocketAddr,
        wall: Option<u32>,
    ) -> Admit {
        let counters = &self.counters;
        let malformed = || {
            counters.malformed.fetch_add(1, Ordering::Relaxed);
            Admit::Drop
        };
        // QUIC requires 1200 bytes; this also bounds what a spoofed source can make us do.
        // Retry and NEW_TOKEN are not used, so a first Initial never carries a token.
        if datagram.len() < MIN_FIRST_DATAGRAM || header.token_len != 0 {
            return malformed();
        }
        let Ok(dcid) = <[u8; INITIAL_DCID_LEN]>::try_from(header.dcid) else {
            return malformed();
        };

        // 1. Decrypt the Initial packet with the keys derived from the deployment key,
        //    expanding truncated packet numbers around the recorded expected number for
        //    this `(dcid, remote)` pair (or 0 when unknown/other address/Initial closed).
        let expected_pn = self.cache.expected_initial_pn(&dcid, remote);
        let mut scratch = datagram[..header.packet_len].to_vec();
        let Some((number, frames)) = packet::open_client_initial_with_expected(
            &self.deployment,
            &dcid,
            &mut scratch,
            header.pn_offset,
            expected_pn,
        ) else {
            return malformed();
        };
        let Some(crypto_stream) = first_flight_crypto(&scratch[frames]) else {
            return malformed();
        };
        let Ok(message) = Message1::parse(&crypto_stream) else {
            return malformed();
        };

        // 2. Coarse timestamp. A clock that gives no time (it is set before 1970) lets
        // nobody in: no timestamp can be judged by it.
        if !wall.is_some_and(|wall| noise::timestamp_fresh(message.timestamp, wall)) {
            counters.stale.fetch_add(1, Ordering::Relaxed);
            return Admit::Drop;
        }

        // 3. Replay cache: nothing is recorded, but the packet number of a flight
        // that is sent again is noted.
        match self
            .cache
            .check(&message.ephemeral, &dcid, remote, &crypto_stream, number)
        {
            Seen::New => {}
            // QUIC retransmitting its own first flight: quinn deduplicates by packet
            // number. So does the table of reply ports, in its way: a flight that
            // comes again under a number it came under before is a copy of an
            // earlier datagram, which anybody can send to any port, and says
            // nothing about where the client is.
            Seen::Retransmission { fresh } => return Admit::FirstFlight { fresh },
            // Also a flight on record that is sent again from another address while
            // its handshake runs, or after Initial retransmissions closed: see `admit_long`.
            Seen::Replay => {
                counters.replayed.fetch_add(1, Ordering::Relaxed);
                return Admit::Drop;
            }
        }

        // 4. (Retry under load would go here; not implemented.)

        // 5. X25519, hint, user key.
        let mut user = None;
        let handshake = ServerHandshake::read(&self.keys, &message, &self.stand_in, |uid| {
            user = self.lookup_user(uid);
            user.as_ref().map(|u| u.key.clone())
        });
        let (Ok(handshake), Some(user)) = (handshake, user) else {
            counters.unauthenticated.fetch_add(1, Ordering::Relaxed);
            return Admit::Drop;
        };

        // From here on the sender is a known user. Anything still wrong is dropped just as
        // silently, so that quinn never has a reason to answer with an error.
        let Some(cipher) = BudCipher::from_id(handshake.flags) else {
            return malformed();
        };
        let Some((raw_params, client_hello)) = decode_payload(&handshake.payload) else {
            return malformed();
        };
        let Ok(transport_parameters) = TransportParameters::read(Side::Server, &mut &*raw_params)
        else {
            return malformed();
        };
        // The one transport parameter check quinn would answer with a CONNECTION_CLOSE.
        if !has_empty_initial_source_cid(raw_params) {
            return malformed();
        }
        if client_hello.len() > MAX_CLIENT_HELLO {
            return malformed();
        }
        let settings = match &self.settings {
            ServerSettings::Static(bytes) => bytes.clone(),
            ServerSettings::Dynamic(provider) => provider(&user, client_hello),
        };
        // With that bound message 2 fits whatever the transport parameters are
        // (`MAX_SERVER_PARAMETERS`): the session cannot fail over its size, which would
        // be answered with an error.
        if settings.len() > MAX_SERVER_SETTINGS {
            return malformed();
        }

        let ephemeral = *handshake.client_ephemeral();
        let flight = Arc::new(Flight::new(user, client_hello.to_vec(), cipher, remote));
        let record = Record {
            ephemeral,
            dcid,
            message: &crypto_stream,
            timestamp: message.timestamp,
            number,
            flight,
            verified: Box::new(Verified {
                handshake,
                transport_parameters,
                settings,
            }),
        };
        if !self.cache.insert(record, wall) {
            counters.overflow.fetch_add(1, Ordering::Relaxed);
            return Admit::Drop;
        }
        counters.accepted.fetch_add(1, Ordering::Relaxed);
        Admit::FirstFlight { fresh: true }
    }
}

impl ServerShared {
    /// Whether a 1-RTT packet is addressed to a connection id this server issued:
    /// byte 0, then the 8-byte connection id. Byte 0 has the fixed bit of QUIC v1:
    /// neither end announces that it may be cleared, and quinn drops a packet without
    /// it.
    fn admit_short(&self, packet: &[u8]) -> bool {
        packet.first().is_some_and(|first| first & FIXED_BIT != 0)
            && packet
                .get(1..1 + SERVER_CID_LEN)
                .is_some_and(|cid| self.cid.is_issued(cid))
    }

    /// The rules for a long-header packet other than the Initial packet of a first
    /// flight, which [`ServerShared::admit_first_flight`] judges.
    fn admit_long(&self, header: &LongHeader<'_>, remote: SocketAddr) -> bool {
        // Any other version would make quinn answer with Version Negotiation.
        // Clients have no connection id of their own, so the source id is empty
        // in everything they send.
        if header.version != BUD_VERSION || !header.scid.is_empty() {
            return false;
        }
        match header.ty {
            // Later packets of a handshake, addressed to an id this server issued.
            LongType::Initial | LongType::Handshake => {
                header.token_len == 0 && self.cid.is_issued(header.dcid)
            }
            // 0-RTT data following a first flight that was verified, from the address
            // of that flight. Until the handshake is over, nothing of a flight is taken
            // from anywhere else. A flight and its 0-RTT packets are all a sender can
            // make without the server's answer, which goes to the address on record
            // ([`Flight::remote`]): the connection quinn has for a flight is at that
            // address, and its handshake completes for somebody who receives there
            // or not at all. quinn-proto 0.11.19 discards a packet from another
            // address while a handshake runs as well (`Connection::handle_packet`),
            // but it would begin the connection with a first flight sent again from
            // elsewhere if it had dropped the first one, as it does when too many
            // connections wait to be accepted.
            LongType::ZeroRtt => <[u8; INITIAL_DCID_LEN]>::try_from(header.dcid)
                .is_ok_and(|dcid| self.cache.begun_by(&dcid, remote)),
            // Clients never send Retry.
            LongType::Retry => false,
        }
    }

    /// The packets behind the first one of a datagram. quinn hands them to the
    /// connection of the first packet whatever they are addressed to, and a
    /// connection reacts to some packets that no client sends (a packet of the Retry
    /// type ends a handshake with an error that is answered), so each of them has to
    /// be one this server would also take at the start of a datagram. A new first
    /// flight is not: quinn creates connections from the first packet only. `flight`
    /// is the connection id of the first flight the datagram began with, if it began
    /// with one: its 0-RTT packets come in the same datagram, before the flight is on
    /// record, and nothing else does. A client has no other keys yet, and packets of
    /// another connection have no place in the datagram of a first flight. Whether
    /// that datagram comes from the address of its flight is for
    /// [`ServerShared::admit_first_flight`] to say, which is asked after this.
    fn admit_rest(&self, mut rest: &[u8], flight: Option<&[u8]>, remote: SocketAddr) -> bool {
        while let Some(first) = rest.first() {
            if first & 0x80 == 0 {
                // A 1-RTT packet has no length: it is the rest of the datagram.
                return flight.is_none() && self.admit_short(rest);
            }
            let Some(header) = LongHeader::parse(rest) else {
                return false;
            };
            let admitted = match flight {
                Some(dcid) => {
                    header.ty == LongType::ZeroRtt
                        && header.dcid == dcid
                        && header.version == BUD_VERSION
                        && header.scid.is_empty()
                }
                None => self.admit_long(&header, remote),
            };
            if !admitted {
                return false;
            }
            rest = &rest[header.packet_len..];
        }
        true
    }
}

impl Admission for ServerShared {
    /// A first flight that was let through is on record under its connection id,
    /// with the address it came from, until its handshake is over. The same
    /// datagram sent again from another address is not let through, and is nobody's
    /// first flight.
    fn admit(&self, shape: Shape, datagram: &[u8], remote: SocketAddr) -> Admit {
        let passes = |passes: bool| if passes { Admit::Accept } else { Admit::Drop };
        match shape {
            Shape::Short => passes(self.admit_short(datagram)),
            Shape::Long => {
                let Some(header) = LongHeader::parse(datagram) else {
                    return Admit::Drop;
                };
                match header.ty {
                    // quinn creates connections from Initial packets only; a closed
                    // listener lets none through. That includes the ones for an id of
                    // the server's: a connection that is still wanted loses nothing
                    // but acknowledgements of a packet number space it is about to
                    // drop, and one that is gone would have quinn take the packet for
                    // a new attempt.
                    LongType::Initial if self.closed.load(Ordering::Acquire) => Admit::Drop,
                    // A new connection attempt: a client-chosen 16-byte connection id.
                    LongType::Initial
                        if header.dcid.len() == INITIAL_DCID_LEN
                            && header.version == BUD_VERSION
                            && header.scid.is_empty() =>
                    {
                        // What follows is looked at first: a first flight that is let
                        // through is recorded, and must then reach quinn.
                        if self.admit_rest(
                            &datagram[header.packet_len..],
                            Some(header.dcid),
                            remote,
                        ) {
                            self.admit_first_flight(datagram, &header, remote)
                        } else {
                            Admit::Drop
                        }
                    }
                    _ => passes(
                        self.admit_long(&header, remote)
                            && self.admit_rest(&datagram[header.packet_len..], None, remote),
                    ),
                }
            }
        }
    }
}

/// Progress of a connection's handshake as seen by the server.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HandshakeState {
    Pending,
    Confirmed,
    Failed,
}

/// Stealth-specific attempt ownership carried inside [`BudIncoming`] for
/// [`crate::BudServer::serve_connection`] takeover and [`BudListener`]'s drop drain.
struct StealthHandle {
    flight: Arc<Flight>,
    shared: Arc<ServerShared>,
    attempt_id: u64,
    ephemeral: [u8; 32],
}

/// A connection whose first flight was verified.
///
/// It is yielded as soon as handshake message 1 has been authenticated, before the
/// handshake completes: streams and datagrams the client sent as 0-RTT data are readable
/// right away. Until [`BudIncoming::handshake_confirmed`] resolves, that data may be a
/// replay of an earlier connection attempt if the server lost its replay cache (restart),
/// so only idempotent requests should be acted upon before then.
///
/// In the Stealth appearance the listener's handshake observer holds an internal clone of
/// `connection` until the handshake completes, fails, or reaches its active deadline. If
/// an application rejects an accepted unconfirmed connection early and wants it closed
/// right away rather than waiting for handshake completion or the active deadline, call
/// `incoming.connection.close(...)` before dropping `incoming`.
pub struct BudIncoming {
    /// The QUIC connection.
    pub connection: quinn::Connection,
    /// The authenticated user.
    pub user: Arc<BudUser>,
    /// The application bytes the client put in handshake message 1.
    pub client_hello: Vec<u8>,
    /// Whether 0-RTT data is accepted on this connection.
    pub zero_rtt: bool,
    /// The packet AEAD the client chose.
    pub cipher: BudCipher,
    /// The client's address when the first flight arrived.
    pub remote_address: SocketAddr,
    /// On a listener with several ports: given when the client is heard on another
    /// port than before, and how the table of reply ports follows the client to
    /// another address.
    pub(crate) path_kick: Option<PathWatch>,
    state: watch::Receiver<HandshakeState>,
    stealth: Option<StealthHandle>,
}

impl BudIncoming {
    /// Resolves once the handshake completed (`true`) or the connection failed before
    /// that (`false`). Completion means that the client's finish tag was accepted: the
    /// client holds the ephemeral key of its first flight, i.e. the connection is not a
    /// replay, and it has the server's reply.
    pub async fn handshake_confirmed(&mut self) -> bool {
        match self.state.wait_for(|s| *s != HandshakeState::Pending).await {
            Ok(state) => *state == HandshakeState::Confirmed,
            Err(_) => false,
        }
    }

    /// Synchronous server takeover inside [`Flight`]'s serialized arbiter (`None` for H3).
    pub(crate) fn takeover_by_server(&self, budget: Duration) -> Option<ServerTakeover> {
        self.stealth
            .as_ref()
            .map(|stealth| stealth.flight.takeover_by_server(budget))
    }

    /// Cleans the replay-cache entry for this Stealth attempt by attempt id.
    pub(crate) fn finish_stealth_attempt(&self) {
        if let Some(stealth) = &self.stealth {
            stealth
                .shared
                .cache
                .finish(stealth.attempt_id, &stealth.ephemeral);
        }
    }

    /// Resolves a server-side deadline expiry against [`Flight`]'s arbiter (or the H3
    /// watch state), cleaning the Stealth cache entry on failure and preserving an
    /// already-committed [`TerminalOutcome::Completed`].
    pub(crate) fn resolve_deadline_expired(&self) -> bool {
        match &self.stealth {
            Some(stealth) => {
                if stealth.flight.try_expire() == TerminalOutcome::Completed {
                    true
                } else {
                    stealth
                        .shared
                        .cache
                        .finish(stealth.attempt_id, &stealth.ephemeral);
                    false
                }
            }
            None => *self.state.borrow() == HandshakeState::Confirmed,
        }
    }

    /// Abandons an unread queued connection drained by [`BudListener::drop`].
    fn abandon_queued(self) {
        if let Some(stealth) = &self.stealth {
            let _ = stealth.flight.abandon_in_queue();
            stealth
                .shared
                .cache
                .finish(stealth.attempt_id, &stealth.ephemeral);
            #[cfg(test)]
            stealth
                .shared
                .events
                .record_abandoned_in_drop(stealth.attempt_id);
            if self.connection.close_reason().is_none() {
                self.connection.close(0u32.into(), b"");
            }
        }
    }
}

#[cfg(feature = "h3")]
impl BudIncoming {
    /// A connection of the HTTP/3 appearance, which is handed out when it has
    /// authenticated: its handshake is complete, it has no 0-RTT data, and it is no
    /// replay.
    pub(crate) fn confirmed(
        connection: quinn::Connection,
        user: Arc<BudUser>,
        client_hello: Vec<u8>,
        cipher: BudCipher,
        remote_address: SocketAddr,
    ) -> Self {
        Self {
            connection,
            user,
            client_hello,
            zero_rtt: false,
            cipher,
            remote_address,
            path_kick: None,
            state: watch::channel(HandshakeState::Confirmed).1,
            stealth: None,
        }
    }
}

impl fmt::Debug for BudIncoming {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BudIncoming")
            .field("user", &self.user.name)
            .field("remote_address", &self.remote_address)
            .field("zero_rtt", &self.zero_rtt)
            .field("cipher", &self.cipher)
            .finish_non_exhaustive()
    }
}

/// What stands behind a listener, by its appearance.
enum Flavor {
    Stealth(Arc<ServerShared>),
    #[cfg(feature = "h3")]
    H3(Arc<crate::h3::server::Shared>),
}

/// A listening Bud server endpoint.
pub struct BudListener {
    socket: Arc<BudSocket>,
    endpoint: Endpoint,
    flavor: Flavor,
    socket_counters: Arc<SocketCounters>,
    incoming: Mutex<mpsc::Receiver<BudIncoming>>,
    /// The accept loop, and the TCP fallback of the HTTP/3 appearance.
    tasks: Vec<JoinHandle<()>>,
    local_addr: SocketAddr,
    tcp_local_addr: Option<SocketAddr>,
    /// What [`BudListener::close`] closes the connections through. Dropping the
    /// listener leaves it shut: the connections live on, with their windows.
    pass: Arc<ClosePass>,
}

impl BudListener {
    /// Binds a UDP socket on `addr` and starts serving. Must be called inside a Tokio
    /// runtime.
    ///
    /// In the HTTP/3 appearance with the TCP fallback, the TCP port of the same
    /// number is bound as well, and the listener is not made when that port is taken.
    pub fn bind(addr: SocketAddr, config: BudListenerConfig) -> Result<Self> {
        let udp = std::net::UdpSocket::bind(addr)?;
        #[cfg(feature = "h3")]
        if matches!(&config.appearance, ServerAppearance::H3(h3) if h3.tcp_fallback) {
            // The port the system chose, when it was left to it.
            let address = SocketAddr::new(addr.ip(), udp.local_addr()?.port());
            let tcp = std::net::TcpListener::bind(address).map_err(|error| {
                io::Error::new(
                    error.kind(),
                    format!(
                        "TCP port {} for the HTTPS fallback of the HTTP/3 appearance: {error}. \
                         If a web server has that port, let it serve the site and announce \
                         HTTP/3 itself (an alt-svc field), and turn tcp_fallback off here",
                        address.port()
                    ),
                )
            })?;
            return Self::from_h3_sockets(udp, Some(tcp), config);
        }
        Self::from_socket(udp, config)
    }

    /// Starts serving the HTTP/3 appearance on an already bound UDP socket, and its
    /// site over HTTPS on an already bound TCP listener if one is given
    /// ([`crate::H3ServerConfig::tcp_fallback`] says nothing here). The `alt-svc`
    /// field of the TCP side names the port of the UDP socket. Must be called inside
    /// a Tokio runtime.
    #[cfg(feature = "h3")]
    pub fn from_h3_sockets(
        udp: std::net::UdpSocket,
        tcp: Option<std::net::TcpListener>,
        mut config: BudListenerConfig,
    ) -> Result<Self> {
        let ServerAppearance::H3(h3) = std::mem::take(&mut config.appearance) else {
            return Err(Error::Config(
                "from_h3_sockets needs the HTTP/3 appearance in the configuration",
            ));
        };
        let pass = Arc::new(ClosePass::default());
        let socket_counters = Arc::new(SocketCounters::default());
        let started =
            crate::h3::server::start(udp, tcp, config, h3, pass.clone(), socket_counters.clone())?;
        Ok(Self {
            socket: started.socket,
            endpoint: started.endpoint,
            flavor: Flavor::H3(started.shared),
            socket_counters,
            incoming: Mutex::new(started.incoming),
            tasks: started.tasks,
            local_addr: started.local_addr,
            tcp_local_addr: started.tcp_local_addr,
            pass,
        })
    }

    /// The address of the TCP listener of the HTTP/3 appearance's HTTPS fallback, if
    /// this listener has one.
    pub fn tcp_local_addr(&self) -> Option<SocketAddr> {
        self.tcp_local_addr
    }

    /// Starts serving on an already bound UDP socket. Must be called inside a Tokio
    /// runtime.
    pub fn from_socket(socket: std::net::UdpSocket, config: BudListenerConfig) -> Result<Self> {
        Self::from_sockets(vec![socket], config)
    }

    /// Binds every port of `ports` on `ip` and starts serving on all of them as one
    /// listener: a connection is not bound to a port, and each client is answered from
    /// the port it was last heard on. At most [`MAX_LISTEN_PORTS`] ports; if one cannot
    /// be bound, none is served. Must be called inside a Tokio runtime.
    ///
    /// A connection taken from this listener directly keeps what the listener set
    /// up for the address of its first flight: a change of port there is noticed,
    /// and the reply port of that address is kept (unless four other connections
    /// whose handshakes completed lived at that very address when its own
    /// handshake completed: nothing is set up for it then, and only
    /// [`crate::BudServer`] asks again). That the listener goes on doing
    /// so after the client's address changed (a NAT that gave it another mapping)
    /// is the work of [`crate::BudServer`], which follows each connection it
    /// serves; without it such a client is served like one of a listener on one
    /// port, by what QUIC does about a path that stopped answering.
    ///
    /// The HTTP/3 appearance listens on one port: a set of one is bound as
    /// [`BudListener::bind`] binds it, the TCP port of the fallback included, and a
    /// larger set is refused.
    pub fn bind_ports(ip: IpAddr, ports: &PortSet, config: BudListenerConfig) -> Result<Self> {
        Self::bind_ports_with_active_lifetime(ip, ports, config, None)
    }

    /// Internal form of [`BudListener::bind_ports`] allowing [`crate::BudServer`] to pass
    /// its active handshake lifetime (`None` derives from local `max_idle_timeout`).
    pub(crate) fn bind_ports_with_active_lifetime(
        ip: IpAddr,
        ports: &PortSet,
        config: BudListenerConfig,
        active_lifetime: Option<Duration>,
    ) -> Result<Self> {
        #[cfg(feature = "h3")]
        if matches!(config.appearance, ServerAppearance::H3(_)) {
            if ports.len() > 1 {
                return Err(Error::Config("the HTTP/3 appearance listens on one port"));
            }
            // One port is what `bind` is for, which binds the TCP port of the
            // fallback with it.
            return Self::bind(SocketAddr::new(ip, ports.first()), config);
        }
        if ports.len() > MAX_LISTEN_PORTS {
            return Err(Error::Config(
                "more than 1024 listening ports; for a larger set listen on one port and \
                 redirect the others to it with a firewall rule",
            ));
        }
        // The first port listed first: it is the one the listener is named by.
        let first = ports.first();
        let mut sockets = Vec::with_capacity(ports.len() as usize);
        for port in std::iter::once(first).chain(ports.iter().filter(|port| *port != first)) {
            let socket = std::net::UdpSocket::bind(SocketAddr::new(ip, port)).map_err(|error| {
                io::Error::new(error.kind(), format!("UDP port {port}: {error}"))
            })?;
            sockets.push(socket);
        }
        Self::from_sockets_with_active_lifetime(sockets, config, active_lifetime)
    }

    /// Starts serving on already bound UDP sockets as one listener; see
    /// [`BudListener::bind_ports`]. The sockets should differ in their port only. The
    /// first one names the listener ([`BudListener::local_addr`]). Must be called inside
    /// a Tokio runtime.
    pub fn from_sockets(
        sockets: Vec<std::net::UdpSocket>,
        config: BudListenerConfig,
    ) -> Result<Self> {
        Self::from_sockets_with_active_lifetime(sockets, config, None)
    }

    /// Internal form of [`BudListener::from_sockets`] allowing [`crate::BudServer`] (and
    /// tests) to specify an explicit Stealth active handshake lifetime (`None` derives from
    /// local `max_idle_timeout`).
    pub(crate) fn from_sockets_with_active_lifetime(
        sockets: Vec<std::net::UdpSocket>,
        config: BudListenerConfig,
        active_lifetime: Option<Duration>,
    ) -> Result<Self> {
        if sockets.is_empty() {
            return Err(Error::Config("a listener needs a socket"));
        }
        #[cfg(feature = "h3")]
        if matches!(config.appearance, ServerAppearance::H3(_)) {
            let mut sockets = sockets;
            return match (sockets.pop(), sockets.is_empty()) {
                (Some(socket), true) => Self::from_h3_sockets(socket, None, config),
                _ => Err(Error::Config("the HTTP/3 appearance listens on one port")),
            };
        }
        if sockets.len() > MAX_LISTEN_PORTS as usize {
            return Err(Error::Config("more than 1024 listening sockets"));
        }
        if config.reply_ports_capacity == 0 {
            return Err(Error::Config("reply_ports_capacity must be non-zero"));
        }
        config.transport.validate_server()?;
        if matches!(&config.settings, ServerSettings::Static(bytes) if bytes.len() > MAX_SERVER_SETTINGS)
        {
            return Err(Error::Config("server settings exceed MAX_SERVER_SETTINGS"));
        }
        if config.replay_cache_capacity == 0 || config.accept_backlog == 0 {
            return Err(Error::Config(
                "replay_cache_capacity and accept_backlog must be non-zero",
            ));
        }
        // Every controller of the endpoint lets the packet of [`BudListener::close`]
        // past a full window.
        let pass = Arc::new(ClosePass::default());
        let mut transport = config.transport.clone();
        transport.congestion = Some(pass.wrap(transport.congestion.take()));
        let transport = Arc::new(transport.build_stealth()?);
        let active_lifetime = active_lifetime
            .unwrap_or_else(|| derive_listener_active_lifetime(config.transport.max_idle_timeout));
        let users = build_user_table(config.users, &config.keys.public_key())?;
        let deployment = Deployment::new(&config.keys.public_key());
        let mask = Mask::new(deployment.mask_key());
        // The connection id key is private to this process and unrelated to the
        // deployment key.
        let cid = CidAuthenticator::random();
        // The reply table of several ports; a listener on one port has none, and
        // nothing of what goes with it. An entry outlives the connection it served
        // by a little, so that the datagrams that close the connection still leave
        // from the right port.
        let replies = (sockets.len() > 1).then(|| {
            Arc::new(ReplyPorts::new(
                config.transport.max_idle_timeout + Duration::from_secs(30),
                config.reply_ports_capacity,
            ))
        });

        let shared = Arc::new(ServerShared {
            keys: config.keys,
            deployment,
            cache: ReplayCache::new(
                config.replay_cache_capacity,
                config.accept_backlog.saturating_mul(2),
                active_lifetime,
            ),
            accept_zero_rtt: config.accept_zero_rtt,
            users: RwLock::new(users),
            settings: config.settings,
            cid: cid.clone(),
            stand_in: Zeroizing::new(crypto::random_array()),
            replies: replies.clone(),
            counters: FilterCounters::default(),
            closed: AtomicBool::new(false),
            delivery_closed: std::sync::Mutex::new(false),
            #[cfg(test)]
            events: TestListenerEvents::default(),
        });

        let socket_counters = Arc::new(SocketCounters::default());
        let socket = Arc::new(BudSocket::listening(
            sockets,
            replies,
            mask,
            shared.clone(),
            socket_counters.clone(),
        )?);
        let local_addr = quinn::AsyncUdpSocket::local_addr(&*socket)?;

        let mut endpoint_config = EndpointConfig::new(Arc::new(ResetKey::random()));
        endpoint_config
            .supported_versions(vec![BUD_VERSION])
            .grease_quic_bit(false)
            .cid_generator(move || Box::new(BudCidGenerator::new(cid.clone())));

        let mut server_config = quinn::ServerConfig::new(
            Arc::new(ServerCrypto {
                shared: shared.clone(),
            }),
            Arc::new(TokenKey::random()),
        );
        server_config.transport_config(transport);
        // No NEW_TOKEN frames: the filter drops Initial packets that carry a token.
        server_config.validation_token.sent(0);

        let endpoint = Endpoint::new_with_abstract_socket(
            endpoint_config,
            Some(server_config.clone()),
            socket.clone(),
            Arc::new(quinn::TokioRuntime),
        )?;

        let (sender, receiver) = mpsc::channel(config.accept_backlog);
        // Connections get a transport configuration of their own when their controller
        // is chosen per connection, and on several ports, where each one's controller
        // is told when its client moves to another port.
        let several_ports = socket.replies().is_some();
        let per_connection =
            (config.congestion_selector.is_some() || several_ports).then(|| PerConnection {
                selector: config.congestion_selector,
                transport: config.transport.clone(),
                base: server_config,
                socket: several_ports.then(|| socket.clone()),
                pass: pass.clone(),
            });
        let accept_task = tokio::spawn(accept_loop(
            endpoint.clone(),
            shared.clone(),
            sender,
            per_connection,
        ));

        Ok(Self {
            socket,
            endpoint,
            flavor: Flavor::Stealth(shared),
            socket_counters,
            incoming: Mutex::new(receiver),
            tasks: vec![accept_task],
            local_addr,
            tcp_local_addr: None,
            pass,
        })
    }

    /// Waits for the next verified connection. Returns `None` once the listener is closed.
    pub async fn accept(&self) -> Option<BudIncoming> {
        self.incoming.lock().await.recv().await
    }

    /// The local address of the UDP socket, of the first one if there are several.
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Replaces the set of users. Established connections are not affected.
    ///
    /// Taking a user out ends what that user's key opens, and nothing else. The
    /// server public key stays with whoever had it, and it is all it takes to
    /// recognise the protocol, remove the mask and read Initial packets (section 10
    /// of `PROTOCOL.md`). So when a user is removed because the user, or what the
    /// user was given, is no longer trusted, the server key has to be replaced as
    /// well ([`ServerKeys::generate`], a new listener, and the new public key to
    /// every remaining user).
    ///
    /// In the HTTP/3 appearance the server public key opens nothing on the wire.
    /// What a removed user keeps there is what the user was told: that the server
    /// is one, and its authentication path.
    pub fn set_users(&self, users: Vec<BudUser>) -> Result<()> {
        // (One arm in a build without the other appearance.)
        #[cfg_attr(not(feature = "h3"), allow(clippy::infallible_destructuring_match))]
        let shared = match &self.flavor {
            Flavor::Stealth(shared) => shared,
            #[cfg(feature = "h3")]
            Flavor::H3(shared) => return shared.set_users(users),
        };
        let table = build_user_table(users, &shared.keys.public_key())?;
        *shared.users.write().unwrap_or_else(|e| e.into_inner()) = table;
        Ok(())
    }

    /// A snapshot of the listener's counters.
    pub fn stats(&self) -> BudStats {
        let socket = &self.socket_counters;
        let of_socket = BudStats {
            datagrams_sent: socket.sent.load(Ordering::Relaxed),
            datagrams_received: socket.received.load(Ordering::Relaxed),
            datagrams_dropped: socket.dropped.load(Ordering::Relaxed),
            datagrams_unmaskable: socket.unmaskable.load(Ordering::Relaxed),
            receive_errors: socket.receive_errors.load(Ordering::Relaxed),
            ports: self.socket.port_count() as u64,
            ..BudStats::default()
        };
        // (One arm in a build without the other appearance.)
        #[cfg_attr(not(feature = "h3"), allow(clippy::infallible_destructuring_match))]
        let shared = match &self.flavor {
            Flavor::Stealth(shared) => shared,
            #[cfg(feature = "h3")]
            Flavor::H3(shared) => {
                let counters = &shared.counters;
                return BudStats {
                    h3_unauthenticated: shared.slots.taken() as u64,
                    h3_authenticated: counters.authenticated.load(Ordering::Relaxed),
                    h3_auth_failures: counters.auth_failures.load(Ordering::Relaxed),
                    h3_refused: counters.refused.load(Ordering::Relaxed),
                    h3_retried: counters.retried.load(Ordering::Relaxed),
                    h3_requests: counters.requests.load(Ordering::Relaxed),
                    h3_tcp_connections: counters.tcp_connections.load(Ordering::Relaxed),
                    ..of_socket
                };
            }
        };
        let filter = &shared.counters;
        BudStats {
            flights_accepted: filter.accepted.load(Ordering::Relaxed),
            flights_malformed: filter.malformed.load(Ordering::Relaxed),
            flights_stale: filter.stale.load(Ordering::Relaxed),
            flights_replayed: filter.replayed.load(Ordering::Relaxed),
            flights_unauthenticated: filter.unauthenticated.load(Ordering::Relaxed),
            flights_overflow: filter.overflow.load(Ordering::Relaxed),
            incoming_ignored: filter.ignored.load(Ordering::Relaxed),
            replay_cache_entries: shared.cache.len() as u64,
            reply_ports: self
                .socket
                .replies()
                .map_or(0, |replies| replies.len() as u64),
            reply_ports_evicted: self.socket.replies().map_or(0, ReplyPorts::evicted),
            reply_ports_refused: self.socket.replies().map_or(0, ReplyPorts::refused),
            address_looks: self.socket.replies().map_or(0, ReplyPorts::looks),
            ..of_socket
        }
    }

    /// The underlying QUIC endpoint.
    pub fn endpoint(&self) -> &Endpoint {
        &self.endpoint
    }

    /// Closes every connection and stops accepting new ones. From here on the socket
    /// only serves the connections that are closing down.
    ///
    /// Every client is told, whatever the congestion window of its connection says.
    /// That is not so for one connection closed by `quinn::Connection::close`, by
    /// quinn itself over a packet that broke the protocol, or by dropping its last
    /// handle, while data waits behind a full window: its client is not told then,
    /// and gives the connection up when it hears nothing (section 12 of
    /// `PROTOCOL.md`).
    pub fn close(&self, error_code: VarInt, reason: &[u8]) {
        // Order matters: first stop feeding quinn connection attempts, then close it.
        self.stop();
        self.pass.close_endpoint(&self.endpoint, error_code, reason);
    }
}

impl BudListener {
    /// No new connections from here on.
    fn stop(&self) {
        match &self.flavor {
            Flavor::Stealth(shared) => shared.closed.store(true, Ordering::Release),
            #[cfg(feature = "h3")]
            Flavor::H3(shared) => shared.close(),
        }
        for task in &self.tasks {
            task.abort();
        }
    }

    #[cfg(test)]
    pub(crate) fn stealth_shared(&self) -> Option<Arc<ServerShared>> {
        match &self.flavor {
            Flavor::Stealth(shared) => Some(shared.clone()),
            #[cfg(feature = "h3")]
            Flavor::H3(_) => None,
        }
    }

    #[cfg(test)]
    pub(crate) fn socket_replies(&self) -> Option<&ReplyPorts> {
        self.socket.replies()
    }
}

impl Drop for BudListener {
    /// Dropping the listener stops new connections from being accepted and closes any
    /// unread Stealth connections still waiting in the accept queue. Connections that
    /// were already handed out keep working until they are closed.
    ///
    /// In the HTTP/3 appearance the connections that have not authenticated are
    /// closed, and the TCP fallback with its connections ends.
    fn drop(&mut self) {
        // 1. Serialize closing the receiver against accept_loop's `try_send` (permit
        //    acquisition plus publish) under `delivery_closed`. Both the lock guard and
        //    the `&mut self.incoming` borrow end before `self.stop()`.
        match &self.flavor {
            Flavor::Stealth(shared) => {
                let mut closed = shared
                    .delivery_closed
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                *closed = true;
                self.incoming.get_mut().close();
            }
            #[cfg(feature = "h3")]
            Flavor::H3(_) => {}
        }
        // 2. Stop accepting new connections.
        self.stop();
        // 3. Drain unread queued items and run cleanup/close outside any gate lock.
        let mut queued = Vec::new();
        while let Ok(incoming) = self.incoming.get_mut().try_recv() {
            queued.push(incoming);
        }
        for incoming in queued {
            incoming.abandon_queued();
        }
    }
}

impl fmt::Debug for BudListener {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BudListener")
            .field("local_addr", &self.local_addr)
            .finish_non_exhaustive()
    }
}

/// What the accept loop needs to give one connection its own congestion controller.
struct PerConnection {
    selector: Option<CongestionSelector>,
    transport: BudTransport,
    base: quinn::ServerConfig,
    /// The sockets of a listener on several ports.
    socket: Option<Arc<BudSocket>>,
    /// The listener's, for the controllers built here as for all others.
    pass: Arc<ClosePass>,
}

impl PerConnection {
    /// A server configuration for one connection of the client at `remote`, or `None`
    /// to use the listener's. On several ports it comes with the handle through which
    /// the connection learns that its client moved to another port.
    fn server_config(
        &self,
        user: &BudUser,
        client_hello: &[u8],
        remote: SocketAddr,
    ) -> Option<(Arc<quinn::ServerConfig>, Option<PathWatch>)> {
        let chosen = self
            .selector
            .as_ref()
            .and_then(|selector| selector(user, client_hello));
        let socket = self
            .socket
            .as_ref()
            .filter(|socket| socket.replies().is_some());
        if chosen.is_none() && socket.is_none() {
            return None;
        }
        let mut transport = self.transport.clone();
        let mut factory = chosen.or_else(|| transport.congestion.clone());
        let kick = socket.map(|socket| {
            let kick = Arc::new(PathKick::default());
            factory = Some(AckWitness::kicked(factory.take(), kick.clone()));
            let known = socket
                .replies()
                .is_some_and(|replies| replies.claim_began(remote, &kick));
            PathWatch {
                kick,
                socket: socket.clone(),
                stable: ReplyPorts::key(remote),
                current: ReplyPorts::key(remote),
                known,
                settled: false,
            }
        });
        transport.congestion = Some(self.pass.wrap(factory));
        // The listener's transport was validated when it was bound; only the controller
        // differs here, so building cannot fail in practice.
        let transport = transport.build_stealth().ok()?;
        let mut config = self.base.clone();
        config.transport_config(Arc::new(transport));
        Some((Arc::new(config), kick))
    }
}

/// What ties a connection of a listener on several ports to the reply table: the
/// table gives `kick` when the client at the connection's address is heard on
/// another port than before, and keeps the entry of that address while others have
/// to go.
///
/// The table knows the connection for as long as the connection lives, not for as
/// long as this value does: the connection's congestion controllers hold `kick` as
/// well. Whoever drops this value keeps the kick and the entry at the address of
/// the first flight, and gives up only that the table follows the client to
/// another address.
pub(crate) struct PathWatch {
    pub(crate) kick: Arc<PathKick>,
    socket: Arc<BudSocket>,
    /// The address the client was at for long enough to be sure of: that of its
    /// first flight, or a later one that lasted ([`PathWatch::settle`]).
    stable: SocketAddr,
    /// The address quinn has the client at, as far as the table could be told;
    /// `stable` unless it changed a moment ago.
    current: SocketAddr,
    /// Whether the table knows the connection at `stable`. It does not when the
    /// connection began at an address at which the table knew as many others as
    /// it knows at one address, or when one of those took its place before its
    /// handshake completed.
    known: bool,
    /// Whether `stable` is an address that lasted, and not that of the first
    /// flight any more.
    settled: bool,
}

/// What [`PathWatch::follow`] found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Follow {
    /// The address the table knows the connection at already.
    Same,
    /// Another address, at which the table knows the connection now.
    Moved,
    /// An address at which the table could not be told of the connection, for
    /// the others it knows there: nothing changed, and it is worth asking again.
    Held,
}

impl PathWatch {
    /// quinn has the connection's client at `remote` now.
    ///
    /// quinn changes to an address before it has verified it, and goes back when
    /// the verification fails. Somebody who sends a client's datagrams again from
    /// elsewhere, faster than they arrive, makes it do that. So the table knows a
    /// connection at two addresses: the one that lasted and the one quinn has now.
    /// Whatever quinn tried in between is forgotten, and the address that lasted
    /// only when the one after it lasted as well.
    pub(crate) fn follow(&mut self, remote: SocketAddr) -> Follow {
        let remote = ReplyPorts::key(remote);
        let Some(replies) = self.socket.replies() else {
            return Follow::Same;
        };
        replies.looked();
        // Asked every time: the table may not have known the connection so far, and
        // a connection whose handshake completed may have taken its place since.
        self.known = if self.settled {
            replies.claim_stayed(self.stable, &self.kick)
        } else {
            replies.claim_began(self.stable, &self.kick)
        };
        if remote != self.current {
            if remote != self.stable && !replies.claim(remote, &self.kick) {
                return Follow::Held;
            }
            if self.current != self.stable {
                replies.release(self.current, &self.kick);
            }
            self.current = remote;
            if remote != self.stable || self.known {
                return Follow::Moved;
            }
        }
        let known = if self.current == self.stable {
            self.known
        } else {
            replies.claim(self.current, &self.kick)
        };
        if known { Follow::Same } else { Follow::Held }
    }

    /// The address did not change for long enough: quinn has verified it, or it
    /// would have gone back. The address before it is the client's no longer.
    pub(crate) fn settle(&mut self) {
        if self.current != self.stable {
            let before = std::mem::replace(&mut self.stable, self.current);
            self.settled = true;
            self.known = true;
            if let Some(replies) = self.socket.replies() {
                replies.release(before, &self.kick);
                // At once, and not with the next look: from here on the address
                // is the connection's against one that only tries it.
                self.known = replies.claim_stayed(self.stable, &self.kick);
            }
        }
    }
}

/// The handshake of the connection that `kick` belongs to completed: its client
/// answers at `remote`, the address of its first flight (until here nothing of the
/// flight was taken from another address, see `ServerShared::admit_long`), and the
/// table of reply ports has a place for it there from now on. The place is asked
/// for here and not left to whoever follows the connection: a caller of
/// [`BudListener::bind_ports`] may follow none.
fn confirm_path(kick: &Arc<PathKick>, socket: &BudSocket, remote: SocketAddr) {
    kick.confirm();
    if let Some(replies) = socket.replies() {
        replies.claim_began(remote, kick);
    }
}

/// Sleeps until `std::time::Instant::now() >= deadline`, guarding against any early timer
/// wheel wakeup so deadline checks inside [`Flight`] never fire before the monotonic target.
pub(crate) async fn sleep_until_std(deadline: Instant) {
    loop {
        if Instant::now() >= deadline {
            return;
        }
        tokio::time::sleep_until(tokio::time::Instant::from_std(deadline)).await;
    }
}

enum DeliveryOutcome {
    Delivered,
    Full,
    ClosedFlag,
    ClosedChannel,
}

/// Attempts to deliver `incoming` under `shared.delivery_closed`, serializing both
/// capacity acquisition and channel publication against [`BudListener::drop`].
fn try_deliver_incoming(
    shared: &ServerShared,
    sender: &mpsc::Sender<BudIncoming>,
    incoming: BudIncoming,
) -> DeliveryOutcome {
    let outcome = {
        let closed = shared
            .delivery_closed
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if *closed {
            Err((DeliveryOutcome::ClosedFlag, incoming))
        } else {
            match sender.try_send(incoming) {
                Ok(()) => Ok(()),
                Err(mpsc::error::TrySendError::Full(rejected)) => {
                    Err((DeliveryOutcome::Full, rejected))
                }
                Err(mpsc::error::TrySendError::Closed(rejected)) => {
                    Err((DeliveryOutcome::ClosedChannel, rejected))
                }
            }
        }
    };
    // Drop `rejected` only after releasing `delivery_closed`.
    match outcome {
        Ok(()) => DeliveryOutcome::Delivered,
        Err((status, rejected)) => {
            drop(rejected);
            status
        }
    }
}

/// Observes one delivered Stealth connection until its handshake finishes, its connection
/// closes, or `active_deadline` expires, then cleans the cache entry and publishes the
/// terminal handshake state.
#[allow(clippy::too_many_arguments)]
async fn observe_handshake(
    connection: quinn::Connection,
    established: quinn::ZeroRttAccepted,
    shared: Arc<ServerShared>,
    attempt_id: u64,
    ephemeral: [u8; 32],
    flight: Arc<Flight>,
    active_deadline: Instant,
    watched: Option<(Arc<PathKick>, Arc<BudSocket>)>,
    state_sender: watch::Sender<HandshakeState>,
) {
    // `established` resolves when the handshake completes or the connection ends (on a
    // server its boolean value is meaningless). When it resolves without an earlier
    // `Completed` commit, `try_fail()` explicitly locks `Failed`. When `active_deadline`
    // fires first, `try_expire()` decides inside `Flight::terminal`.
    let (final_outcome, timed_out) = tokio::select! {
        _ = established => (flight.try_fail(), false),
        () = sleep_until_std(active_deadline) => (flight.try_expire(), true),
    };
    shared.cache.finish(attempt_id, &ephemeral);
    #[cfg(test)]
    shared.events.record_observer_cleanup(attempt_id);
    match final_outcome {
        TerminalOutcome::Completed => {
            if let Some((kick, socket)) = watched.filter(|_| flight.try_claim_path_confirm()) {
                #[cfg(test)]
                shared.events.record_path_confirm(attempt_id);
                confirm_path(&kick, &socket, flight.remote);
            }
            let _ = state_sender.send(HandshakeState::Confirmed);
        }
        TerminalOutcome::Failed => {
            // Only initiate local close on the deadline branch and only when no close
            // reason is already observed, avoiding clobbering peer/transport errors.
            if timed_out && connection.close_reason().is_none() {
                #[cfg(test)]
                shared.events.record_active_close(attempt_id);
                connection.close(0u32.into(), b"");
            }
            let _ = state_sender.send(HandshakeState::Failed);
        }
        TerminalOutcome::Pending => {
            unreachable!("established resolved or active_deadline elapsed")
        }
    }
}

/// Turns the connections quinn offers into [`BudIncoming`] values.
///
/// Every offered connection is either accepted or ignored; it is never refused, retried
/// or dropped, because each of those makes quinn send a packet.
async fn accept_loop(
    endpoint: Endpoint,
    shared: Arc<ServerShared>,
    sender: mpsc::Sender<BudIncoming>,
    per_connection: Option<PerConnection>,
) {
    while let Some(incoming) = endpoint.accept().await {
        let dcid = incoming.orig_dst_cid();
        // Only a first flight the socket filter verified, and only once.
        let Some((attempt_id, ephemeral, flight, active_deadline)) =
            shared.cache.begin_accept(&dcid)
        else {
            shared.counters.ignored.fetch_add(1, Ordering::Relaxed);
            incoming.ignore();
            continue;
        };
        let custom = per_connection
            .as_ref()
            .and_then(|per| per.server_config(&flight.user, &flight.client_hello, flight.remote));
        let (accepted, path_kick) = match custom {
            Some((config, watch)) => {
                // Before quinn makes the session: its keys take the handle from the
                // flight (`BudSession::server_accept`).
                if let Some(watch) = &watch {
                    flight.set_kick(watch.kick.clone());
                }
                (incoming.accept_with(config), watch)
            }
            None => (incoming.accept(), None),
        };
        let connecting = match accepted {
            Ok(connecting) => connecting,
            Err(_) => {
                let _ = flight.try_fail();
                shared.cache.finish(attempt_id, &ephemeral);
                continue;
            }
        };
        let (state_sender, state) = watch::channel(HandshakeState::Pending);
        let watched = path_kick
            .as_ref()
            .map(|watch| (watch.kick.clone(), watch.socket.clone()));
        let (connection, established) = match connecting.into_0rtt() {
            Ok(pair) => pair,
            // quinn always grants 0.5-RTT access on the server side; if that ever changes,
            // give the connection up rather than hand out something half-working.
            Err(_) => {
                let _ = flight.try_fail();
                shared.cache.finish(attempt_id, &ephemeral);
                continue;
            }
        };
        let conn_for_observer = connection.clone();
        let incoming = BudIncoming {
            connection,
            user: flight.user.clone(),
            client_hello: flight.client_hello.clone(),
            zero_rtt: shared.accept_zero_rtt,
            cipher: flight.cipher,
            remote_address: flight.remote,
            path_kick,
            state,
            stealth: Some(StealthHandle {
                flight: flight.clone(),
                shared: shared.clone(),
                attempt_id,
                ephemeral,
            }),
        };
        match try_deliver_incoming(&shared, &sender, incoming) {
            DeliveryOutcome::Delivered => {
                #[cfg(test)]
                {
                    shared.events.record_enqueued(attempt_id, ephemeral);
                    shared.events.record_observer_spawn(attempt_id);
                }
                // Spawn the observer only after enqueue succeeds so rejected connections
                // never linger behind an observer's strong Connection handle.
                tokio::spawn(observe_handshake(
                    conn_for_observer,
                    established,
                    shared.clone(),
                    attempt_id,
                    ephemeral,
                    flight,
                    active_deadline,
                    watched,
                    state_sender,
                ));
            }
            DeliveryOutcome::Full => {
                // Backlog full: do not spawn an observer; lock out future uncompleted
                // commits (preserving any already-committed Completed as "handshake
                // succeeded, delivery rejected, connection closed"), clear the cache entry,
                // and close explicitly.
                let _ = flight.try_fail();
                shared.cache.finish(attempt_id, &ephemeral);
                if conn_for_observer.close_reason().is_none() {
                    conn_for_observer.close(0u32.into(), b"");
                }
                #[cfg(test)]
                shared
                    .events
                    .record_rejected_full(attempt_id, conn_for_observer.close_reason());
                drop((conn_for_observer, established, state_sender));
            }
            DeliveryOutcome::ClosedFlag => {
                let _ = flight.try_fail();
                shared.cache.finish(attempt_id, &ephemeral);
                if conn_for_observer.close_reason().is_none() {
                    conn_for_observer.close(0u32.into(), b"");
                }
                #[cfg(test)]
                shared
                    .events
                    .record_rejected_closed_flag(attempt_id, conn_for_observer.close_reason());
                drop((conn_for_observer, established, state_sender));
                break;
            }
            DeliveryOutcome::ClosedChannel => {
                let _ = flight.try_fail();
                shared.cache.finish(attempt_id, &ephemeral);
                if conn_for_observer.close_reason().is_none() {
                    conn_for_observer.close(0u32.into(), b"");
                }
                #[cfg(test)]
                shared
                    .events
                    .record_rejected_closed_channel(attempt_id, conn_for_observer.close_reason());
                drop((conn_for_observer, established, state_sender));
                break;
            }
        }
    }
}

#[cfg(test)]
#[path = "../tests/unit/listener.rs"]
mod tests;
