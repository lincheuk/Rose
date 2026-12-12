//! The Bud server: socket filter, replay cache and accept loop.

use crate::cid::{BudCidGenerator, CidAuthenticator, SERVER_CID_LEN};
use crate::config::{
    BUD_VERSION, BudTransport, MAX_CLIENT_HELLO, MAX_SERVER_SETTINGS, has_empty_initial_source_cid,
};
use crate::congestion::{AckWitness, ClosePass, PathKick};
use crate::crypto;
use crate::flight::{Flight, INITIAL_DCID_LEN, Inserted, Record, ReplayCache, Seen, Verified};
use crate::keys::{Deployment, ServerKeys, UserKey};
use crate::mask::{Mask, Shape};
use crate::noise::{self, Binding, Message1, ServerHandshake};
use crate::packet::{self, BudCipher};
use crate::ports::PortSet;
use crate::quarantine::{Clock, Gate, Quarantine};
use crate::session::{ResetKey, ServerCrypto, TokenKey, decode_payload, unix_seconds_u64};
use crate::socket::{
    Admission, Admit, BudSocket, REPLY_PORTS_CAPACITY, ReplyPorts, SocketCounters,
};
use crate::users::UserIndex;
use crate::wire::{FIXED_BIT, LongHeader, LongType, first_flight_crypto};
use crate::{Error, Result};
use quinn::congestion::ControllerFactory;
use quinn::{Endpoint, EndpointConfig, VarInt};
use quinn_proto::Side;
use quinn_proto::transport_parameters::TransportParameters;
use std::fmt;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant, SystemTime};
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
    /// [`BudListenerConfig::replay_cache_capacity`],
    /// [`BudListenerConfig::startup_quarantine`],
    /// [`BudListenerConfig::replay_cache_per_user`],
    /// [`BudListenerConfig::handshakes_per_user`] and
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
    /// Whether the listener begins with the start-up quarantine: for
    /// [`STARTUP_QUARANTINE`](crate::STARTUP_QUARANTINE) after it was made, on the
    /// monotonic clock and on the wall clock both, it takes no new connection, and
    /// after that only first flights whose timestamps are later than anything a
    /// process before it can have accepted. That is what keeps first flights the
    /// server took before it last started from being taken again: the replay cache
    /// lives in memory and begins empty. The price is that every start, restart and
    /// upgrade leaves the server deaf to new connections for four minutes at
    /// least; without it a replayed first flight makes the server dial the
    /// destination of the flight once more and forward nothing (section 9 of
    /// `PROTOCOL.md`).
    ///
    /// A wall clock that reads more than an hour before the time it read at the
    /// start (an RTC that ran fast, set right since) moves the quarantine's
    /// reference down to it, so that the server does not stay shut until the clock
    /// catches up; [`BudStats::quarantine_reanchors`] counts it. That assumes the
    /// process before ran on a clock that was not ahead of the corrected one.
    pub startup_quarantine: bool,
    /// The most entries one user (one user key) has in the replay cache at a time.
    /// While a user has this many, the user's new connection attempts are dropped,
    /// and counted in [`BudStats::flights_over_quota`]. A flight counts from the
    /// moment it is verified and recorded until its entry expires, five minutes on
    /// a clock that runs forward at least: an expired entry is let go, with the
    /// user id it holds, when the next first flight is recorded. At least 1; above
    /// [`BudListenerConfig::replay_cache_capacity`] it is that. A limit of one user
    /// reserves nothing for the others: the flights of enough users still fill the
    /// cache.
    pub replay_cache_per_user: usize,
    /// The most handshakes one user has in flight at a time: verified first flights
    /// that wait to be accepted or whose handshake runs. While a user has this many,
    /// the user's new connection attempts are dropped, and counted in
    /// [`BudStats::flights_over_quota`]. At least 1; above
    /// [`BudListenerConfig::replay_cache_per_user`] it is that. A handshake stops
    /// counting when it completes or fails, or when its entry expires: with a
    /// [`BudServer`](crate::BudServer) whose handshake timeout is five minutes or
    /// more, a connection that never confirms may stay half open after that.
    pub handshakes_per_user: usize,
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
            .field("startup_quarantine", &self.startup_quarantine)
            .field("replay_cache_per_user", &self.replay_cache_per_user)
            .field("handshakes_per_user", &self.handshakes_per_user)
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
            startup_quarantine: false,
            replay_cache_per_user: DEFAULT_REPLAY_CACHE_PER_USER,
            handshakes_per_user: DEFAULT_HANDSHAKES_PER_USER,
            congestion_selector: None,
            reply_ports_capacity: REPLY_PORTS_CAPACITY,
        }
    }
}

/// The default of [`BudListenerConfig::replay_cache_per_user`].
pub(crate) const DEFAULT_REPLAY_CACHE_PER_USER: usize = 1024;
/// The default of [`BudListenerConfig::handshakes_per_user`].
pub(crate) const DEFAULT_HANDSHAKES_PER_USER: usize = 64;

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
    /// handshake that is still in progress from the address it began at; also a
    /// flight verified at the same time as a copy of it, or one under a connection
    /// id that is on record already.
    pub flights_replayed: u64,
    /// First flights rejected because the hint, the user id or the user key was wrong.
    pub flights_unauthenticated: u64,
    /// First flights dropped because the replay cache was full, or because too many
    /// verified flights waited for their connection.
    pub flights_overflow: u64,
    /// First flights of a user dropped because the user had as many entries in the
    /// replay cache, or as many handshakes in flight, as one user may have
    /// ([`BudListenerConfig::replay_cache_per_user`],
    /// [`BudListenerConfig::handshakes_per_user`]).
    pub flights_over_quota: u64,
    /// First flights dropped by the start-up quarantine: while it ran, and after it
    /// those whose timestamp was below what a process before this one can have
    /// accepted ([`BudListenerConfig::startup_quarantine`]).
    pub flights_quarantined: u64,
    /// Connections QUIC offered that the accept loop ignored without a reply because no
    /// verified first flight stands behind them. This happens for Initial packets that
    /// are addressed to a connection id of a connection that no longer exists (late
    /// retransmissions, replays): quinn offers them before it has authenticated them.
    pub incoming_ignored: u64,
    /// Entries currently held by the replay cache. Expired entries go when the next
    /// first flight is recorded, so until then they are counted here as well.
    pub replay_cache_entries: u64,
    /// Users with entries in the replay cache, counted as
    /// [`BudStats::replay_cache_entries`] are.
    pub replay_cache_users: u64,
    /// 1 while the start-up quarantine runs, 0 otherwise. Summed over listeners: the
    /// listeners whose quarantine runs.
    pub quarantined: u64,
    /// Times the start-up quarantine moved its reference down to a wall clock that
    /// read more than an hour before it ([`BudListenerConfig::startup_quarantine`]).
    pub quarantine_reanchors: u64,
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
    over_quota: AtomicU64,
    quarantined: AtomicU64,
    ignored: AtomicU64,
}

/// State shared by the socket filter, the handshake sessions and the accept loop.
pub(crate) struct ServerShared {
    pub(crate) keys: ServerKeys,
    pub(crate) deployment: Deployment,
    pub(crate) cache: ReplayCache,
    pub(crate) accept_zero_rtt: bool,
    /// The users. A lookup takes the table as it is and lets go of the lock before
    /// anything else; [`BudListener::set_users`] puts a new one in its place.
    users: RwLock<Arc<UserIndex>>,
    /// The start-up quarantine, when the listener has one.
    quarantine: Option<Quarantine>,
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
}

impl ServerShared {
    /// The user table as it is now.
    fn users(&self) -> Arc<UserIndex> {
        self.users.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// The checks of section 4.4 for a datagram that would start a new connection, in
    /// order of increasing cost. Only a datagram that passes all of them reaches quinn,
    /// as a first flight ([`Admit::FirstFlight`]).
    fn admit_first_flight(
        &self,
        datagram: &[u8],
        header: &LongHeader<'_>,
        remote: SocketAddr,
    ) -> Admit {
        let now = Instant::now();
        let wall = unix_seconds_u64(SystemTime::now());
        self.admit_first_flight_at(datagram, header, remote, now, wall)
    }

    /// [`ServerShared::admit_first_flight`] at the time `now`, with `wall` seconds on
    /// the clock that timestamps are compared with (`None`: that clock gives no time).
    fn admit_first_flight_at(
        &self,
        datagram: &[u8],
        header: &LongHeader<'_>,
        remote: SocketAddr,
        now: Instant,
        wall: Option<u64>,
    ) -> Admit {
        // Timestamps are 32 bits on the wire; the replay cache compares with those.
        let wall32 = wall.map(|wall| wall as u32);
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

        // 1. Decrypt the Initial packet with the keys derived from the deployment key.
        let mut scratch = datagram[..header.packet_len].to_vec();
        let Some((number, frames)) =
            packet::open_client_initial(&self.deployment, &dcid, &mut scratch, header.pn_offset)
        else {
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
        let Some(seconds) =
            wall.filter(|seconds| noise::timestamp_fresh(message.timestamp, *seconds as u32))
        else {
            counters.stale.fetch_add(1, Ordering::Relaxed);
            return Admit::Drop;
        };

        // 2a. The start-up quarantine. It looks at nothing but the time and the
        // timestamp, so it costs a flight of a user what it costs anybody's.
        if let Some(quarantine) = &self.quarantine
            && quarantine.gate(message.timestamp, seconds) != Gate::Open
        {
            counters.quarantined.fetch_add(1, Ordering::Relaxed);
            return Admit::Drop;
        }

        // 3. Replay cache: nothing is recorded, but the packet number of a flight
        // that is sent again is noted.
        match self.cache.check(
            &message.ephemeral,
            &dcid,
            remote,
            &crypto_stream,
            number,
            now,
        ) {
            Seen::New => {}
            // QUIC retransmitting its own first flight: quinn deduplicates by packet
            // number. So does the table of reply ports, in its way: a flight that
            // comes again under a number it came under before is a copy of an
            // earlier datagram, which anybody can send to any port, and says
            // nothing about where the client is.
            Seen::Retransmission { fresh } => return Admit::FirstFlight { fresh },
            // Also a flight on record that is sent again from another address while
            // its handshake runs: see `admit_long` on 0-RTT packets.
            Seen::Replay => {
                counters.replayed.fetch_add(1, Ordering::Relaxed);
                return Admit::Drop;
            }
        }

        // 4. (Retry under load would go here; not implemented.)

        // 5. X25519, hint, user key. The table is taken once, before and outside the
        // X25519 operation, and the same way for every user id; the key is found
        // at the same cost whether the id is anybody's (`UserIndex::resolve`), and
        // the user is only looked at once message 1 has opened under the key.
        let users = self.users();
        let binding = Binding::Stealth {
            timestamp: message.timestamp,
        };
        let read = ServerHandshake::read_resolved(&self.keys, &message, binding, |uid| {
            users.resolve(uid, &self.stand_in)
        });
        let Ok((handshake, index)) = read else {
            counters.unauthenticated.fetch_add(1, Ordering::Relaxed);
            return Admit::Drop;
        };
        let user = users.user(index).clone();
        drop(users);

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
        // 7. The replay cache, which also charges the flight to its user: here, and
        // nowhere before, once everything above found the flight right.
        let refused = match self.cache.insert(record, now, wall32) {
            Inserted::Yes => None,
            // A flight with a key that is on record: the same flight verified twice
            // at once, or another flight under a connection id on record.
            Inserted::Duplicate => Some(&counters.replayed),
            Inserted::UserQuota | Inserted::UserInFlight => Some(&counters.over_quota),
            Inserted::Full | Inserted::PendingFull => Some(&counters.overflow),
        };
        if let Some(counter) = refused {
            counter.fetch_add(1, Ordering::Relaxed);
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
                .is_ok_and(|dcid| self.cache.begun_by(&dcid, remote, Instant::now())),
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

/// A connection whose first flight was verified.
///
/// It is yielded as soon as handshake message 1 has been authenticated, before the
/// handshake completes: streams and datagrams the client sent as 0-RTT data are readable
/// right away. Until [`BudIncoming::handshake_confirmed`] resolves, that data may be a
/// replay of an earlier connection attempt if the server lost its replay cache (restart),
/// so only idempotent requests should be acted upon before then.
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
        Self::from_sockets(sockets, config)
    }

    /// Starts serving on already bound UDP sockets as one listener; see
    /// [`BudListener::bind_ports`]. The sockets should differ in their port only. The
    /// first one names the listener ([`BudListener::local_addr`]). Must be called inside
    /// a Tokio runtime.
    pub fn from_sockets(
        sockets: Vec<std::net::UdpSocket>,
        config: BudListenerConfig,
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
        if config.replay_cache_per_user == 0 || config.handshakes_per_user == 0 {
            return Err(Error::Config(
                "replay_cache_per_user and handshakes_per_user must be non-zero",
            ));
        }
        // Every controller of the endpoint lets the packet of [`BudListener::close`]
        // past a full window.
        let pass = Arc::new(ClosePass::default());
        let mut transport = config.transport.clone();
        transport.congestion = Some(pass.wrap(transport.congestion.take()));
        let transport = Arc::new(transport.build()?);
        let users = UserIndex::build(config.users, &config.keys.public_key())?;
        let deployment = Deployment::new(&config.keys.public_key());
        let quarantine = config.startup_quarantine.then(|| {
            Quarantine::new(
                Instant::now(),
                unix_seconds_u64(SystemTime::now()),
                Clock::System,
            )
        });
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
                config.replay_cache_per_user,
                config.handshakes_per_user,
            ),
            accept_zero_rtt: config.accept_zero_rtt,
            users: RwLock::new(Arc::new(users)),
            quarantine,
            settings: config.settings,
            cid: cid.clone(),
            stand_in: Zeroizing::new(crypto::random_array()),
            replies: replies.clone(),
            counters: FilterCounters::default(),
            closed: AtomicBool::new(false),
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
    ///
    /// The replay cache keeps the entries of a removed user, which go on blocking
    /// replays of that user's first flights until they expire, and with them what
    /// they count against the user.
    pub fn set_users(&self, users: Vec<BudUser>) -> Result<()> {
        let index = UserIndex::build(users, &self.server_public_key())?;
        self.set_index(Arc::new(index));
        Ok(())
    }

    /// Puts `index` in place of the user table: one built for this listener's key.
    pub(crate) fn set_index(&self, index: Arc<UserIndex>) {
        match &self.flavor {
            Flavor::Stealth(shared) => {
                // The table given up is wiped as it goes, which takes a while for a
                // large one: not while the lock keeps lookups waiting.
                let old = std::mem::replace(
                    &mut *shared.users.write().unwrap_or_else(|e| e.into_inner()),
                    index,
                );
                drop(old);
            }
            #[cfg(feature = "h3")]
            Flavor::H3(shared) => shared.set_index(index),
        }
    }

    /// The listener's server public key.
    fn server_public_key(&self) -> crate::ServerPublicKey {
        match &self.flavor {
            Flavor::Stealth(shared) => shared.keys.public_key(),
            #[cfg(feature = "h3")]
            Flavor::H3(shared) => shared.server_public_key(),
        }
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
        let quarantined = shared.quarantine.as_ref().is_some_and(Quarantine::holds);
        let (entries, users) = shared.cache.counts();
        BudStats {
            flights_accepted: filter.accepted.load(Ordering::Relaxed),
            flights_malformed: filter.malformed.load(Ordering::Relaxed),
            flights_stale: filter.stale.load(Ordering::Relaxed),
            flights_replayed: filter.replayed.load(Ordering::Relaxed),
            flights_unauthenticated: filter.unauthenticated.load(Ordering::Relaxed),
            flights_overflow: filter.overflow.load(Ordering::Relaxed),
            flights_over_quota: filter.over_quota.load(Ordering::Relaxed),
            flights_quarantined: filter.quarantined.load(Ordering::Relaxed),
            incoming_ignored: filter.ignored.load(Ordering::Relaxed),
            replay_cache_entries: entries as u64,
            replay_cache_users: users as u64,
            quarantined: u64::from(quarantined),
            quarantine_reanchors: shared.quarantine.as_ref().map_or(0, Quarantine::reanchors),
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
}

impl Drop for BudListener {
    /// Dropping the listener stops new connections from being accepted. Connections that
    /// were already handed out keep working until they are closed.
    ///
    /// In the HTTP/3 appearance the connections that have not authenticated are
    /// closed, and the TCP fallback with its connections ends.
    fn drop(&mut self) {
        self.stop();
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
        let transport = transport.build().ok()?;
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
        let Some((ephemeral, flight)) = shared.cache.begin_accept(&dcid, Instant::now()) else {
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
                shared.cache.finish(&ephemeral);
                continue;
            }
        };
        let (state_sender, state) = watch::channel(HandshakeState::Pending);
        let watched = path_kick
            .as_ref()
            .map(|watch| (watch.kick.clone(), watch.socket.clone()));
        let connection = match connecting.into_0rtt() {
            Ok((connection, established)) => {
                let shared = shared.clone();
                let flight = flight.clone();
                tokio::spawn(async move {
                    // Resolves when the handshake completes or the connection is lost,
                    // and does not say which (on a server its value is always
                    // `false`). The session does: it has accepted the client's finish
                    // tag or it has not. A Handshake packet that authenticated is not
                    // enough, since a connection can be lost after one that carried
                    // something else.
                    established.await;
                    shared.cache.finish(&ephemeral);
                    let confirmed = flight.is_complete();
                    if let Some((kick, socket)) = watched.filter(|_| confirmed) {
                        confirm_path(&kick, &socket, flight.remote);
                    }
                    let _ = state_sender.send(if confirmed {
                        HandshakeState::Confirmed
                    } else {
                        HandshakeState::Failed
                    });
                });
                connection
            }
            // quinn always grants 0.5-RTT access on the server side; if that ever changes,
            // give the connection up rather than hand out something half-working.
            Err(_) => {
                shared.cache.finish(&ephemeral);
                continue;
            }
        };
        let incoming = BudIncoming {
            connection,
            user: flight.user.clone(),
            client_hello: flight.client_hello.clone(),
            zero_rtt: shared.accept_zero_rtt,
            cipher: flight.cipher,
            remote_address: flight.remote,
            path_kick,
            state,
        };
        match sender.try_send(incoming) {
            Ok(()) => {}
            // Backlog full: dropping the value closes the connection, which has
            // nothing of the application's to send yet.
            Err(mpsc::error::TrySendError::Full(_)) => {}
            Err(mpsc::error::TrySendError::Closed(_)) => break,
        }
    }
}

#[cfg(test)]
#[path = "../tests/unit/listener.rs"]
mod tests;
