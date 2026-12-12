//! The Bud proxy server: TCP relay on bidirectional streams and UDP relay on QUIC
//! datagrams, on top of the transport's [`BudListener`].

use crate::budget::DatagramBudget;
use crate::congestion::{
    BrutalFactory, CongestionControl, bbr_factory, cubic_factory, is_configurable_rate,
};
use crate::listener::{
    BudIncoming, BudListener, BudListenerConfig, BudStats, BudUser, CongestionSelector,
    DEFAULT_HANDSHAKES_PER_USER, DEFAULT_REPLAY_CACHE_PER_USER, Follow, MAX_LISTEN_PORTS,
    ServerAppearance, ServerSettings,
};
use crate::ports::PortSet;
use crate::protocol::{
    DEFAULT_FLOW_TABLE_SIZE, FEATURE_UDP, Hello, MAX_FLOW_TABLE_SIZE, MAX_PADDING, Settings,
    Status, encode_tcp_response, random_padding, read_tcp_request,
};
use crate::quic::QuicPolicy;
use crate::stream::relay;
use crate::udp::{Direction, FlowKey, Mux, UdpCounters, UdpStats};
use crate::users::UserIndex;
use crate::{BudTransport, Error, Result, ServerKeys};
use bytes::Bytes;
use rose_core::udp::canonical_address;
use rose_core::{
    DefaultDialer, Destination, Dialer, Endpoint, SessionContext, with_optional_timeout,
};
use std::collections::HashMap;
use std::fmt;
use std::future::Future;
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock, Weak};
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;
use tokio::sync::{Semaphore, watch};

/// How long a stream may take to deliver its request.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
/// How long connections get to finish after a graceful shutdown was requested.
const SHUTDOWN_GRACE: Duration = Duration::from_secs(3);
/// Name resolutions for UDP destinations running at once, per connection.
const MAX_CONCURRENT_RESOLVES: usize = 32;
/// Resolved UDP destinations remembered per connection.
const MAX_ROUTES: usize = 4096;
/// How often idle UDP sessions and flows are collected.
const REAP_INTERVAL: Duration = Duration::from_secs(10);
/// After a client's address changed, the server on several ports looks at it again
/// this often,
const PATH_LOOK: Duration = Duration::from_secs(1);
/// and this many times: quinn goes back to the address before when the new one is
/// not verified within three probe timeouts, which are seconds on a slow path. An
/// address that is the same at every one of these looks counts as the client's
/// own. Where three probe timeouts are longer than these looks (a round trip of
/// seconds), quinn's return comes after that and is heard all the same.
const PATH_LOOKS: u32 = 30;

/// Configuration of a [`BudServer`].
#[derive(Clone, Debug)]
pub struct BudServerConfig {
    /// What the server looks like from outside. In the HTTP/3 appearance the server
    /// listens on one port ([`BudServerConfig::hop_ports`] has to be `None`), there
    /// is no data before the handshake ([`BudServerConfig::accept_zero_rtt`] says
    /// nothing), and with [`crate::H3ServerConfig::tcp_fallback`] the TCP port of the
    /// same number is bound as well.
    pub appearance: ServerAppearance,
    /// The UDP address to listen on.
    pub listen: Endpoint,
    /// More UDP ports of the same address to listen on, for clients that change port
    /// (port hopping). A connection is not bound to a port: each client is answered
    /// from the port it was last heard on. Together with the port of
    /// [`BudServerConfig::listen`] at most
    /// [`MAX_LISTEN_PORTS`](crate::MAX_LISTEN_PORTS).
    pub hop_ports: Option<PortSet>,
    /// The server's static key pair.
    pub keys: ServerKeys,
    /// The users allowed to connect. [`BudUser::send_rate_limit`] caps the Brutal rate of
    /// a user's connections.
    pub users: Vec<BudUser>,
    /// Transport tuning: idle timeout (180 s), windows (16 MiB per stream, 128 MiB per
    /// connection), initial RTT. A congestion controller set here overrides
    /// [`BudServerConfig::congestion`] for connections that do not use Brutal.
    pub transport: BudTransport,
    /// Whether requests sent with the client's first flight are accepted.
    pub accept_zero_rtt: bool,
    /// Congestion control of the server's sending direction.
    ///
    /// With [`CongestionControl::Brutal`] a connection is sent to at the receive rate
    /// its client declared, capped by [`BudServerConfig::max_send_rate`] and the user's
    /// limit, and paced at [`MIN_BRUTAL_RATE`](crate::MIN_BRUTAL_RATE) if that is less.
    /// A client that declared nothing is served with BBR and is not rate
    /// limited: the two limits cap declared rates, they are not targets, because a
    /// fixed rate that the path to a client cannot carry would only be lost on the
    /// way. With Cubic or BBR, declared rates and both limits are ignored.
    pub congestion: CongestionControl,
    /// Upper bound in bytes per second for the Brutal rate of any connection. Without
    /// effect on connections that do not run Brutal. At least
    /// [`MIN_BRUTAL_RATE`](crate::MIN_BRUTAL_RATE); `Some(0)` is no bound.
    pub max_send_rate: Option<u64>,
    /// The server's receive rate in bytes per second, announced to clients as the cap of
    /// their Brutal rate. `0` announces nothing; otherwise at least
    /// [`MIN_BRUTAL_RATE`](crate::MIN_BRUTAL_RATE).
    pub recv_rate: u64,
    /// Whether UDP is relayed.
    pub udp_enabled: bool,
    /// Flow identifiers accepted from each client (the receive table size).
    pub flow_table_size: u32,
    /// The advice given to clients on QUIC flows inside the tunnel.
    pub quic_advice: QuicPolicy,
    /// Limit for connecting to a TCP destination.
    pub dial_timeout: Option<Duration>,
    /// How long a client gets to prove that its first flight is not a replay. Until
    /// then, destinations are dialled but no client data is forwarded.
    pub handshake_timeout: Duration,
    /// Idle time after which a UDP session (and its outbound socket) is dropped.
    pub udp_idle_timeout: Duration,
    /// UDP sessions one connection may have at once. One more evicts the session that
    /// was idle the longest.
    pub max_udp_sessions: usize,
    /// Responses are padded with a random number of bytes up to this (at most
    /// [`MAX_PADDING`](crate::protocol::MAX_PADDING)).
    pub response_padding: u16,
    /// Size of the transport's replay cache.
    pub replay_cache_capacity: usize,
    /// Whether each listener begins with the start-up quarantine; see
    /// [`BudListenerConfig::startup_quarantine`]. Not in the HTTP/3 appearance, which
    /// has no replay cache to lose.
    pub startup_quarantine: bool,
    /// See [`BudListenerConfig::replay_cache_per_user`]. At least 1.
    pub replay_cache_per_user: usize,
    /// See [`BudListenerConfig::handshakes_per_user`]. At least 1. It bounds the
    /// connections of one user that are half open at a time only while
    /// [`BudServerConfig::handshake_timeout`] is less than five minutes.
    pub handshakes_per_user: usize,
}

impl BudServerConfig {
    /// Every port the server listens on, the port of [`BudServerConfig::listen`] first.
    pub fn listen_ports(&self) -> PortSet {
        let first = PortSet::single(self.listen.port);
        match &self.hop_ports {
            Some(ports) => first.union(ports),
            None => first,
        }
    }

    /// Sets the additional ports to listen on; see [`BudServerConfig::hop_ports`].
    pub fn with_hop_ports(mut self, ports: Option<PortSet>) -> Self {
        self.hop_ports = ports;
        self
    }

    pub fn new(listen: Endpoint, keys: ServerKeys, users: Vec<BudUser>) -> Self {
        Self {
            appearance: ServerAppearance::Stealth,
            listen,
            hop_ports: None,
            keys,
            users,
            transport: BudTransport::server_default(),
            accept_zero_rtt: true,
            congestion: CongestionControl::default(),
            max_send_rate: None,
            recv_rate: 0,
            udp_enabled: true,
            flow_table_size: DEFAULT_FLOW_TABLE_SIZE,
            quic_advice: QuicPolicy::Auto,
            dial_timeout: Some(Duration::from_secs(10)),
            handshake_timeout: Duration::from_secs(10),
            udp_idle_timeout: Duration::from_secs(60),
            max_udp_sessions: 256,
            response_padding: 0,
            replay_cache_capacity: 1 << 18,
            startup_quarantine: false,
            replay_cache_per_user: DEFAULT_REPLAY_CACHE_PER_USER,
            handshakes_per_user: DEFAULT_HANDSHAKES_PER_USER,
        }
    }

    /// Sets [`BudServerConfig::appearance`].
    pub fn with_appearance(mut self, appearance: ServerAppearance) -> Self {
        self.appearance = appearance;
        self
    }

    pub fn with_congestion(mut self, congestion: CongestionControl) -> Self {
        self.congestion = congestion;
        self
    }

    pub fn with_max_send_rate(mut self, bytes_per_second: Option<u64>) -> Self {
        self.max_send_rate = bytes_per_second;
        self
    }

    pub fn with_recv_rate(mut self, bytes_per_second: u64) -> Self {
        self.recv_rate = bytes_per_second;
        self
    }

    pub fn with_udp_enabled(mut self, enabled: bool) -> Self {
        self.udp_enabled = enabled;
        self
    }

    pub fn with_accept_zero_rtt(mut self, accept: bool) -> Self {
        self.accept_zero_rtt = accept;
        self
    }

    pub fn with_dial_timeout(mut self, timeout: Option<Duration>) -> Self {
        self.dial_timeout = timeout;
        self
    }

    pub fn with_udp_idle_timeout(mut self, timeout: Duration) -> Self {
        self.udp_idle_timeout = timeout;
        self
    }

    pub fn with_quic_advice(mut self, advice: QuicPolicy) -> Self {
        self.quic_advice = advice;
        self
    }

    /// Sets [`BudServerConfig::startup_quarantine`].
    pub fn with_startup_quarantine(mut self, quarantine: bool) -> Self {
        self.startup_quarantine = quarantine;
        self
    }

    /// Sets [`BudServerConfig::replay_cache_per_user`].
    pub fn with_replay_cache_per_user(mut self, entries: usize) -> Self {
        self.replay_cache_per_user = entries;
        self
    }

    /// Sets [`BudServerConfig::handshakes_per_user`].
    pub fn with_handshakes_per_user(mut self, handshakes: usize) -> Self {
        self.handshakes_per_user = handshakes;
        self
    }
}

/// The most Brutal ever sends at, whatever a client declares and whatever the limits
/// say: 10 Gbit/s, in bytes per second. A sanity bound on a number that comes from the
/// peer.
pub(crate) const MAX_BRUTAL_RATE: u64 = 1_250_000_000;

/// The rate a connection is sent to under Brutal: the client's declared receive rate,
/// capped by the server-wide and the per-user limit and by [`MAX_BRUTAL_RATE`]. `None`
/// when the client declared
/// nothing: a limit says what a connection may get at most, not what its path carries,
/// and sending at it regardless would lose on the way whatever the path cannot carry.
pub(crate) fn brutal_send_rate(
    declared: u64,
    server_limit: Option<u64>,
    user_limit: Option<u64>,
) -> Option<u64> {
    if declared == 0 {
        return None;
    }
    [Some(declared), server_limit, user_limit]
        .into_iter()
        .flatten()
        .filter(|rate| *rate > 0)
        .min()
        .map(|rate| rate.min(MAX_BRUTAL_RATE))
}

struct Inner<D> {
    config: BudServerConfig,
    users: RwLock<Vec<BudUser>>,
    dialer: Arc<D>,
    listeners: Mutex<Vec<Weak<BudListener>>>,
    relays: Mutex<Vec<Weak<UdpRelay<D>>>>,
}

/// Async Tokio pure-Rust Bud proxy server.
pub struct BudServer<D: Dialer = DefaultDialer> {
    inner: Arc<Inner<D>>,
}

impl<D: Dialer> Clone for BudServer<D> {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
        }
    }
}

impl<D: Dialer> fmt::Debug for BudServer<D> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BudServer")
            .field("listen", &self.inner.config.listen)
            .finish_non_exhaustive()
    }
}

impl BudServer<DefaultDialer> {
    pub fn new(config: BudServerConfig) -> Result<Self> {
        let dial_timeout = config.dial_timeout;
        Self::with_dialer(config, DefaultDialer::new(dial_timeout))
    }
}

impl<D: Dialer + 'static> BudServer<D> {
    pub fn with_dialer(config: BudServerConfig, dialer: D) -> Result<Self> {
        if config.users.is_empty() {
            return Err(Error::MissingUsers);
        }
        if config.flow_table_size > MAX_FLOW_TABLE_SIZE {
            return Err(Error::Config("flow_table_size exceeds MAX_FLOW_TABLE_SIZE"));
        }
        if config.max_udp_sessions == 0 || config.handshake_timeout.is_zero() {
            return Err(Error::Config(
                "max_udp_sessions and handshake_timeout must be non-zero",
            ));
        }
        if u64::from(config.response_padding) > MAX_PADDING {
            return Err(Error::Config("response_padding exceeds MAX_PADDING"));
        }
        if !is_configurable_rate(config.max_send_rate.unwrap_or(0)) {
            return Err(Error::Config(
                "max_send_rate: the lowest rate is 0.525 Mbit/s (65536 bytes per second)",
            ));
        }
        if !is_configurable_rate(config.recv_rate) {
            return Err(Error::Config(
                "recv_rate: the lowest rate is 0.525 Mbit/s (65536 bytes per second)",
            ));
        }
        if config.hop_ports.is_some() && config.listen.port == 0 {
            // Port 0 asks the system for any port; next to a port set there is no
            // such thing, and the set would be extended by a port nobody chose.
            return Err(Error::Config(
                "hop_ports needs a listening port other than 0",
            ));
        }
        #[cfg(feature = "h3")]
        if let ServerAppearance::H3(h3) = &config.appearance {
            if config.hop_ports.is_some() {
                return Err(Error::Config(
                    "the HTTP/3 appearance listens on one port: no hop_ports",
                ));
            }
            h3.validate()?;
        }
        // The limits of the replay cache mean nothing in the HTTP/3 appearance, and
        // are not looked at there.
        if matches!(config.appearance, ServerAppearance::Stealth)
            && (config.replay_cache_per_user == 0 || config.handshakes_per_user == 0)
        {
            return Err(Error::Config(
                "replay_cache_per_user and handshakes_per_user must be non-zero",
            ));
        }
        // Now rather than when the first listener is bound.
        crate::users::validate(&config.users, &config.keys.public_key())?;
        if config.listen_ports().len() > MAX_LISTEN_PORTS {
            return Err(Error::Config(
                "more than 1024 listening ports; for a larger set listen on one port and \
                 redirect the others to it with a firewall rule",
            ));
        }
        let users = config.users.clone();
        Ok(Self {
            inner: Arc::new(Inner {
                config,
                users: RwLock::new(users),
                dialer: Arc::new(dialer),
                listeners: Mutex::new(Vec::new()),
                relays: Mutex::new(Vec::new()),
            }),
        })
    }

    /// Replaces the set of users, for this server's listeners and for future ones.
    /// Established connections are not affected. A user who is removed keeps the
    /// server public key: see [`BudListener::set_users`] on what that means when the
    /// user is removed for being no longer trusted.
    pub fn update_users(&self, users: Vec<BudUser>) -> Result<()> {
        // Built, and so checked, before any listener gets it, and before the lock
        // is taken: a table of many users takes a while, and binding waits for that
        // lock. Every listener of the server has its key, and takes the same table.
        let index = Arc::new(UserIndex::build(
            users.clone(),
            &self.inner.config.keys.public_key(),
        )?);
        let mut listeners = self
            .inner
            .listeners
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        listeners.retain(|listener| listener.strong_count() > 0);
        for listener in listeners.iter().filter_map(Weak::upgrade) {
            listener.set_index(index.clone());
        }
        *self.inner.users.write().unwrap_or_else(|e| e.into_inner()) = users;
        Ok(())
    }

    /// The settings every client receives in handshake message 2.
    fn settings(&self) -> Settings {
        let config = &self.inner.config;
        Settings {
            udp: config.udp_enabled,
            rx_rate: config.recv_rate,
            flow_table_size: config.flow_table_size,
            quic: config.quic_advice,
        }
    }

    /// The transport configuration this server listens with.
    fn listener_config(&self) -> BudListenerConfig {
        let config = &self.inner.config;
        let users = self
            .inner
            .users
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let mut listener = BudListenerConfig::new(config.keys.clone(), users);
        listener.appearance = config.appearance.clone();
        listener.transport = config.transport.clone();
        if config.congestion == CongestionControl::Brutal {
            // Clients of a Brutal server usually send with Brutal too, at a rate of
            // their own choosing; the server is not told which controller they run.
            listener.transport = listener.transport.towards_declared_rate();
        }
        if listener.transport.congestion.is_none() {
            listener.transport.congestion = Some(match config.congestion {
                CongestionControl::Cubic => cubic_factory(),
                // Under Brutal, connections whose client declared no rate run BBR.
                CongestionControl::Bbr | CongestionControl::Brutal => bbr_factory(),
            });
        }
        listener.settings = ServerSettings::Static(self.settings().encode());
        listener.accept_zero_rtt = config.accept_zero_rtt;
        listener.replay_cache_capacity = config.replay_cache_capacity;
        listener.startup_quarantine = config.startup_quarantine;
        listener.replay_cache_per_user = config.replay_cache_per_user;
        listener.handshakes_per_user = config.handshakes_per_user;
        if config.congestion == CongestionControl::Brutal {
            let server_limit = config.max_send_rate;
            let selector: CongestionSelector = Arc::new(move |user, client_hello| {
                let declared = Hello::decode(client_hello).map_or(0, |hello| hello.rx_rate);
                let rate = brutal_send_rate(declared, server_limit, user.send_rate_limit)?;
                Some(BrutalFactory::new(rate))
            });
            listener.congestion_selector = Some(selector);
        }
        listener
    }

    /// Binds the UDP socket on [`BudServerConfig::listen`], and one for every port of
    /// [`BudServerConfig::hop_ports`].
    pub async fn bind(&self) -> Result<Arc<BudListener>> {
        let config = &self.inner.config;
        let address = config.listen.resolve().await.map_err(Error::Core)?;
        #[cfg(feature = "h3")]
        if matches!(config.appearance, ServerAppearance::H3(_)) {
            // With the TCP port of the fallback, when the appearance has one.
            let listener = BudListener::bind(address, self.listener_config())?;
            return Ok(self.register(Arc::new(listener)));
        }
        if config.hop_ports.is_none() {
            return self.bind_socket(std::net::UdpSocket::bind(address)?);
        }
        let ports = PortSet::single(address.port()).union(&config.listen_ports());
        let listener = BudListener::bind_ports(address.ip(), &ports, self.listener_config())?;
        Ok(self.register(Arc::new(listener)))
    }

    /// Starts listening on an already bound UDP socket.
    pub fn bind_socket(&self, socket: std::net::UdpSocket) -> Result<Arc<BudListener>> {
        let listener = Arc::new(BudListener::from_socket(socket, self.listener_config())?);
        Ok(self.register(listener))
    }

    /// Starts listening on already bound UDP sockets as one listener; see
    /// [`BudListener::from_sockets`].
    pub fn bind_sockets(&self, sockets: Vec<std::net::UdpSocket>) -> Result<Arc<BudListener>> {
        let listener = Arc::new(BudListener::from_sockets(sockets, self.listener_config())?);
        Ok(self.register(listener))
    }

    /// Starts listening in the HTTP/3 appearance on an already bound UDP socket, and
    /// with the HTTPS fallback on an already bound TCP listener if one is given; see
    /// [`BudListener::from_h3_sockets`].
    #[cfg(feature = "h3")]
    pub fn bind_h3_sockets(
        &self,
        udp: std::net::UdpSocket,
        tcp: Option<std::net::TcpListener>,
    ) -> Result<Arc<BudListener>> {
        let listener = BudListener::from_h3_sockets(udp, tcp, self.listener_config())?;
        Ok(self.register(Arc::new(listener)))
    }

    fn register(&self, listener: Arc<BudListener>) -> Arc<BudListener> {
        self.inner
            .listeners
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(Arc::downgrade(&listener));
        listener
    }

    /// Binds and serves until the listener is closed.
    pub async fn serve(&self) -> Result<()> {
        let listener = self.bind().await?;
        self.serve_listener(listener).await
    }

    /// Same as [`BudServer::serve`].
    pub async fn run(&self) -> Result<()> {
        self.serve().await
    }

    /// Binds and serves until `shutdown` resolves, then closes every connection and
    /// gives the endpoint a moment to tell the clients.
    pub async fn run_until(&self, shutdown: impl Future<Output = ()>) -> Result<()> {
        let listener = self.bind().await?;
        self.serve_listener_until(listener, shutdown).await
    }

    /// Serves the connections of `listener` until it is closed.
    pub async fn serve_listener(&self, listener: Arc<BudListener>) -> Result<()> {
        while let Some(incoming) = listener.accept().await {
            let server = self.clone();
            tokio::spawn(async move {
                let _ = server.serve_connection(incoming).await;
            });
        }
        Ok(())
    }

    /// Serves the connections of `listener` until `shutdown` resolves, then closes the
    /// listener with every connection and waits briefly for the endpoint to drain.
    pub async fn serve_listener_until(
        &self,
        listener: Arc<BudListener>,
        shutdown: impl Future<Output = ()>,
    ) -> Result<()> {
        tokio::select! {
            result = self.serve_listener(listener.clone()) => result,
            () = shutdown => {
                listener.close(0u32.into(), b"shutdown");
                let _ = tokio::time::timeout(SHUTDOWN_GRACE, listener.endpoint().wait_idle()).await;
                Ok(())
            }
        }
    }

    /// Serves one connection until it closes.
    pub async fn serve_connection(&self, mut incoming: BudIncoming) -> Result<()> {
        let config = &self.inner.config;
        let connection = incoming.connection.clone();
        let path_watch = incoming.path_kick.take();
        let hello = Hello::decode(&incoming.client_hello).unwrap_or_default();
        let context = SessionContext {
            peer: Some(incoming.remote_address),
            user: Some(incoming.user.name.clone()),
        };

        // Data sent with the first flight may be a replay until the client has shown
        // that it is live. Destinations are dialled right away, but nothing a client
        // sent is forwarded before that.
        let (confirmed_tx, confirmed) = watch::channel(None::<bool>);
        let handshake_timeout = config.handshake_timeout;
        let confirming = connection.clone();
        tokio::spawn(async move {
            let live = tokio::time::timeout(handshake_timeout, incoming.handshake_confirmed())
                .await
                .unwrap_or(false);
            if !live {
                confirming.close(0u32.into(), b"");
            }
            let _ = confirmed_tx.send(Some(live));
        });

        let udp = (config.udp_enabled && hello.features & FEATURE_UDP != 0).then(|| {
            let relay = UdpRelay::new(
                connection.clone(),
                self.inner.dialer.clone(),
                context.clone(),
                Mux::new(
                    config.flow_table_size,
                    hello.flow_table_size,
                    Arc::new(UdpCounters::default()),
                ),
                config.udp_idle_timeout,
                config.max_udp_sessions,
            );
            let mut relays = self.inner.relays.lock().unwrap_or_else(|e| e.into_inner());
            relays.retain(|relay| relay.strong_count() > 0);
            relays.push(Arc::downgrade(&relay));
            relay
        });
        let datagrams = match udp.clone() {
            Some(relay) => {
                let mut confirmed = confirmed.clone();
                tokio::spawn(async move {
                    if !wait_confirmed(&mut confirmed).await {
                        return;
                    }
                    relay.run().await;
                })
            }
            // Without a relay nobody reads datagrams, and a client with a port set
            // sends its probes whether or not UDP is relayed: read and discard.
            None => {
                let connection = connection.clone();
                tokio::spawn(async move { while connection.read_datagram().await.is_ok() {} })
            }
        };

        // A client that is heard on another port than before left a port that stopped
        // carrying one direction. A probe goes after the packets the kick let out: its
        // acknowledgement tells this side what of its own was lost on the old port,
        // also when it has nothing more to send (section 15.2 of `PROTOCOL.md`).
        // The same kick comes for a packet of the client that only the keys of
        // before a key update of this side open (`crate::packet`): the probe is
        // then the packet under the new keys that the client waits for.
        //
        // The reply table knows the client by its address. quinn follows a client
        // whose address changes without a word to the application; its controllers
        // hear of it (`PathKick::path_changes`), and the table is told here. quinn
        // changes to an address before it has verified it and comes back when the
        // verification fails, three probe timeouts later; it drops the controller
        // of the path it leaves then, which is heard here as well. An address
        // counts as the client's own once it is still the same after a number of
        // looks, one per second. On a path so slow that quinn takes longer than
        // those looks to give an address up, the table takes that address for the
        // client's until quinn comes back, and follows it back then. The address
        // is also looked at again for as long as the table could not be told of
        // the connection, for the others it knows at the client's address; that
        // can be so from the first flight on.
        let moved = path_watch.map(|mut watch| {
            let kick = watch.kick.clone();
            let connection = connection.clone();
            tokio::spawn(async move {
                let mut looks = 0;
                let mut looked = false;
                loop {
                    let held = match watch.follow(connection.remote_address()) {
                        Follow::Moved => {
                            looks = PATH_LOOKS;
                            false
                        }
                        Follow::Held => true,
                        Follow::Same => {
                            if looked && looks > 0 {
                                looks -= 1;
                                if looks == 0 {
                                    watch.settle();
                                }
                            }
                            false
                        }
                    };
                    looked = tokio::select! {
                        _ = kick.kicked() => {
                            if connection.send_datagram(crate::udp::probe()).is_err()
                                && connection.close_reason().is_some()
                            {
                                return;
                            }
                            false
                        }
                        _ = kick.path_changes() => false,
                        _ = tokio::time::sleep(PATH_LOOK), if looks > 0 || held => true,
                    };
                }
            })
        });

        while let Ok((send, recv)) = connection.accept_bi().await {
            let server = self.clone();
            let context = context.clone();
            let confirmed = confirmed.clone();
            tokio::spawn(async move {
                server.handle_stream(send, recv, context, confirmed).await;
            });
        }

        // The relay is shut before its task is stopped: from here on nothing may bind
        // a socket for this connection any more, whatever is still in flight.
        if let Some(relay) = udp {
            relay.shutdown();
        }
        datagrams.abort();
        if let Some(moved) = moved {
            moved.abort();
        }
        Ok(())
    }

    async fn handle_stream(
        &self,
        mut send: quinn::SendStream,
        mut recv: quinn::RecvStream,
        context: SessionContext,
        mut confirmed: watch::Receiver<Option<bool>>,
    ) {
        let config = &self.inner.config;
        let padding = random_padding(config.response_padding);
        let destination =
            match tokio::time::timeout(REQUEST_TIMEOUT, read_tcp_request(&mut recv)).await {
                Ok(Ok(destination)) => destination,
                _ => {
                    let response = encode_tcp_response(Status::BadRequest, padding);
                    let _ = send.write_all(&response).await;
                    let _ = send.finish();
                    let _ = recv.stop(crate::stream::STREAM_ABORTED.into());
                    return;
                }
            };

        let endpoint = Endpoint::new(destination.address.to_string(), destination.port);
        let dialled = tokio::select! {
            dialled = with_optional_timeout(
                config.dial_timeout,
                self.inner.dialer.connect_tcp_metered(&context, &endpoint),
            ) => dialled,
            // The client gave the stream up, or the connection is gone: nobody waits
            // for this destination any more.
            _ = send.stopped() => {
                let _ = recv.stop(crate::stream::STREAM_ABORTED.into());
                return;
            }
        };
        let remote = match dialled {
            Ok(remote) => remote,
            Err(error) => {
                let response = encode_tcp_response(Status::from_dial_error(&error), padding);
                let _ = send.write_all(&response).await;
                let _ = send.finish();
                let _ = recv.stop(crate::stream::STREAM_ABORTED.into());
                return;
            }
        };
        let _ = remote.set_nodelay(true);
        if send
            .write_all(&encode_tcp_response(Status::Ok, padding))
            .await
            .is_err()
        {
            return;
        }
        // What the destination says goes to the client at once: a banner or a
        // response that needs no request arrives one round trip after the first
        // flight. What the client sent waits for the proof that it is no replay.
        let (reader, writer) = remote.into_split();
        let gate = async move { wait_confirmed(&mut confirmed).await };
        let _ = relay(send, recv, reader, writer, gate).await;
    }

    /// Counters of all listeners of this server that still exist, summed.
    pub fn stats(&self) -> BudStats {
        let listeners: Vec<Arc<BudListener>> = self
            .inner
            .listeners
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .filter_map(Weak::upgrade)
            .collect();
        let mut total = BudStats::default();
        for stats in listeners.iter().map(|listener| listener.stats()) {
            total.datagrams_sent += stats.datagrams_sent;
            total.datagrams_received += stats.datagrams_received;
            total.datagrams_dropped += stats.datagrams_dropped;
            total.datagrams_unmaskable += stats.datagrams_unmaskable;
            total.receive_errors += stats.receive_errors;
            total.flights_accepted += stats.flights_accepted;
            total.flights_malformed += stats.flights_malformed;
            total.flights_stale += stats.flights_stale;
            total.flights_replayed += stats.flights_replayed;
            total.flights_unauthenticated += stats.flights_unauthenticated;
            total.flights_overflow += stats.flights_overflow;
            total.flights_over_quota += stats.flights_over_quota;
            total.flights_quarantined += stats.flights_quarantined;
            total.incoming_ignored += stats.incoming_ignored;
            total.replay_cache_entries += stats.replay_cache_entries;
            total.replay_cache_users += stats.replay_cache_users;
            total.quarantined += stats.quarantined;
            total.quarantine_reanchors += stats.quarantine_reanchors;
            total.ports += stats.ports;
            total.reply_ports += stats.reply_ports;
            total.reply_ports_evicted += stats.reply_ports_evicted;
            total.reply_ports_refused += stats.reply_ports_refused;
            total.address_looks += stats.address_looks;
            total.h3_unauthenticated += stats.h3_unauthenticated;
            total.h3_authenticated += stats.h3_authenticated;
            total.h3_auth_failures += stats.h3_auth_failures;
            total.h3_refused += stats.h3_refused;
            total.h3_retried += stats.h3_retried;
            total.h3_requests += stats.h3_requests;
            total.h3_tcp_connections += stats.h3_tcp_connections;
        }
        total
    }

    /// Counters of the UDP relays of all live connections, summed.
    pub fn udp_stats(&self) -> UdpStats {
        let mut total = UdpStats::default();
        for relay in self.live_relays() {
            let stats = relay.counters.snapshot();
            total.tx_compact += stats.tx_compact;
            total.tx_full += stats.tx_full;
            total.tx_fragmented += stats.tx_fragmented;
            total.tx_fragments += stats.tx_fragments;
            total.rx_compact += stats.rx_compact;
            total.rx_full += stats.rx_full;
            total.rx_fragments += stats.rx_fragments;
            total.rx_reassembled += stats.rx_reassembled;
            total.flow_acks_sent += stats.flow_acks_sent;
            total.flow_acks_received += stats.flow_acks_received;
            total.flow_resets_sent += stats.flow_resets_sent;
            total.flow_resets_received += stats.flow_resets_received;
            total.quic_flows += stats.quic_flows;
            total.dropped_blocked += stats.dropped_blocked;
            total.dropped_oversize += stats.dropped_oversize;
            total.dropped_unknown_flow += stats.dropped_unknown_flow;
            total.dropped_malformed += stats.dropped_malformed;
            total.dropped_congested += stats.dropped_congested;
        }
        total
    }

    /// Makes every live connection forget the flow identifiers its client bound, as if
    /// the receive tables had been lost. Clients recover through FlowReset. For tests.
    #[doc(hidden)]
    pub fn forget_udp_flows(&self) {
        for relay in self.live_relays() {
            relay
                .state
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .mux
                .forget_received_flows();
        }
    }

    /// The number of UDP relays that still exist: those of live connections, and those
    /// that something still holds on to after its connection ended. For tests.
    #[doc(hidden)]
    pub fn live_udp_relays(&self) -> usize {
        self.live_relays().len()
    }

    /// The number of UDP sessions (outbound sockets) of all live connections. For tests.
    #[doc(hidden)]
    pub fn udp_sessions(&self) -> usize {
        self.live_relays()
            .iter()
            .map(|relay| {
                relay
                    .state
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .sessions
                    .len()
            })
            .sum()
    }

    fn live_relays(&self) -> Vec<Arc<UdpRelay<D>>> {
        self.inner
            .relays
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .filter_map(Weak::upgrade)
            .collect()
    }
}

/// Waits for the verdict on a connection's first flight.
async fn wait_confirmed(confirmed: &mut watch::Receiver<Option<bool>>) -> bool {
    match confirmed.wait_for(Option::is_some).await {
        Ok(verdict) => *verdict == Some(true),
        Err(_) => false,
    }
}

/// One UDP session of a client: the outbound sockets all its flows share, which is
/// what makes the relay a full-cone NAT.
struct Session {
    v4: Option<Arc<UdpSocket>>,
    v6: Option<Arc<UdpSocket>>,
    /// Milliseconds since the relay started at which the session was last used.
    last_active: Arc<AtomicU64>,
    closed: watch::Sender<bool>,
}

struct UdpState {
    mux: Mux,
    sessions: HashMap<u64, Session>,
    /// Destinations the dialer resolved and allowed.
    routes: HashMap<FlowKey, SocketAddr>,
    /// The connection is gone: no session may be created any more.
    shut: bool,
}

/// The UDP relay of one connection.
struct UdpRelay<D> {
    connection: quinn::Connection,
    dialer: Arc<D>,
    context: SessionContext,
    counters: Arc<UdpCounters>,
    state: Mutex<UdpState>,
    resolves: Arc<Semaphore>,
    budget: DatagramBudget,
    idle_timeout: Duration,
    max_sessions: usize,
    epoch: Instant,
}

impl<D: Dialer + 'static> UdpRelay<D> {
    fn new(
        connection: quinn::Connection,
        dialer: Arc<D>,
        context: SessionContext,
        mux: Mux,
        idle_timeout: Duration,
        max_sessions: usize,
    ) -> Arc<Self> {
        let budget = DatagramBudget::new(&connection);
        Arc::new(Self {
            connection,
            dialer,
            context,
            counters: mux.counters(),
            state: Mutex::new(UdpState {
                mux,
                sessions: HashMap::new(),
                routes: HashMap::new(),
                shut: false,
            }),
            resolves: Arc::new(Semaphore::new(MAX_CONCURRENT_RESOLVES)),
            budget,
            idle_timeout,
            max_sessions,
            epoch: Instant::now(),
        })
    }

    fn now_ms(&self) -> u64 {
        self.epoch.elapsed().as_millis() as u64
    }

    /// Reads datagrams until the connection closes.
    async fn run(self: Arc<Self>) {
        let mut reap = tokio::time::interval(
            REAP_INTERVAL.min(self.idle_timeout.max(Duration::from_millis(100))),
        );
        reap.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                datagram = self.connection.read_datagram() => match datagram {
                    Ok(datagram) => self.on_datagram(datagram).await,
                    Err(_) => break,
                },
                _ = reap.tick() => self.reap(),
            }
        }
        self.shutdown();
    }

    /// Handles one datagram from the client. The common case (a known destination)
    /// completes without waiting and without leaving this task.
    async fn on_datagram(self: &Arc<Self>, datagram: Bytes) {
        let now = Instant::now();
        let mut replies = Vec::new();
        let step = {
            let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            match state.mux.receive(datagram, now, &mut replies) {
                None => None,
                Some(received) => {
                    let key = FlowKey {
                        session: received.session,
                        dest: received.dest,
                    };
                    match state.routes.get(&key).copied() {
                        Some(target) => self
                            .route(&mut state, key.session, target, &received.payload, now)
                            .map(|socket| Step::Send(socket, target, received.payload)),
                        None => Some(Step::Resolve(key, received.payload)),
                    }
                }
            }
        };
        for reply in replies {
            let _ = self.connection.send_datagram(reply);
        }
        match step {
            None => {}
            Some(Step::Send(socket, target, payload)) => {
                self.send(&socket, target, &payload).await;
            }
            Some(Step::Resolve(key, payload)) => {
                // Resolution may take long; it must not hold up other flows.
                let Ok(permit) = self.resolves.clone().try_acquire_owned() else {
                    return;
                };
                let relay = self.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    // A resolution that outlives the connection is abandoned.
                    let connection = relay.connection.clone();
                    tokio::select! {
                        () = relay.resolve_and_send(key, payload) => {}
                        _ = connection.closed() => {}
                    }
                });
            }
        }
    }

    /// Asks the dialer where `key.dest` is (and whether it is allowed), remembers the
    /// answer and sends the packet.
    ///
    /// The packet goes to the first address the relay has a socket for, which also
    /// becomes the flow's route: UDP gives no sign of an address that does not answer,
    /// so there is nothing to fall back on.
    async fn resolve_and_send(self: &Arc<Self>, key: FlowKey, payload: Bytes) {
        let endpoint = Endpoint::new(key.dest.address.to_string(), key.dest.port);
        let Ok(addresses) = self.dialer.resolve_udp(&self.context, &endpoint).await else {
            return;
        };
        let now = Instant::now();
        for target in addresses.into_iter().map(canonical_address) {
            let socket = {
                let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
                let socket = self.route(&mut state, key.session, target, &payload, now);
                if socket.is_some() {
                    if state.routes.len() >= MAX_ROUTES {
                        state.routes.clear();
                    }
                    state.routes.insert(key.clone(), target);
                }
                socket
            };
            // No socket for this address family (or no room for the session): try the
            // next address.
            if let Some(socket) = socket {
                self.send(&socket, target, &payload).await;
                return;
            }
        }
    }

    /// Looks at an uplink packet for the QUIC rules and returns the session socket that
    /// reaches `target`, creating the session and the socket when needed. `None` once
    /// the relay was shut down.
    fn route(
        self: &Arc<Self>,
        state: &mut UdpState,
        session_id: u64,
        target: SocketAddr,
        payload: &[u8],
        now: Instant,
    ) -> Option<Arc<UdpSocket>> {
        if state.shut {
            return None;
        }
        // Flows are tracked under the address the remote will answer from.
        let flow = FlowKey {
            session: session_id,
            dest: Destination::from(target),
        };
        state.mux.observe_uplink(&flow, payload, false, now);

        if !state.sessions.contains_key(&session_id) {
            if state.sessions.len() >= self.max_sessions {
                // Room is made by the session that was idle the longest. Refusing the
                // new one instead would leave a client that opens sessions quickly
                // (one per DNS query, say) without UDP until the old ones time out.
                let oldest = state
                    .sessions
                    .iter()
                    .min_by_key(|(_, session)| session.last_active.load(Ordering::Relaxed))
                    .map(|(id, _)| *id)?;
                Self::end_session(state, oldest);
            }
            state.sessions.insert(
                session_id,
                Session {
                    v4: None,
                    v6: None,
                    last_active: Arc::new(AtomicU64::new(0)),
                    closed: watch::Sender::new(false),
                },
            );
        }
        let session = state.sessions.get_mut(&session_id)?;
        session.last_active.store(self.now_ms(), Ordering::Relaxed);
        let slot = if target.is_ipv4() {
            &mut session.v4
        } else {
            &mut session.v6
        };
        if let Some(socket) = slot {
            return Some(socket.clone());
        }
        let bind: SocketAddr = if target.is_ipv4() {
            (Ipv4Addr::UNSPECIFIED, 0).into()
        } else {
            (Ipv6Addr::UNSPECIFIED, 0).into()
        };
        let socket = std::net::UdpSocket::bind(bind).ok()?;
        socket.set_nonblocking(true).ok()?;
        let socket = Arc::new(UdpSocket::from_std(socket).ok()?);
        *slot = Some(socket.clone());
        tokio::spawn(self.clone().receive_loop(
            session_id,
            socket.clone(),
            session.last_active.clone(),
            session.closed.subscribe(),
        ));
        Some(socket)
    }

    /// Ends one session: its sockets, its flows and its routes.
    fn end_session(state: &mut UdpState, id: u64) {
        if let Some(session) = state.sessions.remove(&id) {
            let _ = session.closed.send(true);
        }
        state.mux.remove_session(id);
        state.routes.retain(|key, _| key.session != id);
    }

    async fn send(&self, socket: &UdpSocket, target: SocketAddr, payload: &[u8]) {
        let sent = match socket.try_send_to(payload, target) {
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                socket.send_to(payload, target).await
            }
            result => result,
        };
        if let Ok(sent) = sent {
            let pause = self.dialer.record_udp(&self.context, sent as u64, 0);
            self.pause(pause).await;
        }
    }

    /// Waits as long as the dialer asked for when a packet was counted: that is how
    /// the speed limit of a user reaches UDP. Whoever relays the next packet waits
    /// here, so packets come late and are lost only once the buffers before this point
    /// are full. Nothing is waited for once the connection is gone.
    async fn pause(&self, pause: Duration) {
        if pause.is_zero() {
            return;
        }
        tokio::select! {
            () = rose_core::wait_udp_rate_limit(pause) => {}
            _ = self.connection.closed() => {}
        }
    }

    /// Relays what one outbound socket receives back to the client, until the session
    /// ends, the connection closes or the socket fails.
    async fn receive_loop(
        self: Arc<Self>,
        session_id: u64,
        socket: Arc<UdpSocket>,
        last_active: Arc<AtomicU64>,
        mut closed: watch::Receiver<bool>,
    ) {
        let mut datagrams = Vec::new();
        // Whether the session still owns this socket when the loop is left.
        let mut orphaned = false;
        'receive: loop {
            let readable = tokio::select! {
                readable = socket.readable() => readable,
                _ = closed.changed() => break,
                _ = self.connection.closed() => break,
            };
            if readable.is_err() {
                orphaned = true;
                break;
            }
            // A few packets per turn, so that one busy socket does not keep the
            // thread from the others.
            let mut drained = false;
            for _ in 0..RECEIVE_BATCH {
                match self.receive_one(session_id, &socket, &last_active, &mut datagrams) {
                    Received::Relayed(pause) => self.pause(pause).await,
                    Received::Nothing => {
                        drained = true;
                        break;
                    }
                    Received::ConnectionLost => break 'receive,
                    Received::SocketFailed => {
                        orphaned = true;
                        break 'receive;
                    }
                }
            }
            if !drained {
                // The socket is still readable, so waiting for it would not give the
                // turn away: the runtime only steps in after many more rounds.
                tokio::task::yield_now().await;
            }
        }
        if orphaned {
            // The socket is unusable but the session goes on: forget the socket, so
            // that the next packet of the session binds a new one.
            let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(session) = state.sessions.get_mut(&session_id) {
                for slot in [&mut session.v4, &mut session.v6] {
                    if slot.as_ref().is_some_and(|held| Arc::ptr_eq(held, &socket)) {
                        *slot = None;
                    }
                }
            }
        }
    }

    /// Reads one packet from an outbound socket, if there is one, and queues it for
    /// the client.
    ///
    /// A packet can be 64 KiB long and nearly none is, so the buffer it is read into
    /// belongs to the thread, not to the socket: a session costs no memory while
    /// nothing arrives for it. Everything between the read and the queueing happens
    /// without waiting, which is what lets the buffer be shared.
    fn receive_one(
        &self,
        session_id: u64,
        socket: &UdpSocket,
        last_active: &AtomicU64,
        datagrams: &mut Vec<Bytes>,
    ) -> Received {
        RELAY_BUFFER.with_borrow_mut(|buffer| {
            let (len, source) = match socket.try_recv_from(buffer) {
                Ok(received) => received,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    return Received::Nothing;
                }
                // What a UDP socket reports about an earlier packet: read on.
                Err(error) if is_transient(&error) => return Received::Relayed(Duration::ZERO),
                Err(_) => return Received::SocketFailed,
            };
            let Some(max_datagram) = self.connection.max_datagram_size() else {
                return Received::ConnectionLost;
            };
            last_active.store(self.now_ms(), Ordering::Relaxed);
            let key = FlowKey {
                session: session_id,
                dest: Destination::from(canonical_address(source)),
            };
            // The whole packet or nothing: a part of a fragmented one is of no use.
            if !self.budget.admits(&self.connection, len) {
                self.counters.count_congested();
                return Received::Relayed(Duration::ZERO);
            }
            self.state
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .mux
                .encode(
                    &key,
                    &buffer[..len],
                    Direction::Down,
                    max_datagram,
                    Instant::now(),
                    datagrams,
                );
            // Nothing at all when the packet does not fit into the pieces it may be
            // cut into.
            let mut queued = !datagrams.is_empty();
            for datagram in datagrams.drain(..) {
                match self.connection.send_datagram(datagram) {
                    Ok(()) => {}
                    Err(quinn::SendDatagramError::ConnectionLost(_)) => {
                        return Received::ConnectionLost;
                    }
                    // The path MTU shrank under this packet: the next one is cut to it.
                    Err(_) => {
                        queued = false;
                        break;
                    }
                }
            }
            datagrams.clear();
            // Counted once all of it is on its way to the client, not when it is
            // dropped here. The pause the dialer asks for is the caller's to wait:
            // the buffer of the thread is held here.
            let pause = if queued {
                self.dialer.record_udp(&self.context, 0, len as u64)
            } else {
                Duration::ZERO
            };
            Received::Relayed(pause)
        })
    }

    /// Drops sessions and flows that were idle for too long.
    fn reap(&self) {
        let now_ms = self.now_ms();
        let idle_ms = self.idle_timeout.as_millis() as u64;
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let expired: Vec<u64> = state
            .sessions
            .iter()
            .filter(|(_, session)| {
                now_ms.saturating_sub(session.last_active.load(Ordering::Relaxed)) > idle_ms
            })
            .map(|(id, _)| *id)
            .collect();
        for id in expired {
            Self::end_session(&mut state, id);
        }
        state.mux.sweep(Instant::now(), self.idle_timeout);
    }

    /// Ends every session, for good: a relay that was shut down binds no socket again,
    /// whatever resolution or datagram is still in flight for it.
    fn shutdown(&self) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.shut = true;
        for (_, session) in state.sessions.drain() {
            let _ = session.closed.send(true);
        }
        state.routes.clear();
    }
}

enum Step {
    Send(Arc<UdpSocket>, SocketAddr, Bytes),
    Resolve(FlowKey, Bytes),
}

/// What became of one read from an outbound UDP socket.
enum Received {
    /// A packet was read and dealt with; there may be more. The time is how long the
    /// dialer wants the next one to wait (see [`UdpRelay::pause`]).
    Relayed(Duration),
    /// Nothing is waiting.
    Nothing,
    /// The connection to the client is gone.
    ConnectionLost,
    /// The socket is of no use any more.
    SocketFailed,
}

/// Packets read from one outbound UDP socket before the others get the thread.
const RECEIVE_BATCH: usize = 32;

thread_local! {
    /// Where relayed UDP packets are read into; see [`UdpRelay::receive_one`].
    static RELAY_BUFFER: std::cell::RefCell<Vec<u8>> =
        std::cell::RefCell::new(vec![0u8; 65_535]);
}

fn is_transient(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionRefused
            | io::ErrorKind::Interrupted
            | io::ErrorKind::WouldBlock
    )
}
