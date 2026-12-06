//! The Bud proxy client: one outer connection, opened on first use and re-opened after
//! it dies, carrying relayed TCP connections and UDP sessions.

use crate::budget::DatagramBudget;
use crate::congestion::{
    BrutalFactory, BrutalHandle, ClosePass, CongestionControl, bbr_factory, cubic_factory,
    is_configurable_rate,
};
use crate::connector::{BudConnecting, BudConnection, BudConnector, BudConnectorConfig};
use crate::hop::{HopConfig, HopMemory, HopShared, HopStats};
use crate::protocol::{
    DEFAULT_FLOW_TABLE_SIZE, FEATURE_UDP, Hello, MAX_FLOW_TABLE_SIZE, MAX_PADDING, Settings,
    encode_tcp_request, random_padding,
};
use crate::quic::{LossGate, QuicPolicy};
use crate::session::ClientOutcome;
use crate::stream::{BudStream, KeepAlive};
use crate::udp::{Direction, FlowKey, Mux, UdpCounters, UdpStats};
use crate::{BudCipher, BudTransport, Error, Result, ServerPublicKey, UserKey};
use bytes::Bytes;
use quinn::VarInt;
use rose_core::{Address, Destination, Endpoint};
use std::collections::HashMap;
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, watch};

/// Bytes of early data that are written before the first flight is released, so that
/// they can share the first datagram with the handshake and the request.
const FIRST_FLIGHT_DATA: usize = 1024;
/// Sender-side flows idle for this long are forgotten.
const FLOW_IDLE: Duration = Duration::from_secs(60);
/// UDP payloads of a first flight that are kept so that they can be sent again when
/// the server refuses the flight.
const EARLY_DATAGRAMS: usize = 32;

/// Configuration of a [`BudClient`].
#[derive(Clone, Debug)]
pub struct BudClientConfig {
    /// The server's UDP address; a host name is resolved again for every connection.
    ///
    /// A name may resolve to several addresses. A connection goes to the address the
    /// last established connection used, or to the first one; every attempt that ends
    /// without a completed handshake moves on to the next address.
    pub server: Endpoint,
    /// Addresses to use instead of resolving [`BudClientConfig::server`]. Empty by
    /// default.
    pub server_addresses: Vec<SocketAddr>,
    /// The server's static public key.
    pub server_public_key: ServerPublicKey,
    /// This user's key.
    pub user_key: UserKey,
    /// Packet AEAD. Defaults to [`BudCipher::preferred`].
    pub cipher: BudCipher,
    /// Transport tuning. A congestion controller set here overrides
    /// [`BudClientConfig::congestion`]; a keep-alive interval set here is replaced by
    /// [`BudClientConfig::keep_alive`] when that is set.
    pub transport: BudTransport,
    /// Congestion control of the client's sending direction.
    pub congestion: CongestionControl,
    /// The upload rate in bytes per second: the target of [`CongestionControl::Brutal`]
    /// (required for it, capped by the receive rate the server announces). `0` or at
    /// least [`MIN_BRUTAL_RATE`](crate::MIN_BRUTAL_RATE).
    pub up_rate: u64,
    /// The download rate in bytes per second, declared to the server as this client's
    /// receive rate. `0` declares nothing; a server running Brutal then falls back.
    /// Otherwise at least [`MIN_BRUTAL_RATE`](crate::MIN_BRUTAL_RATE).
    pub down_rate: u64,
    /// How QUIC flows to port 443 are treated; `None` follows the server's advice.
    pub quic: Option<QuicPolicy>,
    /// Whether requests may ride in the first flight (0-RTT). When `false`, nothing is
    /// sent before the handshake completed, which costs one round trip on a cold start
    /// and gives every request forward secrecy.
    ///
    /// A server may refuse the data of a first flight. Requests that were sent in it
    /// are then sent again after the handshake, without the application noticing, so
    /// this may stay `true` towards such a server; it only costs the bytes sent twice.
    pub zero_rtt: bool,
    /// How long a handshake may take.
    pub handshake_timeout: Duration,
    /// Each connection keeps itself alive with an interval drawn from this range
    /// (section 7 of the design: 15 to 25 seconds, not a constant).
    pub keep_alive: Option<(Duration, Duration)>,
    /// The outer connection is given up, and replaced by the next request, when the
    /// client has been sending for this long without receiving anything at all.
    ///
    /// Keep-alives do not notice a server that is gone: QUIC's idle timer is restarted
    /// by what the client itself sends, so a connection to a server that lost its state
    /// (a restart, a changed address mapping on the path) would otherwise look alive
    /// until [`BudTransport::max_idle_timeout`] after the last packet from the server
    /// (180 s by default), and every request in that time would hang. With this
    /// watchdog an idle client notices within one keep-alive interval plus this time,
    /// a client that is sending within this time. `None` turns it off.
    pub dead_peer_timeout: Option<Duration>,
    /// Requests are padded with a random number of bytes up to this (at most
    /// [`MAX_PADDING`]).
    pub request_padding: u16,
    /// Local address to bind; defaults to the wildcard address of the server's family.
    pub bind_addr: Option<SocketAddr>,
    /// Flow identifiers accepted from the server (the receive table size).
    pub flow_table_size: u32,
    /// Packets buffered for a UDP session whose owner is not reading.
    pub udp_queue: usize,
    /// Port hopping: every connection sends to changing ports of the server, which has
    /// to accept on all of them, and leaves a port that stops answering. The port of
    /// [`BudClientConfig::server`] (and of every address in
    /// [`BudClientConfig::server_addresses`]) must be in the set. `None`: one port.
    pub hop: Option<HopConfig>,
}

impl BudClientConfig {
    pub fn new(server: Endpoint, server_public_key: ServerPublicKey, user_key: UserKey) -> Self {
        Self {
            server,
            server_addresses: Vec::new(),
            server_public_key,
            user_key,
            cipher: BudCipher::preferred(),
            transport: BudTransport::client_default(),
            congestion: CongestionControl::default(),
            up_rate: 0,
            down_rate: 0,
            quic: None,
            zero_rtt: true,
            handshake_timeout: Duration::from_secs(10),
            keep_alive: Some((Duration::from_secs(15), Duration::from_secs(25))),
            dead_peer_timeout: Some(Duration::from_secs(15)),
            request_padding: 0,
            bind_addr: None,
            flow_table_size: DEFAULT_FLOW_TABLE_SIZE,
            udp_queue: 1024,
            hop: None,
        }
    }

    pub fn with_congestion(mut self, congestion: CongestionControl) -> Self {
        self.congestion = congestion;
        self
    }

    /// Sets the upload and download rates in bytes per second.
    pub fn with_rates(mut self, up: u64, down: u64) -> Self {
        self.up_rate = up;
        self.down_rate = down;
        self
    }

    pub fn with_quic(mut self, policy: QuicPolicy) -> Self {
        self.quic = Some(policy);
        self
    }

    pub fn with_zero_rtt(mut self, zero_rtt: bool) -> Self {
        self.zero_rtt = zero_rtt;
        self
    }

    pub(crate) fn validate(&self) -> Result<()> {
        if self.congestion == CongestionControl::Brutal
            && self.up_rate == 0
            && self.transport.congestion.is_none()
        {
            return Err(Error::Config("brutal needs an upload rate"));
        }
        if !is_configurable_rate(self.up_rate) {
            return Err(Error::Config(
                "up_rate: the lowest rate is 0.525 Mbit/s (65536 bytes per second)",
            ));
        }
        if !is_configurable_rate(self.down_rate) {
            return Err(Error::Config(
                "down_rate: the lowest rate is 0.525 Mbit/s (65536 bytes per second)",
            ));
        }
        if self.flow_table_size > MAX_FLOW_TABLE_SIZE {
            return Err(Error::Config("flow_table_size exceeds MAX_FLOW_TABLE_SIZE"));
        }
        if self.udp_queue == 0 {
            return Err(Error::Config("udp_queue must be non-zero"));
        }
        if let Some((low, high)) = self.keep_alive
            && (low > high || low.is_zero())
        {
            return Err(Error::Config("invalid keep_alive range"));
        }
        if self
            .dead_peer_timeout
            .is_some_and(|timeout| timeout.is_zero())
        {
            return Err(Error::Config("dead_peer_timeout must be non-zero"));
        }
        if u64::from(self.request_padding) > MAX_PADDING {
            return Err(Error::Config("request_padding exceeds MAX_PADDING"));
        }
        if self.handshake_timeout.is_zero() {
            return Err(Error::Config("handshake_timeout must be non-zero"));
        }
        if let Some(hop) = &self.hop {
            hop.validate(self.server.port)?;
            for address in &self.server_addresses {
                hop.validate(address.port())?;
            }
        }
        Ok(())
    }
}

/// Why an outer connection could not be established, or why an established one broke;
/// see [`BudClient::failures`].
#[derive(Clone, Debug)]
pub struct TunnelFailure {
    /// The address that was tried, when the server's name could be resolved.
    pub server: Option<SocketAddr>,
    /// The server did not answer the handshake in time. A Bud server stays silent
    /// towards anything it cannot verify, so this is also what a wrong server key, an
    /// unknown user key or a clock that is off by more than the timestamp window
    /// look like.
    pub timed_out: bool,
    /// The error, as text.
    pub reason: String,
    /// How many ports of the server the attempt sent to, or the connection in its
    /// time: 1 unless the client has a port set, 0 when nothing was sent.
    pub ports: u32,
    /// The connection was established and broke later, by an error of the transport
    /// or because the server went silent; everything it carried ended with it. `false`
    /// for an attempt that never got its handshake through.
    pub lost: bool,
}

/// Progress of a tunnel's handshake.
#[derive(Clone, Debug)]
enum Phase {
    Handshaking,
    Established {
        zero_rtt_accepted: bool,
    },
    /// The handshake failed; `None` stands for a timeout.
    Failed(Option<quinn::ConnectionError>),
}

/// Which of the server's addresses connections go to.
#[derive(Debug, Default)]
struct Route {
    /// The address of the last connection whose handshake completed.
    pinned: Option<SocketAddr>,
    /// Attempts in a row that ended before their handshake completed.
    failures: usize,
}

/// The address for the next connection attempt: the pinned one first, then the others
/// in the order they were resolved, one step further for every failed attempt.
fn pick_address(
    candidates: &[SocketAddr],
    pinned: Option<SocketAddr>,
    failures: usize,
) -> Option<SocketAddr> {
    let mut order: Vec<SocketAddr> = Vec::with_capacity(candidates.len());
    order.extend(pinned.filter(|pinned| candidates.contains(pinned)));
    for candidate in candidates {
        if !order.contains(candidate) {
            order.push(*candidate);
        }
    }
    order.get(failures % order.len().max(1)).copied()
}

type UdpDelivery = (Bytes, SocketAddr);

/// What the tasks of a tunnel share with the client. They must not hold the client
/// itself: the client closes its tunnel when its last handle is dropped.
struct Shared {
    sessions: Mutex<HashMap<u64, mpsc::Sender<UdpDelivery>>>,
    route: Mutex<Route>,
    failures: watch::Sender<Option<TunnelFailure>>,
    /// Ports that connections with a port set left as dead.
    hop_memory: Arc<HopMemory>,
}

impl Shared {
    /// Records an attempt that ended before its handshake completed.
    fn failed(&self, server: Option<SocketAddr>, error: &Error, ports: u32) {
        self.route
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .failures += 1;
        self.failures.send_replace(Some(TunnelFailure {
            server,
            timed_out: matches!(error, Error::HandshakeTimeout),
            reason: error.to_string(),
            ports,
            lost: false,
        }));
    }

    /// Records a connection that broke after its handshake had completed.
    fn lost(&self, server: SocketAddr, reason: String, ports: u32) {
        self.failures.send_replace(Some(TunnelFailure {
            server: Some(server),
            timed_out: false,
            reason,
            ports,
            lost: true,
        }));
    }

    fn established(&self, server: SocketAddr) {
        let mut route = self.route.lock().unwrap_or_else(|e| e.into_inner());
        route.pinned = Some(server);
        route.failures = 0;
    }
}

/// One outer connection and the proxy state that lives and dies with it.
struct Tunnel {
    connection: quinn::Connection,
    server_addr: SocketAddr,
    /// The connection attempt until its first flight is released.
    connecting: Mutex<Option<BudConnecting>>,
    /// The established connection, until it ends. Dropping it lets go of the endpoint,
    /// which closes the UDP socket once the connection is drained.
    established: Mutex<Option<BudConnection>>,
    phase: watch::Sender<Phase>,
    settings: OnceLock<Settings>,
    mux: Mutex<Mux>,
    dead: AtomicBool,
    /// Whether a QUIC flow to port 443 that starts now is blocked.
    block_quic: AtomicBool,
    brutal: Option<BrutalHandle>,
    budget: DatagramBudget,
    /// UDP datagrams sent before the handshake completed, while that is undecided.
    early_datagrams: Mutex<Option<Vec<Bytes>>>,
    /// The hopping state of a connection with a port set.
    hop: Option<Arc<HopShared>>,
    /// After how long without an acknowledgement the port in use is left.
    hop_silence: Option<Duration>,
    /// What the handshake has brought so far, as the QUIC connection sees it.
    outcome: Arc<ClientOutcome>,
    /// The watchdog gave the connection up because the server stopped answering.
    silent: AtomicBool,
    /// The end of the connection has been reported.
    lost_reported: AtomicBool,
    /// What the connection is closed through, so that the server is told also when
    /// the congestion window is full.
    pass: Arc<ClosePass>,
}

impl Tunnel {
    /// Whether the QUIC connection itself still is in its handshake. The phase follows
    /// a moment later; what depends on which side of the handshake a stream was
    /// opened on asks here.
    fn quic_handshaking(&self) -> bool {
        !self.outcome.peer_finished.load(Ordering::Acquire)
    }

    /// How many ports of the server the connection has sent to, at most: one more
    /// than it changed port, and no more than there are.
    fn ports_used(&self) -> u32 {
        self.hop.as_ref().map_or(1, |hop| {
            u32::try_from(hop.generation() + 1)
                .unwrap_or(u32::MAX)
                .min(hop.port_count())
        })
    }

    /// Reports the end of an established connection, once. A tunnel that this side
    /// closed, or that the server closed in good order, needs no word. One that broke
    /// does: its streams end with it, and without a report nothing says why. Called
    /// when the connection ended and when the handshake is recorded as complete,
    /// whichever comes last.
    fn report_lost(&self, shared: &Shared) {
        let Some(reason) = self.connection.close_reason() else {
            return;
        };
        if !matches!(*self.phase.borrow(), Phase::Established { .. }) {
            return;
        }
        let reason = if self.silent.load(Ordering::Acquire) {
            // The watchdog closed the connection, which reads as closed by this side.
            "the server stopped answering".to_owned()
        } else if matches!(
            reason,
            quinn::ConnectionError::LocallyClosed | quinn::ConnectionError::ApplicationClosed(_)
        ) {
            return;
        } else {
            reason.to_string()
        };
        if !self.lost_reported.swap(true, Ordering::AcqRel) {
            shared.lost(self.connection.remote_address(), reason, self.ports_used());
        }
    }

    fn is_dead(&self) -> bool {
        self.dead.load(Ordering::Acquire)
    }

    fn is_handshaking(&self) -> bool {
        matches!(*self.phase.borrow(), Phase::Handshaking)
    }

    /// Marks the tunnel as unusable and closes its connection.
    fn kill(&self) {
        self.dead.store(true, Ordering::Release);
        self.pass.close(&self.connection, 0u32.into(), b"");
    }

    /// Waits until the handshake completed or failed.
    async fn ready(&self) -> Result<bool> {
        let mut phase = self.phase.subscribe();
        let phase = phase
            .wait_for(|phase| !matches!(phase, Phase::Handshaking))
            .await
            .map_err(|_| Error::TunnelClosed)?;
        match &*phase {
            Phase::Established { zero_rtt_accepted } => Ok(*zero_rtt_accepted),
            Phase::Failed(Some(reason)) => Err(Error::Connection(reason.clone())),
            _ => Err(Error::HandshakeTimeout),
        }
    }

    /// Releases the first flight and starts the tasks that serve the tunnel. Does
    /// nothing when called again.
    fn start(self: &Arc<Self>, shared: &Arc<Shared>, config: &BudClientConfig) {
        let Some(connecting) = self
            .connecting
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        else {
            return;
        };

        // Handshake.
        let (this, shared_) = (self.clone(), shared.clone());
        let (up_rate, quic, dead_peer_timeout) =
            (config.up_rate, config.quic, config.dead_peer_timeout);
        tokio::spawn(async move {
            match connecting.established().await {
                Ok(connection) => {
                    let settings =
                        Settings::decode(&connection.server_settings).unwrap_or_default();
                    this.mux
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .set_peer_table(settings.flow_table_size);
                    if let Some(brutal) = &this.brutal
                        && settings.rx_rate > 0
                    {
                        brutal.set_rate(up_rate.min(settings.rx_rate));
                    }
                    let policy = quic.unwrap_or(settings.quic);
                    this.block_quic
                        .store(policy == QuicPolicy::Block, Ordering::Release);
                    let udp = settings.udp;
                    let _ = this.settings.set(settings);
                    shared_.established(this.server_addr);
                    let zero_rtt_accepted = connection.zero_rtt_accepted;
                    // Datagrams of a refused first flight were discarded by the server:
                    // they go out again. Streams look after themselves.
                    let early = this
                        .early_datagrams
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .take();
                    // Not to a server that relays no UDP: it has just said so.
                    if !zero_rtt_accepted && udp {
                        for datagram in early.into_iter().flatten() {
                            let _ = this.connection.send_datagram(datagram);
                        }
                    }
                    *this.established.lock().unwrap_or_else(|e| e.into_inner()) = Some(connection);
                    if this.connection.close_reason().is_some() {
                        // The death notice may have come first.
                        this.release_endpoint();
                    }
                    this.phase
                        .send_replace(Phase::Established { zero_rtt_accepted });
                    // A connection that ended in the meantime was not reported by its
                    // death notice: for that one the handshake was still running.
                    this.report_lost(&shared_);
                    // The watchdog, loss measurement for the `auto` policy, housekeeping.
                    tokio::spawn(this.maintain(policy, dead_peer_timeout));
                }
                Err(error) => {
                    this.dead.store(true, Ordering::Release);
                    this.early_datagrams
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .take();
                    // A connection with a port set went over a port more for every
                    // change.
                    shared_.failed(Some(this.server_addr), &error, this.ports_used());
                    this.phase.send_replace(Phase::Failed(match error {
                        Error::Connection(reason) => Some(reason),
                        _ => None,
                    }));
                }
            }
        });

        // Downlink datagrams.
        let (this, shared_) = (self.clone(), shared.clone());
        tokio::spawn(async move {
            while let Ok(datagram) = this.connection.read_datagram().await {
                this.on_datagram(&shared_, datagram);
            }
        });

        // Death notice, so that the next request opens a new tunnel.
        let (this, shared_) = (self.clone(), shared.clone());
        tokio::spawn(async move {
            this.connection.closed().await;
            this.dead.store(true, Ordering::Release);
            this.release_endpoint();
            this.report_lost(&shared_);
        });

        // The acknowledgement rule of a connection with a port set, for as long as
        // the handshake runs; `maintain` keeps it from then on. A first port that
        // carries the first flight to the server and nothing back, or that stops
        // carrying the client's packets once the server has answered, is left like
        // any other.
        if let Some((hop, silence)) = self.hop.clone().zip(self.hop_silence) {
            let this = self.clone();
            tokio::spawn(async move {
                let asked_now = |this: &Tunnel| asked(&this.connection.stats());
                // Counted from nothing, not from what the connection sent before this
                // task first ran: the first flight is what has to be acknowledged.
                let mut acks = AckWatch::new(hop.generation(), hop.acked(), 0);
                let mut tick = tokio::time::interval(hop_tick(silence));
                tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                loop {
                    tick.tick().await;
                    if !this.is_handshaking() || this.connection.close_reason().is_some() {
                        return;
                    }
                    let now = Instant::now();
                    let leave = acks.check(
                        hop.generation(),
                        hop.acked(),
                        asked_now(&this),
                        now,
                        silence,
                    );
                    if let Some(generation) = leave {
                        // The next retransmission of the handshake goes to another port.
                        hop.request_leave(generation);
                    }
                }
            });
        }
    }

    fn release_endpoint(&self) {
        self.established
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
    }

    /// Runs once per second while the tunnel lives: watches for a server that fell
    /// silent, feeds the loss gate behind the `auto` policy and forgets idle flows.
    /// For a connection with a port set it also keeps the acknowledgement rule and
    /// sends the probes, at ten times a second.
    async fn maintain(self: Arc<Self>, policy: QuicPolicy, dead_peer_timeout: Option<Duration>) {
        let mut gate = LossGate::new();
        let stats = self.connection.stats();
        let mut previous = stats.path;
        let mut watchdog = Watchdog::new(asked(&stats), heard(&stats));
        let second = Duration::from_secs(1);
        let mut period = dead_peer_timeout.map_or(second, |timeout| {
            (timeout / 4).clamp(Duration::from_millis(50), second)
        });
        let hop = self.hop.as_ref().zip(self.hop_silence);
        let mut watch = hop.map(|(hop, silence)| {
            period = period.min(hop_tick(silence));
            (
                AckWatch::new(hop.generation(), hop.acked(), asked(&stats)),
                ProbeWatch::new(
                    asked(&stats),
                    Instant::now(),
                    random_between(PROBE_PAUSE.0, PROBE_PAUSE.1),
                ),
            )
        });
        let mut tick = tokio::time::interval(period);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut last_second = Instant::now();
        let mut seconds = 0u64;
        loop {
            tokio::select! {
                _ = tick.tick() => {}
                _ = self.connection.closed() => return,
            }
            let now = Instant::now();
            let stats = self.connection.stats();
            if let Some(timeout) = dead_peer_timeout
                && watchdog.silent_for(asked(&stats), heard(&stats), now) >= timeout
            {
                // The death notice task does the rest.
                self.silent.store(true, Ordering::Release);
                self.kill();
                return;
            }
            if let (Some((hop, silence)), Some((acks, probes))) = (hop, &mut watch) {
                let leave = acks.check(hop.generation(), hop.acked(), asked(&stats), now, silence);
                if let Some(generation) = leave {
                    // The next datagram goes to another port, and the probe below is
                    // that datagram: the request lets it past a closed congestion
                    // window, where it would otherwise wait for QUIC's next loss
                    // probe, seconds away after seconds of silence.
                    hop.request_leave(generation);
                }
                let progress = stats.frame_rx.stream.wrapping_add(stats.frame_rx.datagram);
                let sent = asked(&stats);
                let pause = probes.check(progress, sent, acks.outstanding(), now, || {
                    random_between(PROBE_PAUSE.0, PROBE_PAUSE.1)
                });
                if (leave.is_some() || pause)
                    && self.connection.send_datagram(crate::udp::probe()).is_ok()
                {
                    hop.note_probe();
                }
            }
            if now.saturating_duration_since(last_second) < second {
                continue;
            }
            last_second = now;
            if policy == QuicPolicy::Auto {
                let path = stats.path;
                let sent = path.sent_packets.saturating_sub(previous.sent_packets);
                let lost = path.lost_packets.saturating_sub(previous.lost_packets);
                previous = path;
                self.block_quic
                    .store(gate.update(sent, lost, now), Ordering::Release);
            }
            seconds += 1;
            if seconds.is_multiple_of(10) {
                self.mux
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .sweep(now, FLOW_IDLE);
            }
        }
    }

    fn on_datagram(&self, shared: &Shared, datagram: Bytes) {
        let mut replies = Vec::new();
        let received = self.mux.lock().unwrap_or_else(|e| e.into_inner()).receive(
            datagram,
            Instant::now(),
            &mut replies,
        );
        for reply in replies {
            let _ = self.connection.send_datagram(reply);
        }
        let Some(received) = received else {
            return;
        };
        // Downlink packets carry the address they came from, always an IP address.
        let ip = match received.dest.address {
            Address::Ipv4(ip) => IpAddr::V4(ip),
            Address::Ipv6(ip) => IpAddr::V6(ip),
            Address::Domain(_) => return,
        };
        let source = SocketAddr::new(ip, received.dest.port);
        let sender = shared
            .sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&received.session)
            .cloned();
        if let Some(sender) = sender {
            // A session whose owner does not read loses packets, as a socket would.
            let _ = sender.try_send((received.payload, source));
        }
    }
}

/// How many frames the connection has sent that the peer has to acknowledge: every
/// frame but the acknowledgements themselves and the closing frame.
///
/// The watchdog counts these and not datagrams. The last thing an exchange puts on the
/// wire is usually the client's acknowledgement of the server's last packet, and
/// nothing ever answers that one: counted as "sent and unanswered", it would get an
/// idle connection to a live server given up.
fn asked(stats: &quinn::ConnectionStats) -> u64 {
    eliciting(&stats.frame_tx)
}

/// How many frames the connection has received, acknowledgements included.
///
/// Frames come out of packets that decrypted and were new. The watchdog counts these
/// and not datagrams: a datagram counts for quinn before any key was tried on it, and
/// whoever can send with the server's address would keep a dead connection from being
/// noticed with datagrams of anything.
fn heard(stats: &quinn::ConnectionStats) -> u64 {
    eliciting(&stats.frame_rx).wrapping_add(stats.frame_rx.acks)
}

/// The frames of `f` that have to be acknowledged.
fn eliciting(f: &quinn::FrameStats) -> u64 {
    [
        f.ack_frequency,
        f.crypto,
        f.data_blocked,
        f.datagram,
        u64::from(f.handshake_done),
        f.immediate_ack,
        f.max_data,
        f.max_stream_data,
        f.max_streams_bidi,
        f.max_streams_uni,
        f.new_connection_id,
        f.new_token,
        f.path_challenge,
        f.path_response,
        f.ping,
        f.reset_stream,
        f.retire_connection_id,
        f.stream_data_blocked,
        f.streams_blocked_bidi,
        f.streams_blocked_uni,
        f.stop_sending,
        f.stream,
    ]
    .into_iter()
    .fold(0, u64::wrapping_add)
}

/// How often the acknowledgement rule of a connection with a port set looks.
const HOP_TICK: Duration = Duration::from_millis(100);

/// How often the acknowledgement rule looks when a port is left after `silence`.
fn hop_tick(silence: Duration) -> Duration {
    HOP_TICK.min(silence / 4).max(Duration::from_millis(10))
}

/// A connection with a port set that received relay data sends a probe when it sent
/// nothing that asks for an acknowledgement for a time drawn from this range.
const PROBE_PAUSE: (Duration, Duration) =
    (Duration::from_millis(1000), Duration::from_millis(1500));

/// The acknowledgement rule of a connection with a port set: frames that must be
/// acknowledged were sent, and the peer newly acknowledged nothing for some time. Then
/// the port in use does not carry both directions any more and is left.
///
/// Datagrams that arrive say less: a server whose own data stays unacknowledged keeps
/// sending, also over a port on which nothing of the client's gets through.
struct AckWatch {
    /// Changes of port.
    generation: u64,
    /// Packets the peer newly acknowledged.
    acked: u64,
    /// Frames sent that ask for an acknowledgement.
    asked: u64,
    /// When something was first sent that nothing was acknowledged after.
    unacked_since: Option<Instant>,
}

impl AckWatch {
    fn new(generation: u64, acked: u64, asked: u64) -> Self {
        Self {
            generation,
            acked,
            asked,
            unacked_since: None,
        }
    }

    /// Takes the counters and returns the generation whose port is to be left, once
    /// per port.
    fn check(
        &mut self,
        generation: u64,
        acked: u64,
        asked: u64,
        now: Instant,
        silence: Duration,
    ) -> Option<u64> {
        if generation != self.generation || acked != self.acked {
            // A new port gets its own time, whichever rule took the client there.
            //
            // Frames sent since the last look start no time when a packet was also
            // acknowledged since: the two numbers do not say whether the
            // acknowledgement covered them, and a connection that falls silent
            // with everything acknowledged must not leave its port for that. If it
            // did not cover them, quinn sends them again after its probe timeout,
            // and the time starts there.
            self.generation = generation;
            self.acked = acked;
            self.asked = asked;
            self.unacked_since = None;
        } else if asked != self.asked {
            self.asked = asked;
            self.unacked_since.get_or_insert(now);
        }
        if self
            .unacked_since
            .is_some_and(|since| now.saturating_duration_since(since) >= silence)
        {
            self.unacked_since = None;
            return Some(self.generation);
        }
        None
    }

    /// Whether something is waiting for its acknowledgement.
    fn outstanding(&self) -> bool {
        self.unacked_since.is_some()
    }
}

/// Decides when a connection with a port set sends a probe, so that a client that only
/// receives has something outstanding that the rules for dead ports can judge: when
/// relay data arrived since the last probe and nothing of the client's asked for an
/// acknowledgement for a while. A download gets a probe every second or so, and one
/// more after it stopped. Not a heartbeat: nothing follows that last one until data
/// moves again.
///
/// How long data has been missing is not asked. A server whose own data stays
/// unacknowledged retransmits it at growing intervals, and each of those arrivals
/// would look like the end of a pause.
struct ProbeWatch {
    /// STREAM and DATAGRAM frames received.
    progress: u64,
    /// Relay data arrived since the last probe.
    pending: bool,
    /// Frames sent that ask for an acknowledgement, and when that number last changed.
    asked: u64,
    asked_at: Instant,
    /// How long nothing must have asked for an acknowledgement before the next probe.
    pause: Duration,
}

impl ProbeWatch {
    /// `pause` is the time before the first probe, drawn like every later one.
    fn new(asked: u64, now: Instant, pause: Duration) -> Self {
        Self {
            progress: 0,
            pending: false,
            asked,
            asked_at: now,
            pause,
        }
    }

    /// Takes the number of relay frames received, the number of frames sent that ask
    /// for an acknowledgement, and whether one of those is still waiting for its
    /// acknowledgement; returns whether a probe is due.
    fn check(
        &mut self,
        progress: u64,
        asked: u64,
        outstanding: bool,
        now: Instant,
        pause: impl FnOnce() -> Duration,
    ) -> bool {
        if progress != self.progress {
            self.progress = progress;
            self.pending = true;
        }
        if asked != self.asked {
            self.asked = asked;
            self.asked_at = now;
        }
        if self.pending
            && !outstanding
            && now.saturating_duration_since(self.asked_at) >= self.pause
        {
            self.pending = false;
            self.pause = pause();
            true
        } else {
            false
        }
    }
}

/// Notices a peer that stopped answering.
///
/// A live peer acknowledges within a fraction of a second whatever the client sends
/// that asks for an acknowledgement, keep-alives included. So when such frames keep
/// going out and no frame came in since the first of them, the time since that first
/// one is time the peer was silent. Acknowledgements of the client's own do not count
/// as sent: nothing answers them (see [`asked`]). What counts as received is frames
/// and not datagrams (see [`heard`]).
struct Watchdog {
    /// Frames sent that ask for an acknowledgement.
    sent: u64,
    /// Frames received.
    received: u64,
    /// When something was first sent that nothing was received after.
    unanswered_since: Option<Instant>,
}

impl Watchdog {
    fn new(sent: u64, received: u64) -> Self {
        Self {
            sent,
            received,
            unanswered_since: None,
        }
    }

    /// Takes the connection's counters (frames sent that ask for an acknowledgement,
    /// frames received) and returns for how long the peer has left what was sent
    /// unanswered.
    fn silent_for(&mut self, sent: u64, received: u64, now: Instant) -> Duration {
        if received != self.received {
            self.received = received;
            self.sent = sent;
            self.unanswered_since = None;
        } else if sent != self.sent {
            self.sent = sent;
            self.unanswered_since.get_or_insert(now);
        }
        self.unanswered_since
            .map_or(Duration::ZERO, |since| now.saturating_duration_since(since))
    }
}

/// Releases a new tunnel's first flight when dropped, whether or not the request that
/// was meant to ride in it could be written.
struct Release<'a> {
    inner: &'a Inner,
    tunnel: &'a Arc<Tunnel>,
    fresh: bool,
}

impl Drop for Release<'_> {
    fn drop(&mut self) {
        if self.fresh {
            self.tunnel.start(&self.inner.shared, &self.inner.config);
        }
    }
}

struct Inner {
    config: BudClientConfig,
    /// The tunnel requests go to. Replaced under `opening`.
    current: Mutex<Option<Arc<Tunnel>>>,
    /// Held while a new tunnel is prepared, so that only one is.
    opening: tokio::sync::Mutex<()>,
    shared: Arc<Shared>,
    next_session: AtomicU64,
    counters: Arc<UdpCounters>,
    connections_opened: AtomicU64,
}

impl Drop for Inner {
    fn drop(&mut self) {
        // The last handle is gone: the client, its clones, its streams and sessions.
        let tunnel = self.current.get_mut().unwrap_or_else(|e| e.into_inner());
        if let Some(tunnel) = tunnel.take() {
            tunnel.kill();
        }
    }
}

impl Inner {
    fn current(&self) -> Option<Arc<Tunnel>> {
        self.current
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    fn live(&self) -> Option<Arc<Tunnel>> {
        self.current().filter(|tunnel| !tunnel.is_dead())
    }

    /// The current tunnel, or a new one. The flag is `true` for the caller that created
    /// it and therefore has to release its first flight.
    async fn tunnel(&self) -> Result<(Arc<Tunnel>, bool)> {
        let (tunnel, fresh) = match self.live() {
            Some(tunnel) => (tunnel, false),
            None => {
                let _opening = self.opening.lock().await;
                match self.live() {
                    Some(tunnel) => (tunnel, false),
                    None => {
                        let tunnel = self.open().await?;
                        *self.current.lock().unwrap_or_else(|e| e.into_inner()) =
                            Some(tunnel.clone());
                        (tunnel, true)
                    }
                }
            }
        };
        if !self.config.zero_rtt {
            if fresh {
                tunnel.start(&self.shared, &self.config);
            }
            tunnel.ready().await?;
            return Ok((tunnel, false));
        }
        Ok((tunnel, fresh))
    }

    /// The address the next connection attempt goes to.
    async fn next_address(&self) -> Result<SocketAddr> {
        let config = &self.config;
        let candidates: Vec<SocketAddr> = if config.server_addresses.is_empty() {
            tokio::net::lookup_host((config.server.host.as_str(), config.server.port))
                .await
                .map_err(|error| Error::Core(error.into()))?
                .collect()
        } else {
            config.server_addresses.clone()
        };
        let (pinned, failures) = {
            let route = self.shared.route.lock().unwrap_or_else(|e| e.into_inner());
            (route.pinned, route.failures)
        };
        pick_address(&candidates, pinned, failures).ok_or_else(|| {
            Error::Core(rose_core::Error::InvalidEndpoint(config.server.to_string()))
        })
    }

    /// Prepares a connection attempt. Nothing is sent yet.
    async fn open(&self) -> Result<Arc<Tunnel>> {
        let config = &self.config;
        let server_addr = match self.next_address().await {
            Ok(address) => address,
            Err(error) => {
                self.shared.failed(None, &error, 0);
                return Err(error);
            }
        };
        let mut transport = config.transport.clone();
        if config.down_rate > 0 {
            // The server may send at the rate declared here, whatever gets lost.
            transport = transport.towards_declared_rate();
        }
        let mut brutal = None;
        if transport.congestion.is_none() {
            transport.congestion = Some(match config.congestion {
                CongestionControl::Cubic => cubic_factory(),
                CongestionControl::Bbr => bbr_factory(),
                CongestionControl::Brutal => {
                    let factory = BrutalFactory::new(config.up_rate);
                    brutal = Some(factory.handle());
                    factory
                }
            });
        }
        if let Some((low, high)) = config.keep_alive {
            transport.keep_alive_interval = Some(random_between(low, high));
        }
        let hello = Hello {
            rx_rate: config.down_rate,
            features: FEATURE_UDP,
            flow_table_size: config.flow_table_size,
        };
        let mut connector = BudConnectorConfig::new(
            server_addr,
            config.server_public_key,
            config.user_key.clone(),
        );
        connector.client_hello = hello.encode();
        connector.cipher = config.cipher;
        connector.transport = transport;
        connector.handshake_timeout = config.handshake_timeout;
        connector.bind_addr = config.bind_addr;
        connector.hop = config.hop.clone();
        let memory = self.shared.hop_memory.clone();
        let connecting = match BudConnector::connect_with_memory(connector, memory).await {
            Ok(connecting) => connecting,
            Err(error) => {
                self.shared.failed(Some(server_addr), &error, 0);
                return Err(error);
            }
        };
        self.connections_opened.fetch_add(1, Ordering::Relaxed);
        let budget = DatagramBudget::new(connecting.connection());
        Ok(Arc::new(Tunnel {
            connection: connecting.connection().clone(),
            server_addr,
            established: Mutex::new(None),
            phase: watch::Sender::new(Phase::Handshaking),
            settings: OnceLock::new(),
            // Until the server's settings arrive its table is assumed to have the
            // default size; binds it does not accept simply stay unacknowledged.
            mux: Mutex::new(Mux::new(
                config.flow_table_size,
                DEFAULT_FLOW_TABLE_SIZE,
                self.counters.clone(),
            )),
            dead: AtomicBool::new(false),
            block_quic: AtomicBool::new(config.quic == Some(QuicPolicy::Block)),
            brutal,
            budget,
            early_datagrams: Mutex::new(Some(Vec::new())),
            hop: connecting.hop().cloned(),
            hop_silence: config.hop.as_ref().and_then(|hop| hop.silence),
            outcome: connecting.outcome().clone(),
            silent: AtomicBool::new(false),
            lost_reported: AtomicBool::new(false),
            pass: connecting.pass().clone(),
            connecting: Mutex::new(Some(connecting)),
        }))
    }
}

fn random_between(low: Duration, high: Duration) -> Duration {
    let span = high.saturating_sub(low).as_millis() as u64;
    if span == 0 {
        return low;
    }
    let random = u64::from_be_bytes(crate::crypto::random_array::<8>());
    low + Duration::from_millis(random % (span + 1))
}

/// A Bud proxy client.
///
/// It keeps one outer connection. The connection is opened by the first request, whose
/// bytes travel in the very first datagram next to the handshake (unless
/// [`BudClientConfig::zero_rtt`] is off), and a new one is opened by the first request
/// after the old one died. Cloning is cheap and clones share the connection.
///
/// The outer connection is closed when the last handle is dropped: the client, its
/// clones, and every [`BudStream`] and UDP session that was opened from it.
#[derive(Clone)]
pub struct BudClient {
    inner: Arc<Inner>,
}

impl fmt::Debug for BudClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BudClient")
            .field("server", &self.inner.config.server)
            .finish_non_exhaustive()
    }
}

impl BudClient {
    /// Creates a client. Nothing is sent until the first request.
    pub fn new(config: BudClientConfig) -> Result<Self> {
        config.validate()?;
        Ok(Self {
            inner: Arc::new(Inner {
                config,
                current: Mutex::new(None),
                opening: tokio::sync::Mutex::new(()),
                shared: Arc::new(Shared {
                    sessions: Mutex::new(HashMap::new()),
                    route: Mutex::new(Route::default()),
                    failures: watch::Sender::new(None),
                    hop_memory: Arc::default(),
                }),
                next_session: AtomicU64::new(1),
                counters: Arc::new(UdpCounters::default()),
                connections_opened: AtomicU64::new(0),
            }),
        })
    }

    /// Opens a relayed TCP connection to `destination`.
    ///
    /// Returns as soon as the request is queued, without waiting for the server: data
    /// may be written right away. Whether the destination could be reached shows on
    /// the first read, or through [`BudStream::established`].
    pub async fn connect_tcp(&self, destination: &Destination) -> Result<BudStream> {
        self.connect_tcp_with(destination, &[]).await
    }

    /// Like [`BudClient::connect_tcp`], sending `early_data` right behind the request.
    /// On a new outer connection its first kilobyte shares the first datagram with the
    /// handshake.
    pub async fn connect_tcp_with(
        &self,
        destination: &Destination,
        early_data: &[u8],
    ) -> Result<BudStream> {
        let mut request = Vec::with_capacity(64 + early_data.len().min(FIRST_FLIGHT_DATA));
        encode_tcp_request(
            destination,
            random_padding(self.inner.config.request_padding),
            &mut request,
        )?;
        let first = early_data.len().min(FIRST_FLIGHT_DATA);
        request.extend_from_slice(&early_data[..first]);

        // One retry covers a tunnel that died between two requests.
        let mut attempts = 0;
        loop {
            attempts += 1;
            let (tunnel, fresh) = self.inner.tunnel().await?;
            let opened = async {
                let release = Release {
                    inner: &self.inner,
                    tunnel: &tunnel,
                    fresh,
                };
                // Asked before the stream is opened: a stream that is opened while the
                // handshake runs is lost when the server refuses the first flight.
                let mut early = tunnel.quic_handshaking();
                let (mut send, mut recv) = if early {
                    // Before the handshake ends a connection has the streams of the
                    // fixed early parameters only. The server's own limit arrives
                    // with the handshake, and the QUIC library does not wake a
                    // request that waits for a stream when it does, so the end of
                    // the handshake is waited for as well and the stream asked for
                    // again. A stream opened then is an ordinary one.
                    tokio::select! {
                        biased;
                        opened = tunnel.connection.open_bi() => opened?,
                        _ = tunnel.ready() => {
                            early = false;
                            tunnel.connection.open_bi().await?
                        }
                    }
                } else {
                    tunnel.connection.open_bi().await?
                };
                if early && !tunnel.quic_handshaking() {
                    // The handshake ended while the stream was being opened, and
                    // nothing tells on which side of that it was. Taken for a stream
                    // of the first flight, an ordinary stream would carry the request
                    // and then, after a refused first flight, see it repeated on a
                    // second one. So this one is given up unused, and the one opened
                    // now is an ordinary one for certain.
                    let _ = send.reset(VarInt::from_u32(crate::stream::STREAM_ABORTED));
                    let _ = recv.stop(VarInt::from_u32(crate::stream::STREAM_ABORTED));
                    (send, recv) = tunnel.connection.open_bi().await?;
                    early = false;
                }
                let client: KeepAlive = self.inner.clone();
                let mut stream = if early {
                    let (stream, replay) = BudStream::early(send, recv, Some(client));
                    let (connection, tunnel) = (tunnel.connection.clone(), tunnel.clone());
                    tokio::spawn(replay.run(connection, async move {
                        matches!(tunnel.ready().await, Ok(false))
                    }));
                    stream
                } else {
                    BudStream::new(send, recv, Some(client))
                };
                stream.write_all(&request).await?;
                drop(release);
                if first < early_data.len() {
                    stream.write_all(&early_data[first..]).await?;
                }
                Ok::<_, Error>(stream)
            }
            .await;
            match opened {
                Ok(stream) => return Ok(stream),
                Err(error) => {
                    if tunnel.connection.close_reason().is_some() {
                        tunnel.dead.store(true, Ordering::Release);
                        if attempts < 2 {
                            continue;
                        }
                    }
                    return Err(error);
                }
            }
        }
    }

    /// Opens a UDP session: the equivalent of one local UDP socket, with one outbound
    /// socket on the server. Nothing is sent until the first packet.
    pub fn udp_session(&self) -> BudUdpSession {
        let id = self.inner.next_session.fetch_add(1, Ordering::Relaxed);
        let (sender, receiver) = mpsc::channel(self.inner.config.udp_queue);
        self.inner
            .shared
            .sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(id, sender);
        BudUdpSession {
            sender: BudUdpSender {
                shared: Arc::new(SessionShared {
                    id,
                    inner: self.inner.clone(),
                    tunnel: Mutex::new(None),
                }),
            },
            receiver: BudUdpReceiver { receiver },
        }
    }

    /// Opens the outer connection if there is none and waits for its handshake.
    /// Returns whether the server accepted 0-RTT data.
    pub async fn connect(&self) -> Result<bool> {
        let (tunnel, fresh) = self.inner.tunnel().await?;
        if fresh {
            tunnel.start(&self.inner.shared, &self.inner.config);
        }
        tunnel.ready().await
    }

    /// Closes the outer connection. The next request opens a new one.
    pub fn close(&self) {
        let tunnel = self
            .inner
            .current
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        if let Some(tunnel) = tunnel {
            tunnel.kill();
        }
    }

    /// The current outer connection, if one is open.
    pub fn connection(&self) -> Option<quinn::Connection> {
        self.inner.live().map(|tunnel| tunnel.connection.clone())
    }

    /// The settings the server sent on the current outer connection, once its
    /// handshake completed.
    pub fn server_settings(&self) -> Option<Settings> {
        self.inner
            .current()
            .and_then(|tunnel| tunnel.settings.get().copied())
    }

    /// The Brutal controller's handle of the current outer connection, when Brutal is
    /// in use.
    pub fn brutal(&self) -> Option<BrutalHandle> {
        self.inner
            .current()
            .and_then(|tunnel| tunnel.brutal.clone())
    }

    /// Whether a QUIC flow to port 443 that starts now would be blocked.
    pub fn blocking_quic(&self) -> bool {
        self.inner.current().map_or(
            self.inner.config.quic == Some(QuicPolicy::Block),
            |tunnel| tunnel.block_quic.load(Ordering::Acquire),
        )
    }

    /// Outer connections opened so far.
    pub fn connections_opened(&self) -> u64 {
        self.inner.connections_opened.load(Ordering::Relaxed)
    }

    /// The address of the server the current outer connection goes to. With a port
    /// set, its port is the one the server is configured with, not the one in use.
    pub fn server_address(&self) -> Option<SocketAddr> {
        self.inner.live().map(|tunnel| tunnel.server_addr)
    }

    /// Counters of the port hopping of the current outer connection, for a client with
    /// a port set.
    pub fn hop_stats(&self) -> Option<HopStats> {
        self.inner
            .live()
            .and_then(|tunnel| tunnel.hop.as_ref().map(|hop| hop.stats()))
    }

    /// Reports every outer connection that could not be established and every
    /// established one that broke: the value changes with each failure and holds the
    /// latest one.
    ///
    /// Requests fail with the same error; this is for telling the operator, who
    /// otherwise only sees requests fail one by one.
    pub fn failures(&self) -> watch::Receiver<Option<TunnelFailure>> {
        self.inner.shared.failures.subscribe()
    }

    /// Counters of the UDP relay, summed over all outer connections.
    pub fn udp_stats(&self) -> UdpStats {
        self.inner.counters.snapshot()
    }
}

struct SessionShared {
    id: u64,
    inner: Arc<Inner>,
    /// The tunnel used by the previous packet, to skip the client-wide lock.
    tunnel: Mutex<Option<Arc<Tunnel>>>,
}

impl Drop for SessionShared {
    fn drop(&mut self) {
        self.inner
            .shared
            .sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&self.id);
        let tunnel = self.tunnel.lock().unwrap_or_else(|e| e.into_inner()).take();
        if let Some(tunnel) = tunnel {
            tunnel
                .mux
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove_session(self.id);
        }
    }
}

/// The sending half of a UDP session. Cloning is cheap.
#[derive(Clone)]
pub struct BudUdpSender {
    shared: Arc<SessionShared>,
}

impl BudUdpSender {
    /// The session identifier used on the wire.
    pub fn id(&self) -> u64 {
        self.shared.id
    }

    /// Sends one UDP payload to `destination`.
    ///
    /// Like a UDP socket this gives no delivery guarantee: a packet that is blocked by
    /// the QUIC policy, exceeds what the tunnel can carry, or finds more waiting for
    /// the tunnel than it sends in about 75 ms is dropped without an error (the last
    /// case is counted in [`UdpStats::dropped_congested`]).
    pub async fn send_to(&self, payload: &[u8], destination: &Destination) -> Result<()> {
        let shared = &self.shared;
        let cached = shared
            .tunnel
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
            .filter(|tunnel| !tunnel.is_dead());
        let (tunnel, fresh) = match cached {
            Some(tunnel) => (tunnel, false),
            None => {
                let (tunnel, fresh) = shared.inner.tunnel().await?;
                *shared.tunnel.lock().unwrap_or_else(|e| e.into_inner()) = Some(tunnel.clone());
                (tunnel, fresh)
            }
        };
        let _release = Release {
            inner: &shared.inner,
            tunnel: &tunnel,
            fresh,
        };
        if tunnel.settings.get().is_some_and(|settings| !settings.udp) {
            return Err(Error::UdpDisabled);
        }
        let Some(max_datagram) = tunnel.connection.max_datagram_size() else {
            return Err(Error::UdpDisabled);
        };
        let key = FlowKey {
            session: shared.id,
            dest: destination.clone(),
        };
        let now = Instant::now();
        let mut datagrams = Vec::new();
        // The whole payload or nothing: a part of a fragmented one is of no use.
        let admitted = tunnel.budget.admits(&tunnel.connection, payload.len());
        {
            let mut mux = tunnel.mux.lock().unwrap_or_else(|e| e.into_inner());
            let block = tunnel.block_quic.load(Ordering::Acquire);
            if !mux.observe_uplink(&key, payload, block, now) {
                return Ok(());
            }
            if !admitted {
                shared.inner.counters.count_congested();
                return Ok(());
            }
            mux.encode(
                &key,
                payload,
                Direction::Up,
                max_datagram,
                now,
                &mut datagrams,
            );
        }
        for datagram in datagrams {
            let copy = tunnel.quic_handshaking().then(|| datagram.clone());
            match tunnel.connection.send_datagram(datagram) {
                Ok(()) => {}
                Err(quinn::SendDatagramError::ConnectionLost(_)) => {
                    tunnel.dead.store(true, Ordering::Release);
                    return Err(Error::TunnelClosed);
                }
                // The path MTU shrank under us, or the peer cannot take datagrams.
                Err(_) => break,
            }
            if let Some(copy) = copy
                && let Some(early) = &mut *tunnel
                    .early_datagrams
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                && early.len() < EARLY_DATAGRAMS
            {
                early.push(copy);
            }
        }
        Ok(())
    }
}

/// The receiving half of a UDP session.
pub struct BudUdpReceiver {
    receiver: mpsc::Receiver<UdpDelivery>,
}

impl BudUdpReceiver {
    /// Receives the next packet and the address it came from. Returns `None` when the
    /// client and every sender of this session are gone.
    pub async fn recv_from(&mut self) -> Option<(Bytes, SocketAddr)> {
        self.receiver.recv().await
    }
}

/// A UDP session through the tunnel; see [`BudClient::udp_session`].
///
/// The session survives the outer connection: packets sent after a reconnect simply
/// travel on the new connection.
pub struct BudUdpSession {
    sender: BudUdpSender,
    receiver: BudUdpReceiver,
}

impl BudUdpSession {
    /// The session identifier used on the wire.
    pub fn id(&self) -> u64 {
        self.sender.id()
    }

    /// See [`BudUdpSender::send_to`].
    pub async fn send_to(&self, payload: &[u8], destination: &Destination) -> Result<()> {
        self.sender.send_to(payload, destination).await
    }

    /// See [`BudUdpReceiver::recv_from`].
    pub async fn recv_from(&mut self) -> Option<(Bytes, SocketAddr)> {
        self.receiver.recv_from().await
    }

    /// Splits the session so that sending and receiving can live in different tasks.
    pub fn split(self) -> (BudUdpSender, BudUdpReceiver) {
        (self.sender, self.receiver)
    }
}

#[cfg(test)]
#[path = "../tests/unit/client.rs"]
mod tests;
