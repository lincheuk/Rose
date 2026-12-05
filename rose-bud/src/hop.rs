//! Port hopping of a client: which port of the server's set the next datagram goes to.
//!
//! The client keeps one local socket and sends each datagram to its current port of
//! the set. quinn does not take part: it sends to the address it connected to, and
//! everything received from a port of the set is presented to it under that address
//! (`crate::socket`). The current port changes on a schedule, and when it stops
//! answering:
//!
//! * the *datagram rule*, kept here: at least three datagrams were sent to the current
//!   port, some time passed since the third, and nothing was accepted from that port in
//!   between;
//! * the *acknowledgement rule*, kept by the tunnel (`crate::client`): frames that must
//!   be acknowledged were sent and no packet was newly acknowledged for that time. The
//!   tunnel asks for the change through [`HopShared::request_leave`].
//!
//! A change takes effect with the next datagram, so the first datagram on the new port
//! is what tells the server.

use crate::congestion::PathKick;
use crate::ports::PortSet;
use crate::session::ClientOutcome;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU16, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// How long a port that was left as dead is passed over.
pub(crate) const AVOID_TIME: Duration = Duration::from_secs(600);

/// Datagrams without an answer before the clock of the datagram rule starts.
const UNANSWERED_DATAGRAMS: u32 = 3;

/// Port hopping of a client. `None` in the configurations means one port.
#[derive(Clone, Debug)]
pub struct HopConfig {
    /// Ports of the server this client may use: a subset of what the server accepts
    /// on, at least two, the port of the server address among them.
    pub ports: PortSet,
    /// Scheduled changes: the time on one port, drawn uniformly per change from this
    /// range. `None`: a port is only left when it is found dead.
    pub interval: Option<(Duration, Duration)>,
    /// How long a port may stay without an answer (datagram rule) and sent frames
    /// without an acknowledgement (acknowledgement rule) before it is left. `None`:
    /// never. Must exceed the round-trip time of the path, queueing included.
    pub silence: Option<Duration>,
    /// For tests: the first port, instead of a random one.
    #[doc(hidden)]
    pub first_port: Option<u16>,
}

impl HopConfig {
    /// Changes every 24 to 36 seconds, and after 2 seconds of silence.
    pub fn new(ports: PortSet) -> Self {
        Self {
            ports,
            interval: Some((Duration::from_secs(24), Duration::from_secs(36))),
            silence: Some(Duration::from_secs(2)),
            first_port: None,
        }
    }

    /// Checks the configuration of a client whose server address has port `nominal`.
    pub(crate) fn validate(&self, nominal: u16) -> crate::Result<()> {
        if self.ports.len() < 2 {
            return Err(crate::Error::Config(
                "hop: the port set needs at least two ports",
            ));
        }
        if !self.ports.contains(nominal) {
            return Err(crate::Error::Config(
                "hop: the port of the server address is not in the port set",
            ));
        }
        if self
            .first_port
            .is_some_and(|port| !self.ports.contains(port))
        {
            return Err(crate::Error::Config(
                "hop: first_port is not in the port set",
            ));
        }
        if self.silence.is_some_and(|silence| silence.is_zero()) {
            return Err(crate::Error::Config("hop: silence must not be zero"));
        }
        if self
            .interval
            .is_some_and(|(low, high)| low.is_zero() || low > high)
        {
            return Err(crate::Error::Config(
                "hop: the interval must not be zero and its bounds must be in order",
            ));
        }
        Ok(())
    }
}

/// Counters of a hopping connection.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HopStats {
    /// Changes of port on schedule.
    pub scheduled: u64,
    /// Changes because the current port did not answer (datagram rule).
    pub silence: u64,
    /// Changes because nothing sent was acknowledged (acknowledgement rule).
    pub unacked: u64,
    /// Probe datagrams sent (section 15.2 of `PROTOCOL.md`).
    pub probes: u64,
    /// The port datagrams currently go to.
    pub current_port: u16,
}

impl HopStats {
    /// Changes of port by any rule.
    pub fn changes(&self) -> u64 {
        self.scheduled + self.silence + self.unacked
    }
}

/// Ports left as dead, shared by the tunnels of one client so that a new tunnel does
/// not start on a port the previous one just left.
#[derive(Default)]
pub(crate) struct HopMemory {
    avoided: Mutex<Vec<(IpAddr, u16, Instant)>>,
}

impl HopMemory {
    fn avoid(&self, ip: IpAddr, port: u16, until: Instant) {
        let mut avoided = self.avoided.lock().unwrap();
        avoided.retain(|(i, p, _)| !(*i == ip && *p == port));
        avoided.push((ip, port, until));
    }

    fn forgive(&self, ip: IpAddr, port: u16) {
        let mut avoided = self.avoided.lock().unwrap();
        if !avoided.is_empty() {
            avoided.retain(|(i, p, _)| !(*i == ip && *p == port));
        }
    }

    /// The ports of `ip` that are passed over at `now`. Forgets what has expired.
    fn avoided(&self, ip: IpAddr, now: Instant) -> Vec<u16> {
        let mut avoided = self.avoided.lock().unwrap();
        avoided.retain(|(_, _, until)| *until > now);
        avoided
            .iter()
            .filter(|(i, _, _)| *i == ip)
            .map(|(_, port, _)| *port)
            .collect()
    }
}

/// What the receive path and the tunnel touch; no lock.
pub(crate) struct HopShared {
    /// The address quinn connected to.
    canonical: SocketAddr,
    /// Its IP address without an IPv4 mapping.
    ip: IpAddr,
    ports: PortSet,
    current: AtomicU16,
    /// Port + 1 of the last accepted datagram that came from the then-current port;
    /// 0: none since the send path looked.
    answered: AtomicU32,
    /// The number of changes so far.
    generation: AtomicU64,
    /// Generation + 1 of the port the tunnel wants left; 0: none.
    leave: AtomicU64,
    /// Packets newly acknowledged by the peer.
    acked: AtomicU64,
    /// Lets the datagram that tells the server about a new port out at once.
    kick: Arc<PathKick>,
    scheduled: AtomicU64,
    silence: AtomicU64,
    unacked: AtomicU64,
    probes: AtomicU64,
}

impl HopShared {
    /// The address quinn knows the server by.
    pub(crate) fn canonical(&self) -> SocketAddr {
        self.canonical
    }

    /// The server port a datagram from `remote` came from, if `remote` is the server's
    /// address and a port of the set.
    pub(crate) fn server_port(&self, remote: SocketAddr) -> Option<u16> {
        (remote.ip().to_canonical() == self.ip && self.ports.contains(remote.port()))
            .then_some(remote.port())
    }

    /// A datagram from server port `port` was accepted.
    pub(crate) fn accepted_from(&self, port: u16) {
        if port == self.current.load(Ordering::Relaxed) {
            self.answered.store(u32::from(port) + 1, Ordering::Relaxed);
        }
    }

    /// How many ports the set has.
    pub(crate) fn port_count(&self) -> u32 {
        self.ports.len()
    }

    /// The number of changes of port so far.
    pub(crate) fn generation(&self) -> u64 {
        self.generation.load(Ordering::Relaxed)
    }

    /// The number of packets the peer newly acknowledged so far.
    pub(crate) fn acked(&self) -> u64 {
        self.acked.load(Ordering::Relaxed)
    }

    /// The peer newly acknowledged a packet.
    pub(crate) fn note_ack(&self) {
        self.acked.fetch_add(1, Ordering::Relaxed);
    }

    /// Asks for the port in use at `generation` to be left with the next datagram, and
    /// lets that datagram past a closed congestion window. A request for a port that
    /// was left in the meantime does nothing.
    pub(crate) fn request_leave(&self, generation: u64) {
        self.leave.store(generation + 1, Ordering::Relaxed);
        self.kick.kick();
    }

    pub(crate) fn kick(&self) -> &Arc<PathKick> {
        &self.kick
    }

    /// A probe datagram was sent.
    pub(crate) fn note_probe(&self) {
        self.probes.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn stats(&self) -> HopStats {
        HopStats {
            scheduled: self.scheduled.load(Ordering::Relaxed),
            silence: self.silence.load(Ordering::Relaxed),
            unacked: self.unacked.load(Ordering::Relaxed),
            probes: self.probes.load(Ordering::Relaxed),
            current_port: self.current.load(Ordering::Relaxed),
        }
    }
}

/// A number below `n`, uniformly, from the operating system's generator.
pub(crate) fn random_below(n: u32) -> u32 {
    (u64::from_le_bytes(crate::crypto::random_array::<8>()) % u64::from(n.max(1))) as u32
}

/// What only the send path touches. The clock and the random numbers are parameters
/// so that the state machine can be tested.
pub(crate) struct Hop {
    shared: Arc<HopShared>,
    config: HopConfig,
    next_scheduled: Option<Instant>,
    /// Datagrams sent to the current port since its last answer.
    unanswered: u32,
    /// When the third of them was sent.
    third_at: Option<Instant>,
    /// A port left as dead whose successor has not answered yet.
    pending_avoid: Option<u16>,
    /// The port in use answered before: the list of ports to pass over has nothing
    /// more to learn from its answers.
    answered_before: bool,
    established: Arc<ClientOutcome>,
    memory: Arc<HopMemory>,
}

impl Hop {
    /// `canonical` is the address quinn connects to; its port is not necessarily the
    /// first one used.
    pub(crate) fn new(
        canonical: SocketAddr,
        config: HopConfig,
        established: Arc<ClientOutcome>,
        memory: Arc<HopMemory>,
        now: Instant,
        rng: &mut dyn FnMut(u32) -> u32,
    ) -> Self {
        let ip = canonical.ip().to_canonical();
        let first = config.first_port.unwrap_or_else(|| {
            let avoided = memory.avoided(ip, now);
            let candidates: Vec<u16> = config
                .ports
                .iter()
                .filter(|port| !avoided.contains(port))
                .collect();
            if candidates.is_empty() {
                config.ports.nth(rng(config.ports.len()))
            } else {
                candidates[rng(candidates.len() as u32) as usize]
            }
        });
        let shared = Arc::new(HopShared {
            canonical,
            ip,
            ports: config.ports.clone(),
            current: AtomicU16::new(first),
            answered: AtomicU32::new(0),
            generation: AtomicU64::new(0),
            leave: AtomicU64::new(0),
            acked: AtomicU64::new(0),
            kick: Arc::default(),
            scheduled: AtomicU64::new(0),
            silence: AtomicU64::new(0),
            unacked: AtomicU64::new(0),
            probes: AtomicU64::new(0),
        });
        let mut hop = Self {
            shared,
            config,
            next_scheduled: None,
            unanswered: 0,
            third_at: None,
            pending_avoid: None,
            answered_before: false,
            established,
            memory,
        };
        hop.next_scheduled = hop.draw_interval(rng).map(|time| now + time);
        hop
    }

    pub(crate) fn shared(&self) -> &Arc<HopShared> {
        &self.shared
    }

    fn draw_interval(&self, rng: &mut dyn FnMut(u32) -> u32) -> Option<Duration> {
        let (low, high) = self.config.interval?;
        let span = high
            .saturating_sub(low)
            .as_millis()
            .min(u128::from(u32::MAX - 1)) as u32;
        Some(low + Duration::from_millis(u64::from(rng(span + 1))))
    }

    fn current(&self) -> u16 {
        self.shared.current.load(Ordering::Relaxed)
    }

    /// Where the datagram that is about to be sent at `now` goes. Called before every
    /// send, also before one that then fails.
    pub(crate) fn destination(
        &mut self,
        now: Instant,
        rng: &mut dyn FnMut(u32) -> u32,
    ) -> SocketAddr {
        let ip = self.shared.ip;
        let answered = self.shared.answered.swap(0, Ordering::Relaxed);
        if answered == u32::from(self.current()) + 1 {
            self.unanswered = 0;
            self.third_at = None;
            // The port before this one is only taken for dead now that this one
            // answers: during an outage of the whole path every port looks dead.
            // Once per port: this runs for nearly every datagram of a busy
            // connection, and the list is shared.
            if !self.answered_before {
                self.answered_before = true;
                if let Some(port) = self.pending_avoid.take() {
                    self.memory.avoid(ip, port, now + AVOID_TIME);
                }
                self.memory.forgive(ip, self.current());
            }
        }
        let leave = self.shared.leave.swap(0, Ordering::Relaxed);
        if leave == self.shared.generation() + 1 {
            if self.change(now, true, rng) {
                self.shared.unacked.fetch_add(1, Ordering::Relaxed);
            }
        } else if self.config.silence.is_some_and(|silence| {
            self.third_at
                .is_some_and(|third| now.saturating_duration_since(third) >= silence)
        }) {
            if self.change(now, true, rng) {
                self.shared.silence.fetch_add(1, Ordering::Relaxed);
            }
        } else if self.next_scheduled.is_some_and(|time| now >= time)
            && self.established.peer_finished.load(Ordering::Acquire)
            && self.change(now, false, rng)
        {
            self.shared.scheduled.fetch_add(1, Ordering::Relaxed);
        }
        SocketAddr::new(self.shared.canonical.ip(), self.current())
    }

    /// The `datagrams` that [`Hop::destination`] was asked for left at `now`: one,
    /// or several that the socket sent in one call.
    pub(crate) fn sent(&mut self, now: Instant, datagrams: u32) {
        let before = self.unanswered;
        self.unanswered = before.saturating_add(datagrams);
        if before < UNANSWERED_DATAGRAMS && self.unanswered >= UNANSWERED_DATAGRAMS {
            self.third_at = Some(now);
        }
    }

    /// Moves to another port; `dead` says that the current one is left for silence.
    /// Returns whether there was another port to move to.
    fn change(&mut self, now: Instant, dead: bool, rng: &mut dyn FnMut(u32) -> u32) -> bool {
        let current = self.current();
        if dead {
            // An earlier port that was never confirmed dead is forgotten.
            self.pending_avoid = Some(current);
        }
        let avoided = self.memory.avoided(self.shared.ip, now);
        let mut candidates: Vec<u16> = self
            .config
            .ports
            .iter()
            .filter(|port| {
                *port != current && !avoided.contains(port) && self.pending_avoid != Some(*port)
            })
            .collect();
        if candidates.is_empty() {
            candidates = self
                .config
                .ports
                .iter()
                .filter(|port| *port != current)
                .collect();
        }
        // The clock of the datagram rule and the schedule start afresh, also for a set
        // of one port: otherwise the rule would fire again with every datagram.
        self.unanswered = 0;
        self.third_at = None;
        self.next_scheduled = self.draw_interval(rng).map(|time| now + time);
        if candidates.is_empty() {
            return false;
        }
        self.answered_before = false;
        let next = candidates[rng(candidates.len() as u32) as usize];
        self.shared.current.store(next, Ordering::Relaxed);
        self.shared.generation.fetch_add(1, Ordering::Relaxed);
        true
    }
}

#[cfg(test)]
#[path = "../tests/unit/hop.rs"]
mod tests;
