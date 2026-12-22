//! Server-side record of verified first flights: the replay cache of section 9 of the
//! protocol, which doubles as the hand-over point between the socket filter (which
//! verifies message 1), the handshake session (which continues from the verified state),
//! and the accept loop (which observes completion and enforces the active lifetime).

use crate::congestion::PathKick;
use crate::crypto;
use crate::listener::BudUser;
use crate::noise::{self, ServerHandshake};
use crate::packet::{BudCipher, MAX_QUIC_PACKET_NUMBER};
use quinn_proto::transport_parameters::TransportParameters;
use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

/// Length of the destination connection id a client must choose for its first Initial.
pub(crate) const INITIAL_DCID_LEN: usize = 16;

/// How long an entry is remembered. A replayed message 1 is rejected by its timestamp once
/// it is older than the timestamp window, so entries only need to outlive twice that
/// window (a message stamped at the early edge, replayed at the late edge) plus slack.
/// That is true of a clock that runs forward: an entry whose timestamp the clock does
/// not call too old yet is kept for another lifetime, however old the entry is.
pub(crate) const ENTRY_LIFETIME: Duration = Duration::from_secs(300);

/// How long a verified flight waits for the accept loop. The connection of a flight is
/// offered a moment after the flight was verified, or not at all (quinn drops a first
/// packet without a word when too many connections wait to be accepted). A flight
/// that waited this long is over: its handshake state is wiped, nothing more is taken
/// for it, and what stays is the record that keeps it from being accepted again.
pub(crate) const PENDING_LIFETIME: Duration = Duration::from_secs(15);

/// Default absolute handshake budget for a direct Stealth [`crate::BudListener`] once
/// an attempt enters [`FlightState::Active`].
pub(crate) const DEFAULT_ACTIVE_LIFETIME: Duration = Duration::from_secs(60);

/// Maximum absolute lifetime an entry may spend in [`FlightState::Active`]:
/// `ENTRY_LIFETIME - PENDING_LIFETIME`, ensuring an active deadline always falls before
/// the entry's first tombstone expiry check (`t_acc < t_rec + 15s => D_active < t_rec + 300s`).
pub(crate) const MAX_ACTIVE_LIFETIME: Duration = Duration::from_secs(285);

/// Derives the active handshake lifetime for a direct Stealth listener from its local
/// `BudTransport::max_idle_timeout` configuration.
///
/// Exact zero disables local idle timeout in QUIC, so it falls back to
/// [`DEFAULT_ACTIVE_LIFETIME`] rather than producing a zero-duration handshake budget.
pub(crate) fn derive_listener_active_lifetime(local_idle: Duration) -> Duration {
    if local_idle.is_zero() {
        DEFAULT_ACTIVE_LIFETIME
    } else {
        local_idle.min(DEFAULT_ACTIVE_LIFETIME)
    }
}

/// Irreversible handshake outcome decided inside [`Flight`]'s serialized arbiter.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TerminalOutcome {
    Pending,
    Completed,
    Failed,
}

/// Synchronization between multi-port path confirmation and listener-drop abandonment
/// of unread queued connections.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PathClaim {
    Pending,
    Claimed,
    Abandoned,
}

/// Why [`Flight::try_complete`] rejected a handshake completion commit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CompleteReject {
    /// Internal invariant error: no active deadline was installed before completion.
    MissingDeadline,
    /// Monotonic clock inside the arbiter reached or passed the effective deadline.
    DeadlineExceeded,
    /// Terminal outcome was already irreversibly decided by another actor.
    AlreadyTerminated,
}

/// Result of [`crate::BudServer::serve_connection`] taking over a Stealth attempt inside
/// [`Flight`]'s serialized arbiter.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ServerTakeover {
    /// Attempt remains pending; `effective_deadline` is `min(D_listener, t_serve + budget)`
    /// (or `D_listener` if `t_serve + budget` overflows) and has been installed in the arbiter.
    Active { effective_deadline: Instant },
    /// Handshake had already irreversibly committed [`TerminalOutcome::Completed`].
    AlreadyCompleted,
    /// Attempt was already failed, lacked a listener deadline, or had reached deadline at `t_serve`.
    Failed,
}

struct TerminalState {
    deadline: Option<Instant>,
    outcome: TerminalOutcome,
    path_claim: PathClaim,
}

/// Facts about one verified first flight, shared by everything that handles the
/// resulting connection.
pub(crate) struct Flight {
    pub(crate) user: Arc<BudUser>,
    pub(crate) client_hello: Vec<u8>,
    pub(crate) cipher: BudCipher,
    pub(crate) remote: SocketAddr,
    /// Set when a Handshake-level packet from the client has decrypted and authenticated.
    /// Used as Bud's local condition to stop accepting first-flight Initial retransmissions;
    /// never implies handshake completion.
    confirmed: Arc<AtomicBool>,
    /// Serialized terminal arbiter: unifies deadline installation/tightening, logical clock
    /// sampling, irreversible outcome transitions, cache-usability checks, and path-claim
    /// coordination.
    ///
    /// Lock ordering: `ReplayCache::inner -> Flight::terminal` (strictly one-way). Never
    /// perform network I/O, Quinn calls, or `ReplayCache` locks while holding this mutex.
    terminal: Mutex<TerminalState>,
    /// On a listener with several ports: what the connection of this flight is
    /// kicked through when its client is heard on another port. The accept loop
    /// leaves it here before the connection's session is made, for the keys of
    /// that session (`crate::packet`).
    kick: OnceLock<Arc<PathKick>>,
}

impl Flight {
    pub(crate) fn new(
        user: Arc<BudUser>,
        client_hello: Vec<u8>,
        cipher: BudCipher,
        remote: SocketAddr,
    ) -> Self {
        Self {
            user,
            client_hello,
            cipher,
            remote,
            confirmed: Arc::new(AtomicBool::new(false)),
            terminal: Mutex::new(TerminalState {
                deadline: None,
                outcome: TerminalOutcome::Pending,
                path_claim: PathClaim::Pending,
            }),
            kick: OnceLock::new(),
        }
    }

    /// Leaves the handle of the flight's connection; the first one stays.
    pub(crate) fn set_kick(&self, kick: Arc<PathKick>) {
        let _ = self.kick.set(kick);
    }

    /// The handle of the flight's connection, on a listener with several ports.
    pub(crate) fn kick(&self) -> Option<&Arc<PathKick>> {
        self.kick.get()
    }

    /// The flag behind [`Flight::is_confirmed`], for the key that sets it.
    pub(crate) fn confirmed_flag(&self) -> Arc<AtomicBool> {
        self.confirmed.clone()
    }

    /// Whether a client Handshake-level packet has decrypted and authenticated.
    pub(crate) fn is_confirmed(&self) -> bool {
        self.confirmed.load(Ordering::Acquire)
    }

    /// Installs the listener's active deadline when transitioning `Pending -> Active`.
    pub(crate) fn install_listener_deadline(&self, deadline: Instant) {
        let mut state = self.terminal.lock().unwrap_or_else(|e| e.into_inner());
        if state.outcome == TerminalOutcome::Pending {
            state.deadline = Some(match state.deadline {
                Some(existing) => existing.min(deadline),
                None => deadline,
            });
        }
    }

    /// Commits [`TerminalOutcome::Completed`] if the attempt is still pending and the
    /// monotonic clock sampled inside the arbiter is strictly earlier than the effective
    /// deadline (`now == deadline` fails).
    pub(crate) fn try_complete(&self) -> Result<(), CompleteReject> {
        self.try_complete_with_clock(Instant::now)
    }

    /// Deterministic clock-injected form of [`Flight::try_complete`].
    pub(crate) fn try_complete_with_clock(
        &self,
        now_fn: impl FnOnce() -> Instant,
    ) -> Result<(), CompleteReject> {
        let mut state = self.terminal.lock().unwrap_or_else(|e| e.into_inner());
        if state.outcome != TerminalOutcome::Pending {
            return Err(CompleteReject::AlreadyTerminated);
        }
        let Some(deadline) = state.deadline else {
            state.outcome = TerminalOutcome::Failed;
            return Err(CompleteReject::MissingDeadline);
        };
        let now = now_fn();
        if now >= deadline {
            state.outcome = TerminalOutcome::Failed;
            return Err(CompleteReject::DeadlineExceeded);
        }
        state.outcome = TerminalOutcome::Completed;
        Ok(())
    }

    /// Reports whether the replay-cache entry for this active flight may still be consumed.
    ///
    /// Decouples cache usability from historical handshake success: once `now >= deadline`
    /// (sampled inside the arbiter via `now_fn`), cache consumption stops immediately
    /// (`false`) while any already-committed [`TerminalOutcome::Completed`] stays intact.
    pub(crate) fn is_cache_usable_with_clock(&self, now_fn: impl FnOnce() -> Instant) -> bool {
        let mut state = self.terminal.lock().unwrap_or_else(|e| e.into_inner());
        if state.outcome == TerminalOutcome::Failed {
            return false;
        }
        let now = now_fn();
        if state.deadline.is_none_or(|deadline| now >= deadline) {
            if state.outcome == TerminalOutcome::Pending {
                state.outcome = TerminalOutcome::Failed;
            }
            return false;
        }
        true
    }

    /// Deadline-triggered expiry check inside the arbiter.
    pub(crate) fn try_expire(&self) -> TerminalOutcome {
        self.try_expire_with_clock(Instant::now)
    }

    /// Deterministic clock-injected form of [`Flight::try_expire`].
    pub(crate) fn try_expire_with_clock(
        &self,
        now_fn: impl FnOnce() -> Instant,
    ) -> TerminalOutcome {
        let mut state = self.terminal.lock().unwrap_or_else(|e| e.into_inner());
        if state.outcome != TerminalOutcome::Pending {
            return state.outcome;
        }
        let now = now_fn();
        if state.deadline.is_none_or(|deadline| now >= deadline) {
            state.outcome = TerminalOutcome::Failed;
        }
        state.outcome
    }

    /// Non-deadline failure/termination commit (e.g. `established` ended without completion,
    /// queue rejection, accept error). Preserves an already-committed [`TerminalOutcome::Completed`].
    pub(crate) fn try_fail(&self) -> TerminalOutcome {
        let mut state = self.terminal.lock().unwrap_or_else(|e| e.into_inner());
        if state.outcome == TerminalOutcome::Pending {
            state.outcome = TerminalOutcome::Failed;
        }
        state.outcome
    }

    /// Synchronous server takeover inside the arbiter: defines `t_serve` by reading the
    /// monotonic clock while holding `terminal`, checks any prior outcome and listener
    /// deadline, installs `min(D_listener, t_serve + budget)`, and returns the effective
    /// absolute deadline for the confirmation task to wait on.
    pub(crate) fn takeover_by_server(&self, budget: Duration) -> ServerTakeover {
        self.takeover_by_server_with_clock(budget, Instant::now)
    }

    /// Deterministic clock-injected form of [`Flight::takeover_by_server`].
    pub(crate) fn takeover_by_server_with_clock(
        &self,
        budget: Duration,
        now_fn: impl FnOnce() -> Instant,
    ) -> ServerTakeover {
        let mut state = self.terminal.lock().unwrap_or_else(|e| e.into_inner());
        match state.outcome {
            TerminalOutcome::Completed => return ServerTakeover::AlreadyCompleted,
            TerminalOutcome::Failed => return ServerTakeover::Failed,
            TerminalOutcome::Pending => {}
        }
        let t_serve = now_fn();
        let Some(listener_deadline) = state.deadline else {
            state.outcome = TerminalOutcome::Failed;
            return ServerTakeover::Failed;
        };
        if t_serve >= listener_deadline {
            state.outcome = TerminalOutcome::Failed;
            return ServerTakeover::Failed;
        }
        let effective_deadline = t_serve
            .checked_add(budget)
            .map_or(listener_deadline, |server_deadline| {
                listener_deadline.min(server_deadline)
            });
        if t_serve >= effective_deadline {
            state.outcome = TerminalOutcome::Failed;
            return ServerTakeover::Failed;
        }
        state.deadline = Some(effective_deadline);
        ServerTakeover::Active { effective_deadline }
    }

    /// Marks an unread queued attempt as abandoned by [`crate::BudListener`]'s `Drop`.
    /// Prevents any later path confirmation while preserving a previously committed
    /// [`TerminalOutcome::Completed`].
    pub(crate) fn abandon_in_queue(&self) -> TerminalOutcome {
        let mut state = self.terminal.lock().unwrap_or_else(|e| e.into_inner());
        if state.path_claim == PathClaim::Pending {
            state.path_claim = PathClaim::Abandoned;
        }
        if state.outcome == TerminalOutcome::Pending {
            state.outcome = TerminalOutcome::Failed;
        }
        state.outcome
    }

    /// Atomically claims multi-port path confirmation eligibility when the handshake has
    /// committed [`TerminalOutcome::Completed`] and the attempt has not been abandoned in
    /// the accept queue.
    pub(crate) fn try_claim_path_confirm(&self) -> bool {
        let mut state = self.terminal.lock().unwrap_or_else(|e| e.into_inner());
        if state.outcome == TerminalOutcome::Completed && state.path_claim == PathClaim::Pending {
            state.path_claim = PathClaim::Claimed;
            true
        } else {
            false
        }
    }

    #[cfg(test)]
    pub(crate) fn outcome(&self) -> TerminalOutcome {
        self.terminal
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .outcome
    }

    #[cfg(test)]
    pub(crate) fn deadline(&self) -> Option<Instant> {
        self.terminal
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .deadline
    }

    #[cfg(test)]
    pub(crate) fn path_claim(&self) -> PathClaim {
        self.terminal
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .path_claim
    }
}

/// Handshake state computed by the socket filter and consumed by the session, so that the
/// X25519 operation of message 1 is done once.
pub(crate) struct Verified {
    pub(crate) handshake: ServerHandshake,
    /// The client's transport parameters from message 1.
    pub(crate) transport_parameters: TransportParameters,
    /// The server settings to return in message 2.
    pub(crate) settings: Vec<u8>,
}

/// A verified first flight, as [`ReplayCache::insert`] takes it.
pub(crate) struct Record<'a> {
    /// `e_c` of message 1.
    pub(crate) ephemeral: [u8; 32],
    pub(crate) dcid: [u8; INITIAL_DCID_LEN],
    /// Message 1, whole.
    pub(crate) message: &'a [u8],
    /// Its `ts`.
    pub(crate) timestamp: u32,
    /// The full 62-bit packet number of the Initial packet that carried it.
    pub(crate) number: u64,
    pub(crate) flight: Arc<Flight>,
    pub(crate) verified: Box<Verified>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FlightState {
    /// Verified by the socket filter, not yet seen by the accept loop.
    Pending,
    /// Accepted; the handshake is in progress.
    Active,
    /// The handshake completed or failed, or never began. The entry only blocks
    /// replays now.
    Finished,
}

#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct EntrySnapshot {
    pub(crate) id: u64,
    pub(crate) state: FlightState,
    pub(crate) has_verified: bool,
    pub(crate) has_flight: bool,
    pub(crate) has_dcid_index: bool,
    pub(crate) largest_initial_pn: u64,
}

struct Entry {
    /// Unique monotonic attempt identifier so stale callbacks never affect a later attempt
    /// under the same ephemeral key.
    id: u64,
    dcid: [u8; INITIAL_DCID_LEN],
    state: FlightState,
    /// `ts` of message 1.
    timestamp: u32,
    /// `H(message 1)`: what QUIC sends again is the same message, byte for byte.
    message_hash: [u8; crypto::HASH_LEN],
    /// Highest Initial packet number accepted for this first flight so far (`<= 2^62 - 1`).
    /// Ordering only; never implies handshake completion or address authentication.
    largest_initial_pn: u64,
    /// Present until the entry is [`FlightState::Finished`].
    flight: Option<Arc<Flight>>,
    verified: Option<Box<Verified>>,
}

impl Entry {
    /// Whether the handshake of this flight is still in progress and `remote` is the
    /// address the flight was verified from. Address and port only, as the reply
    /// table compares them.
    fn begun_by(&self, remote: SocketAddr) -> bool {
        self.flight.as_ref().is_some_and(|flight| {
            flight.remote.ip() == remote.ip() && flight.remote.port() == remote.port()
        })
    }

    /// Whether first-flight Initial retransmissions are closed for this entry.
    fn initial_closed(&self) -> bool {
        self.flight
            .as_ref()
            .is_none_or(|flight| flight.is_confirmed())
    }

    /// Checks whether an active entry is still within its effective deadline (sampling
    /// inside `Flight::terminal`). Closes the entry directly on expiry while retaining
    /// the DCID tombstone index until [`Inner::expire`].
    fn check_active_usable(&mut self, flight_now: impl FnOnce() -> Instant) -> bool {
        match self.state {
            FlightState::Pending => true,
            FlightState::Active => {
                let usable = self
                    .flight
                    .as_ref()
                    .is_some_and(|flight| flight.is_cache_usable_with_clock(flight_now));
                if !usable {
                    self.close();
                }
                usable
            }
            FlightState::Finished => false,
        }
    }

    /// The handshake is over, or will not begin: what is left blocks replays (keeping
    /// `by_dcid` until [`Inner::expire`] removes the tombstone), and holds no secret
    /// (the handshake state wipes its own as it is dropped).
    fn close(&mut self) {
        self.state = FlightState::Finished;
        self.verified = None;
        self.flight = None;
    }
}

#[derive(Default)]
struct Inner {
    next_id: u64,
    by_ephemeral: HashMap<[u8; 32], Entry>,
    by_dcid: HashMap<[u8; INITIAL_DCID_LEN], [u8; 32]>,
    /// Every entry with the time from which its tombstone lifetime counts, oldest first.
    order: VecDeque<(Instant, [u8; 32])>,
    /// Pending flights in monotonic deadline order: `(t_rec + PENDING_LIFETIME, id, ephemeral)`.
    waiting: VecDeque<(Instant, u64, [u8; 32])>,
    /// Active flights in monotonic listener-deadline order: `(t_acc + active_lifetime, id, ephemeral)`.
    active: VecDeque<(Instant, u64, [u8; 32])>,
    /// Entries that are [`FlightState::Pending`].
    pending: usize,
}

impl Inner {
    /// Ends every `Pending` flight past [`PENDING_LIFETIME`] and every `Active` flight
    /// past its listener active deadline.
    fn settle_with_clock(&mut self, now: Instant, mut flight_now: impl FnMut() -> Instant) {
        while let Some(&(deadline, id, ephemeral)) = self.waiting.front() {
            let waits = self
                .by_ephemeral
                .get_mut(&ephemeral)
                .filter(|entry| entry.id == id && entry.state == FlightState::Pending);
            if let Some(entry) = waits {
                if now < deadline {
                    break;
                }
                entry.close();
                self.pending -= 1;
            }
            self.waiting.pop_front();
        }
        while let Some(&(deadline, id, ephemeral)) = self.active.front() {
            let active = self
                .by_ephemeral
                .get_mut(&ephemeral)
                .filter(|entry| entry.id == id && entry.state == FlightState::Active);
            if let Some(entry) = active {
                if now < deadline {
                    break;
                }
                if let Some(flight) = &entry.flight {
                    let _ = flight.try_expire_with_clock(&mut flight_now);
                }
                entry.close();
            }
            self.active.pop_front();
        }
    }

    /// Forgets the entries that are older than [`ENTRY_LIFETIME`] and whose message 1
    /// `wall`, the clock that judges timestamps, calls too old.
    ///
    /// The second condition is what holds when that clock is set back. The lifetime is
    /// counted on a clock that only runs forward, the timestamp window on one that can
    /// be set: after a step back by a few minutes a message recorded before the step is
    /// in the window again, and its entry must still be there. Such an entry gets
    /// another lifetime, as often as it takes; so does every entry while the clock
    /// gives no time at all. With a clock that runs forward no entry is ever kept:
    /// a timestamp is at most one window ahead when it is recorded, and two windows
    /// are less than a lifetime.
    fn expire(&mut self, now: Instant, wall: Option<u32>) {
        while let Some(&(since, ephemeral)) = self.order.front() {
            if now.saturating_duration_since(since) < ENTRY_LIFETIME {
                break;
            }
            self.order.pop_front();
            let Some(entry) = self.by_ephemeral.get(&ephemeral) else {
                continue;
            };
            if !wall.is_some_and(|wall| noise::timestamp_expired(entry.timestamp, wall)) {
                self.order.push_back((now, ephemeral));
                continue;
            }
            if let Some(entry) = self.by_ephemeral.remove(&ephemeral) {
                self.by_dcid.remove(&entry.dcid);
                if entry.state == FlightState::Pending {
                    self.pending -= 1;
                }
            }
        }
    }
}

/// In-memory replay cache keyed by the client ephemeral key of message 1.
pub(crate) struct ReplayCache {
    inner: Mutex<Inner>,
    capacity: usize,
    /// The most flights that wait to be accepted at one time.
    pending_capacity: usize,
    /// Listener-level active handshake budget (`<= MAX_ACTIVE_LIFETIME`).
    active_lifetime: Duration,
}

/// What the socket filter should do with a first-flight datagram whose ephemeral key is
/// already known.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Seen {
    /// Never seen: continue with full verification.
    New,
    /// QUIC's own retransmission of a flight whose handshake is still running, from
    /// the address the flight was verified from. `fresh`: under a packet number
    /// above every one the flight came under before, which a copy of an earlier
    /// datagram of it does not have.
    Retransmission { fresh: bool },
    /// A replay (different connection id, another address, another message under the
    /// same key, Initial retransmissions closed, or the handshake is over).
    Replay,
}

impl ReplayCache {
    /// A cache of at most `capacity` entries, of which at most `pending_capacity` wait
    /// to be accepted, with active handshakes bounded by `active_lifetime` (capped at
    /// [`MAX_ACTIVE_LIFETIME`]).
    pub(crate) fn new(capacity: usize, pending_capacity: usize, active_lifetime: Duration) -> Self {
        Self {
            inner: Mutex::new(Inner::default()),
            capacity,
            pending_capacity,
            active_lifetime: active_lifetime.min(MAX_ACTIVE_LIFETIME),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Returns the expected next Initial packet number for `dcid` from `remote` while
    /// first-flight retransmissions remain open, or `0` otherwise (avoiding cross-IP
    /// packet-number oracles).
    pub(crate) fn expected_initial_pn(
        &self,
        dcid: &[u8; INITIAL_DCID_LEN],
        remote: SocketAddr,
    ) -> u64 {
        let mut inner = self.lock();
        let now = Instant::now();
        inner.settle_with_clock(now, Instant::now);
        Self::expected_initial_pn_locked(&mut inner, dcid, remote, Instant::now)
    }

    fn expected_initial_pn_locked(
        inner: &mut Inner,
        dcid: &[u8; INITIAL_DCID_LEN],
        remote: SocketAddr,
        flight_now: impl FnOnce() -> Instant,
    ) -> u64 {
        let Some(&ephemeral) = inner.by_dcid.get(dcid) else {
            return 0;
        };
        let Some(entry) = inner.by_ephemeral.get_mut(&ephemeral) else {
            return 0;
        };
        if !entry.check_active_usable(flight_now)
            || !entry.begun_by(remote)
            || entry.initial_closed()
        {
            return 0;
        }
        entry.largest_initial_pn + 1
    }

    /// Classifies a first-flight datagram by its ephemeral key, its connection id, the
    /// address it came from, `message`, the message 1 it carries, and `number`, the
    /// expanded 62-bit packet number it came under (which is noted for a retransmission).
    pub(crate) fn check(
        &self,
        ephemeral: &[u8; 32],
        dcid: &[u8; INITIAL_DCID_LEN],
        remote: SocketAddr,
        message: &[u8],
        number: u64,
    ) -> Seen {
        let mut inner = self.lock();
        let now = Instant::now();
        inner.settle_with_clock(now, Instant::now);
        Self::check_locked(
            &mut inner,
            ephemeral,
            dcid,
            remote,
            message,
            number,
            Instant::now,
        )
    }

    fn check_locked(
        inner: &mut Inner,
        ephemeral: &[u8; 32],
        dcid: &[u8; INITIAL_DCID_LEN],
        remote: SocketAddr,
        message: &[u8],
        number: u64,
        flight_now: impl FnOnce() -> Instant,
    ) -> Seen {
        match inner.by_ephemeral.get_mut(ephemeral) {
            None => Seen::New,
            Some(entry) => {
                if !entry.check_active_usable(flight_now) {
                    return Seen::Replay;
                }
                // The message is compared as well: the fields before it are all readable
                // by whoever holds the server public key, who could send them with
                // anything behind them. QUIC sends the same message again.
                if entry.dcid == *dcid
                    && entry.begun_by(remote)
                    && !entry.initial_closed()
                    && crypto::ct_eq(&crypto::hash(&[message]), &entry.message_hash)
                {
                    let fresh = number > entry.largest_initial_pn;
                    if fresh {
                        entry.largest_initial_pn = number;
                    }
                    Seen::Retransmission { fresh }
                } else {
                    Seen::Replay
                }
            }
        }
    }

    /// Records a freshly verified first flight. Returns `false`, recording nothing, when
    /// the cache is full, when too many flights wait to be accepted, or when either key
    /// is already present. `wall` is the clock that judges timestamps.
    pub(crate) fn insert(&self, record: Record<'_>, wall: Option<u32>) -> bool {
        let mut inner = self.lock();
        let now = Instant::now();
        inner.settle_with_clock(now, Instant::now);
        Self::insert_locked(
            &mut inner,
            self.capacity,
            self.pending_capacity,
            record,
            now,
            wall,
        )
    }

    fn insert_locked(
        inner: &mut Inner,
        capacity: usize,
        pending_capacity: usize,
        record: Record<'_>,
        now: Instant,
        wall: Option<u32>,
    ) -> bool {
        inner.expire(now, wall);
        if record.number > MAX_QUIC_PACKET_NUMBER
            || inner.by_ephemeral.len() >= capacity
            || inner.pending >= pending_capacity
            || inner.by_ephemeral.contains_key(&record.ephemeral)
            || inner.by_dcid.contains_key(&record.dcid)
        {
            return false;
        }
        let id = inner.next_id;
        inner.next_id = inner.next_id.wrapping_add(1);
        let pending_deadline = now + PENDING_LIFETIME;
        debug_assert!(
            inner
                .waiting
                .back()
                .is_none_or(|(back_deadline, _, _)| *back_deadline <= pending_deadline)
        );
        inner.by_dcid.insert(record.dcid, record.ephemeral);
        inner.order.push_back((now, record.ephemeral));
        inner
            .waiting
            .push_back((pending_deadline, id, record.ephemeral));
        inner.pending += 1;
        inner.by_ephemeral.insert(
            record.ephemeral,
            Entry {
                id,
                dcid: record.dcid,
                state: FlightState::Pending,
                timestamp: record.timestamp,
                message_hash: crypto::hash(&[record.message]),
                largest_initial_pn: record.number,
                flight: Some(record.flight),
                verified: Some(record.verified),
            },
        );
        true
    }

    /// Whether a first flight under `dcid` was verified from `remote` and its
    /// handshake is still in progress. Until it is over, that address is the only one
    /// from which anything is taken for the flight: its retransmissions, its 0-RTT
    /// packets, and the first flight a reply table takes for a client.
    pub(crate) fn begun_by(&self, dcid: &[u8; INITIAL_DCID_LEN], remote: SocketAddr) -> bool {
        let mut inner = self.lock();
        let now = Instant::now();
        inner.settle_with_clock(now, Instant::now);
        Self::begun_by_locked(&mut inner, dcid, remote, Instant::now)
    }

    fn begun_by_locked(
        inner: &mut Inner,
        dcid: &[u8; INITIAL_DCID_LEN],
        remote: SocketAddr,
        flight_now: impl FnOnce() -> Instant,
    ) -> bool {
        let Some(&ephemeral) = inner.by_dcid.get(dcid) else {
            return false;
        };
        let Some(entry) = inner.by_ephemeral.get_mut(&ephemeral) else {
            return false;
        };
        entry.check_active_usable(flight_now) && entry.begun_by(remote)
    }

    /// Called by the accept loop: moves the entry for `dcid` from pending to active,
    /// installs the listener's active deadline on [`Flight`], and returns the attempt
    /// identity, ephemeral key, flight handle, and absolute active deadline.
    pub(crate) fn begin_accept(
        &self,
        dcid: &[u8],
    ) -> Option<(u64, [u8; 32], Arc<Flight>, Instant)> {
        let dcid: [u8; INITIAL_DCID_LEN] = dcid.try_into().ok()?;
        let mut inner = self.lock();
        let now = Instant::now();
        inner.settle_with_clock(now, Instant::now);
        Self::begin_accept_locked(&mut inner, &dcid, now, self.active_lifetime)
    }

    fn begin_accept_locked(
        inner: &mut Inner,
        dcid: &[u8; INITIAL_DCID_LEN],
        now: Instant,
        active_lifetime: Duration,
    ) -> Option<(u64, [u8; 32], Arc<Flight>, Instant)> {
        let ephemeral = *inner.by_dcid.get(dcid)?;
        let entry = inner.by_ephemeral.get_mut(&ephemeral)?;
        if entry.state != FlightState::Pending {
            return None;
        }
        let flight = entry.flight.clone()?;
        let active_deadline = now + active_lifetime;
        flight.install_listener_deadline(active_deadline);
        let id = entry.id;
        entry.state = FlightState::Active;
        inner.pending -= 1;
        debug_assert!(
            inner
                .active
                .back()
                .is_none_or(|(back_deadline, _, _)| *back_deadline <= active_deadline)
        );
        inner.active.push_back((active_deadline, id, ephemeral));
        Some((id, ephemeral, flight, active_deadline))
    }

    /// Called by the handshake session: takes the verified state for `ephemeral` if the
    /// attempt is still active and within its effective deadline.
    pub(crate) fn take_verified(
        &self,
        ephemeral: &[u8; 32],
    ) -> Option<(Box<Verified>, Arc<Flight>)> {
        let mut inner = self.lock();
        let now = Instant::now();
        inner.settle_with_clock(now, Instant::now);
        Self::take_verified_locked(&mut inner, ephemeral, Instant::now)
    }

    fn take_verified_locked(
        inner: &mut Inner,
        ephemeral: &[u8; 32],
        flight_now: impl FnOnce() -> Instant,
    ) -> Option<(Box<Verified>, Arc<Flight>)> {
        let entry = inner.by_ephemeral.get_mut(ephemeral)?;
        if entry.state != FlightState::Active || !entry.check_active_usable(flight_now) {
            return None;
        }
        let flight = entry.flight.clone()?;
        let verified = entry.verified.take()?;
        Some((verified, flight))
    }

    /// Marks the handshake of `(attempt_id, ephemeral)` as over. No-op if the entry is
    /// absent, already finished, or belongs to a different attempt id. Does not sweep
    /// other entries.
    pub(crate) fn finish(&self, attempt_id: u64, ephemeral: &[u8; 32]) {
        let mut inner = self.lock();
        let Some(entry) = inner.by_ephemeral.get_mut(ephemeral) else {
            return;
        };
        if entry.id != attempt_id || entry.state == FlightState::Finished {
            return;
        }
        let waited = entry.state == FlightState::Pending;
        entry.close();
        if waited {
            inner.pending -= 1;
        }
    }

    /// Number of remembered first flights (does not settle expired entries).
    pub(crate) fn len(&self) -> usize {
        self.lock().by_ephemeral.len()
    }

    #[cfg(test)]
    pub(crate) fn active_lifetime(&self) -> Duration {
        self.active_lifetime
    }

    /// Read-only diagnostic snapshot: never settles or mutates any entry.
    #[cfg(test)]
    pub(crate) fn inspect_raw(&self, ephemeral: &[u8; 32]) -> Option<EntrySnapshot> {
        let inner = self.lock();
        let entry = inner.by_ephemeral.get(ephemeral)?;
        Some(EntrySnapshot {
            id: entry.id,
            state: entry.state,
            has_verified: entry.verified.is_some(),
            has_flight: entry.flight.is_some(),
            has_dcid_index: inner.by_dcid.get(&entry.dcid) == Some(ephemeral),
            largest_initial_pn: entry.largest_initial_pn,
        })
    }

    #[cfg(test)]
    pub(crate) fn pending_count(&self) -> usize {
        self.lock().pending
    }

    #[cfg(test)]
    pub(crate) fn expected_initial_pn_at(
        &self,
        dcid: &[u8; INITIAL_DCID_LEN],
        remote: SocketAddr,
        now: Instant,
        mut flight_now: impl FnMut() -> Instant,
    ) -> u64 {
        let mut inner = self.lock();
        inner.settle_with_clock(now, &mut flight_now);
        Self::expected_initial_pn_locked(&mut inner, dcid, remote, flight_now)
    }

    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn check_at(
        &self,
        ephemeral: &[u8; 32],
        dcid: &[u8; INITIAL_DCID_LEN],
        remote: SocketAddr,
        message: &[u8],
        number: u64,
        now: Instant,
        mut flight_now: impl FnMut() -> Instant,
    ) -> Seen {
        let mut inner = self.lock();
        inner.settle_with_clock(now, &mut flight_now);
        Self::check_locked(
            &mut inner, ephemeral, dcid, remote, message, number, flight_now,
        )
    }

    #[cfg(test)]
    pub(crate) fn insert_at(
        &self,
        record: Record<'_>,
        now: Instant,
        wall: Option<u32>,
        mut flight_now: impl FnMut() -> Instant,
    ) -> bool {
        let mut inner = self.lock();
        inner.settle_with_clock(now, &mut flight_now);
        Self::insert_locked(
            &mut inner,
            self.capacity,
            self.pending_capacity,
            record,
            now,
            wall,
        )
    }

    #[cfg(test)]
    pub(crate) fn begun_by_at(
        &self,
        dcid: &[u8; INITIAL_DCID_LEN],
        remote: SocketAddr,
        now: Instant,
        mut flight_now: impl FnMut() -> Instant,
    ) -> bool {
        let mut inner = self.lock();
        inner.settle_with_clock(now, &mut flight_now);
        Self::begun_by_locked(&mut inner, dcid, remote, flight_now)
    }

    #[cfg(test)]
    pub(crate) fn begin_accept_at(
        &self,
        dcid: &[u8],
        now: Instant,
        mut flight_now: impl FnMut() -> Instant,
    ) -> Option<(u64, [u8; 32], Arc<Flight>, Instant)> {
        let dcid: [u8; INITIAL_DCID_LEN] = dcid.try_into().ok()?;
        let mut inner = self.lock();
        inner.settle_with_clock(now, &mut flight_now);
        Self::begin_accept_locked(&mut inner, &dcid, now, self.active_lifetime)
    }

    #[cfg(test)]
    pub(crate) fn take_verified_at(
        &self,
        ephemeral: &[u8; 32],
        now: Instant,
        mut flight_now: impl FnMut() -> Instant,
    ) -> Option<(Box<Verified>, Arc<Flight>)> {
        let mut inner = self.lock();
        inner.settle_with_clock(now, &mut flight_now);
        Self::take_verified_locked(&mut inner, ephemeral, flight_now)
    }
}

#[cfg(test)]
#[path = "../tests/unit/flight.rs"]
mod tests;
