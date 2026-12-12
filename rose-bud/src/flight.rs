//! Server-side record of verified first flights: the replay cache of section 4.4 of the
//! design, which doubles as the hand-over point between the socket filter (which verifies
//! message 1), the handshake session (which continues from the verified state) and the
//! accept loop (which learns who connected).

use crate::congestion::PathKick;
use crate::crypto;
use crate::keys::UID_LEN;
use crate::listener::BudUser;
use crate::noise::{self, ServerHandshake};
use crate::packet::BudCipher;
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

/// Facts about one verified first flight, shared by everything that handles the
/// resulting connection.
pub(crate) struct Flight {
    pub(crate) user: Arc<BudUser>,
    pub(crate) client_hello: Vec<u8>,
    pub(crate) cipher: BudCipher,
    pub(crate) remote: SocketAddr,
    /// Set when a Handshake-level packet from the client has been authenticated, i.e. when
    /// the client has proven that it holds the ephemeral key of message 1 (and the user
    /// key), which a replayed first flight cannot do.
    confirmed: Arc<AtomicBool>,
    /// Set when the client's finish tag was accepted: the handshake completed. A
    /// connection can be lost between the two, after a Handshake packet that carried
    /// something else or a wrong tag.
    completed: AtomicBool,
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
            completed: AtomicBool::new(false),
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

    /// The client's finish tag was accepted.
    pub(crate) fn complete(&self) {
        self.completed.store(true, Ordering::Release);
    }

    /// Whether the handshake of this flight completed.
    pub(crate) fn is_complete(&self) -> bool {
        self.completed.load(Ordering::Acquire)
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
    /// The number of the Initial packet that carried it.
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

struct Entry {
    dcid: [u8; INITIAL_DCID_LEN],
    /// The user whose key opened message 1: the one the entry counts against.
    uid: [u8; UID_LEN],
    state: FlightState,
    /// When the flight was verified.
    recorded: Instant,
    /// `ts` of message 1.
    timestamp: u32,
    /// `H(message 1)`: what QUIC sends again is the same message, byte for byte.
    message_hash: [u8; crypto::HASH_LEN],
    /// One more than the highest number of an Initial packet that carried the
    /// flight so far. QUIC sends a flight again under a new number; the same number
    /// again is the same datagram again, which anybody can send.
    initial_next: u64,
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

    /// The handshake is over, or will not begin: what is left blocks replays, and
    /// holds no secret (the handshake state wipes its own as it is dropped).
    fn close(&mut self) {
        self.state = FlightState::Finished;
        self.verified = None;
        self.flight = None;
    }
}

/// What the cache holds for one user.
#[derive(Default)]
struct UserCount {
    /// Entries of the user's flights.
    entries: usize,
    /// Those of them whose handshake is not over: pending or active.
    in_flight: usize,
}

/// The flight of `entry` is over, or will not begin: it no longer counts as
/// in flight, nor as waiting if it did. Once only: an entry that is over already is
/// left as it is, so that a late or second [`ReplayCache::finish`] changes nothing.
fn end_handshake(
    entry: &mut Entry,
    pending: &mut usize,
    users: &mut HashMap<[u8; UID_LEN], UserCount>,
) {
    if entry.state == FlightState::Finished {
        return;
    }
    if entry.state == FlightState::Pending {
        debug_assert!(*pending > 0);
        *pending = pending.saturating_sub(1);
    }
    if let Some(count) = users.get_mut(&entry.uid) {
        debug_assert!(count.in_flight > 0);
        count.in_flight = count.in_flight.saturating_sub(1);
    }
    entry.close();
}

#[derive(Default)]
struct Inner {
    by_ephemeral: HashMap<[u8; 32], Entry>,
    by_dcid: HashMap<[u8; INITIAL_DCID_LEN], [u8; 32]>,
    /// Every entry with the time from which its lifetime counts, oldest first.
    order: VecDeque<(Instant, [u8; 32])>,
    /// The flights in the order they were recorded, for the ones among them that
    /// still wait to be accepted. One that was accepted leaves when it comes first.
    waiting: VecDeque<(Instant, [u8; 32])>,
    /// Entries that are [`FlightState::Pending`].
    pending: usize,
    /// The users with entries, and what they hold. A user is here exactly while
    /// some entry counts against the user: the counts of a user who was removed go
    /// as that user's entries expire.
    users: HashMap<[u8; UID_LEN], UserCount>,
}

impl Inner {
    /// Ends the wait of every flight that was not accepted within [`PENDING_LIFETIME`].
    /// Everything that reads a state does this first, so a flight that waited too long
    /// is over from that moment on and not from the next time something is recorded.
    fn settle(&mut self, now: Instant) {
        while let Some(&(recorded, ephemeral)) = self.waiting.front() {
            let waits = self
                .by_ephemeral
                .get_mut(&ephemeral)
                .filter(|entry| entry.state == FlightState::Pending && entry.recorded == recorded);
            if let Some(entry) = waits {
                if now.saturating_duration_since(recorded) < PENDING_LIFETIME {
                    break;
                }
                end_handshake(entry, &mut self.pending, &mut self.users);
            }
            self.waiting.pop_front();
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
            if let Some(mut entry) = self.by_ephemeral.remove(&ephemeral) {
                self.by_dcid.remove(&entry.dcid);
                end_handshake(&mut entry, &mut self.pending, &mut self.users);
                if let Some(count) = self.users.get_mut(&entry.uid) {
                    debug_assert!(count.entries > count.in_flight);
                    count.entries = count.entries.saturating_sub(1);
                    if count.entries == 0 {
                        self.users.remove(&entry.uid);
                    }
                }
            }
        }
    }

    /// Asserts what holds between the cache's maps and counts, for the tests.
    #[cfg(test)]
    fn check_invariants(&self, per_user: usize, in_flight_per_user: usize, capacity: usize) {
        let entries = self.by_ephemeral.len();
        assert!(entries <= capacity);
        assert_eq!(self.by_dcid.len(), entries);
        assert_eq!(self.order.len(), entries);
        assert!(self.waiting.len() <= entries);
        let mut counted: HashMap<[u8; UID_LEN], UserCount> = HashMap::new();
        let mut pending = 0;
        for (ephemeral, entry) in &self.by_ephemeral {
            assert_eq!(self.by_dcid.get(&entry.dcid), Some(ephemeral));
            let count = counted.entry(entry.uid).or_default();
            count.entries += 1;
            if entry.state != FlightState::Finished {
                count.in_flight += 1;
            }
            if entry.state == FlightState::Pending {
                pending += 1;
            }
        }
        assert_eq!(self.pending, pending);
        assert_eq!(self.users.len(), counted.len());
        for (uid, count) in &counted {
            let held = &self.users[uid];
            assert_eq!(
                (held.entries, held.in_flight),
                (count.entries, count.in_flight)
            );
            assert!(held.in_flight <= held.entries);
            assert!(held.entries <= per_user && held.in_flight <= in_flight_per_user);
        }
    }
}

/// In-memory replay cache keyed by the client ephemeral key of message 1.
pub(crate) struct ReplayCache {
    inner: Mutex<Inner>,
    capacity: usize,
    /// The most flights that wait to be accepted at one time.
    pending_capacity: usize,
    /// The most entries one user has: [`crate::BudListenerConfig::replay_cache_per_user`],
    /// at most `capacity`.
    per_user: usize,
    /// The most flights of one user in flight:
    /// [`crate::BudListenerConfig::handshakes_per_user`], at most `per_user`.
    in_flight_per_user: usize,
}

/// What [`ReplayCache::insert`] did with a flight.
#[must_use]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Inserted {
    /// On record.
    Yes,
    /// Either key is on record already: a flight that came twice at once.
    Duplicate,
    /// Its user has as many entries as one user may have.
    UserQuota,
    /// Its user has as many handshakes in flight as one user may have.
    UserInFlight,
    /// The cache is full.
    Full,
    /// Too many flights wait to be accepted.
    PendingFull,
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
    /// same key, or the handshake is over).
    Replay,
}

impl ReplayCache {
    /// A cache of at most `capacity` entries, of which at most `pending_capacity` wait
    /// to be accepted, with at most `per_user` entries and `in_flight_per_user`
    /// handshakes in flight for one user. A limit above the one it is part of is that
    /// one: `per_user` above `capacity` is `capacity`, `in_flight_per_user` above the
    /// user's entries is that.
    pub(crate) fn new(
        capacity: usize,
        pending_capacity: usize,
        per_user: usize,
        in_flight_per_user: usize,
    ) -> Self {
        let per_user = per_user.min(capacity);
        Self {
            inner: Mutex::new(Inner::default()),
            capacity,
            pending_capacity,
            per_user,
            in_flight_per_user: in_flight_per_user.min(per_user),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Classifies a first-flight datagram by its ephemeral key, its connection id, the
    /// address it came from, `message`, the message 1 it carries, and `number`, the
    /// packet number it came under (which is noted for a retransmission).
    pub(crate) fn check(
        &self,
        ephemeral: &[u8; 32],
        dcid: &[u8; INITIAL_DCID_LEN],
        remote: SocketAddr,
        message: &[u8],
        number: u64,
        now: Instant,
    ) -> Seen {
        let mut inner = self.lock();
        inner.settle(now);
        match inner.by_ephemeral.get_mut(ephemeral) {
            None => Seen::New,
            // The message is compared as well: the fields before it are all readable
            // by whoever holds the server public key, who could send them with
            // anything behind them. QUIC sends the same message again.
            Some(entry)
                if entry.dcid == *dcid
                    && entry.begun_by(remote)
                    && crypto::ct_eq(&crypto::hash(&[message]), &entry.message_hash) =>
            {
                let fresh = number >= entry.initial_next;
                if fresh {
                    entry.initial_next = number.saturating_add(1);
                }
                Seen::Retransmission { fresh }
            }
            Some(_) => Seen::Replay,
        }
    }

    /// Records a freshly verified first flight and counts it against its user, both in
    /// one step: this is the one place where a flight is charged to a user, after
    /// message 1 opened under the user's key and everything in it was found right.
    /// Records nothing when either key is already present, when the user has as many
    /// entries or handshakes in flight as one user may have, when the cache is full or
    /// when too many flights wait to be accepted, and says which. The user's limits
    /// come before the others: whoever fills them is told so, and the flights of
    /// everybody else are not counted against what they did. `wall` is the clock that
    /// judges timestamps.
    pub(crate) fn insert(&self, record: Record<'_>, now: Instant, wall: Option<u32>) -> Inserted {
        let mut inner = self.lock();
        inner.settle(now);
        inner.expire(now, wall);
        if inner.by_ephemeral.contains_key(&record.ephemeral)
            || inner.by_dcid.contains_key(&record.dcid)
        {
            return Inserted::Duplicate;
        }
        let uid = record.verified.handshake.uid;
        let (entries, in_flight) = inner
            .users
            .get(&uid)
            .map_or((0, 0), |count| (count.entries, count.in_flight));
        if entries >= self.per_user {
            return Inserted::UserQuota;
        }
        if in_flight >= self.in_flight_per_user {
            return Inserted::UserInFlight;
        }
        if inner.by_ephemeral.len() >= self.capacity {
            return Inserted::Full;
        }
        if inner.pending >= self.pending_capacity {
            return Inserted::PendingFull;
        }
        let count = inner.users.entry(uid).or_default();
        count.entries += 1;
        count.in_flight += 1;
        inner.by_dcid.insert(record.dcid, record.ephemeral);
        inner.order.push_back((now, record.ephemeral));
        inner.waiting.push_back((now, record.ephemeral));
        inner.pending += 1;
        inner.by_ephemeral.insert(
            record.ephemeral,
            Entry {
                dcid: record.dcid,
                uid,
                state: FlightState::Pending,
                recorded: now,
                timestamp: record.timestamp,
                message_hash: crypto::hash(&[record.message]),
                initial_next: record.number.saturating_add(1),
                flight: Some(record.flight),
                verified: Some(record.verified),
            },
        );
        Inserted::Yes
    }

    /// Whether a first flight under `dcid` was verified from `remote` and its
    /// handshake is still in progress. Until it is over, that address is the only one
    /// from which anything is taken for the flight: its retransmissions, its 0-RTT
    /// packets, and the first flight a reply table takes for a client.
    pub(crate) fn begun_by(
        &self,
        dcid: &[u8; INITIAL_DCID_LEN],
        remote: SocketAddr,
        now: Instant,
    ) -> bool {
        let mut inner = self.lock();
        inner.settle(now);
        inner
            .by_dcid
            .get(dcid)
            .and_then(|ephemeral| inner.by_ephemeral.get(ephemeral))
            .is_some_and(|entry| entry.begun_by(remote))
    }

    /// Called by the accept loop: moves the entry for `dcid` from pending to active and
    /// returns it. Each verified flight can be accepted exactly once, and only within
    /// [`PENDING_LIFETIME`] of its verification.
    pub(crate) fn begin_accept(
        &self,
        dcid: &[u8],
        now: Instant,
    ) -> Option<([u8; 32], Arc<Flight>)> {
        let dcid: [u8; INITIAL_DCID_LEN] = dcid.try_into().ok()?;
        let mut inner = self.lock();
        inner.settle(now);
        let ephemeral = *inner.by_dcid.get(&dcid)?;
        let entry = inner.by_ephemeral.get_mut(&ephemeral)?;
        if entry.state != FlightState::Pending {
            return None;
        }
        let flight = entry.flight.clone()?;
        entry.state = FlightState::Active;
        debug_assert!(inner.pending > 0);
        inner.pending = inner.pending.saturating_sub(1);
        Some((ephemeral, flight))
    }

    /// Called by the handshake session: takes the verified state for `ephemeral`.
    pub(crate) fn take_verified(
        &self,
        ephemeral: &[u8; 32],
    ) -> Option<(Box<Verified>, Arc<Flight>)> {
        let mut inner = self.lock();
        let entry = inner.by_ephemeral.get_mut(ephemeral)?;
        if entry.state != FlightState::Active {
            return None;
        }
        let flight = entry.flight.clone()?;
        let verified = entry.verified.take()?;
        Some((verified, flight))
    }

    /// Marks the handshake of `ephemeral` as over. The entry keeps blocking replays until
    /// it expires. Calling it again, or for a flight that waited too long or is gone,
    /// changes nothing.
    pub(crate) fn finish(&self, ephemeral: &[u8; 32]) {
        let mut guard = self.lock();
        let inner = &mut *guard;
        if let Some(entry) = inner.by_ephemeral.get_mut(ephemeral) {
            end_handshake(entry, &mut inner.pending, &mut inner.users);
        }
    }

    /// The number of remembered first flights and of the users they belong to. Read
    /// as they are, and nothing else done under the lock, which the socket filter
    /// takes for every first flight: entries that expired since the last flight was
    /// recorded are still counted, and go when the next one is.
    pub(crate) fn counts(&self) -> (usize, usize) {
        let inner = self.lock();
        (inner.by_ephemeral.len(), inner.users.len())
    }

    /// [`ReplayCache::counts`] once what waited too long and what expired at `now`,
    /// with `wall` on the clock that judges timestamps, has been let go, as it is
    /// before a flight is recorded. For the tests.
    #[cfg(test)]
    pub(crate) fn counts_after(&self, now: Instant, wall: Option<u32>) -> (usize, usize) {
        {
            let mut inner = self.lock();
            inner.settle(now);
            inner.expire(now, wall);
        }
        self.counts()
    }

    /// Asserts the cache's invariants, for the tests.
    #[cfg(test)]
    fn check_invariants(&self) {
        self.lock()
            .check_invariants(self.per_user, self.in_flight_per_user, self.capacity);
    }
}

#[cfg(test)]
#[path = "../tests/unit/flight.rs"]
mod tests;
