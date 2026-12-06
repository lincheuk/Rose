//! Server-side record of verified first flights: the replay cache of section 4.4 of the
//! design, which doubles as the hand-over point between the socket filter (which verifies
//! message 1), the handshake session (which continues from the verified state) and the
//! accept loop (which learns who connected).

use crate::listener::BudUser;
use crate::noise::ServerHandshake;
use crate::packet::BudCipher;
use quinn_proto::transport_parameters::TransportParameters;
use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Length of the destination connection id a client must choose for its first Initial.
pub(crate) const INITIAL_DCID_LEN: usize = 16;

/// How long an entry is remembered. A replayed message 1 is rejected by its timestamp once
/// it is older than the timestamp window, so entries only need to outlive twice that
/// window (a message stamped at the early edge, replayed at the late edge) plus slack.
pub(crate) const ENTRY_LIFETIME: Duration = Duration::from_secs(300);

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
        }
    }

    /// The flag behind [`Flight::is_confirmed`], for the key that sets it.
    pub(crate) fn confirmed_flag(&self) -> Arc<AtomicBool> {
        self.confirmed.clone()
    }

    pub(crate) fn is_confirmed(&self) -> bool {
        self.confirmed.load(Ordering::Acquire)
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FlightState {
    /// Verified by the socket filter, not yet seen by the accept loop.
    Pending,
    /// Accepted; the handshake is in progress.
    Active,
    /// The handshake completed or failed. The entry only blocks replays now.
    Finished,
}

struct Entry {
    dcid: [u8; INITIAL_DCID_LEN],
    state: FlightState,
    flight: Arc<Flight>,
    verified: Option<Box<Verified>>,
}

impl Entry {
    /// Whether the handshake of this flight is still in progress and `remote` is the
    /// address the flight was verified from. Address and port only, as the reply
    /// table compares them.
    fn begun_by(&self, remote: SocketAddr) -> bool {
        self.state != FlightState::Finished
            && self.flight.remote.ip() == remote.ip()
            && self.flight.remote.port() == remote.port()
    }
}

#[derive(Default)]
struct Inner {
    by_ephemeral: HashMap<[u8; 32], Entry>,
    by_dcid: HashMap<[u8; INITIAL_DCID_LEN], [u8; 32]>,
    order: VecDeque<(Instant, [u8; 32])>,
}

impl Inner {
    fn expire(&mut self, now: Instant) {
        while let Some((inserted, _)) = self.order.front() {
            if now.saturating_duration_since(*inserted) < ENTRY_LIFETIME {
                break;
            }
            let (_, ephemeral) = self.order.pop_front().expect("front exists");
            if let Some(entry) = self.by_ephemeral.remove(&ephemeral) {
                self.by_dcid.remove(&entry.dcid);
            }
        }
    }
}

/// In-memory replay cache keyed by the client ephemeral key of message 1.
pub(crate) struct ReplayCache {
    inner: Mutex<Inner>,
    capacity: usize,
}

/// What the socket filter should do with a first-flight datagram whose ephemeral key is
/// already known.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Seen {
    /// Never seen: continue with full verification.
    New,
    /// QUIC's own retransmission of a flight whose handshake is still running, from
    /// the address the flight was verified from.
    Retransmission,
    /// A replay (different connection id, another address, or the handshake is over).
    Replay,
}

impl ReplayCache {
    pub(crate) fn new(capacity: usize) -> Self {
        Self {
            inner: Mutex::new(Inner::default()),
            capacity,
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Classifies a first-flight datagram by its ephemeral key, its connection id and
    /// the address it came from.
    pub(crate) fn check(
        &self,
        ephemeral: &[u8; 32],
        dcid: &[u8; INITIAL_DCID_LEN],
        remote: SocketAddr,
    ) -> Seen {
        let inner = self.lock();
        match inner.by_ephemeral.get(ephemeral) {
            None => Seen::New,
            Some(entry) if entry.dcid == *dcid && entry.begun_by(remote) => Seen::Retransmission,
            Some(_) => Seen::Replay,
        }
    }

    /// Records a freshly verified first flight. Returns `false`, recording nothing, when
    /// the cache is full or either key is already present.
    pub(crate) fn insert(
        &self,
        ephemeral: [u8; 32],
        dcid: [u8; INITIAL_DCID_LEN],
        flight: Arc<Flight>,
        verified: Box<Verified>,
        now: Instant,
    ) -> bool {
        let mut inner = self.lock();
        inner.expire(now);
        if inner.by_ephemeral.len() >= self.capacity
            || inner.by_ephemeral.contains_key(&ephemeral)
            || inner.by_dcid.contains_key(&dcid)
        {
            return false;
        }
        inner.by_dcid.insert(dcid, ephemeral);
        inner.order.push_back((now, ephemeral));
        inner.by_ephemeral.insert(
            ephemeral,
            Entry {
                dcid,
                state: FlightState::Pending,
                flight,
                verified: Some(verified),
            },
        );
        true
    }

    /// Whether a first flight under `dcid` was verified from `remote` and its
    /// handshake is still in progress. Until it is over, that address is the only one
    /// from which anything is taken for the flight: its retransmissions, its 0-RTT
    /// packets, and the first flight a reply table takes for a client.
    pub(crate) fn begun_by(&self, dcid: &[u8; INITIAL_DCID_LEN], remote: SocketAddr) -> bool {
        let inner = self.lock();
        inner
            .by_dcid
            .get(dcid)
            .and_then(|ephemeral| inner.by_ephemeral.get(ephemeral))
            .is_some_and(|entry| entry.begun_by(remote))
    }

    /// Called by the accept loop: moves the entry for `dcid` from pending to active and
    /// returns it. Each verified flight can be accepted exactly once.
    pub(crate) fn begin_accept(&self, dcid: &[u8]) -> Option<([u8; 32], Arc<Flight>)> {
        let dcid: [u8; INITIAL_DCID_LEN] = dcid.try_into().ok()?;
        let mut inner = self.lock();
        let ephemeral = *inner.by_dcid.get(&dcid)?;
        let entry = inner.by_ephemeral.get_mut(&ephemeral)?;
        if entry.state != FlightState::Pending {
            return None;
        }
        entry.state = FlightState::Active;
        Some((ephemeral, entry.flight.clone()))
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
        let verified = entry.verified.take()?;
        Some((verified, entry.flight.clone()))
    }

    /// Marks the handshake of `ephemeral` as over. The entry keeps blocking replays until
    /// it expires.
    pub(crate) fn finish(&self, ephemeral: &[u8; 32]) {
        let mut inner = self.lock();
        if let Some(entry) = inner.by_ephemeral.get_mut(ephemeral) {
            entry.state = FlightState::Finished;
            entry.verified = None;
        }
    }

    /// Number of remembered first flights.
    pub(crate) fn len(&self) -> usize {
        self.lock().by_ephemeral.len()
    }
}

#[cfg(test)]
#[path = "../tests/unit/flight.rs"]
mod tests;
