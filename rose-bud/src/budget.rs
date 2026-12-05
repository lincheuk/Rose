//! A bound on the time relayed UDP payloads wait for the outer connection.
//!
//! quinn queues outgoing datagrams in a buffer of a fixed size (1 MiB by default here)
//! and sends them as the congestion controller allows. On a slow path a buffer that
//! holds a megabyte is a queue of seconds, which no interactive flow survives while
//! another flow fills it. This bounds the queue in time instead: a payload is only
//! queued while what is already waiting can leave within [`QUEUE_TIME`] at the rate the
//! connection currently sends at.
//!
//! That rate is one congestion window per round trip, except under Brutal: there the
//! pacer is the limit, the window is more than twice what is in flight (and reads as
//! one byte whenever the pacer holds sending back), so the controller is asked for
//! the rate it sends at instead: its pacing rate, or less while heavy loss bounds its
//! window.

use crate::congestion::Brutal;
use std::sync::atomic::{AtomicU8, AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

/// How long a queued datagram may have to wait at the current sending rate.
pub(crate) const QUEUE_TIME: Duration = Duration::from_millis(75);
/// The queue always has room for this many full datagrams.
const MIN_QUEUE_DATAGRAMS: usize = 32;
/// How long a computed limit is used before the connection is asked again.
const REFRESH: Duration = Duration::from_millis(50);

/// The number of bytes that may wait in the datagram send buffer of a connection whose
/// congestion window is `window` at a round-trip time of `rtt`.
pub(crate) fn queue_limit(
    window: u64,
    rtt: Duration,
    max_datagram: usize,
    capacity: usize,
) -> usize {
    if rtt.is_zero() {
        return capacity;
    }
    // One window per round trip is the rate.
    rate_queue_limit(window as f64 / rtt.as_secs_f64(), max_datagram, capacity)
}

/// The number of bytes that may wait in the datagram send buffer of a connection that
/// sends `rate` bytes per second.
pub(crate) fn rate_queue_limit(rate: f64, max_datagram: usize, capacity: usize) -> usize {
    let floor = MIN_QUEUE_DATAGRAMS
        .saturating_mul(max_datagram)
        .min(capacity);
    let bytes = rate * QUEUE_TIME.as_secs_f64();
    (bytes as usize).clamp(floor, capacity.max(floor))
}

/// The rate `connection` sends at under Brutal, if the connection runs Brutal.
fn brutal_sending_rate(connection: &quinn::Connection) -> Option<u64> {
    let state = connection.congestion_state().into_any();
    state.downcast_ref::<Brutal>().map(Brutal::sending_rate)
}

/// Whether a connection was found to run Brutal: not looked at yet, yes, no.
const KIND_UNKNOWN: u8 = 0;
const KIND_BRUTAL: u8 = 1;
const KIND_OTHER: u8 = 2;

/// Decides whether a UDP payload may be queued on a connection; see the module
/// documentation.
pub(crate) struct DatagramBudget {
    /// What the connection's datagram send buffer has room for when it is empty.
    capacity: usize,
    epoch: Instant,
    /// Milliseconds after `epoch`, plus one, at which `limit` was computed.
    refreshed: AtomicU64,
    limit: AtomicUsize,
    /// One of the `KIND_*` values. A connection keeps the kind of controller it was
    /// given, and asking means a copy of the controller's whole state: a connection
    /// that does not run Brutal is asked once.
    kind: AtomicU8,
}

impl DatagramBudget {
    /// For a connection that has no datagram queued yet.
    pub(crate) fn new(connection: &quinn::Connection) -> Self {
        // Asked rather than taken from the configuration: quinn counts its own
        // bookkeeping against the buffer.
        let capacity = connection.datagram_send_buffer_space();
        Self {
            capacity,
            epoch: Instant::now(),
            refreshed: AtomicU64::new(0),
            limit: AtomicUsize::new(capacity),
            kind: AtomicU8::new(KIND_UNKNOWN),
        }
    }

    /// Whether a message of `len` bytes may be queued now. A message that finds the
    /// queue empty is always taken.
    pub(crate) fn admits(&self, connection: &quinn::Connection, len: usize) -> bool {
        let queued = self
            .capacity
            .saturating_sub(connection.datagram_send_buffer_space());
        queued == 0 || queued.saturating_add(len) <= self.limit(connection)
    }

    fn limit(&self, connection: &quinn::Connection) -> usize {
        let now = self.epoch.elapsed().as_millis() as u64 + 1;
        let refreshed = self.refreshed.load(Ordering::Relaxed);
        if refreshed != 0 && now.saturating_sub(refreshed) < REFRESH.as_millis() as u64 {
            return self.limit.load(Ordering::Relaxed);
        }
        let max_datagram = connection.max_datagram_size().unwrap_or(1200);
        let brutal = if self.kind.load(Ordering::Relaxed) == KIND_OTHER {
            None
        } else {
            let rate = brutal_sending_rate(connection);
            let kind = if rate.is_some() {
                KIND_BRUTAL
            } else {
                KIND_OTHER
            };
            self.kind.store(kind, Ordering::Relaxed);
            rate
        };
        let limit = match brutal {
            Some(rate) => rate_queue_limit(rate as f64, max_datagram, self.capacity),
            None => {
                let path = connection.stats().path;
                queue_limit(path.cwnd, path.rtt, max_datagram, self.capacity)
            }
        };
        self.limit.store(limit, Ordering::Relaxed);
        self.refreshed.store(now, Ordering::Relaxed);
        limit
    }
}

#[cfg(test)]
#[path = "../tests/unit/budget.rs"]
mod tests;
