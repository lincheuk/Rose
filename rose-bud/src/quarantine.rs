//! The start-up quarantine of a listener: no first flight is taken until the
//! timestamps of everything an earlier process of the same server accepted are too
//! old to pass again.
//!
//! The replay cache lives in memory. A server that starts again has forgotten the
//! first flights it took before, and each of them passes the timestamp check for up
//! to two windows after it was sent. The quarantine refuses every first flight
//! until both of these hold: [`STARTUP_QUARANTINE`] has passed on the monotonic
//! clock since the listener started, and the clock that judges timestamps (the wall
//! clock) reads at least as many seconds past its reading at the start, the
//! anchor. Then a timestamp that passes is later than anything an earlier process
//! accepted (section 9 of `PROTOCOL.md`; `bud_m2_time.spthy`, restriction
//! `quarantine`). Once over, the quarantine stays over, and from then on a first
//! flight also has to carry a timestamp of at least the anchor plus one window and
//! a second (the floor): what the rule above implies on a wall clock that runs
//! forward, held to on one that is set back.
//!
//! A wall clock that is far ahead at the start and set right later (an RTC that
//! runs fast, corrected by NTP) would keep the server shut until the clock caught up
//! with the anchor. When the wall clock reads more than
//! [`QUARANTINE_REANCHOR_THRESHOLD`] seconds before the anchor, the anchor (during
//! the quarantine) or the floor (after it) comes down to the clock. That assumes
//! the earlier process ran on a clock no later than the corrected one; a clock that
//! was right and is set back by more than that is the case it does not cover.
//!
//! Every decision is taken under one lock, on clock readings taken under it, so two
//! threads that read the clocks on either side of a step of the wall clock cannot
//! act on each other's readings. Once the quarantine is over, a first flight costs
//! one atomic load and a comparison.

use crate::noise::TIMESTAMP_WINDOW_SECS;
use crate::session::unix_seconds_u64;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime};

/// The timestamp window in seconds, as the wall clock is counted here.
const WINDOW: u64 = TIMESTAMP_WINDOW_SECS as u64;
/// Two windows and a second: a timestamp at the late edge of the window when it was
/// accepted, replayed at the early edge, and the second a timestamp is truncated to.
const QUARANTINE_SECS: u64 = 2 * WINDOW + 1;

/// How long a listener with the start-up quarantine takes no new connections at
/// least: 241 seconds on the monotonic clock, and as many on the wall clock.
pub const STARTUP_QUARANTINE: Duration = Duration::from_secs(QUARANTINE_SECS);

/// Seconds by which the wall clock has to read before the anchor for the anchor (or
/// the floor) to come down to it. Below that the quarantine waits, which is what
/// keeps a clock that is set back by a few minutes from opening it early.
pub(crate) const QUARANTINE_REANCHOR_THRESHOLD: u64 = 3_600;

/// Where the quarantine reads the time.
pub(crate) enum Clock {
    /// The system's monotonic and wall clocks.
    System,
    /// Clocks a test sets.
    #[cfg(test)]
    Fake(std::sync::Arc<FakeClock>),
}

impl Clock {
    /// The monotonic time and the wall clock in seconds (`None`: before 1970).
    fn sample(&self) -> (Instant, Option<u64>) {
        match self {
            Self::System => (Instant::now(), unix_seconds_u64(SystemTime::now())),
            #[cfg(test)]
            Self::Fake(fake) => *fake.0.lock().unwrap_or_else(|e| e.into_inner()),
        }
    }
}

/// Clocks for tests, set by hand.
#[cfg(test)]
pub(crate) struct FakeClock(Mutex<(Instant, Option<u64>)>);

#[cfg(test)]
impl FakeClock {
    pub(crate) fn new(now: Instant, wall: Option<u64>) -> Self {
        Self(Mutex::new((now, wall)))
    }

    pub(crate) fn set(&self, now: Instant, wall: Option<u64>) {
        *self.0.lock().unwrap_or_else(|e| e.into_inner()) = (now, wall);
    }
}

/// What the quarantine says about a first flight.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Gate {
    /// It may go on.
    Open,
    /// The quarantine is not over.
    Hold,
    /// The quarantine is over, and the flight's timestamp is below the floor.
    Floor,
}

/// The start-up quarantine of one listener.
pub(crate) struct Quarantine {
    /// When the listener started, on the monotonic clock.
    since: Instant,
    clock: Clock,
    /// Set once the quarantine is over, and never cleared.
    ended: AtomicBool,
    /// The least timestamp taken once the quarantine is over: written before
    /// `ended` is set, and only lowered after that, under `anchor`.
    floor: AtomicU64,
    /// Times the anchor or the floor came down to the wall clock.
    reanchors: AtomicU64,
    /// The wall clock in seconds when the listener started, or when it was first
    /// read after that if it gave no time then. Taken only while the quarantine
    /// runs, and by [`Quarantine::refloor`] after it; nothing else is locked while
    /// it is held.
    anchor: Mutex<Option<u64>>,
}

impl Quarantine {
    /// A quarantine that began at `since`, with the wall clock reading `wall` then.
    pub(crate) fn new(since: Instant, wall: Option<u64>, clock: Clock) -> Self {
        Self {
            since,
            clock,
            ended: AtomicBool::new(false),
            floor: AtomicU64::new(0),
            reanchors: AtomicU64::new(0),
            anchor: Mutex::new(wall),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Option<u64>> {
        self.anchor.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Whether the quarantine still runs, deciding on clocks read now. Ends it when
    /// both conditions hold.
    pub(crate) fn holds(&self) -> bool {
        if self.ended.load(Ordering::Acquire) {
            return false;
        }
        let mut anchor = self.lock();
        if self.ended.load(Ordering::Relaxed) {
            return false;
        }
        let (now, wall) = self.clock.sample();
        // A wall clock that gives no time judges no timestamp either: every first
        // flight is stale then, and nothing is decided.
        let Some(wall) = wall else {
            return true;
        };
        let at = match *anchor {
            Some(at) if at.saturating_sub(wall) <= QUARANTINE_REANCHOR_THRESHOLD => at,
            // The first reading, or a wall clock far behind the anchor: the anchor
            // was a clock that ran fast and has been set right since.
            known => {
                if known.is_some() {
                    self.reanchors.fetch_add(1, Ordering::Relaxed);
                }
                *anchor = Some(wall);
                wall
            }
        };
        if now.saturating_duration_since(self.since) >= STARTUP_QUARANTINE
            && wall.saturating_sub(at) >= QUARANTINE_SECS
        {
            self.floor
                .store(at.saturating_add(WINDOW + 1), Ordering::Relaxed);
            self.ended.store(true, Ordering::Release);
            return false;
        }
        true
    }

    /// The quarantine's word on a first flight with the timestamp `timestamp`,
    /// which passed the timestamp check against `wall`, the wall clock in seconds.
    pub(crate) fn gate(&self, timestamp: u32, wall: u64) -> Gate {
        if self.holds() {
            return Gate::Hold;
        }
        // The timestamp is within a window of `wall`: that tells which 32-bit era
        // it belongs to.
        let delta = timestamp.wrapping_sub(wall as u32) as i32;
        let timestamp = wall.saturating_add_signed(i64::from(delta));
        let floor = self.floor.load(Ordering::Acquire);
        if timestamp >= floor {
            return Gate::Open;
        }
        if anchor_of(floor).saturating_sub(wall) <= QUARANTINE_REANCHOR_THRESHOLD
            || timestamp < self.refloor()
        {
            return Gate::Floor;
        }
        Gate::Open
    }

    /// After the quarantine: brings the floor down to the wall clock when the anchor
    /// it stands for is more than [`QUARANTINE_REANCHOR_THRESHOLD`] ahead of it,
    /// deciding on a reading taken under the lock. Returns the floor.
    ///
    /// A floor that comes down is the wall clock less one window, not more: the
    /// quarantine ended after [`STARTUP_QUARANTINE`] on the monotonic clock, so a
    /// wall clock that is right now reads that much past the start at least, and a
    /// timestamp of the process before is more than a window behind it.
    fn refloor(&self) -> u64 {
        let _anchor = self.lock();
        let floor = self.floor.load(Ordering::Relaxed);
        let (_, Some(wall)) = self.clock.sample() else {
            return floor;
        };
        if anchor_of(floor).saturating_sub(wall) <= QUARANTINE_REANCHOR_THRESHOLD {
            return floor;
        }
        let lowered = wall.saturating_sub(WINDOW);
        self.floor.store(lowered, Ordering::Release);
        self.reanchors.fetch_add(1, Ordering::Relaxed);
        lowered
    }

    /// Times the anchor or the floor came down to the wall clock.
    pub(crate) fn reanchors(&self) -> u64 {
        self.reanchors.load(Ordering::Relaxed)
    }
}

/// The anchor a floor stands for.
fn anchor_of(floor: u64) -> u64 {
    floor.saturating_sub(WINDOW + 1)
}

#[cfg(test)]
#[path = "../tests/unit/quarantine.rs"]
mod tests;
