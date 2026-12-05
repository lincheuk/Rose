//! Congestion control for the outer connection: quinn's Cubic, this crate's BBR
//! ([`crate::bbr`]) and Brutal, a fixed-rate controller in the spirit of Hysteria's.
//!
//! # Brutal inside quinn
//!
//! Hysteria's Brutal sends at `target / ack_rate` through its own pacer and keeps a
//! window of `2 * target * rtt / ack_rate` that only bounds what is in flight when
//! acknowledgements stop. quinn's controller interface has one output, the congestion
//! window, and its own pacer is derived from that window and cannot be given a rate.
//! This controller is nevertheless a pacer of the same kind, built from three things
//! quinn does offer:
//!
//! * **The charge.** quinn reports every transmit to [`Controller::on_sent`]. Brutal
//!   connections send without segmentation offload (`BudTransport` switches it off
//!   when its factory builds this controller), so a transmit is one datagram and every
//!   datagram is reported.
//! * **The gate.** quinn asks [`Controller::window`] before it builds a datagram that
//!   needs acknowledgement. While the bucket holds less than one packet the answer is
//!   one byte, and nothing is built.
//! * **The wake-up.** A closed window leaves nobody to wake the connection when the
//!   bucket has refilled. `on_sent` therefore leaves the time of the next packet in a
//!   thread-local slot, and the socket's write poller, which quinn polls for that very
//!   transmit on the same thread, arms a timer with the connection's waker
//!   (`crate::socket`).
//!
//! ```text
//! pacing rate = max(target, MIN_BRUTAL_RATE) / ack_rate
//! burst       = max(4 ms at the pacing rate, 10 packets)
//! budget(t)   = min(burst, budget at the last datagram + pacing rate * time since)
//! window      = max(10 packets, pacing rate * (2 * smoothed_rtt + 25 ms) + 1 packet)
//! ```
//!
//! The bucket starts full. A datagram takes its size out of the budget, which never
//! goes below zero. With less than a packet left the gate closes until a packet's worth
//! has accrued; the timer is set for that moment, at least a millisecond ahead, and the
//! gate is open at the timer whatever happened to the rate in between. Whenever the
//! connection runs for another reason (an acknowledgement, a write of the application)
//! the budget is computed afresh, so a packet leaves as soon as it is paid for. This is
//! Hysteria's pacer, constant for constant.
//!
//! What differs from Hysteria's Brutal, and why:
//!
//! * **Acknowledgements wait with the data.** quinn sends no acknowledgement-only
//!   packet while data waits behind a closed window; Hysteria sends one when its pacer
//!   holds data back. A paced sender with data pending therefore acknowledges on its
//!   own data packets only, one packet time apart: 22 ms at the lowest rate, 1 to 2 ms
//!   from 12 Mbit/s up. A sender in the other direction that is not Brutal (BBR, Cubic)
//!   sees its acknowledgements arrive in groups and loses throughput when the paced
//!   direction is saturated at a low rate.
//! * **The window has 25 ms of slack**, so that a Brutal sender whose peer holds
//!   acknowledgements in that way is not stopped by its window on paths with a
//!   round-trip time below the hold. It costs nothing while the pacer is the limit.
//! * **One packet more in the window, and a floor of ten packets.** quinn stops as soon
//!   as less than one full packet of the window is free, where Hysteria sends while
//!   the bytes in flight do not exceed it; before the first round-trip sample the
//!   window is the ten packets.
//! * **A lowest rate**, [`MIN_BRUTAL_RATE`]: below it the pacer would hold
//!   acknowledgements for longer than the peer's `max_ack_delay` allows for. A lower
//!   target is paced at the lowest rate.
//! * **The acknowledged fraction is computed in bytes**, because quinn reports losses
//!   in bytes; the minimum sample is counted in packets as in Hysteria.
//! * **No segmentation offload**: one system call per datagram.
//! * Path MTU probes and path validation packets are not reported by quinn and not
//!   charged; they are a few packets per connection.
//!
//! The rate limit rests on the controller interface alone. The wake-up rests on the
//! order of calls inside quinn's connection driver (`on_sent`, then the poller, in one
//! call). Should that order change, or the connection run on a socket without the
//! cooperating poller, the controller finds its own wake-ups uncollected and falls
//! back for good to a window that limits the rate by itself, less exactly:
//! `max(10 packets, pacing rate * smoothed_rtt + 1 packet)`. [`BrutalHandle::is_paced`]
//! tells.
//!
//! `quinn::Connection::stats().path.cwnd` of a Brutal connection reads `1` whenever it
//! is sampled while the gate is closed and says nothing about the sending rate; use
//! [`Brutal::pacing_rate`].

use quinn::congestion::{Controller, ControllerFactory, CubicConfig};
use quinn_proto::RttEstimator;
use std::any::Any;
use std::cell::Cell;
use std::fmt;
use std::str::FromStr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::time::{Duration, Instant};

/// Seconds of acknowledgement history behind the ack rate.
const SLOT_COUNT: usize = 5;
/// The ack rate is taken as 1 until this many packets were acknowledged or lost.
const MIN_SAMPLE_PACKETS: u64 = 50;
/// The ack rate is never taken to be lower than this.
const MIN_ACK_RATE: f64 = 0.8;
/// The window never drops below this many packets.
const MIN_WINDOW_PACKETS: u64 = 10;
/// The pacer's timer never waits less than this.
const MIN_PACING_DELAY: Duration = Duration::from_millis(1);
/// The bucket holds this much sending time, or [`MAX_BURST_PACKETS`] if that is more.
const MAX_BURST_TIME: Duration = Duration::from_millis(4);
const MAX_BURST_PACKETS: u64 = 10;
/// The window is this many times what is in flight at the pacing rate ...
const WINDOW_GAIN: u32 = 2;
/// ... plus what is sent while the peer's pacer holds an acknowledgement back.
const ACK_HOLD_SLACK: Duration = Duration::from_millis(25);
/// What `window` returns while the pacer holds sending back. Never zero: quinn divides
/// by the window.
const WINDOW_CLOSED: u64 = 1;
/// The lowest rate Brutal paces at, in bytes per second. One full packet takes 22 ms at
/// this rate, so an acknowledgement never waits longer for the pacer than the peer's
/// `max_ack_delay` (25 ms) allows for.
pub const MIN_BRUTAL_RATE: u64 = 65_536;
/// Own wake-ups found uncollected before the controller stops trusting the poller.
const MAX_MISSED_WAKES: u8 = 3;

/// Whether a rate from a configuration can be used: zero (not set) or at least
/// [`MIN_BRUTAL_RATE`].
pub(crate) fn is_configurable_rate(bytes_per_second: u64) -> bool {
    bytes_per_second == 0 || bytes_per_second >= MIN_BRUTAL_RATE
}

thread_local! {
    /// Left by [`Brutal`] when a transmit leaves less than a packet in its bucket; taken
    /// by the write poller that quinn polls for the same transmit. The first field names
    /// the controller that posted it.
    static PACING_WAKE: Cell<Option<(u64, Instant)>> = const { Cell::new(None) };
}

/// Source of the numbers that tell controllers apart in [`PACING_WAKE`].
static NEXT_CONTROLLER_ID: AtomicU64 = AtomicU64::new(1);

/// The time at which the connection that just sent on this thread wants to be woken, if
/// its pacer asked for it. Taking it empties the slot.
pub(crate) fn take_pacing_wake() -> Option<Instant> {
    PACING_WAKE.with(Cell::take).map(|(_, at)| at)
}

/// The clock quinn passes to the controller, read now.
fn clock() -> Instant {
    tokio::time::Instant::now().into_std()
}

/// Whether `factory` builds [`Brutal`] controllers.
///
/// A factory cannot be asked what it builds, so this builds a controller and looks.
pub(crate) fn builds_brutal(factory: &SharedControllerFactory) -> bool {
    factory
        .clone()
        .build(Instant::now(), crate::config::INITIAL_MTU)
        .into_any()
        .is::<Brutal>()
}

/// The congestion control algorithm of an outer connection.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum CongestionControl {
    /// quinn's Cubic (RFC 8312). It takes every loss for congestion and shrinks its
    /// window, which makes it slow on paths that lose packets for other reasons.
    Cubic,
    /// This crate's BBR ([`crate::bbr`]): it follows the measured delivery rate and
    /// does not slow down for loss that is not congestion. The default.
    ///
    /// It is not quinn's BBR, which sends about twice what the path carries through
    /// quinn's own pacer; see the module documentation of [`crate::bbr`].
    #[default]
    Bbr,
    /// A fixed target rate with loss compensation; see the module documentation.
    Brutal,
}

impl fmt::Display for CongestionControl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Cubic => "cubic",
            Self::Bbr => "bbr",
            Self::Brutal => "brutal",
        })
    }
}

impl FromStr for CongestionControl {
    type Err = crate::Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "cubic" => Ok(Self::Cubic),
            "bbr" => Ok(Self::Bbr),
            "brutal" => Ok(Self::Brutal),
            _ => Err(crate::Error::Config(
                "congestion control must be cubic, bbr or brutal",
            )),
        }
    }
}

/// A controller factory as quinn's transport configuration takes it.
pub type SharedControllerFactory = Arc<dyn ControllerFactory + Send + Sync + 'static>;

/// The factory for quinn's Cubic.
pub fn cubic_factory() -> SharedControllerFactory {
    Arc::new(CubicConfig::default())
}

/// The factory for this crate's BBR, [`crate::bbr::Bbr`].
pub fn bbr_factory() -> SharedControllerFactory {
    Arc::new(crate::bbr::BbrFactory)
}

/// State of one connection's Brutal controller that outlives the controller itself.
#[derive(Debug)]
struct BrutalShared {
    /// Target rate in bytes per second.
    rate: AtomicU64,
    /// The latest ack rate in thousandths, for observers.
    ack_rate_permille: AtomicU32,
    /// Wake-ups the pacers of this connection asked their poller for.
    wakes_posted: AtomicU64,
    /// Set once a controller gave up pacing and limits the rate by its window.
    window_only: AtomicBool,
}

/// Creates the Brutal controllers of one connection.
///
/// quinn builds a fresh controller whenever the connection moves to a new path. The
/// target rate lives in state owned by this factory, so a rebuilt controller continues
/// with the same rate, and the rate can be changed while the connection runs through a
/// [`BrutalHandle`]. Use one factory per connection.
///
/// A connection that uses this factory must send without segmentation offload, or
/// quinn does not report every datagram to the pacer. [`crate::BudTransport`] sees to
/// that; a `tune` hook must not switch offload back on.
#[derive(Debug)]
pub struct BrutalFactory {
    shared: Arc<BrutalShared>,
}

impl BrutalFactory {
    /// A factory whose controllers aim at `bytes_per_second`. A rate below
    /// [`MIN_BRUTAL_RATE`] is paced at that rate.
    pub fn new(bytes_per_second: u64) -> Arc<Self> {
        Arc::new(Self {
            shared: Arc::new(BrutalShared {
                rate: AtomicU64::new(bytes_per_second),
                ack_rate_permille: AtomicU32::new(1000),
                wakes_posted: AtomicU64::new(0),
                window_only: AtomicBool::new(false),
            }),
        })
    }

    /// A handle to read and change the target rate.
    pub fn handle(&self) -> BrutalHandle {
        BrutalHandle {
            shared: self.shared.clone(),
        }
    }
}

impl ControllerFactory for BrutalFactory {
    fn build(self: Arc<Self>, now: Instant, current_mtu: u16) -> Box<dyn Controller> {
        Box::new(Brutal::new(self.shared.clone(), now, current_mtu))
    }
}

/// Reads and changes the target rate of a connection's Brutal controller.
#[derive(Clone, Debug)]
pub struct BrutalHandle {
    shared: Arc<BrutalShared>,
}

impl BrutalHandle {
    /// The target rate in bytes per second, as it was set.
    pub fn rate(&self) -> u64 {
        self.shared.rate.load(Ordering::Relaxed)
    }

    /// Changes the target rate. Takes effect with the next packet. A rate below
    /// [`MIN_BRUTAL_RATE`] is paced at that rate.
    pub fn set_rate(&self, bytes_per_second: u64) {
        self.shared.rate.store(bytes_per_second, Ordering::Relaxed);
    }

    /// Whether the connection is paced. `false` after a controller found that nothing
    /// collects its wake-ups and fell back to limiting the rate by its window; see the
    /// module documentation.
    pub fn is_paced(&self) -> bool {
        !self.shared.window_only.load(Ordering::Relaxed)
    }

    /// How often the pacer asked to be woken so far: once for every transmit that left
    /// less than one packet in its bucket.
    pub fn pacing_wakes(&self) -> u64 {
        self.shared.wakes_posted.load(Ordering::Relaxed)
    }

    /// The fraction of sent bytes that was acknowledged over the last seconds, between
    /// 0.8 and 1.
    pub fn ack_rate(&self) -> f64 {
        f64::from(self.shared.ack_rate_permille.load(Ordering::Relaxed)) / 1000.0
    }
}

#[derive(Clone, Copy, Debug, Default)]
struct Slot {
    /// The second (since the controller was built) this slot counts, plus one; zero
    /// marks an unused slot.
    stamp: u64,
    /// Acknowledged bytes.
    acked: u64,
    /// Lost bytes.
    lost: u64,
    /// Acknowledged packets.
    acked_packets: u64,
}

/// The token bucket of one controller.
#[derive(Clone, Copy, Debug)]
struct Pacer {
    /// Bytes that may be sent as of `last`. Never negative.
    budget: f64,
    /// When the bucket was last charged; `None` before the first transmit.
    last: Option<Instant>,
    /// The timer is armed for this instant; `None` while a packet's worth is left.
    next_send: Option<Instant>,
}

/// The Brutal congestion controller. See the module documentation.
#[derive(Clone, Debug)]
pub struct Brutal {
    shared: Arc<BrutalShared>,
    mtu: u64,
    epoch: Instant,
    slots: [Slot; SLOT_COUNT],
    ack_rate: f64,
    smoothed_rtt: Option<Duration>,
    pacer: Pacer,
    /// Names this controller in the wake-up slot. Clones keep it.
    id: u64,
    /// `false`: the window is the limit, as described in the module documentation.
    paced: bool,
    /// Wake-ups of this controller that it found uncollected.
    missed_wakes: u8,
}

impl Brutal {
    fn new(shared: Arc<BrutalShared>, now: Instant, mtu: u16) -> Self {
        let paced = !shared.window_only.load(Ordering::Relaxed);
        Self {
            shared,
            mtu: u64::from(mtu),
            epoch: now,
            slots: [Slot::default(); SLOT_COUNT],
            ack_rate: 1.0,
            smoothed_rtt: None,
            pacer: Pacer {
                budget: 0.0,
                last: None,
                next_send: None,
            },
            id: NEXT_CONTROLLER_ID.fetch_add(1, Ordering::Relaxed),
            paced,
            missed_wakes: 0,
        }
    }

    /// The target rate in bytes per second, as it was set.
    pub fn target_rate(&self) -> u64 {
        self.shared.rate.load(Ordering::Relaxed)
    }

    /// The rate the pacer runs at, in bytes per second: the target rate, or
    /// [`MIN_BRUTAL_RATE`] if the target is lower, over the acknowledged fraction.
    pub fn pacing_rate(&self) -> u64 {
        self.pacing() as u64
    }

    /// Whether this controller paces. `false` after it fell back to limiting the rate
    /// by its window; see the module documentation.
    pub fn is_paced(&self) -> bool {
        self.paced
    }

    fn pacing(&self) -> f64 {
        self.target_rate().max(MIN_BRUTAL_RATE) as f64 / self.ack_rate
    }

    /// The size of the bucket at a pacing rate of `rate`.
    fn max_burst(&self, rate: f64) -> f64 {
        (rate * MAX_BURST_TIME.as_secs_f64()).max((MAX_BURST_PACKETS * self.mtu) as f64)
    }

    /// What the bucket holds at `time`.
    fn budget_at(&self, time: Instant) -> f64 {
        let rate = self.pacing();
        let burst = self.max_burst(rate);
        match self.pacer.last {
            None => burst,
            Some(last) => {
                let since = time.saturating_duration_since(last).as_secs_f64();
                (self.pacer.budget + rate * since).min(burst)
            }
        }
    }

    /// A transmit of `bytes` left at `time`: charges the bucket and, when less than a
    /// packet is left in it, asks the poller for a wake-up.
    fn sent_at(&mut self, time: Instant, bytes: u64) {
        if !self.paced {
            return;
        }
        let rate = self.pacing();
        // Never negative: what the gate lets through is paid for, and the packets it
        // does not hold (acknowledgements, loss probes) take what is there.
        let budget = (self.budget_at(time) - bytes as f64).max(0.0);
        // A clock that went backwards must not add the same time twice.
        let time = self.pacer.last.map_or(time, |last| last.max(time));
        self.pacer.budget = budget;
        self.pacer.last = Some(time);
        let missing = self.mtu as f64 - budget;
        if missing <= 0.0 {
            self.pacer.next_send = None;
            return;
        }
        let wait = Duration::from_nanos((missing / rate * 1e9).ceil() as u64);
        let at = time + wait.max(MIN_PACING_DELAY);
        self.pacer.next_send = Some(at);
        self.shared.wakes_posted.fetch_add(1, Ordering::Relaxed);
        let previous = PACING_WAKE.with(|slot| slot.replace(Some((self.id, at))));
        // The poller takes a wake-up before this controller can post another one. One
        // of its own that is still there was not collected: nothing will wake this
        // connection. What another controller left behind says nothing about this one.
        if previous.is_some_and(|(id, _)| id == self.id) {
            self.missed_wakes += 1;
            if self.missed_wakes >= MAX_MISSED_WAKES {
                self.paced = false;
                self.pacer.next_send = None;
                self.shared.window_only.store(true, Ordering::Relaxed);
                PACING_WAKE.with(|slot| slot.set(None));
            }
        }
    }

    /// The window as quinn sees it at `time`.
    fn window_at(&self, time: Instant) -> u64 {
        if self.gate_closed_at(time) {
            WINDOW_CLOSED
        } else {
            self.open_window()
        }
    }

    /// Whether the pacer holds sending back at `time`: the timer has not come and the
    /// bucket, computed afresh, holds less than a packet.
    fn gate_closed_at(&self, time: Instant) -> bool {
        self.paced
            && self
                .pacer
                .next_send
                .is_some_and(|at| time < at && self.budget_at(time) < self.mtu as f64)
    }

    /// The window while the pacer lets packets through.
    fn open_window(&self) -> u64 {
        let floor = self.floor();
        let Some(rtt) = self.smoothed_rtt else {
            return floor;
        };
        let flight = if self.paced {
            rtt.saturating_mul(WINDOW_GAIN)
                .saturating_add(ACK_HOLD_SLACK)
        } else {
            rtt
        };
        // One packet on top: quinn never fills the last packet of a window. The
        // conversion from a float saturates, the addition has to as well.
        ((self.pacing() * flight.as_secs_f64()) as u64)
            .saturating_add(self.mtu)
            .max(floor)
    }

    /// The acknowledged fraction currently used, between 0.8 and 1.
    pub fn ack_rate(&self) -> f64 {
        self.ack_rate
    }

    fn floor(&self) -> u64 {
        MIN_WINDOW_PACKETS * self.mtu
    }

    fn second(&self, now: Instant) -> u64 {
        now.saturating_duration_since(self.epoch).as_secs()
    }

    /// The slot of the second `now` falls into, emptied if it still counts an older one.
    fn slot(&mut self, now: Instant) -> &mut Slot {
        let second = self.second(now);
        let slot = &mut self.slots[(second % SLOT_COUNT as u64) as usize];
        if slot.stamp != second + 1 {
            *slot = Slot {
                stamp: second + 1,
                ..Slot::default()
            };
        }
        slot
    }

    /// A packet of `bytes` sent at some earlier time was acknowledged; `rtt` is the
    /// smoothed round-trip time after this acknowledgement.
    fn acked(&mut self, now: Instant, bytes: u64, rtt: Duration) {
        self.smoothed_rtt = Some(rtt);
        let slot = self.slot(now);
        slot.acked += bytes;
        slot.acked_packets += 1;
    }

    /// Bytes were declared lost.
    fn lost(&mut self, now: Instant, bytes: u64) {
        self.slot(now).lost += bytes;
        self.update_ack_rate(now);
    }

    fn update_ack_rate(&mut self, now: Instant) {
        let second = self.second(now);
        let (mut acked, mut lost, mut acked_packets) = (0u64, 0u64, 0u64);
        for slot in &self.slots {
            // Unused slots and slots older than the window do not count.
            if slot.stamp == 0 || slot.stamp + (SLOT_COUNT as u64) <= second + 1 {
                continue;
            }
            acked += slot.acked;
            lost += slot.lost;
            acked_packets += slot.acked_packets;
        }
        // quinn reports lost bytes only: take them for full packets.
        let packets = acked_packets + lost.div_ceil(self.mtu.max(1));
        self.ack_rate = if packets < MIN_SAMPLE_PACKETS || acked + lost == 0 {
            1.0
        } else {
            (acked as f64 / (acked + lost) as f64).max(MIN_ACK_RATE)
        };
        self.shared
            .ack_rate_permille
            .store((self.ack_rate * 1000.0).round() as u32, Ordering::Relaxed);
    }
}

impl Controller for Brutal {
    fn on_sent(&mut self, now: Instant, bytes: u64, _last_packet_number: u64) {
        // quinn reads its clock once for all the datagrams of one driver call, while
        // the gate reads it for each. Charging at the older of the two would count the
        // time between them twice.
        if self.paced {
            self.sent_at(now.max(clock()), bytes);
        }
    }

    fn on_ack(
        &mut self,
        now: Instant,
        _sent: Instant,
        bytes: u64,
        _app_limited: bool,
        rtt: &RttEstimator,
    ) {
        self.acked(now, bytes, rtt.get());
    }

    fn on_end_acks(
        &mut self,
        now: Instant,
        _in_flight: u64,
        _app_limited: bool,
        _largest_packet_num_acked: Option<u64>,
    ) {
        self.update_ack_rate(now);
    }

    fn on_congestion_event(
        &mut self,
        now: Instant,
        _sent: Instant,
        _is_persistent_congestion: bool,
        lost_bytes: u64,
    ) {
        // ECN marks arrive with zero lost bytes and do not slow Brutal down.
        if lost_bytes > 0 {
            self.lost(now, lost_bytes);
        }
    }

    fn on_mtu_update(&mut self, new_mtu: u16) {
        self.mtu = u64::from(new_mtu);
    }

    fn window(&self) -> u64 {
        // The clock is only read while the timer is armed.
        if self.paced && self.pacer.next_send.is_some() {
            self.window_at(clock())
        } else {
            self.open_window()
        }
    }

    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(self.clone())
    }

    fn initial_window(&self) -> u64 {
        self.floor()
    }

    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}

/// Which controller a connection currently runs, found by inspecting
/// [`quinn::Connection::congestion_state`].
pub fn controller_kind(connection: &quinn::Connection) -> Option<CongestionControl> {
    let state = connection.congestion_state().into_any();
    if state.is::<Brutal>() {
        Some(CongestionControl::Brutal)
    } else if state.is::<crate::bbr::Bbr>() {
        Some(CongestionControl::Bbr)
    } else if state.is::<quinn::congestion::Cubic>() {
        Some(CongestionControl::Cubic)
    } else {
        None
    }
}

#[cfg(test)]
#[path = "../tests/unit/congestion.rs"]
mod tests;
