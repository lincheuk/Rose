//! A BBR congestion controller written for quinn's controller interface.
//!
//! # Why not quinn's own
//!
//! quinn-proto 0.11 ships a BBR that follows the structure of the original: it computes
//! a pacing rate and keeps a window of twice the estimated bandwidth-delay product so
//! that the window stays out of the way. quinn's pacer, however, cannot be given a
//! rate: it refills at `1.25 * window / smoothed_rtt`, whatever the controller wants.
//! With a window of two bandwidth-delay products the connection therefore puts about
//! twice the bottleneck rate on the wire, and half of it is dropped there for as long
//! as data is queued. Its bandwidth estimate is also a running maximum of quotients
//! that are not delivery rates, so it never comes down after the path got slower.
//!
//! # What this controller does
//!
//! The window is the only output of a quinn controller, so here the window is the rate
//! control, as in [`crate::congestion::Brutal`]:
//!
//! ```text
//! window = bandwidth * (gain * min_rtt + allowance) + 3 packets + held
//! allowance = max(5 ms, min_rtt / 8)
//! held = min(largest acknowledgement of the last ten round trips - 2 packets,
//!            bandwidth * 25 ms)
//! ```
//!
//! (`allowance` and `held` are both multiplied by the share that loss leaves of them,
//! see below.)
//!
//! quinn keeps about one window in flight, which makes it send at about
//! `window / round-trip time`. The allowance is for everything that keeps bytes "in
//! flight" longer than the path's round trip: the peer's delayed acknowledgements, the
//! bursts of quinn's pacer and scheduling delays on both ends. Without it the rate
//! would settle below the estimate, the next estimate would be lower still, and on
//! short paths the window would shrink to its minimum. The price is a standing queue
//! of at most that time at the bottleneck. Where the bottleneck cannot queue that much
//! the allowance shows as loss; a round trip that loses more than a fifth of its bytes
//! halves it (down to a tenth), and round trips with little loss bring it back.
//!
//! `held` is for a peer that acknowledges less often than every second packet: one
//! that was asked to ([`crate::BudTransport::ack_eliciting_threshold`]), one whose
//! pacer holds its acknowledgements back with its data, or a path that delivers them
//! in groups. What such a peer has received and not yet acknowledged counts as in
//! flight although it left the path, by up to what one acknowledgement covers. Without
//! `held` a window of less than that waits for the peer's timer once per round trip,
//! the delivery rate falls, and the window follows it down: measured with one
//! acknowledgement per eleven packets, a download got 15 % of a line of 20 Mbit/s with
//! a round trip of 4 ms and 32 % of one of 5 Mbit/s with 10 ms. It is taken from what
//! the acknowledgements cover and not from the transport configuration, so that it is
//! right for whatever the peer does; the bound of 25 ms, the longest a peer waits by
//! its own timer, keeps one acknowledgement that follows a stall on the way back from
//! opening the window by more. It shrinks and recovers with the allowance: what the
//! peer really holds is not queued and loses nothing, so loss says that the
//! acknowledgements were read wrongly.
//!
//! * **Bandwidth** is the maximum, over the last ten round trips, of delivery rate
//!   samples taken as in BBR: bytes acknowledged between the sending of a packet and
//!   its acknowledgement, over the longer of the time that took and the time in which
//!   the preceding flight was sent. Samples taken while the application had nothing to
//!   send only count when they raise the estimate.
//! * **`min_rtt`** is the smallest round-trip sample of the last ten seconds. When it
//!   was not refreshed for that long the window drops (ProbeRTT) so that a standing
//!   queue drains and the true value shows. That has two parts.
//!
//!   First the window is four packets and nothing else, until an acknowledgement
//!   leaves no more than four packets in flight: what was sent before is gone then,
//!   up to that rest.
//!
//!   Then, for 200 ms and until a round trip ends, the window is four packets plus
//!   the largest acknowledgement of the last round trips, if that covered more than
//!   two packets. A sample is the time from the sending of a packet to its
//!   acknowledgement, and a peer that acknowledges every eleventh packet answers
//!   fewer only when its timer runs out, 25 ms later: with four packets ProbeRTT
//!   would measure the timer. The room has to hold a whole acknowledgement's worth
//!   of packets *beside* the rest of at most four. Then the first packets sent in
//!   the second part are enough for the peer to acknowledge by count, that
//!   acknowledgement lets as many go out at once, and so on: one train of packets
//!   that is answered at once goes around for as long as the second part lasts,
//!   whatever happens to the rest. (A window that is merely larger than one
//!   acknowledgement does not do it. Thirteen packets with eight still in flight
//!   become two groups of five and eight, each is answered by the timer and
//!   released as it came, and no sample of the 200 ms is true.) The room is bounded
//!   as `held` is, and by half a bandwidth-delay product where that is more than
//!   sixteen packets, so that one acknowledgement after a stall on the way back
//!   does not make a window that keeps the queue standing. On a path that holds
//!   less than the peer acknowledges at once the two aims cannot both be had, and
//!   up to sixteen packets of room win: a short queue is measured rather than the
//!   peer's timer. On a line too slow for eleven packets in 25 ms the peer
//!   acknowledges by its timer whatever the window is, and so it does on a path
//!   with a round trip of about 470 ms and more: quinn's pacer sends ten packets
//!   at once and the eleventh `round trip / (1.25 * 15)` later, which is then more
//!   than the 25 ms of the timer. Only round-trip samples without the peer's
//!   delay would help in these cases, and quinn does not pass them on.
//!
//!   What is delivered during ProbeRTT says how large the window was, not what the
//!   path carries. The bandwidth estimate and the largest acknowledgement
//!   therefore only take samples that raise them, and the count of round trips
//!   that their samples age by stands still: afterwards every sample has as many
//!   round trips left as it had before. Otherwise 200 ms on a path with a round
//!   trip of a few milliseconds are more than the ten round trips the estimate
//!   remembers, and the connection would leave ProbeRTT with the rate of a few
//!   packets per round trip and climb back by a quarter per cycle. For the same
//!   reason the round trips of a ProbeRTT that interrupts Startup do not count
//!   as round trips in which the bandwidth failed to grow.
//!
//!   All of this holds a little longer than ProbeRTT itself. What arrives in the
//!   first round trip afterwards was sent under its window, so a packet sent in
//!   that round trip still yields the rate of the window. Packets sent before
//!   everything from ProbeRTT has arrived are marked as packets of an idle
//!   application are, and the count of round trips starts again with the first
//!   sample from a packet without that mark. Without this a maximum that had one
//!   round trip left when ProbeRTT began ended with the first round trip after
//!   it, and the estimate was the rate of fifteen packets per round trip.
//!
//!   There is no ProbeRTT when the minimum is found expired after nothing was in
//!   flight. Nothing of this connection is queued then, so the sample that
//!   replaces the minimum is as good as any that ProbeRTT would take, and
//!   ProbeRTT would hold back for 200 ms exactly the data that the pause ended
//!   with: on a proxy, every page that is loaded more than ten seconds after the
//!   last one. One kind of sample is not taken for the expired minimum then: that
//!   of an acknowledgement which covers less than the peer acknowledges by count.
//!   A pause often ends with a request of a few packets; the peer answers those
//!   when its timer runs out, and a minimum of the round trip plus 25 ms would
//!   open the window of what follows by 25 ms of bandwidth, many times what a
//!   short path holds. The old minimum stays, and the pause counts as not over,
//!   until an acknowledgement comes that did not wait: one that covers as much as
//!   the peer acknowledges by count, or one that follows another within half the
//!   time of the timer.
//! * **Startup** runs with a gain of 2, which doubles the rate every round trip, until
//!   the bandwidth grew by less than 25 % over three round trips. **Drain** then waits
//!   until no more than one bandwidth-delay product and the allowance are in flight
//!   when an acknowledgement arrives. `held` is not part of that, here and where
//!   ProbeBW asks whether its queue is gone: the peer has just acknowledged and
//!   holds nothing. It is not part of the window of Drain either. A window with
//!   `held` in it is filled up to `held` above the mark, and Drain would end only
//!   with an acknowledgement as large as the largest of the last round trips,
//!   which a peer that acknowledges packet by packet (after loss, as it has to)
//!   does not send.
//! * **ProbeBW** cycles the gain through `1.25, 0.75, 1, 1, 1, 1, 1, 1`, one phase per
//!   `min_rtt`: one phase probes for more bandwidth, the next gives the queue it built
//!   back.
//! * **Loss** does not lower the window: a lossy line keeps its rate. The one exception
//!   is a round trip in which more than a fifth of the bytes was lost. That is not line
//!   noise but a bottleneck that became slower than the estimate (or a first estimate
//!   that overshot), and waiting ten round trips for the estimate to age out would keep
//!   the overload up. The estimate is then replaced by what was actually delivered.
//!
//! Differences from the BBR of the Internet drafts, all owed to the interface: there is
//! no pacing rate (quinn's pacer follows the window), the Startup gain is the window
//! gain 2 rather than the pacing gain 2.89, there is no separate recovery state, and
//! acknowledgement aggregation is measured as the size of the largest acknowledgement
//! instead of the excess over the expected delivery.

use quinn::congestion::{Controller, ControllerFactory, ControllerMetrics};
use quinn_proto::RttEstimator;
use std::any::Any;
use std::collections::VecDeque;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Window gain while the bandwidth is still being discovered.
const STARTUP_GAIN: f64 = 2.0;
/// Window gains of the ProbeBW cycle.
const PROBE_GAINS: [f64; 8] = [1.25, 0.75, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0];
/// Round trips a bandwidth sample stays in the maximum filter.
const BANDWIDTH_WINDOW: u64 = 10;
/// How long a round-trip sample stays the minimum.
const MIN_RTT_WINDOW: Duration = Duration::from_secs(10);
/// How long ProbeRTT holds the window at its minimum.
const PROBE_RTT_TIME: Duration = Duration::from_millis(200);
/// Startup ends when the bandwidth grew by less than this factor ...
const FULL_BANDWIDTH_GROWTH: f64 = 1.25;
/// ... over this many round trips in a row.
const FULL_BANDWIDTH_ROUNDS: u8 = 3;
/// In-flight allowance on top of the bandwidth-delay product, as a time: this, or
/// `min_rtt / SLACK_DIVISOR` when that is more.
const SLACK: Duration = Duration::from_millis(5);
const SLACK_DIVISOR: u32 = 8;
/// The share of the allowance that is always granted.
const MIN_SLACK_SHARE: f64 = 0.1;
/// Round trips with little loss that bring a full allowance back.
const SLACK_RECOVERY_ROUNDS: f64 = 32.0;
/// Fraction of a round trip's bytes that may be lost while the allowance still grows.
const QUIET_LOSS: f64 = 0.02;
/// In-flight allowance on top of the bandwidth-delay product, in packets.
const SLACK_PACKETS: u64 = 3;
/// The window before the first bandwidth sample, in packets.
const INITIAL_WINDOW_PACKETS: u64 = 32;
/// An acknowledgement of up to this many packets is covered by the fixed allowance:
/// QUIC acknowledges every second packet unasked.
const UNASKED_ACK_PACKETS: u64 = 2;
/// The most that `held` allows for, as a time at the estimated bandwidth: the longest
/// a peer of this crate holds an acknowledgement back by its timer (`max_ack_delay`).
const MAX_HELD_TIME: Duration = Duration::from_millis(25);
/// The window never drops below this many packets.
const MIN_WINDOW_PACKETS: u64 = 4;
/// While ProbeRTT measures, an acknowledgement of up to this many packets gets its
/// room whatever the path holds; a larger one up to half a bandwidth-delay product.
/// A peer of this crate acknowledges eleven packets at once unless told otherwise.
const PROBE_RTT_ROOM_PACKETS: u64 = 16;
/// Fraction of a round trip's bytes that has to be lost before the loss is read as
/// overload instead of line noise.
const OVERLOAD_LOSS: f64 = 0.2;
/// A loss fraction is only judged over at least this many packets worth of bytes.
const OVERLOAD_MIN_PACKETS: u64 = 20;

/// The factory for [`Bbr`] controllers.
#[derive(Clone, Copy, Debug, Default)]
pub struct BbrFactory;

impl ControllerFactory for BbrFactory {
    fn build(self: Arc<Self>, now: Instant, current_mtu: u16) -> Box<dyn Controller> {
        Box::new(Bbr::new(now, current_mtu))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Mode {
    Startup,
    Drain,
    ProbeBw,
    ProbeRtt,
}

/// What was known when a flight was sent, for the delivery rate sample its
/// acknowledgement yields.
#[derive(Clone, Copy, Debug)]
struct Flight {
    sent: Instant,
    /// Bytes delivered so far.
    delivered: u64,
    /// When the latest of them was acknowledged.
    delivered_time: Instant,
    /// When the flight was sent whose acknowledgement was the latest one.
    first_sent: Instant,
    app_limited: bool,
}

/// Maximum of the samples of the last [`BANDWIDTH_WINDOW`] round trips: delivery rates
/// in bytes per second, or sizes of acknowledgements in bytes.
#[derive(Clone, Debug, Default)]
struct MaxFilter {
    /// `(round, value)`, values decreasing from front to back.
    samples: VecDeque<(u64, f64)>,
}

impl MaxFilter {
    fn update(&mut self, round: u64, value: f64) {
        while self.samples.back().is_some_and(|(_, old)| *old <= value) {
            self.samples.pop_back();
        }
        self.samples.push_back((round, value));
        self.expire(round);
    }

    fn expire(&mut self, round: u64) {
        while self.samples.len() > 1
            && self
                .samples
                .front()
                .is_some_and(|(at, _)| at + BANDWIDTH_WINDOW <= round)
        {
            self.samples.pop_front();
        }
    }

    fn reset(&mut self, round: u64, value: f64) {
        self.samples.clear();
        self.samples.push_back((round, value));
    }

    fn get(&self) -> f64 {
        self.samples.front().map_or(0.0, |(_, value)| *value)
    }
}

/// The BBR congestion controller. See the module documentation.
#[derive(Clone, Debug)]
pub struct Bbr {
    mtu: u64,
    mode: Mode,

    // Delivery accounting.
    delivered: u64,
    delivered_time: Instant,
    first_sent: Instant,
    flights: VecDeque<Flight>,
    /// Nothing was in flight after the last batch of acknowledgements.
    idle: bool,
    /// Sending began again after that, and no acknowledgement came since that the
    /// peer sent without waiting for more packets.
    restarted: bool,
    app_limited: bool,
    /// The newest flight acknowledged in the current batch of acknowledgements.
    sample: Option<Flight>,
    /// Smallest round-trip sample of the current batch.
    batch_rtt: Option<Duration>,
    /// Bytes the current batch acknowledged.
    batch_acked: u64,
    /// When the batch before it arrived.
    acknowledged: Instant,
    /// The largest batch of the last round trips, in bytes.
    largest_batch: MaxFilter,

    // Round trips.
    round: u64,
    next_round_delivered: u64,
    round_acked: u64,
    round_lost: u64,
    /// Highest delivery rate sampled in the current round trip.
    round_rate: f64,

    bandwidth: MaxFilter,
    /// The share of the in-flight allowance in use, between [`MIN_SLACK_SHARE`] and 1.
    slack_share: f64,
    min_rtt: Option<Duration>,
    min_rtt_stamp: Instant,

    // Startup.
    full_bandwidth: f64,
    full_bandwidth_rounds: u8,
    filled: bool,

    // ProbeBW.
    cycle_index: usize,
    cycle_stamp: Instant,

    // ProbeRTT.
    probe_rtt_done: Option<Instant>,
    /// What `delivered` is when everything sent under the window of the last
    /// ProbeRTT has arrived.
    probe_rtt_mark: u64,
    /// ProbeRTT is over, and no delivery rate sample since came from a packet sent
    /// after everything from it had arrived.
    recovering: bool,
}

impl Bbr {
    pub(crate) fn new(now: Instant, mtu: u16) -> Self {
        Self {
            mtu: u64::from(mtu),
            mode: Mode::Startup,
            delivered: 0,
            delivered_time: now,
            first_sent: now,
            flights: VecDeque::new(),
            idle: true,
            restarted: false,
            app_limited: false,
            sample: None,
            batch_rtt: None,
            batch_acked: 0,
            acknowledged: now,
            largest_batch: MaxFilter::default(),
            round: 0,
            next_round_delivered: 0,
            round_acked: 0,
            round_lost: 0,
            round_rate: 0.0,
            bandwidth: MaxFilter::default(),
            slack_share: 1.0,
            min_rtt: None,
            min_rtt_stamp: now,
            full_bandwidth: 0.0,
            full_bandwidth_rounds: 0,
            filled: false,
            cycle_index: 0,
            cycle_stamp: now,
            probe_rtt_done: None,
            probe_rtt_mark: 0,
            recovering: false,
        }
    }

    /// The bandwidth estimate in bytes per second; zero before the first sample.
    pub fn bandwidth(&self) -> u64 {
        self.bandwidth.get() as u64
    }

    /// The round-trip time the window is computed with, once one was measured.
    pub fn min_rtt(&self) -> Option<Duration> {
        self.min_rtt
    }

    /// Whether the controller still searches for the path's bandwidth (Startup).
    pub fn in_startup(&self) -> bool {
        self.mode == Mode::Startup
    }

    fn min_window(&self) -> u64 {
        MIN_WINDOW_PACKETS * self.mtu
    }

    fn gain(&self) -> f64 {
        match self.mode {
            Mode::Startup => STARTUP_GAIN,
            Mode::Drain | Mode::ProbeRtt => 1.0,
            Mode::ProbeBw => PROBE_GAINS[self.cycle_index],
        }
    }

    /// The window: `gain` bandwidth-delay products, the in-flight allowance and what
    /// the peer holds back; `None` before the first samples.
    fn target(&self, gain: f64) -> Option<u64> {
        let flight = self.flight(gain)?;
        Some(flight.saturating_add(self.held(self.bandwidth.get())))
    }

    /// `gain` bandwidth-delay products plus the in-flight allowance: what is in
    /// flight at most when an acknowledgement has just arrived and the peer holds
    /// nothing. `None` before the first samples.
    fn flight(&self, gain: f64) -> Option<u64> {
        let bandwidth = self.bandwidth.get();
        let min_rtt = self.min_rtt?;
        if bandwidth <= 0.0 {
            return None;
        }
        let slack = SLACK.max(min_rtt / SLACK_DIVISOR).as_secs_f64() * self.slack_share;
        let bytes = bandwidth * (gain * min_rtt.as_secs_f64() + slack);
        Some((bytes as u64).saturating_add(SLACK_PACKETS * self.mtu))
    }

    /// What the peer may have received without acknowledging it yet, going by the
    /// acknowledgements of the last round trips. See the module documentation.
    fn held(&self, bandwidth: f64) -> u64 {
        (self.unacknowledged(bandwidth) as f64 * self.slack_share) as u64
    }

    /// [`Bbr::held`] before loss has its say.
    fn unacknowledged(&self, bandwidth: f64) -> u64 {
        let beyond =
            (self.largest_batch.get() as u64).saturating_sub(UNASKED_ACK_PACKETS * self.mtu);
        (beyond as f64).min(bandwidth * MAX_HELD_TIME.as_secs_f64()) as u64
    }

    /// The window of ProbeRTT: the smallest one until what was in flight is gone,
    /// then with room for the packets the peer waits for before it acknowledges. See
    /// the module documentation.
    fn probe_rtt_window(&self) -> u64 {
        match self.probe_rtt_done {
            None => self.min_window(),
            Some(_) => self.min_window().saturating_add(self.probe_rtt_room()),
        }
    }

    /// What one acknowledgement of the peer covers, when that is more than QUIC
    /// acknowledges unasked: whole, because the packets it stands for have to fit
    /// beside whatever else is in flight, and bounded so that the window of ProbeRTT
    /// stays below what the path holds wherever that is possible.
    fn probe_rtt_room(&self) -> u64 {
        let batch = self.largest_batch.get();
        if batch <= (UNASKED_ACK_PACKETS * self.mtu) as f64 {
            return 0;
        }
        let bandwidth = self.bandwidth.get();
        let half_path = self
            .min_rtt
            .map_or(0.0, |min_rtt| bandwidth * min_rtt.as_secs_f64() / 2.0);
        let bound = (bandwidth * MAX_HELD_TIME.as_secs_f64())
            .min(half_path.max((PROBE_RTT_ROOM_PACKETS * self.mtu) as f64));
        batch.min(bound) as u64
    }

    /// Whether what is delivered now says how large the window of ProbeRTT was
    /// and not what the path carries: during ProbeRTT, and after it until a
    /// delivery rate sample comes from a packet sent when everything from ProbeRTT
    /// had arrived.
    fn probing(&self) -> bool {
        self.mode == Mode::ProbeRtt || self.recovering
    }

    /// Whether an acknowledgement of `batch` bytes that comes `since` after the one
    /// before it may have waited for the peer's timer: the peer acknowledges several
    /// packets at once, this acknowledgement covers fewer than it waits for, and
    /// there was time for the timer. The timer starts with a packet that arrives
    /// after an acknowledgement was sent, so two acknowledgements in quick
    /// succession mean that the second was sent for another reason: enough packets,
    /// or one out of order. Half the timer is allowed for what the way back does to
    /// the distance between them.
    fn waited(&self, batch: f64, since: Duration) -> bool {
        since >= MAX_HELD_TIME / 2 && batch < self.probe_rtt_room() as f64
    }

    /// Ends ProbeRTT with `in_flight` bytes on the way.
    fn leave_probe_rtt(&mut self, now: Instant, in_flight: u64) {
        self.min_rtt_stamp = now;
        self.probe_rtt_done = None;
        self.probe_rtt_mark = self.delivered.saturating_add(in_flight);
        self.recovering = true;
        // Back to the search for the bandwidth only if it did not end in the
        // meantime: nothing would end it a second time.
        if self.filled {
            self.enter_probe_bw(now);
        } else {
            self.mode = Mode::Startup;
        }
    }

    fn sent(&mut self, now: Instant) {
        if self.idle {
            // Restart after idle: the time nothing was in flight is not part of any
            // delivery interval.
            self.idle = false;
            self.restarted = true;
            self.first_sent = now;
            self.delivered_time = now;
        }
        if self.flights.back().is_some_and(|flight| flight.sent == now) {
            return;
        }
        self.flights.push_back(Flight {
            sent: now,
            delivered: self.delivered,
            delivered_time: self.delivered_time,
            first_sent: self.first_sent,
            // The rate at which what was sent under the window of ProbeRTT arrives
            // is no more a measure of the path than that of an idle application.
            app_limited: self.app_limited
                || self.mode == Mode::ProbeRtt
                || self.delivered < self.probe_rtt_mark,
        });
    }

    fn acked(&mut self, now: Instant, sent: Instant, bytes: u64, app_limited: bool) {
        self.delivered += bytes;
        self.delivered_time = now;
        self.round_acked += bytes;
        self.batch_acked += bytes;
        self.app_limited = app_limited;
        let rtt = now.saturating_duration_since(sent);
        if self.batch_rtt.is_none_or(|best| rtt < best) {
            self.batch_rtt = Some(rtt);
        }
        // Flights older than this packet's can no longer be acknowledged first.
        while self
            .flights
            .front()
            .is_some_and(|flight| flight.sent < sent)
        {
            self.flights.pop_front();
        }
        let Some(flight) = self.flights.front().copied() else {
            return;
        };
        if flight.sent != sent {
            return;
        }
        if self.sample.is_none_or(|sample| flight.sent > sample.sent) {
            self.sample = Some(flight);
            self.first_sent = flight.sent;
        }
    }

    fn lost(&mut self, bytes: u64) {
        self.round_lost += bytes;
    }

    /// Finishes a batch of acknowledgements: one delivery rate sample, then the state
    /// machine.
    fn end_acks(&mut self, now: Instant, in_flight: u64) {
        self.idle = in_flight == 0;
        let batch = std::mem::take(&mut self.batch_acked) as f64;
        if let Some(rtt) = self.batch_rtt.take() {
            // Judged by what the peer did until now, before this batch counts.
            let since = now.saturating_duration_since(self.acknowledged);
            let waited = self.waited(batch, since);
            self.update_min_rtt(now, rtt, waited);
            self.acknowledged = now;
        }
        // In ProbeRTT only what is larger than anything before: its acknowledgements
        // are as small as its window, and must not age the others out.
        if batch > 0.0 && (!self.probing() || batch > self.largest_batch.get()) {
            self.largest_batch.update(self.round, batch);
        }
        let mut round_start = false;
        if let Some(flight) = self.sample.take() {
            if flight.delivered >= self.next_round_delivered {
                round_start = true;
            }
            let send_elapsed = flight.sent.saturating_duration_since(flight.first_sent);
            let ack_elapsed = now.saturating_duration_since(flight.delivered_time);
            let interval = send_elapsed.max(ack_elapsed);
            // An interval shorter than the path's round trip cannot hold a whole
            // flight; its quotient would be a burst rate.
            if self.min_rtt.is_some_and(|min_rtt| interval >= min_rtt) && !interval.is_zero() {
                let rate = (self.delivered - flight.delivered) as f64 / interval.as_secs_f64();
                self.round_rate = self.round_rate.max(rate);
                // What the window of ProbeRTT lets through is no more a measure of
                // the path than what an idle application sends.
                let limited = flight.app_limited || self.app_limited || self.mode == Mode::ProbeRtt;
                // A packet sent when everything from ProbeRTT had arrived: its
                // sample is of the path again, or of an application with little to
                // send, which is dealt with as ever.
                if self.mode != Mode::ProbeRtt && flight.delivered >= self.probe_rtt_mark {
                    self.recovering = false;
                }
                if !limited || rate > self.bandwidth.get() {
                    self.bandwidth.update(self.round, rate);
                }
            }
        }
        if round_start {
            self.end_round();
        }
        self.advance(now, in_flight, round_start);
    }

    /// Takes the round-trip sample of a batch of acknowledgements. `waited`: the
    /// peer may have held the acknowledgement back until its timer ran out.
    fn update_min_rtt(&mut self, now: Instant, rtt: Duration, waited: bool) {
        let expired = now.saturating_duration_since(self.min_rtt_stamp) >= MIN_RTT_WINDOW;
        let lower = self.min_rtt.is_none_or(|min_rtt| rtt <= min_rtt);
        if self.restarted && waited {
            // After a pause, and the peer's timer may be part of the sample: it
            // does not replace a minimum, expired or not, that it is not below.
            // There is no ProbeRTT either, and the pause is not over. See the
            // module documentation.
            if lower {
                self.min_rtt = Some(rtt);
                self.min_rtt_stamp = now;
            }
            return;
        }
        // An expired minimum is replaced by whatever is measured now, queue included;
        // ProbeRTT then drains the queue and lower samples win.
        if expired || lower {
            self.min_rtt = Some(rtt);
            self.min_rtt_stamp = now;
        }
        // Not after a pause: nothing was queued when this sample was sent, so it is
        // what ProbeRTT would measure.
        if expired && self.mode != Mode::ProbeRtt && !self.restarted {
            self.mode = Mode::ProbeRtt;
            self.probe_rtt_done = None;
        }
        self.restarted = false;
    }

    fn end_round(&mut self) {
        self.next_round_delivered = self.delivered;
        // The round trips of ProbeRTT say nothing about the path's rate. They do
        // not age what was measured before them: `round` only dates the samples of
        // the two maxima, and stands still.
        let probing = self.probing();
        if !probing {
            self.round += 1;
            self.bandwidth.expire(self.round);
            self.largest_batch.expire(self.round);
        }

        // A round trip that lost this much was sent faster than the path carries.
        let total = self.round_acked + self.round_lost;
        let judged = total >= OVERLOAD_MIN_PACKETS * self.mtu;
        let lost = self.round_lost as f64;
        if judged && lost > OVERLOAD_LOSS * total as f64 {
            // The queue in front of the bottleneck is shorter than the allowance.
            self.slack_share = (self.slack_share / 2.0).max(MIN_SLACK_SHARE);
            if !probing && self.round_rate > 0.0 && self.round_rate < self.bandwidth.get() {
                self.bandwidth.reset(self.round, self.round_rate);
            }
            if !self.filled {
                self.filled = true;
                // ProbeRTT is left by its own rule, to ProbeBW now.
                if self.mode == Mode::Startup {
                    self.mode = Mode::Drain;
                }
            }
        } else if judged && lost <= QUIET_LOSS * total as f64 {
            self.slack_share = (self.slack_share + 1.0 / SLACK_RECOVERY_ROUNDS).min(1.0);
        }
        (self.round_acked, self.round_lost, self.round_rate) = (0, 0, 0.0);

        // Nor are they round trips in which the bandwidth could have grown.
        if !self.filled && !self.app_limited && !probing {
            let bandwidth = self.bandwidth.get();
            if bandwidth >= self.full_bandwidth * FULL_BANDWIDTH_GROWTH {
                self.full_bandwidth = bandwidth;
                self.full_bandwidth_rounds = 0;
            } else {
                self.full_bandwidth_rounds += 1;
                if self.full_bandwidth_rounds >= FULL_BANDWIDTH_ROUNDS {
                    self.filled = true;
                    if self.mode == Mode::Startup {
                        self.mode = Mode::Drain;
                    }
                }
            }
        }
    }

    fn enter_probe_bw(&mut self, now: Instant) {
        self.mode = Mode::ProbeBw;
        // Start with the neutral phases: the queue Startup built was just drained.
        self.cycle_index = 2;
        self.cycle_stamp = now;
    }

    fn advance(&mut self, now: Instant, in_flight: u64, round_start: bool) {
        match self.mode {
            Mode::Startup => {}
            Mode::Drain => {
                // The mark is the window of Drain, its lower bound included: below
                // that the sender is not held back, and small packets can keep more
                // than `flight` in flight for good.
                if self
                    .flight(1.0)
                    .is_none_or(|flight| in_flight <= flight.max(self.min_window()))
                {
                    self.enter_probe_bw(now);
                }
            }
            Mode::ProbeBw => {
                let phase = self.min_rtt.unwrap_or(Duration::ZERO);
                let elapsed = now.saturating_duration_since(self.cycle_stamp);
                let gain = PROBE_GAINS[self.cycle_index];
                // The draining phase may end early, as soon as the queue is gone.
                let drained =
                    gain < 1.0 && self.flight(1.0).is_some_and(|flight| in_flight <= flight);
                if elapsed > phase || drained {
                    self.cycle_index = (self.cycle_index + 1) % PROBE_GAINS.len();
                    self.cycle_stamp = now;
                }
            }
            Mode::ProbeRtt => match self.probe_rtt_done {
                None => {
                    // What was sent before ProbeRTT is gone, up to a rest that the
                    // room of the second part does not count on.
                    if in_flight <= self.min_window() {
                        self.probe_rtt_done = Some(now + PROBE_RTT_TIME);
                        self.min_rtt_stamp = now;
                    }
                }
                Some(done) => {
                    if now >= done && round_start {
                        self.leave_probe_rtt(now, in_flight);
                    }
                }
            },
        }
    }
}

impl Controller for Bbr {
    fn on_sent(&mut self, now: Instant, _bytes: u64, _last_packet_number: u64) {
        self.sent(now);
    }

    fn on_ack(
        &mut self,
        now: Instant,
        sent: Instant,
        bytes: u64,
        app_limited: bool,
        _rtt: &RttEstimator,
    ) {
        self.acked(now, sent, bytes, app_limited);
    }

    fn on_end_acks(
        &mut self,
        now: Instant,
        in_flight: u64,
        app_limited: bool,
        _largest_packet_num_acked: Option<u64>,
    ) {
        self.app_limited = app_limited;
        self.end_acks(now, in_flight);
    }

    fn on_congestion_event(
        &mut self,
        _now: Instant,
        _sent: Instant,
        _is_persistent_congestion: bool,
        lost_bytes: u64,
    ) {
        self.lost(lost_bytes);
    }

    fn on_mtu_update(&mut self, new_mtu: u16) {
        self.mtu = u64::from(new_mtu);
    }

    fn window(&self) -> u64 {
        match self.mode {
            Mode::ProbeRtt => return self.probe_rtt_window(),
            // Without `held`: Drain ends at this mark, and a window above it would
            // be filled above it.
            Mode::Drain => {
                return self
                    .flight(1.0)
                    .map_or(INITIAL_WINDOW_PACKETS * self.mtu, |flight| {
                        flight.max(self.min_window())
                    });
            }
            Mode::Startup | Mode::ProbeBw => {}
        }
        match self.target(self.gain()) {
            // Until the path was measured: the initial window.
            None => INITIAL_WINDOW_PACKETS * self.mtu,
            Some(target) if self.mode == Mode::Startup => {
                target.max(INITIAL_WINDOW_PACKETS * self.mtu)
            }
            Some(target) => target.max(self.min_window()),
        }
    }

    fn metrics(&self) -> ControllerMetrics {
        let mut metrics = ControllerMetrics::default();
        metrics.congestion_window = self.window();
        metrics.pacing_rate = Some((self.bandwidth.get() * self.gain() * 8.0) as u64);
        metrics
    }

    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(self.clone())
    }

    fn initial_window(&self) -> u64 {
        INITIAL_WINDOW_PACKETS * self.mtu
    }

    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}

#[cfg(test)]
#[path = "../tests/unit/bbr.rs"]
mod tests;
