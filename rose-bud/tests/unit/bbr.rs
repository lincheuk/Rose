use super::*;

const MTU: u16 = 1200;
const PACKET: u64 = MTU as u64;
/// How long the receiver of a [`Path`] holds an acknowledgement back at most.
const ACK_DELAY: Duration = Duration::from_millis(25);

/// A sender that keeps one window in flight, as quinn does, over a bottleneck with a
/// tail-drop queue and a fixed propagation delay.
struct Path {
    controller: Bbr,
    now: Instant,
    /// The application has nothing to send.
    paused: bool,
    /// Bytes per second.
    rate: f64,
    delay: Duration,
    queue: Duration,
    /// Every n-th packet is dropped by the line, whatever the queue.
    drop_every: u64,
    /// When the bottleneck finished the last packet it accepted.
    busy_until: Instant,
    /// `(when the sender learns, sent, acknowledged or lost)`, in order of the first.
    pending: VecDeque<(Instant, Instant, bool)>,
    /// The receiver acknowledges this many packets at once, or what it has after
    /// [`ACK_DELAY`]. One: every packet as it arrives.
    ack_every: usize,
    /// When the packets were sent that the receiver has and did not acknowledge yet,
    /// and when the first of them arrived.
    unacknowledged: Vec<Instant>,
    unacknowledged_since: Instant,
    in_flight: u64,
    smoothed_rtt: Duration,
    budget: f64,
    sent: u64,
    lost: u64,
    delivered: u64,
    /// For every second part of a ProbeRTT so far, the smallest round-trip sample the
    /// controller was given in it.
    probes: Vec<Duration>,
    /// The last acknowledgement came in such a part.
    probing: bool,
}

impl Path {
    fn new(rate: u64, round_trip: Duration, queue: Duration) -> Self {
        let now = Instant::now();
        Self {
            controller: Bbr::new(now, MTU),
            now,
            paused: false,
            rate: rate as f64,
            delay: round_trip,
            queue,
            drop_every: 0,
            busy_until: now,
            pending: VecDeque::new(),
            ack_every: 1,
            unacknowledged: Vec::new(),
            unacknowledged_since: now,
            in_flight: 0,
            smoothed_rtt: round_trip,
            budget: 0.0,
            sent: 0,
            lost: 0,
            delivered: 0,
            probes: Vec::new(),
            probing: false,
        }
    }

    fn reset_counters(&mut self) {
        (self.sent, self.lost, self.delivered) = (0, 0, 0);
    }

    fn step(&mut self) {
        const STEP: Duration = Duration::from_millis(1);
        self.now += STEP;
        let now = self.now;

        while self.pending.front().is_some_and(|(at, _, _)| *at <= now) {
            let (_, sent, acknowledged) = self.pending.pop_front().unwrap();
            if acknowledged {
                if self.unacknowledged.is_empty() {
                    self.unacknowledged_since = now;
                }
                self.unacknowledged.push(sent);
            } else {
                self.in_flight -= PACKET;
                self.controller.lost(PACKET);
                self.lost += PACKET;
            }
        }
        let due = self.unacknowledged.len() >= self.ack_every
            || now - self.unacknowledged_since >= ACK_DELAY;
        if due && !self.unacknowledged.is_empty() {
            let batch = std::mem::take(&mut self.unacknowledged);
            // The sample this acknowledgement gives: that of its newest packet.
            let measuring =
                self.controller.mode == Mode::ProbeRtt && self.controller.probe_rtt_done.is_some();
            if let (true, Some(newest)) = (measuring, batch.iter().max()) {
                let sample = now - *newest;
                match self.probes.last_mut() {
                    Some(lowest) if self.probing => *lowest = sample.min(*lowest),
                    _ => self.probes.push(sample),
                }
            }
            self.probing = measuring;
            for sent in batch {
                self.in_flight -= PACKET;
                self.controller.acked(now, sent, PACKET, false);
                self.delivered += PACKET;
            }
            // As quinn does it: from the newest packet an acknowledgement covers.
            let rtt = now - self.controller.first_sent;
            self.smoothed_rtt = (self.smoothed_rtt * 7 + rtt) / 8;
            self.controller.end_acks(now, self.in_flight);
        }

        // quinn's pacer: 1.25 windows per smoothed round trip, and no more saved up
        // than the window's share of 2 ms, at least 10 and at most 256 packets.
        let window = self.controller.window();
        let per_second = window as f64 / self.smoothed_rtt.as_secs_f64();
        self.budget += 1.25 * per_second * STEP.as_secs_f64();
        let burst = (per_second * 0.002).clamp(10.0 * PACKET as f64, 256.0 * PACKET as f64);
        self.budget = self.budget.min(burst);
        let mut sent_any = false;
        while !self.paused && self.in_flight + PACKET <= window && self.budget >= PACKET as f64 {
            self.budget -= PACKET as f64;
            self.in_flight += PACKET;
            self.sent += PACKET;
            sent_any = true;
            let line_drop =
                self.drop_every != 0 && (self.sent / PACKET).is_multiple_of(self.drop_every);
            let start = self.busy_until.max(now);
            if line_drop || start - now > self.queue {
                // Losses show one round trip later, when later packets are acknowledged.
                let at = start.max(now) + self.delay;
                self.pending.push_back((at, now, false));
            } else {
                self.busy_until = start + Duration::from_secs_f64(PACKET as f64 / self.rate);
                self.pending
                    .push_back((self.busy_until + self.delay, now, true));
            }
        }
        if sent_any {
            self.controller.sent(now);
        }
        // Losses are queued with the time of a later acknowledgement: keep the order.
        self.pending.make_contiguous().sort_by_key(|(at, _, _)| *at);
    }

    fn run(&mut self, time: Duration) {
        let until = self.now + time;
        while self.now < until {
            self.step();
        }
    }

    fn loss(&self) -> f64 {
        self.lost as f64 / self.sent.max(1) as f64
    }

    fn goodput(&self, over: Duration) -> f64 {
        self.delivered as f64 / over.as_secs_f64()
    }
}

#[test]
fn the_maximum_filter_forgets_old_rounds() {
    let mut filter = MaxFilter::default();
    assert_eq!(filter.get(), 0.0);
    filter.update(1, 100.0);
    filter.update(2, 50.0);
    filter.update(3, 70.0);
    assert_eq!(filter.get(), 100.0);
    // Ten rounds later the first sample is gone and the best later one counts.
    filter.expire(11);
    assert_eq!(filter.get(), 70.0);
    filter.expire(40);
    // The newest sample is kept however old it is: there is nothing better.
    assert_eq!(filter.get(), 70.0);
    filter.update(41, 10.0);
    assert_eq!(filter.get(), 10.0);
    filter.reset(42, 5.0);
    assert_eq!(filter.get(), 5.0);
}

#[test]
fn the_window_starts_at_32_packets_and_never_drops_below_4() {
    let now = Instant::now();
    let mut controller = Bbr::new(now, MTU);
    assert_eq!(controller.window(), 32 * PACKET);
    assert_eq!(controller.initial_window(), 32 * PACKET);
    assert!(controller.in_startup());
    assert_eq!(controller.bandwidth(), 0);
    controller.on_mtu_update(1400);
    assert_eq!(controller.window(), 32 * 1400);

    // A very slow path: 20 kB/s over 100 ms is less than two packets.
    let mut path = Path::new(
        20_000,
        Duration::from_millis(100),
        Duration::from_millis(500),
    );
    path.run(Duration::from_secs(20));
    assert!(!path.controller.in_startup());
    assert!(path.controller.window() >= 4 * PACKET);
}

/// The defect of quinn's own BBR that this controller exists for: on a 20 Mbit/s path
/// with a round trip of 100 ms it kept a window of twice the bandwidth-delay product
/// and lost half of what it sent.
#[test]
fn a_bottleneck_is_filled_without_overdriving_it() {
    let rate = 2_500_000;
    let round_trip = Duration::from_millis(100);
    let mut path = Path::new(rate, round_trip, Duration::from_millis(100));
    path.run(Duration::from_secs(3));
    assert!(!path.controller.in_startup(), "Startup has to end");
    path.reset_counters();
    path.run(Duration::from_secs(10));

    let bdp = rate / 10;
    let bandwidth = path.controller.bandwidth();
    assert!(
        (rate * 9 / 10..=rate * 11 / 10).contains(&bandwidth),
        "bandwidth estimate {bandwidth} for a {rate} B/s path"
    );
    let min_rtt = path.controller.min_rtt().unwrap().as_millis();
    assert!((100..=102).contains(&min_rtt), "min_rtt {min_rtt} ms");
    assert!(path.loss() < 0.01, "loss {:.3}", path.loss());
    let goodput = path.goodput(Duration::from_secs(10));
    assert!(goodput > 0.9 * rate as f64, "goodput {goodput}");
    let window = path.controller.window();
    assert!(window <= bdp * 3 / 2, "window {window}, BDP {bdp}");
}

#[test]
fn the_estimate_follows_a_path_that_got_slower() {
    let round_trip = Duration::from_millis(100);
    let mut path = Path::new(2_500_000, round_trip, Duration::from_millis(100));
    path.run(Duration::from_secs(5));
    // A quarter of the capacity is left.
    path.rate = 625_000.0;
    path.run(Duration::from_millis(1500));
    let bandwidth = path.controller.bandwidth();
    assert!(
        bandwidth < 800_000,
        "bandwidth estimate {bandwidth} 15 round trips after the path dropped to 625000 B/s"
    );
    path.reset_counters();
    path.run(Duration::from_secs(5));
    assert!(path.loss() < 0.02, "loss {:.3}", path.loss());
    assert!(path.controller.window() <= 3 * 62_500);
    assert!(path.goodput(Duration::from_secs(5)) > 0.85 * 625_000.0);
}

#[test]
fn the_estimate_follows_a_path_that_got_faster() {
    let round_trip = Duration::from_millis(50);
    let mut path = Path::new(500_000, round_trip, Duration::from_millis(100));
    path.run(Duration::from_secs(5));
    path.rate = 2_000_000.0;
    path.reset_counters();
    path.run(Duration::from_secs(10));
    let bandwidth = path.controller.bandwidth();
    assert!(bandwidth > 1_700_000, "bandwidth estimate {bandwidth}");
}

#[test]
fn line_noise_does_not_lower_the_rate() {
    let rate = 2_500_000;
    let mut path = Path::new(rate, Duration::from_millis(100), Duration::from_millis(100));
    // Two percent of all packets are lost whatever the rate.
    path.drop_every = 50;
    path.run(Duration::from_secs(4));
    path.reset_counters();
    path.run(Duration::from_secs(10));
    let goodput = path.goodput(Duration::from_secs(10));
    assert!(goodput > 0.85 * rate as f64, "goodput {goodput}");
    assert!(path.loss() < 0.04, "loss {:.3}", path.loss());
}

#[test]
fn a_queue_shorter_than_the_allowance_shrinks_the_allowance() {
    // A round trip of 2 ms and room for 1 ms of data: the 5 ms allowance overflows it.
    let rate = 12_500_000;
    let mut path = Path::new(rate, Duration::from_millis(2), Duration::from_millis(1));
    path.run(Duration::from_secs(2));
    assert!(path.controller.slack_share < 1.0);
    path.reset_counters();
    path.run(Duration::from_secs(3));
    assert!(path.loss() < 0.2, "loss {:.3}", path.loss());
    assert!(path.goodput(Duration::from_secs(3)) > 0.7 * rate as f64);
}

/// A peer that acknowledges eleven packets at once has up to ten that count as in
/// flight and are not. On a path whose bandwidth-delay product is smaller than that,
/// a window without room for them is used up before the eleventh packet is sent, the
/// acknowledgement comes with the peer's timer, and the estimate follows the delivery
/// rate down.
#[test]
fn few_acknowledgements_do_not_starve_a_short_path() {
    for (rate, round_trip) in [(2_500_000, 4), (625_000, 10), (250_000, 30), (2_500_000, 1)] {
        let mut path = Path::new(
            rate,
            Duration::from_millis(round_trip),
            Duration::from_millis(100),
        );
        path.ack_every = 11;
        path.run(Duration::from_secs(3));
        path.reset_counters();
        path.run(Duration::from_secs(5));
        let goodput = path.goodput(Duration::from_secs(5));
        assert!(
            goodput > 0.85 * rate as f64,
            "{rate} B/s over {round_trip} ms: goodput {goodput}"
        );
        assert!(path.loss() < 0.02, "loss {:.3}", path.loss());
        // What is allowed for is what the peer holds, not a multiple of it.
        let window = path.controller.window();
        let bdp = rate * round_trip / 1000;
        assert!(
            window <= 2 * bdp + rate / 100 + 16 * PACKET,
            "{rate} B/s over {round_trip} ms: window {window}"
        );
    }
}

/// The allowance for held acknowledgements is what one acknowledgement covers beyond
/// the two packets QUIC acknowledges together unasked, and it is bounded by time: one
/// acknowledgement for everything that arrived during a stall of the way back does
/// not open the window by all of it.
#[test]
fn the_allowance_for_held_acknowledgements() {
    let mut bbr = Bbr::new(Instant::now(), MTU);
    let bandwidth = 1_000_000.0;
    assert_eq!(bbr.held(bandwidth), 0);
    for (packets, held) in [(1, 0), (2, 0), (3, 1), (11, 9)] {
        bbr.largest_batch.reset(0, (packets * PACKET) as f64);
        assert_eq!(bbr.held(bandwidth), held * PACKET, "{packets} packets");
    }
    // 25 ms at the estimated bandwidth, however much one acknowledgement covered.
    bbr.largest_batch.reset(0, 1e9);
    assert_eq!(bbr.held(bandwidth), 25_000);
    assert_eq!(bbr.held(0.0), 0);
    // Loss that halved the allowance halved this too.
    bbr.slack_share = 0.5;
    assert_eq!(bbr.held(bandwidth), 12_500);

    // The largest acknowledgement of the last ten round trips counts.
    let mut path = Path::new(
        625_000,
        Duration::from_millis(10),
        Duration::from_millis(100),
    );
    path.ack_every = 11;
    path.run(Duration::from_secs(2));
    assert_eq!(path.controller.largest_batch.get(), (11 * PACKET) as f64);
    path.ack_every = 1;
    path.run(Duration::from_secs(2));
    assert!(path.controller.largest_batch.get() <= (2 * PACKET) as f64);
}

/// ProbeRTT first lets what was in flight drain with four packets, then leaves room
/// for the packets the peer waits for before it acknowledges, beside those four. Loss
/// does not take that room away: with less, every acknowledgement of those 200 ms
/// would come with the peer's timer.
#[test]
fn the_window_of_probe_rtt_has_room_for_one_acknowledgement() {
    let now = Instant::now();
    let mut bbr = Bbr::new(now, MTU);
    bbr.bandwidth.reset(0, 1_000_000.0);
    bbr.min_rtt = Some(Duration::from_millis(30));
    bbr.mode = Mode::ProbeRtt;
    bbr.largest_batch.reset(0, (11 * PACKET) as f64);
    // The first part: four packets whatever the peer does, until no more than that
    // is left in flight.
    assert_eq!(bbr.window(), 4 * PACKET);
    bbr.advance(now, 5 * PACKET, false);
    assert_eq!(bbr.probe_rtt_done, None);
    bbr.advance(now, 4 * PACKET, false);
    assert_eq!(bbr.probe_rtt_done, Some(now + PROBE_RTT_TIME));
    // The second part: eleven packets fit beside the four that may be left.
    assert_eq!(bbr.window(), 15 * PACKET);
    bbr.slack_share = MIN_SLACK_SHARE;
    assert_eq!(bbr.window(), 15 * PACKET);
    // A peer that acknowledges every second packet needs no room: four packets, as
    // ever.
    for packets in [0, 1, 2] {
        bbr.largest_batch.reset(0, (packets * PACKET) as f64);
        assert_eq!(bbr.window(), 4 * PACKET, "{packets} packets");
    }
    bbr.largest_batch.reset(0, (3 * PACKET) as f64);
    assert_eq!(bbr.window(), 7 * PACKET);

    // One acknowledgement for everything that arrived during a stall of the way back
    // does not open the window by all of it. Where the path holds little: sixteen
    // packets (half of what this one holds is 15 000 bytes).
    bbr.largest_batch.reset(0, 1e9);
    assert_eq!(bbr.window(), 20 * PACKET);
    // Where it holds a lot: 25 ms at the estimated bandwidth, as `held`.
    bbr.min_rtt = Some(Duration::from_millis(200));
    assert_eq!(bbr.window(), 4 * PACKET + 25_000);
    // In between: half of what the path holds, so that the queue still drains.
    bbr.bandwidth.reset(0, 10_000_000.0);
    bbr.min_rtt = Some(Duration::from_micros(31_250));
    assert_eq!(bbr.window(), 4 * PACKET + 156_250);
}

/// What is delivered during ProbeRTT is what its window lets through. On a path with
/// a short round trip the 200 ms are many more than the ten round trips the bandwidth
/// estimate remembers: it must not age, and must not be taken for old afterwards.
#[test]
fn probe_rtt_keeps_what_was_measured_before_it() {
    let now = Instant::now();
    let mut bbr = Bbr::new(now, MTU);
    bbr.filled = true;
    bbr.min_rtt = Some(Duration::from_millis(4));
    bbr.bandwidth.update(0, 1_000_000.0);
    // A later and lower sample: what the estimate would fall back to.
    bbr.bandwidth.update(1, 400_000.0);
    bbr.largest_batch.update(0, (11 * PACKET) as f64);
    bbr.largest_batch.update(1, (2 * PACKET) as f64);
    bbr.mode = Mode::ProbeRtt;
    bbr.probe_rtt_done = Some(now);
    for _ in 0..50 {
        bbr.end_round();
    }
    assert_eq!(bbr.bandwidth(), 1_000_000);
    assert_eq!(bbr.largest_batch.get(), (11 * PACKET) as f64);
    bbr.advance(now, 0, true);
    assert_eq!(bbr.mode, Mode::ProbeBw);
    // Nor do they age until a sample of the path has arrived (the next test).
    for _ in 0..20 {
        bbr.end_round();
    }
    assert_eq!(bbr.bandwidth(), 1_000_000);
    bbr.recovering = false;
    // Nine round trips later both still count, and one more ends them: they have
    // the ten round trips they had before ProbeRTT, not ten new ones.
    for _ in 0..9 {
        bbr.end_round();
    }
    assert_eq!(bbr.bandwidth(), 1_000_000);
    assert_eq!(bbr.largest_batch.get(), (11 * PACKET) as f64);
    bbr.end_round();
    assert_eq!(bbr.bandwidth(), 400_000);
    assert_eq!(bbr.largest_batch.get(), (2 * PACKET) as f64);

    // The same on a path: 100 Mbit/s, a round trip that grows from 4 to 8 ms so that
    // the old minimum is out of reach and ProbeRTT has to come.
    let rate = 12_500_000;
    let mut path = Path::new(rate, Duration::from_millis(4), Duration::from_millis(100));
    path.run(Duration::from_secs(3));
    path.delay = Duration::from_millis(8);
    let (mut probed, mut lowest) = (false, u64::MAX);
    for _ in 0..12_000 {
        path.step();
        probed |= path.controller.mode == Mode::ProbeRtt;
        lowest = lowest.min(path.controller.bandwidth());
    }
    assert!(probed, "no ProbeRTT in twelve seconds");
    assert!(
        lowest as f64 > 0.7 * rate as f64,
        "the bandwidth estimate fell to {lowest}"
    );
}

/// Whether the queue is gone is asked when an acknowledgement has just arrived: the
/// peer holds nothing then, and what it held before is not part of the answer.
#[test]
fn held_acknowledgements_do_not_count_as_drained() {
    let now = Instant::now();
    let mut bbr = Bbr::new(now, MTU);
    bbr.bandwidth.reset(0, 1_000_000.0);
    bbr.min_rtt = Some(Duration::from_millis(30));
    bbr.largest_batch.reset(0, (11 * PACKET) as f64);
    bbr.filled = true;
    let flight = bbr.flight(1.0).unwrap();
    assert_eq!(bbr.target(1.0).unwrap(), flight + 9 * PACKET);

    // The window of Drain is the mark at which it ends: a window with what the peer
    // holds in it would be filled above the mark, and an acknowledgement smaller
    // than the largest of the last round trips would not bring it down to it.
    bbr.mode = Mode::Drain;
    assert_eq!(bbr.window(), flight);
    bbr.advance(now, flight + PACKET, false);
    assert_eq!(bbr.mode, Mode::Drain);
    bbr.advance(now, flight, false);
    assert_eq!(bbr.mode, Mode::ProbeBw);

    // The phase that gives the queue back ends early only when it is gone.
    bbr.cycle_index = 1;
    bbr.cycle_stamp = now;
    bbr.advance(now, flight + PACKET, false);
    assert_eq!(bbr.cycle_index, 1);
    bbr.advance(now, flight, false);
    assert_eq!(bbr.cycle_index, 2);
}

/// With one acknowledgement per eleven packets ProbeRTT still measures the path: its
/// samples must not be the round trip plus the time the peer's timer runs. What is
/// looked at is what ProbeRTT itself was given, every time it ran: the minimum at
/// some later time can also come from ProbeBW, which drains its queue once per cycle.
#[test]
fn probe_rtt_measures_the_path_with_few_acknowledgements() {
    for (rate, round_trip) in [(2_500_000, 30), (12_500_000, 30), (2_500_000, 100)] {
        let round_trip = Duration::from_millis(round_trip);
        let mut path = Path::new(rate, round_trip, Duration::from_millis(100));
        path.ack_every = 11;
        // Past two expiries of the minimum, which is good for ten seconds.
        path.run(Duration::from_secs(24));
        assert!(
            !path.probes.is_empty(),
            "{rate} B/s over {round_trip:?}: no ProbeRTT"
        );
        for lowest in &path.probes {
            assert!(
                *lowest < round_trip + ACK_DELAY / 2,
                "{rate} B/s over {round_trip:?}: ProbeRTT measured {lowest:?} at best"
            );
        }
        let min_rtt = path.controller.min_rtt().unwrap();
        assert!(
            min_rtt < round_trip + ACK_DELAY / 2,
            "{rate} B/s over {round_trip:?}: min_rtt {min_rtt:?}"
        );
        path.reset_counters();
        path.run(Duration::from_secs(5));
        let goodput = path.goodput(Duration::from_secs(5));
        assert!(
            goodput > 0.85 * rate as f64,
            "{rate} B/s over {round_trip:?}: goodput {goodput}"
        );
        assert!(path.loss() < 0.02, "loss {:.3}", path.loss());
    }
}

#[test]
fn an_idle_period_is_not_part_of_a_delivery_interval() {
    let rate = 2_500_000;
    let mut path = Path::new(rate, Duration::from_millis(100), Duration::from_millis(100));
    path.run(Duration::from_secs(4));
    let before = path.controller.bandwidth();
    // Everything in flight is acknowledged, then nothing happens for a while.
    path.paused = true;
    path.run(Duration::from_millis(400));
    assert!(path.pending.is_empty());
    path.now += Duration::from_secs(3);
    path.busy_until = path.now;
    path.paused = false;
    path.run(Duration::from_millis(300));
    let restarted = path.controller.bandwidth();
    assert!(
        restarted as f64 > 0.8 * before as f64,
        "bandwidth estimate fell from {before} to {restarted} over an idle period"
    );
    path.run(Duration::from_secs(2));
    let after = path.controller.bandwidth();
    assert!(
        after as f64 > 0.8 * before as f64,
        "bandwidth estimate fell from {before} to {after} over an idle period"
    );
}

#[test]
fn the_round_trip_time_is_probed_again_after_ten_seconds() {
    let mut path = Path::new(
        2_500_000,
        Duration::from_millis(100),
        Duration::from_millis(200),
    );
    path.run(Duration::from_secs(3));
    // The path becomes longer: the old minimum is no longer reachable.
    path.delay = Duration::from_millis(160);
    let mut lowest = u64::MAX;
    for _ in 0..12_000 {
        path.step();
        lowest = lowest.min(path.controller.window());
    }
    // In its first part, whatever the acknowledgements covered: this path delivers
    // up to three packets in one step, which the second part leaves room for.
    assert_eq!(
        lowest,
        4 * PACKET,
        "ProbeRTT has to hold the window at its minimum"
    );
    let min_rtt = path.controller.min_rtt().unwrap();
    assert!(
        min_rtt >= Duration::from_millis(155),
        "the minimum {min_rtt:?} still describes the old path"
    );
    path.reset_counters();
    path.run(Duration::from_secs(5));
    assert!(path.goodput(Duration::from_secs(5)) > 0.85 * 2_500_000.0);
}

/// The states alone, without a path: what ProbeRTT returns to.
fn probe_rtt_from_startup(lossy_round: bool) -> Mode {
    let start = Instant::now();
    let mut bbr = Bbr::new(start, MTU);
    assert_eq!(bbr.mode, Mode::Startup);
    bbr.update_min_rtt(start, Duration::from_millis(50), false);
    // The search has found something, and expects a quarter more.
    bbr.bandwidth.reset(0, 500_000.0);
    bbr.full_bandwidth = 500_000.0;
    // The minimum expires while the search for the bandwidth is still on.
    let now = start + MIN_RTT_WINDOW;
    bbr.update_min_rtt(now, Duration::from_millis(50), false);
    assert_eq!(bbr.mode, Mode::ProbeRtt);
    if lossy_round {
        // A round that lost three packets in ten ends the search.
        (bbr.round_acked, bbr.round_lost) = (70 * PACKET, 30 * PACKET);
    } else {
        (bbr.round_acked, bbr.round_lost) = (100 * PACKET, 0);
    }
    bbr.end_round();
    assert_eq!(bbr.filled, lossy_round);
    // Round trips in which the bandwidth does not grow, because the window of
    // ProbeRTT does not let it: they do not end the search, however many they are.
    for _ in 0..2 * FULL_BANDWIDTH_ROUNDS {
        bbr.end_round();
    }
    assert_eq!(bbr.filled, lossy_round);
    assert_eq!(bbr.bandwidth(), 500_000);
    assert_eq!(bbr.mode, Mode::ProbeRtt, "ProbeRTT ends by its own rule");
    bbr.advance(now, 0, false);
    let done = bbr.probe_rtt_done.expect("the window is at its minimum");
    bbr.advance(done, 0, true);
    bbr.mode
}

/// What arrives in the first round trip after ProbeRTT was sent under its window. A
/// packet sent in that round trip yields the rate of the window, not of the path,
/// and a maximum with one round trip left must not end before a sample of the path
/// can take its place.
#[test]
fn the_round_trip_after_probe_rtt_measures_its_window_too() {
    let now = Instant::now();
    let rtt = Duration::from_millis(100);
    let mut bbr = Bbr::new(now, MTU);
    bbr.filled = true;
    bbr.min_rtt = Some(rtt);
    bbr.bandwidth.update(0, 1_000_000.0);
    bbr.round = 9;
    bbr.mode = Mode::ProbeRtt;
    bbr.probe_rtt_done = Some(now);
    // ProbeRTT ends with four packets on the way.
    bbr.sent(now);
    bbr.advance(now, 4 * PACKET, true);
    assert_eq!(bbr.mode, Mode::ProbeBw);
    // The first packet under the window of ProbeBW leaves before they arrive.
    let first = now + Duration::from_millis(1);
    bbr.sent(first);

    for _ in 0..4 {
        bbr.acked(now + rtt, now, PACKET, false);
    }
    bbr.end_acks(now + rtt, 50 * PACKET);
    assert_eq!(bbr.bandwidth(), 1_000_000);
    // All that arrived before its acknowledgement are those four packets.
    bbr.acked(first + rtt, first, PACKET, false);
    bbr.end_acks(first + rtt, 50 * PACKET);
    assert_eq!(bbr.bandwidth(), 1_000_000);
    assert!(bbr.recovering);

    // A packet sent now is answered after fifty others: 600 000 bytes per second.
    let second = first + rtt;
    bbr.sent(second);
    for _ in 0..50 {
        bbr.acked(second + rtt, second, PACKET, false);
    }
    bbr.end_acks(second + rtt, 50 * PACKET);
    assert!(!bbr.recovering);
    // Now the old maximum has had its ten round trips.
    let bandwidth = bbr.bandwidth();
    assert!(
        (590_000..=610_000).contains(&bandwidth),
        "bandwidth estimate {bandwidth}"
    );
}

/// A pause often ends with a few packets, which a peer that acknowledges eleven at
/// once answers when its timer runs out. That sample is the round trip plus 25 ms:
/// it must not become the minimum, which would open the window of what follows by
/// 25 ms of bandwidth.
#[test]
fn a_late_acknowledgement_after_a_pause_does_not_replace_the_minimum() {
    let start = Instant::now();
    let rtt = Duration::from_millis(5);
    let mut bbr = Bbr::new(start, MTU);
    bbr.bandwidth.reset(0, 1_000_000.0);
    bbr.largest_batch.reset(0, (11 * PACKET) as f64);
    bbr.min_rtt = Some(rtt);

    // Nothing in flight for longer than the minimum is good for, then two packets,
    // the second when the first was answered on the other side. Each is answered
    // when the peer's timer ran out.
    let again = start + MIN_RTT_WINDOW + Duration::from_secs(1);
    let then = again + Duration::from_millis(26);
    bbr.sent(again);
    bbr.sent(then);
    bbr.acked(again + rtt + ACK_DELAY, again, PACKET, false);
    bbr.end_acks(again + rtt + ACK_DELAY, PACKET);
    assert_eq!(bbr.min_rtt(), Some(rtt));
    assert_ne!(bbr.mode, Mode::ProbeRtt);
    // The second finds something in flight before it, and is treated the same: the
    // pause is not over until an acknowledgement comes that did not wait.
    assert!(bbr.restarted);
    bbr.acked(then + rtt + ACK_DELAY, then, PACKET, false);
    bbr.end_acks(then + rtt + ACK_DELAY, 0);
    assert_eq!(bbr.min_rtt(), Some(rtt));
    assert_ne!(bbr.mode, Mode::ProbeRtt);

    // Eleven packets are answered at once: that is the path, a little longer now.
    let longer = Duration::from_millis(6);
    let bulk = again + Duration::from_secs(1);
    bbr.sent(bulk);
    for _ in 0..11 {
        bbr.acked(bulk + longer, bulk, PACKET, false);
    }
    bbr.end_acks(bulk + longer, PACKET);
    assert_eq!(bbr.min_rtt(), Some(longer));
    assert_ne!(bbr.mode, Mode::ProbeRtt, "nothing was queued: no ProbeRTT");
    assert!(!bbr.restarted);
}

/// After a pause the first acknowledgement measures a path on which nothing of this
/// connection is queued. ProbeRTT has nothing to add to that, and would hold back
/// the data the pause ended with.
#[test]
fn no_probe_rtt_for_the_first_acknowledgement_after_a_pause() {
    let start = Instant::now();
    let mut bbr = Bbr::new(start, MTU);
    let rtt = Duration::from_millis(50);
    bbr.sent(start);
    bbr.acked(start + rtt, start, PACKET, false);
    bbr.end_acks(start + rtt, 0);
    assert_eq!(bbr.min_rtt(), Some(rtt));

    // Nothing in flight for longer than the minimum is good for, then data again.
    let again = start + rtt + MIN_RTT_WINDOW + Duration::from_secs(1);
    let longer = Duration::from_millis(60);
    bbr.sent(again);
    bbr.acked(again + longer, again, PACKET, false);
    bbr.end_acks(again + longer, PACKET);
    assert_ne!(bbr.mode, Mode::ProbeRtt);
    assert_eq!(
        bbr.min_rtt(),
        Some(longer),
        "the expired minimum is replaced"
    );

    // The connection keeps sending: ten seconds later the minimum is measured.
    let later = again + longer + MIN_RTT_WINDOW;
    bbr.sent(later - longer);
    bbr.acked(later, later - longer, PACKET, false);
    bbr.end_acks(later, PACKET);
    assert_eq!(bbr.mode, Mode::ProbeRtt);
}

#[test]
fn a_search_that_ended_during_probe_rtt_is_not_taken_up_again() {
    // Nothing would end it a second time, and the window would keep the gain of
    // the search for as long as the connection lives.
    assert_eq!(probe_rtt_from_startup(true), Mode::ProbeBw);
    assert_eq!(probe_rtt_from_startup(false), Mode::Startup);
}
