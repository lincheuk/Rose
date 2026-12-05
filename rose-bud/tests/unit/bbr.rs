use super::*;

const MTU: u16 = 1200;
const PACKET: u64 = MTU as u64;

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
    in_flight: u64,
    smoothed_rtt: Duration,
    budget: f64,
    sent: u64,
    lost: u64,
    delivered: u64,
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
            in_flight: 0,
            smoothed_rtt: round_trip,
            budget: 0.0,
            sent: 0,
            lost: 0,
            delivered: 0,
        }
    }

    fn reset_counters(&mut self) {
        (self.sent, self.lost, self.delivered) = (0, 0, 0);
    }

    fn step(&mut self) {
        const STEP: Duration = Duration::from_millis(1);
        self.now += STEP;
        let now = self.now;

        let mut any = false;
        while self.pending.front().is_some_and(|(at, _, _)| *at <= now) {
            let (_, sent, acknowledged) = self.pending.pop_front().unwrap();
            self.in_flight -= PACKET;
            if acknowledged {
                self.controller.acked(now, sent, PACKET, false);
                self.delivered += PACKET;
                let rtt = now - sent;
                self.smoothed_rtt = (self.smoothed_rtt * 7 + rtt) / 8;
                any = true;
            } else {
                self.controller.lost(PACKET);
                self.lost += PACKET;
            }
        }
        if any {
            self.controller.end_acks(now, self.in_flight);
        }

        // quinn's pacer: 1.25 windows per smoothed round trip.
        let window = self.controller.window();
        self.budget += 1.25 * window as f64 / self.smoothed_rtt.as_secs_f64() * STEP.as_secs_f64();
        self.budget = self.budget.min((window as f64).max(10.0 * PACKET as f64));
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
    bbr.update_min_rtt(start, Duration::from_millis(50));
    // The minimum expires while the search for the bandwidth is still on.
    let now = start + MIN_RTT_WINDOW;
    bbr.update_min_rtt(now, Duration::from_millis(50));
    assert_eq!(bbr.mode, Mode::ProbeRtt);
    if lossy_round {
        // A round that lost three packets in ten ends the search.
        (bbr.round_acked, bbr.round_lost) = (70 * PACKET, 30 * PACKET);
    } else {
        (bbr.round_acked, bbr.round_lost) = (100 * PACKET, 0);
    }
    bbr.end_round();
    assert_eq!(bbr.filled, lossy_round);
    assert_eq!(bbr.mode, Mode::ProbeRtt, "ProbeRTT ends by its own rule");
    bbr.advance(now, 0, false);
    let done = bbr.probe_rtt_done.expect("the window is at its minimum");
    bbr.advance(done, 0, true);
    bbr.mode
}

#[test]
fn a_search_that_ended_during_probe_rtt_is_not_taken_up_again() {
    // Nothing would end it a second time, and the window would keep the gain of
    // the search for as long as the connection lives.
    assert_eq!(probe_rtt_from_startup(true), Mode::ProbeBw);
    assert_eq!(probe_rtt_from_startup(false), Mode::Startup);
}
