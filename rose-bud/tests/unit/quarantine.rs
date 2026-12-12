use super::*;
use std::sync::Arc;

const W0: u64 = 1_800_000_000;

fn secs(seconds: u64) -> Duration {
    Duration::from_secs(seconds)
}

/// A quarantine that began now, with the wall clock at `wall`, on clocks the test sets.
struct Fixture {
    t0: Instant,
    clock: Arc<FakeClock>,
    quarantine: Quarantine,
}

impl Fixture {
    fn new(wall: Option<u64>) -> Self {
        let t0 = Instant::now();
        let clock = Arc::new(FakeClock::new(t0, wall));
        let quarantine = Quarantine::new(t0, wall, Clock::Fake(clock.clone()));
        Self {
            t0,
            clock,
            quarantine,
        }
    }

    /// Sets the clocks to `elapsed` seconds after the start and `wall`.
    fn at(&self, elapsed: u64, wall: Option<u64>) {
        self.clock.set(self.t0 + secs(elapsed), wall);
    }

    /// The word on a flight stamped `timestamp`, at `elapsed` seconds and `wall`, the
    /// clocks agreeing with what the caller read.
    fn gate(&self, elapsed: u64, wall: u64, timestamp: u64) -> Gate {
        self.at(elapsed, Some(wall));
        self.quarantine.gate(timestamp as u32, wall)
    }

    fn floor(&self) -> u64 {
        self.quarantine.floor.load(Ordering::Relaxed)
    }
}

#[test]
fn quarantine_boundaries() {
    let q = Fixture::new(Some(W0));
    assert!(q.quarantine.holds());
    assert_eq!(q.gate(240, W0 + 240, W0 + 240), Gate::Hold);
    // Each clock alone is not enough: the wall clock behind, or ahead.
    assert_eq!(q.gate(241, W0 + 240, W0 + 240), Gate::Hold);
    assert_eq!(q.gate(240, W0 + 300, W0 + 300), Gate::Hold);
    assert_eq!(q.gate(241, W0 + 241, W0 + 241), Gate::Open);
    assert!(!q.quarantine.holds());
    assert_eq!(q.floor(), W0 + WINDOW + 1);

    // Over for good: a wall clock set back does not bring it back.
    assert_eq!(q.gate(250, W0 + 200, W0 + 200), Gate::Open);
    assert!(!q.quarantine.holds());
    // But a timestamp of the time before the start stays out: the floor.
    assert_eq!(q.gate(260, W0 + 100, W0 + 100), Gate::Floor);
    assert_eq!(q.gate(260, W0 + 241, W0 + 121), Gate::Open);
    assert_eq!(q.gate(260, W0 + 240, W0 + 120), Gate::Floor);
    assert_eq!(q.quarantine.reanchors(), 0);

    // Over without a flight: the clocks are read when asked.
    let idle = Fixture::new(Some(W0));
    idle.at(241, Some(W0 + 241));
    assert!(!idle.quarantine.holds());
}

#[test]
fn quarantine_clock_edges() {
    // 2038: the anchor at zero, the wall clock past 2^31. Timestamps are lifted to
    // 64 bits by the wall clock, not compared in 32.
    let q = Fixture::new(Some(0));
    let wall = (1 << 31) + 1_000;
    assert_eq!(q.gate(241, wall, wall), Gate::Open);
    assert_eq!(q.gate(241, wall, wall - 100), Gate::Open);
    // 2106: the 32-bit timestamps wrap between the anchor and now.
    let q = Fixture::new(Some((1 << 32) - 100));
    assert_eq!(q.gate(241, (1 << 32) + 200, (1 << 32) + 150), Gate::Open);
    assert_eq!(q.floor(), (1 << 32) + 21);
    assert_eq!(q.gate(250, (1 << 32) + 100, (1 << 32) + 10), Gate::Floor);
    assert_eq!(q.gate(250, (1 << 32) + 100, (1 << 32) + 30), Gate::Open);

    // No time at the start: the anchor is the first time read.
    let q = Fixture::new(None);
    q.at(10, None);
    assert!(q.quarantine.holds());
    assert_eq!(q.gate(20, W0, W0), Gate::Hold);
    assert_eq!(q.gate(241, W0 + 240, W0 + 240), Gate::Hold);
    // The wall clock stops giving time: nothing is decided.
    q.at(400, None);
    assert!(q.quarantine.holds());
    assert_eq!(q.gate(400, W0 + 241, W0 + 241), Gate::Open);
    assert_eq!(q.quarantine.reanchors(), 0);

    // Set back by less than the threshold: the anchor stays.
    let q = Fixture::new(Some(W0));
    assert_eq!(q.gate(10, W0 - 300, W0 - 300), Gate::Hold);
    assert_eq!(q.gate(241, W0 + 240, W0 + 240), Gate::Hold);
    assert_eq!(q.gate(400, W0 + 241, W0 + 241), Gate::Open);
    assert_eq!(q.quarantine.reanchors(), 0);

    // A fast clock set right during the quarantine: the anchor comes down.
    let q = Fixture::new(Some(W0 + 86_400));
    assert_eq!(q.gate(10, W0, W0), Gate::Hold);
    assert_eq!(q.quarantine.reanchors(), 1);
    assert_eq!(q.gate(241, W0 + 240, W0 + 240), Gate::Hold);
    assert_eq!(q.gate(241, W0 + 241, W0 + 241), Gate::Open);
    assert_eq!(q.floor(), W0 + 121);
    assert_eq!(q.quarantine.reanchors(), 1);

    // The caller read the clocks before a step that the quarantine sees: it decides
    // on its own reading, under its lock, both ways.
    let q = Fixture::new(Some(W0));
    q.at(250, Some(W0 + 200));
    assert_eq!(q.quarantine.gate((W0 + 250) as u32, W0 + 250), Gate::Hold);
    assert!(!q.quarantine.ended.load(Ordering::Relaxed));
    q.at(250, Some(W0 + 250));
    assert_eq!(q.quarantine.gate((W0 + 200) as u32, W0 + 200), Gate::Open);
    assert!(q.quarantine.ended.load(Ordering::Relaxed));

    // A fast clock set right after the quarantine ended on it: the floor comes
    // down to the clock less a window, once, and a step back below the threshold
    // after that leaves it.
    let q = Fixture::new(Some(W0 + 86_400));
    assert_eq!(q.gate(241, W0 + 86_641, W0 + 86_641), Gate::Open);
    assert_eq!(q.floor(), W0 + 86_521);
    assert_eq!(q.gate(300, W0 + 300, W0 + 300), Gate::Open);
    assert_eq!(q.floor(), W0 + 180);
    assert_eq!(q.quarantine.reanchors(), 1);
    assert_eq!(q.gate(310, W0 + 150, W0 + 120), Gate::Floor);
    assert_eq!(q.gate(310, W0 + 150, W0 + 180), Gate::Open);
    assert_eq!(q.quarantine.reanchors(), 1);
    // The floor comes down on the quarantine's own reading: a caller whose
    // reading was far behind changes nothing when the clock is right again.
    let q = Fixture::new(Some(W0));
    assert_eq!(q.gate(241, W0 + 241, W0 + 241), Gate::Open);
    q.at(300, Some(W0 + 300));
    assert_eq!(
        q.quarantine.gate((W0 - 7_200) as u32, W0 - 7_200),
        Gate::Floor
    );
    assert_eq!(q.floor(), W0 + 121);
    assert_eq!(q.quarantine.reanchors(), 0);

    // The monotonic clock before the start, a wall clock at the end of time.
    let t0 = Instant::now();
    let clock = Arc::new(FakeClock::new(t0, Some(W0 + 1_000)));
    let early = Quarantine::new(t0 + secs(1_000), Some(W0), Clock::Fake(clock));
    assert!(early.holds());
    let q = Fixture::new(Some(u64::MAX - 10));
    assert_eq!(q.gate(241, u64::MAX, u64::MAX), Gate::Hold);
    assert_eq!(q.gate(1_000, u64::MAX, u64::MAX - 5), Gate::Hold);
}
