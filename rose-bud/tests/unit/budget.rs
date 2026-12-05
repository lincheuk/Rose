use super::*;

const MIB: usize = 1 << 20;

#[test]
fn the_queue_holds_75_ms_of_the_sending_rate() {
    // 1.25 MB/s (a window of 125 kB at 100 ms): 75 ms are 93750 bytes.
    let limit = queue_limit(125_000, Duration::from_millis(100), 1200, MIB);
    assert_eq!(limit, 93_750);
    // Ten times the rate, ten times the queue, up to the size of the buffer.
    let limit = queue_limit(1_250_000, Duration::from_millis(100), 1200, MIB);
    assert_eq!(limit, 937_500);
    let limit = queue_limit(12_500_000, Duration::from_millis(100), 1200, MIB);
    assert_eq!(limit, MIB);
}

#[test]
fn the_queue_always_holds_32_datagrams() {
    // 100 kB/s: 75 ms would be six packets, too few for a burst of an application.
    let limit = queue_limit(10_000, Duration::from_millis(100), 1200, MIB);
    assert_eq!(limit, 32 * 1200);
    // ... unless the buffer itself is smaller.
    let limit = queue_limit(10_000, Duration::from_millis(100), 1200, 10_000);
    assert_eq!(limit, 10_000);
}

/// Under Brutal the window says nothing about the rate: it is more than twice what is
/// in flight, and one byte while the pacer holds sending back.
#[test]
fn brutal_queue_bound_follows_the_pacing_rate() {
    // 1.25 MB/s: 75 ms are 93750 bytes, as for a window of that rate.
    assert_eq!(rate_queue_limit(1_250_000.0, 1200, MIB), 93_750);
    assert_eq!(
        rate_queue_limit(1_250_000.0, 1200, MIB),
        queue_limit(125_000, Duration::from_millis(100), 1200, MIB)
    );
    // The window a paced connection reports at that rate and round-trip time, and what
    // it reports with the gate closed, would give these.
    assert_eq!(
        queue_limit(282_452, Duration::from_millis(100), 1200, MIB),
        211_839
    );
    assert_eq!(
        queue_limit(1, Duration::from_millis(100), 1200, MIB),
        32 * 1200
    );
    // The floor and the size of the buffer bound it as they bound the other.
    assert_eq!(
        rate_queue_limit(crate::MIN_BRUTAL_RATE as f64, 1200, MIB),
        32 * 1200
    );
    assert_eq!(rate_queue_limit(1_250_000_000.0, 1200, MIB), MIB);
    assert_eq!(rate_queue_limit(65_536.0, 1200, 10_000), 10_000);
}

#[test]
fn an_unknown_round_trip_time_does_not_limit() {
    assert_eq!(queue_limit(12_000, Duration::ZERO, 1200, MIB), MIB);
}
