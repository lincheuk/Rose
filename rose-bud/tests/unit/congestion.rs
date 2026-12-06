use super::*;

const MTU: u16 = 1200;

fn brutal(rate: u64, now: Instant) -> (Brutal, BrutalHandle) {
    let factory = BrutalFactory::new(rate);
    let handle = factory.handle();
    (Brutal::new(factory.shared.clone(), now, MTU), handle)
}

/// A transmit as the connection driver makes it: the controller is charged, then the
/// poller collects the wake-up the controller may have asked for.
fn send(controller: &mut Brutal, time: Instant, bytes: u64) -> Option<Instant> {
    controller.sent_at(time, bytes);
    take_pacing_wake()
}

/// Sends full packets at `time` until the gate closes; returns how many went out and
/// the wake-up the last one asked for.
fn drain(controller: &mut Brutal, time: Instant) -> (u64, Instant) {
    let mut packets = 0;
    loop {
        assert_ne!(controller.window_at(time), WINDOW_CLOSED);
        packets += 1;
        if let Some(at) = send(controller, time, u64::from(MTU)) {
            assert_eq!(controller.window_at(time), WINDOW_CLOSED);
            return (packets, at);
        }
    }
}

fn micros(micros: u64) -> Duration {
    Duration::from_micros(micros)
}

#[test]
fn names_round_trip() {
    for control in [
        CongestionControl::Cubic,
        CongestionControl::Bbr,
        CongestionControl::Brutal,
    ] {
        assert_eq!(
            control.to_string().parse::<CongestionControl>().unwrap(),
            control
        );
    }
    assert!("reno".parse::<CongestionControl>().is_err());
    assert_eq!(CongestionControl::default(), CongestionControl::Bbr);
}

#[test]
fn window_is_twice_the_flight_plus_ack_hold_slack_plus_one_packet() {
    let now = Instant::now();
    let (mut controller, _) = brutal(1_000_000, now);
    // Before any round-trip sample: the floor of ten packets.
    assert_eq!(controller.window(), 12_000);
    assert_eq!(controller.initial_window(), 12_000);
    // 1 MB/s for two round trips of 100 ms and 25 ms more.
    controller.acked(now, 1200, Duration::from_millis(100));
    assert_eq!(controller.window(), 225_000 + 1200);
    controller.acked(now, 1200, Duration::from_millis(250));
    assert_eq!(controller.window(), 525_000 + 1200);
    // On a path without a round-trip time the slack is what is left.
    controller.acked(now, 1200, Duration::ZERO);
    assert_eq!(controller.window(), 25_000 + 1200);
}

#[test]
fn window_floor_is_ten_packets() {
    let now = Instant::now();
    let (mut controller, handle) = brutal(100_000, now);
    // 100 kB/s over 20 ms is 2000 bytes: far below ten packets.
    controller.acked(now, 1200, Duration::from_millis(20));
    assert_eq!(controller.window(), 12_000);
    controller.on_mtu_update(1400);
    assert_eq!(controller.window(), 14_000);
    // A zero rate never yields a zero window.
    handle.set_rate(0);
    assert_eq!(controller.window(), 14_000);
}

#[test]
fn rate_changes_take_effect_at_once() {
    let now = Instant::now();
    let (mut controller, handle) = brutal(1_000_000, now);
    controller.acked(now, 1200, Duration::from_millis(100));
    handle.set_rate(4_000_000);
    assert_eq!(handle.rate(), 4_000_000);
    assert_eq!(controller.target_rate(), 4_000_000);
    assert_eq!(controller.pacing_rate(), 4_000_000);
    assert_eq!(controller.window(), 900_000 + 1200);
}

#[test]
fn ack_rate_needs_fifty_packets_of_samples() {
    let now = Instant::now();
    let (mut controller, handle) = brutal(1_000_000, now);
    // 39 packets acknowledged and 10 lost: 49 packets, not enough yet.
    for _ in 0..39 {
        controller.acked(now, 1200, Duration::from_millis(100));
    }
    controller.lost(now, 10 * 1200);
    assert_eq!(controller.ack_rate(), 1.0);
    assert_eq!(controller.window(), 225_000 + 1200);
    // One more acknowledged packet completes the sample: 40 of 50.
    controller.acked(now, 1200, Duration::from_millis(100));
    controller.update_ack_rate(now);
    assert!((controller.ack_rate() - 0.8).abs() < 1e-9);
    assert_eq!(controller.window(), 281_250 + 1200);
    assert!((handle.ack_rate() - 0.8).abs() < 1e-9);
}

#[test]
fn ack_rate_needs_fifty_packets_not_fifty_full_packets_of_bytes() {
    let now = Instant::now();
    let (mut controller, _) = brutal(1_000_000, now);
    // Small packets, as a relayed UDP flow makes them: 44 acknowledged and 5 full
    // packets lost are 49 packets.
    for _ in 0..44 {
        controller.acked(now, 100, Duration::from_millis(100));
    }
    controller.lost(now, 5 * 1200);
    assert_eq!(controller.ack_rate(), 1.0);
    // The fiftieth packet completes the sample, at 10 600 bytes: a sixth of what fifty
    // full packets are.
    controller.acked(now, 100, Duration::from_millis(100));
    controller.update_ack_rate(now);
    // 4500 bytes of 10 500 arrived; the fraction is taken in bytes and clamped.
    assert_eq!(controller.ack_rate(), MIN_ACK_RATE);

    // Lost bytes count as full packets, rounded up: 49 packets and one lost byte.
    let (mut controller, _) = brutal(1_000_000, now);
    for _ in 0..49 {
        controller.acked(now, 1200, Duration::from_millis(100));
    }
    controller.update_ack_rate(now);
    assert_eq!(controller.ack_rate(), 1.0);
    controller.lost(now, 1);
    assert!(controller.ack_rate() < 1.0 && controller.ack_rate() > 0.9999);
}

#[test]
fn ack_rate_compensates_loss_in_bytes() {
    let now = Instant::now();
    let (mut controller, _) = brutal(1_000_000, now);
    for _ in 0..90 {
        controller.acked(now, 1200, Duration::from_millis(100));
    }
    // quinn reports a batch of lost packets as one number of bytes.
    controller.lost(now, 10 * 1200);
    assert!((controller.ack_rate() - 0.9).abs() < 1e-9);
    assert_eq!(controller.pacing_rate(), 1_111_111);
    // 1 MB/s / 0.9 for 225 ms, to the byte the division allows.
    assert!(controller.window().abs_diff(250_000 + 1200) <= 1);
}

#[test]
fn ack_rate_is_clamped_at_eighty_percent() {
    let now = Instant::now();
    let (mut controller, _) = brutal(1_000_000, now);
    for _ in 0..50 {
        controller.acked(now, 1200, Duration::from_millis(100));
    }
    controller.lost(now, 50 * 1200);
    assert_eq!(controller.ack_rate(), MIN_ACK_RATE);
    assert_eq!(controller.pacing_rate(), 1_250_000);
    assert_eq!(controller.window(), 281_250 + 1200);
}

#[test]
fn heavy_loss_bounds_what_is_in_flight() {
    let now = Instant::now();
    // 100 Mbit/s over a round trip of 250 ms.
    let (mut controller, _) = brutal(12_500_000, now);
    for _ in 0..990 {
        controller.acked(now, 1200, Duration::from_millis(250));
    }
    // Nothing lost: the pacer is the limit.
    assert_eq!(controller.sending_rate(), 12_500_000);
    controller.lost(now, 10 * 1200);
    // 1 % lost: 60 000 packets may be in flight, far more than two round trips hold.
    assert!((controller.loss() - 0.01).abs() < 1e-9);
    let pacing = 12_500_000.0 / 0.99;
    assert!(controller.window().abs_diff((pacing * 0.525) as u64 + 1200) <= 1);
    assert_eq!(controller.sending_rate(), controller.pacing_rate());
    // Half of everything lost, as with a rate declared at twice what the path carries:
    // 1200 packets, where two round trips at the pacing rate are 8.2 MB.
    controller.lost(now, 980 * 1200);
    assert!((controller.loss() - 0.5).abs() < 1e-9);
    assert_eq!(controller.ack_rate(), MIN_ACK_RATE);
    assert_eq!(controller.pacing_rate(), 15_625_000);
    assert_eq!(controller.window(), 1200 * 1200 + 1200);
    // Which is what leaves in a round trip, and the pacer cannot send more.
    assert_eq!(controller.sending_rate(), (1200 * 1200 + 1200) * 4);
    // The floor stays: ten packets, whatever is lost.
    let (mut slow, _) = brutal(MIN_BRUTAL_RATE, now);
    slow.acked(now, 1200, Duration::from_millis(10));
    slow.lost(now, 1_000_000 * 1200);
    assert!(slow.loss() > 0.99);
    assert_eq!(slow.window(), 12_000);
}

#[test]
fn ack_rate_window_slides() {
    let start = Instant::now();
    let (mut controller, _) = brutal(1_000_000, start);
    for _ in 0..80 {
        controller.acked(start, 1200, Duration::from_millis(100));
    }
    controller.lost(start, 20 * 1200);
    assert!((controller.ack_rate() - 0.8).abs() < 1e-9);

    // Four seconds later the loss still counts.
    let later = start + Duration::from_secs(4);
    for _ in 0..100 {
        controller.acked(later, 1200, Duration::from_millis(100));
    }
    controller.update_ack_rate(later);
    assert!((controller.ack_rate() - 0.9).abs() < 1e-9);

    // After five seconds it has left the window.
    let later = start + Duration::from_secs(5);
    controller.update_ack_rate(later);
    assert_eq!(controller.ack_rate(), 1.0);

    // Much later nothing is left at all, and too few new samples mean no estimate.
    let much_later = start + Duration::from_secs(60);
    controller.lost(much_later, 5 * 1200);
    assert_eq!(controller.ack_rate(), 1.0);
}

#[test]
fn slots_are_reused_without_mixing_seconds() {
    let start = Instant::now();
    let (mut controller, _) = brutal(1_000_000, start);
    controller.lost(start, 100 * 1200);
    // Same slot index, five seconds later: the old content must not leak in.
    let later = start + Duration::from_secs(SLOT_COUNT as u64);
    for _ in 0..100 {
        controller.acked(later, 1200, Duration::from_millis(100));
    }
    controller.update_ack_rate(later);
    assert_eq!(controller.ack_rate(), 1.0);
}

#[test]
fn congestion_signals_without_loss_are_ignored() {
    let now = Instant::now();
    let (mut controller, _) = brutal(1_000_000, now);
    for _ in 0..100 {
        controller.acked(now, 1200, Duration::from_millis(100));
    }
    // An ECN mark: zero lost bytes.
    controller.on_congestion_event(now, now, false, 0);
    controller.on_end_acks(now, 0, false, None);
    assert_eq!(controller.ack_rate(), 1.0);
    // Persistent congestion does not collapse the window either.
    controller.on_congestion_event(now, now, true, 1200);
    assert!(controller.window() >= 225_000);
}

#[test]
fn rebuilt_controllers_share_the_rate() {
    let now = Instant::now();
    let factory = BrutalFactory::new(2_000_000);
    let handle = factory.handle();
    let first = factory.clone().build(now, MTU);
    handle.set_rate(3_000_000);
    // quinn builds a new controller when the path changes.
    let second = factory.clone().build(now, 1400);
    let first = first
        .into_any()
        .downcast::<Brutal>()
        .expect("a Brutal controller");
    let second = second
        .into_any()
        .downcast::<Brutal>()
        .expect("a Brutal controller");
    assert_eq!(first.target_rate(), 3_000_000);
    assert_eq!(second.target_rate(), 3_000_000);
    assert_eq!(second.window(), 14_000);

    // A clone (quinn clones the controller for `congestion_state`) follows too.
    let cloned = first.clone_box();
    handle.set_rate(1);
    let cloned = cloned
        .into_any()
        .downcast::<Brutal>()
        .expect("a Brutal controller");
    assert_eq!(cloned.target_rate(), 1);
}

#[test]
fn stock_factories_build_their_controllers() {
    let now = Instant::now();
    assert!(
        cubic_factory()
            .build(now, MTU)
            .into_any()
            .is::<quinn::congestion::Cubic>()
    );
    assert!(
        bbr_factory()
            .build(now, MTU)
            .into_any()
            .is::<crate::bbr::Bbr>()
    );
}

#[test]
fn window_arithmetic_does_not_overflow() {
    let now = Instant::now();
    let (mut controller, handle) = brutal(u64::MAX, now);
    controller.acked(now, 1200, Duration::from_secs(10));
    assert_eq!(controller.window(), u64::MAX);
    handle.set_rate(u64::MAX - 1);
    assert_eq!(controller.window(), u64::MAX);
}

#[test]
fn pacer_starts_with_a_full_burst() {
    let now = Instant::now();
    let (mut controller, handle) = brutal(1_000_000, now);
    // Ten packets at once, before a single byte was paid for by time.
    assert_eq!(controller.budget_at(now), 12_000.0);
    let (packets, wake) = drain(&mut controller, now);
    assert_eq!(packets, 10);
    assert_eq!(controller.pacer.budget, 0.0);
    // The eleventh has to be paid for: 1200 bytes at 1 MB/s.
    assert_eq!(wake, now + micros(1200));
    assert_eq!(handle.pacing_wakes(), 1);

    // A controller the factory builds later (quinn does on a new path) starts full
    // again, whatever the first one spent.
    let factory = BrutalFactory::new(1_000_000);
    let mut first = Brutal::new(factory.shared.clone(), now, MTU);
    drain(&mut first, now);
    let second = Brutal::new(factory.shared.clone(), now, MTU);
    assert_eq!(second.budget_at(now), 12_000.0);
    assert_ne!(second.window_at(now), WINDOW_CLOSED);
}

#[test]
fn burst_is_four_milliseconds_or_ten_packets() {
    let now = Instant::now();
    // 10 MB/s: 4 ms are 40 000 bytes, 33 packets and a third.
    let (mut controller, handle) = brutal(10_000_000, now);
    assert_eq!(drain(&mut controller, now).0, 33);
    // However long the connection was idle, the bucket holds no more than that.
    let later = now + Duration::from_secs(60);
    assert_eq!(controller.budget_at(later), 40_000.0);
    assert_eq!(drain(&mut controller, later).0, 33);
    // Half a burst after 2 ms.
    let later = later + Duration::from_millis(2);
    assert!((controller.budget_at(later) - 20_400.0).abs() < 1e-3);

    // 1 MB/s: 4 ms are 4000 bytes, so the ten packets are the burst.
    handle.set_rate(1_000_000);
    let later = later + Duration::from_secs(60);
    assert_eq!(controller.budget_at(later), 12_000.0);
    assert_eq!(drain(&mut controller, later).0, 10);
    // Ten packets of the size the path carries now.
    controller.on_mtu_update(1400);
    let later = later + Duration::from_secs(60);
    assert_eq!(controller.budget_at(later), 14_000.0);
}

#[test]
fn gate_closes_when_less_than_a_packet_is_left() {
    let now = Instant::now();
    let (mut controller, _) = brutal(1_000_000, now);
    // Nine packets leave exactly one packet in the bucket: still open, no wake-up.
    for _ in 0..9 {
        assert_eq!(send(&mut controller, now, 1200), None);
    }
    assert_eq!(controller.pacer.budget, 1200.0);
    assert_eq!(controller.pacer.next_send, None);
    assert_eq!(controller.window_at(now), 12_000);
    // One byte less than a packet: closed.
    let wake = send(&mut controller, now, 1).expect("a wake-up");
    assert_eq!(controller.pacer.budget, 1199.0);
    assert_eq!(controller.window_at(now), WINDOW_CLOSED);
    // The missing byte takes a microsecond; the timer waits its millisecond.
    assert_eq!(wake, now + Duration::from_millis(1));
}

#[test]
fn gate_reopens_as_soon_as_a_packet_has_accrued() {
    let now = Instant::now();
    let (mut controller, _) = brutal(10_000_000, now);
    // 33 packets of the 40 000 byte burst leave 400 bytes.
    let (_, wake) = drain(&mut controller, now);
    assert_eq!(controller.pacer.budget, 400.0);
    // The missing 800 bytes take 80 microseconds; the timer was raised to 1 ms.
    assert_eq!(wake, now + Duration::from_millis(1));
    assert_eq!(controller.window_at(now + micros(79)), WINDOW_CLOSED);
    // When the connection runs before the timer (an acknowledgement arrived, the
    // application wrote), the packet goes as soon as it is paid for.
    assert_eq!(controller.window_at(now + micros(81)), 12_000);
    assert_eq!(controller.window_at(now + micros(500)), 12_000);

    // Sending it closes the gate again, with a timer of its own.
    let wake = send(&mut controller, now + micros(81), 1200).expect("a wake-up");
    assert_eq!(wake, now + micros(81) + Duration::from_millis(1));
    assert_eq!(controller.window_at(now + micros(82)), WINDOW_CLOSED);
}

#[test]
fn gate_is_open_at_the_posted_time_whatever_the_rate_did() {
    let now = Instant::now();
    let (mut controller, handle) = brutal(1_000_000, now);
    let (_, wake) = drain(&mut controller, now);
    assert_eq!(wake, now + micros(1200));
    // The rate drops to a tenth: at the posted time a tenth of a packet has accrued.
    handle.set_rate(100_000);
    assert_eq!(controller.window_at(wake - micros(1)), WINDOW_CLOSED);
    assert!(controller.budget_at(wake) < 1200.0);
    // The timer that was armed must find the gate open all the same, or nothing
    // would wake the connection again.
    assert_eq!(controller.window_at(wake), 12_000);
    assert_eq!(controller.window_at(wake + micros(1)), 12_000);
}

#[test]
fn posted_time_is_at_least_a_millisecond_ahead() {
    let now = Instant::now();
    // 100 MB/s: a packet takes 12 microseconds.
    let (mut controller, _) = brutal(100_000_000, now);
    let (packets, wake) = drain(&mut controller, now);
    assert_eq!(packets, 333);
    assert_eq!(wake, now + Duration::from_millis(1));
    // Every later one too.
    let mut time = wake;
    for _ in 0..100 {
        let (_, wake) = drain(&mut controller, time);
        assert_eq!(wake, time + Duration::from_millis(1));
        time = wake;
    }

    // At the lowest rate a packet takes 18.3 ms, rounded up to the nanosecond.
    let (mut controller, _) = brutal(MIN_BRUTAL_RATE, now);
    let (_, wake) = drain(&mut controller, now);
    assert_eq!(wake, now + Duration::from_nanos(18_310_547));
}

#[test]
fn a_released_packet_never_overdraws_the_bucket() {
    let start = Instant::now();
    for rate in [MIN_BRUTAL_RATE, 300_000, 2_500_000, 40_000_000] {
        let (mut controller, _) = brutal(rate, start);
        let mut random = 0x1234_5678_9abc_def0u64;
        let mut next = move |below: u64| {
            random = random
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            (random >> 33) % below
        };
        let mut time = start;
        let (mut released, mut wake) = (0u64, None);
        for _ in 0..200_000 {
            // The driver runs for all kinds of reasons, and at the timer.
            time += micros(next(400));
            if let Some(at) = wake
                && next(4) == 0
            {
                time = time.max(at);
            }
            if controller.window_at(time) == WINDOW_CLOSED {
                continue;
            }
            // What the gate lets through is paid for in full, whatever its size.
            let bytes = 40 + next(1161);
            let budget = controller.budget_at(time);
            assert!(
                budget + 1e-6 >= bytes as f64,
                "rate {rate}: {bytes} bytes released with {budget} in the bucket"
            );
            wake = send(&mut controller, time, bytes);
            released += 1;
        }
        assert!(released > 1000, "rate {rate}: {released} packets");
    }
}

#[test]
fn transmits_the_gate_does_not_hold_clamp_the_budget_at_zero() {
    let now = Instant::now();
    let (mut controller, _) = brutal(1_000_000, now);
    drain(&mut controller, now);
    // quinn sends loss probes whatever the window says, and acknowledgements when
    // nothing else is pending. They are charged, and take what is there.
    let mut time = now;
    for _ in 0..50 {
        time += micros(100);
        assert_eq!(controller.window_at(time), WINDOW_CLOSED);
        let wake = send(&mut controller, time, 1200).expect("a wake-up");
        // 100 bytes had accrued, 1200 left: no debt is carried.
        assert_eq!(controller.pacer.budget, 0.0);
        // So the next packet is never further away than one packet time.
        assert_eq!(wake, time + micros(1200));
    }
    // A small one leaves the rest in the bucket.
    time += micros(100);
    let wake = send(&mut controller, time, 60).expect("a wake-up");
    assert!((controller.pacer.budget - 40.0).abs() < 1e-6);
    assert!(wake <= time + micros(1200));
    assert_eq!(controller.window_at(wake), 12_000);
}

#[test]
fn charge_never_uses_a_time_before_the_last_gate_reading() {
    let (mut controller, _) = brutal(1_000_000, Instant::now());
    // The gate reads the clock for every datagram; quinn passes the time it read when
    // its driver call began, which is earlier.
    let read = clock();
    let stale = read.checked_sub(Duration::from_secs(1)).unwrap_or(read);
    controller.on_sent(stale, 1200, 0);
    let charged = controller.pacer.last.expect("charged");
    assert!(
        charged >= read,
        "charged {:?} before the clock",
        read - charged
    );
    // Spending the burst at a stale time must not make the time since then count:
    // the gate, read now, stays closed for a packet time.
    for packet in 1..12 {
        controller.on_sent(stale, 1200, packet);
        take_pacing_wake();
    }
    assert_eq!(controller.pacer.budget, 0.0);
    let wake = controller.pacer.next_send.expect("armed");
    assert!(wake >= read + micros(1200));
    assert_eq!(controller.window_at(wake - micros(1)), WINDOW_CLOSED);
    // A time ahead of the clock is taken as it is.
    let ahead = clock() + Duration::from_secs(5);
    controller.on_sent(ahead, 1200, 12);
    take_pacing_wake();
    assert_eq!(controller.pacer.last, Some(ahead));
}

#[test]
fn pacing_rate_is_the_target_over_the_ack_rate() {
    let now = Instant::now();
    let (mut controller, _) = brutal(100_000, now);
    assert_eq!(controller.pacing_rate(), 100_000);
    let (_, wake) = drain(&mut controller, now);
    assert_eq!(wake, now + Duration::from_millis(12));

    // A fifth of the bytes is lost: a quarter more is sent.
    for _ in 0..80 {
        controller.acked(now, 1200, Duration::from_millis(100));
    }
    controller.lost(now, 20 * 1200);
    assert_eq!(controller.target_rate(), 100_000);
    assert_eq!(controller.pacing_rate(), 125_000);
    // The packet that was due after 12 ms is paid for after 9.6 ms.
    assert_eq!(controller.window_at(now + micros(9_599)), WINDOW_CLOSED);
    assert_ne!(controller.window_at(now + micros(9_601)), WINDOW_CLOSED);
    let time = now + Duration::from_millis(12);
    let (packets, wake) = drain(&mut controller, time);
    // 1500 bytes had accrued: one packet, and 900 bytes are missing for the next.
    assert_eq!(packets, 1);
    assert_eq!(wake, time + micros(7200));
}

#[test]
fn long_run_rate_is_exact_with_late_wake_ups() {
    let start = Instant::now();
    let run = Duration::from_secs(10);
    for rate in [MIN_BRUTAL_RATE, 1_000_000, 10_000_000] {
        let (mut controller, _) = brutal(rate, start);
        let burst = controller.max_burst(rate as f64);
        let mut random = 0x9e37_79b9_7f4a_7c15u64;
        let (mut time, mut sent) = (start, 0u64);
        while time < start + run {
            // A sender with data waiting: everything the gate lets through, then
            // sleep until the timer fires, up to 3 ms late.
            let (packets, wake) = drain(&mut controller, time);
            sent += packets * u64::from(MTU);
            random = random
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            time = wake + micros((random >> 33) % 3001);
        }
        let seconds = (time - start).as_secs_f64();
        let paid = rate as f64 * seconds;
        // Never more than time paid for, beyond the burst the bucket started with.
        assert!(
            sent as f64 <= paid + burst + 1.0,
            "rate {rate}: {sent} bytes in {seconds} s"
        );
        // And late timers cost nothing: the bucket keeps what accrued meanwhile.
        assert!(
            sent as f64 - burst >= 0.995 * paid,
            "rate {rate}: {sent} bytes in {seconds} s"
        );
    }
}

#[test]
fn closed_window_is_one_never_zero() {
    // Ahead of the clock, which `window` reads: the timers below cannot have fired.
    let now = Instant::now() + Duration::from_secs(3600);
    for rate in [0, 1, MIN_BRUTAL_RATE, 1_000_000] {
        let (mut controller, _) = brutal(rate, now);
        assert!(controller.window_at(now) > 0);
        drain(&mut controller, now);
        // quinn divides by the window; one byte is as closed as it gets.
        assert_eq!(controller.window_at(now), 1);
        assert_eq!(controller.window(), 1);
        // With a round-trip sample too.
        controller.acked(now, 1200, Duration::from_millis(50));
        assert_eq!(controller.window_at(now), 1);
        // The window the application sees is not affected.
        assert_eq!(controller.initial_window(), 12_000);
    }
}

#[test]
fn rate_change_applies_from_the_next_transmit() {
    let now = Instant::now();
    let (mut controller, handle) = brutal(1_000_000, now);
    let (_, wake) = drain(&mut controller, now);
    assert_eq!(wake, now + micros(1200));
    // Four times the rate: the packet is paid for in a quarter of the time.
    handle.set_rate(4_000_000);
    assert_eq!(controller.pacing_rate(), 4_000_000);
    assert_eq!(controller.window_at(now + micros(299)), WINDOW_CLOSED);
    assert_ne!(controller.window_at(now + micros(301)), WINDOW_CLOSED);
    // And the bucket is the larger one: 16 000 bytes after 4 ms.
    assert_eq!(drain(&mut controller, now + Duration::from_millis(4)).0, 13);

    // A tenth of the first rate: the transmit after the change waits ten times as long.
    let (mut controller, handle) = brutal(1_000_000, now);
    let (_, wake) = drain(&mut controller, now);
    handle.set_rate(100_000);
    let (packets, next) = drain(&mut controller, wake);
    assert_eq!(packets, 1);
    assert_eq!(next, wake + Duration::from_millis(12));
}

#[test]
fn a_rate_below_the_minimum_is_paced_at_the_minimum() {
    let now = Instant::now();
    for rate in [0, 1000, MIN_BRUTAL_RATE - 1] {
        let (mut controller, handle) = brutal(rate, now);
        // The rate that was set is what is reported as the target.
        assert_eq!(handle.rate(), rate);
        assert_eq!(controller.target_rate(), rate);
        assert_eq!(controller.pacing_rate(), MIN_BRUTAL_RATE);
        let (packets, wake) = drain(&mut controller, now);
        assert_eq!(packets, 10);
        assert_eq!(wake, now + Duration::from_nanos(18_310_547));
        // 65 536 B/s for 225 ms and one packet.
        controller.acked(now, 1200, Duration::from_millis(100));
        assert_eq!(controller.window_at(wake), 14_745 + 1200);
    }
    // Loss compensation applies to the lowest rate as to any other.
    let (mut controller, _) = brutal(0, now);
    for _ in 0..80 {
        controller.acked(now, 1200, Duration::from_millis(100));
    }
    controller.lost(now, 20 * 1200);
    assert_eq!(controller.pacing_rate(), 81_920);
}

#[test]
fn a_wake_up_is_posted_only_when_less_than_a_packet_is_left() {
    let now = Instant::now();
    let (mut controller, handle) = brutal(1_000_000, now);
    for _ in 0..9 {
        controller.sent_at(now, 1200);
        assert_eq!(take_pacing_wake(), None);
    }
    assert_eq!(handle.pacing_wakes(), 0);
    controller.sent_at(now, 1200);
    assert_eq!(handle.pacing_wakes(), 1);
    assert_eq!(take_pacing_wake(), controller.pacer.next_send);
    assert_eq!(controller.pacer.next_send, Some(now + micros(1200)));
    // Taken once.
    assert_eq!(take_pacing_wake(), None);

    // With a packet's worth back in the bucket nothing is asked for, and the timer is
    // forgotten.
    let later = now + Duration::from_millis(5);
    controller.sent_at(later, 1200);
    assert_eq!(take_pacing_wake(), None);
    assert_eq!(controller.pacer.next_send, None);
    assert_eq!(handle.pacing_wakes(), 1);
}

#[test]
fn uncollected_wake_ups_switch_to_the_window_formula() {
    let now = Instant::now();
    let factory = BrutalFactory::new(1_000_000);
    let handle = factory.handle();
    let mut controller = Brutal::new(factory.shared.clone(), now, MTU);
    controller.acked(now, 1200, Duration::from_millis(100));
    // Nobody collects: no poller of this crate sits behind the controller. The first
    // wake-up is posted into an empty slot, the next three find it still there.
    for _ in 0..12 {
        controller.sent_at(now, 1200);
    }
    assert!(controller.is_paced() && handle.is_paced());
    assert_eq!(controller.window_at(now), WINDOW_CLOSED);
    controller.sent_at(now, 1200);
    assert!(!controller.is_paced());
    assert!(!handle.is_paced());
    assert_eq!(handle.pacing_wakes(), 4);

    // From here on the window limits the rate: one round trip of it, one packet more,
    // and never closed by the pacer.
    assert_eq!(controller.window_at(now), 100_000 + 1200);
    assert_eq!(controller.window(), 100_000 + 1200);
    assert_eq!(take_pacing_wake(), None);
    for _ in 0..20 {
        controller.sent_at(now, 1200);
        assert_eq!(take_pacing_wake(), None);
    }
    assert_eq!(controller.window_at(now), 100_000 + 1200);
    assert_eq!(handle.pacing_wakes(), 4);
    // The floor and the lowest rate still hold.
    handle.set_rate(0);
    assert_eq!(controller.pacing_rate(), MIN_BRUTAL_RATE);
    assert_eq!(controller.window_at(now), 12_000);

    // A controller quinn builds later for the same connection has the same socket
    // behind it: it does not try again.
    let rebuilt = Brutal::new(factory.shared.clone(), now, MTU);
    assert!(!rebuilt.is_paced());
}

#[test]
fn a_leftover_post_of_another_controller_is_not_counted() {
    let now = Instant::now();
    let (mut first, first_handle) = brutal(1_000_000, now);
    let (mut second, second_handle) = brutal(1_000_000, now);
    assert_ne!(first.id, second.id);
    // Both post on the same thread and nothing is collected, but each finds the
    // other's wake-up in the slot, not its own.
    for _ in 0..40 {
        first.sent_at(now, 1200);
        second.sent_at(now, 1200);
    }
    assert!(first_handle.pacing_wakes() > 20 && second_handle.pacing_wakes() > 20);
    assert_eq!((first.missed_wakes, second.missed_wakes), (0, 0));
    assert!(first.is_paced() && second.is_paced());
    assert!(first_handle.is_paced() && second_handle.is_paced());
    // The poller collects whatever is there.
    assert_eq!(take_pacing_wake(), second.pacer.next_send);

    // A collected wake-up is not counted either, however many there are.
    for _ in 0..100 {
        assert!(send(&mut first, now, 1200).is_some());
    }
    assert_eq!(first.missed_wakes, 0);
}

#[test]
fn only_wake_ups_missed_in_a_row_stop_the_pacer() {
    let now = Instant::now();
    let (mut controller, handle) = brutal(1_000_000, now);
    // Two packets in one datagram: the second finds the wake-up of the first, and
    // then the poller collects. That is one missed wake-up at a time, not a socket
    // nobody polls, however long it goes on.
    for _ in 0..100 {
        controller.sent_at(now, 1200);
        controller.sent_at(now, 1200);
        take_pacing_wake();
    }
    assert!(handle.pacing_wakes() > 150);
    assert!(controller.missed_wakes <= 1);
    assert!(controller.is_paced() && handle.is_paced());
}

#[test]
fn a_cloned_controller_keeps_its_pacer() {
    let now = Instant::now();
    let (mut controller, _) = brutal(1_000_000, now);
    controller.acked(now, 1200, Duration::from_millis(100));
    let (_, wake) = drain(&mut controller, now);
    // quinn clones the controller for a new path of the same connection.
    let cloned = controller
        .clone_box()
        .into_any()
        .downcast::<Brutal>()
        .expect("a Brutal controller");
    assert_eq!(cloned.id, controller.id);
    assert_eq!(cloned.pacer.budget, 0.0);
    assert_eq!(cloned.pacer.last, Some(now));
    assert_eq!(cloned.pacer.next_send, Some(wake));
    assert_eq!(cloned.window_at(now), WINDOW_CLOSED);
    assert_eq!(cloned.window_at(wake), 225_000 + 1200);
    assert!(cloned.is_paced());
}

#[test]
fn builds_brutal_tells_the_factories_apart() {
    let brutal: SharedControllerFactory = BrutalFactory::new(1_000_000);
    assert!(builds_brutal(&brutal));
    assert!(!builds_brutal(&cubic_factory()));
    assert!(!builds_brutal(&bbr_factory()));
    let quinn_bbr: SharedControllerFactory = Arc::new(quinn::congestion::BbrConfig::default());
    assert!(!builds_brutal(&quinn_bbr));
}

/// The wrapper a client with a port set puts around its controller: it counts what
/// the peer newly acknowledged and is the wrapped controller in everything else.
/// `on_ack` itself cannot be called from here (the library's round-trip estimator has
/// no public constructor); that every newly acknowledged packet is counted is held by
/// `tests/hopping.rs`, where a transfer on a healthy port must not leave it.
#[test]
fn the_ack_witness_is_otherwise_the_wrapped_controller() {
    use crate::hop::{Hop, HopConfig};
    use crate::ports::PortSet;

    let hop = Hop::new(
        "192.0.2.1:443".parse().unwrap(),
        HopConfig::new(PortSet::parse("443,444").unwrap()),
        Arc::default(),
        Arc::default(),
        Instant::now(),
        &mut crate::hop::random_below,
    );
    let shared = hop.shared().clone();
    let now = Instant::now();

    for (inner, kind) in [
        (Some(bbr_factory()), "bbr"),
        (Some(cubic_factory()), "cubic"),
        (None, "cubic"),
        (
            Some(BrutalFactory::new(1_000_000) as SharedControllerFactory),
            "brutal",
        ),
    ] {
        let plain = inner.clone().unwrap_or_else(cubic_factory).build(now, MTU);
        let factory = AckWitness::wrap(inner, shared.clone());
        let mut controller = factory.clone().build(now, MTU);
        assert_eq!(controller.window(), plain.window(), "{kind}");
        assert_eq!(
            controller.initial_window(),
            plain.initial_window(),
            "{kind}"
        );
        controller.on_sent(now, 1200, 1);
        controller.on_end_acks(now, 0, false, Some(2));
        controller.on_congestion_event(now, now, false, 1200);
        controller.on_mtu_update(1300);
        assert_eq!(
            shared.acked(),
            0,
            "{kind}: none of these is an acknowledgement"
        );
        // What a connection reports as its controller is the wrapped one, also for a
        // clone.
        let any = controller.clone_box().into_any();
        match kind {
            "bbr" => assert!(any.is::<crate::bbr::Bbr>()),
            "brutal" => assert!(any.is::<Brutal>()),
            _ => assert!(any.is::<quinn::congestion::Cubic>()),
        }
        assert_eq!(builds_brutal(&factory), kind == "brutal");
        let _ = controller.metrics();
    }
    // Leftovers of the Brutal controller above must not leak into other tests.
    let _ = take_pacing_wake();
}

/// The wrapper every connection's controller gets: the wrapped controller in
/// everything, until the pass is opened for a connection that is closed. Then the
/// window is without bound, for the controller, its clones and whatever the same
/// factory builds later, also where the wrapped controller holds everything back
/// (a Brutal pacer with an empty bucket) and through the wrapper of a port set.
#[test]
fn a_close_pass_opens_the_window_of_whatever_it_wraps() {
    let now = Instant::now();
    let kicked = || AckWitness::kicked(Some(bbr_factory()), Arc::new(PathKick::default()));
    for (inner, kind) in [
        (Some(bbr_factory()), "bbr"),
        (Some(cubic_factory()), "cubic"),
        (None, "cubic"),
        (
            Some(BrutalFactory::new(MIN_BRUTAL_RATE) as SharedControllerFactory),
            "brutal",
        ),
        (Some(kicked()), "bbr"),
    ] {
        let plain = inner.clone().unwrap_or_else(cubic_factory).build(now, MTU);
        let pass = Arc::new(ClosePass::default());
        let factory = pass.wrap(inner);
        let mut controller = factory.clone().build(now, MTU);
        assert_eq!(controller.window(), plain.window(), "{kind}");
        assert_eq!(
            controller.initial_window(),
            plain.initial_window(),
            "{kind}"
        );
        assert_eq!(builds_brutal(&factory), kind == "brutal");
        let any = controller.clone_box().into_any();
        match kind {
            "bbr" => assert!(any.is::<crate::bbr::Bbr>()),
            "brutal" => assert!(any.is::<Brutal>()),
            _ => assert!(any.is::<quinn::congestion::Cubic>()),
        }
        // A burst that empties a Brutal bucket; the others just take note.
        for packet in 0..20 {
            controller.on_sent(now, u64::from(MTU), packet);
        }
        controller.on_end_acks(now, 20 * u64::from(MTU), false, None);
        controller.on_congestion_event(now, now, false, 0);
        controller.on_mtu_update(MTU);
        let _ = controller.metrics();
        let held = controller.window();
        assert!(held < u64::MAX, "{kind}");
        let clone = controller.clone_box();
        assert_eq!(clone.window(), held, "{kind}");

        pass.open.store(true, Ordering::Release);
        assert_eq!(controller.window(), u64::MAX, "{kind}");
        assert_eq!(clone.window(), u64::MAX, "{kind}");
        assert_eq!(factory.build(now, MTU).window(), u64::MAX, "{kind}");
        // The pass of another connection is not this one.
        let other = Arc::new(ClosePass::default()).wrap(None).build(now, MTU);
        assert!(other.window() < u64::MAX);
    }
    let _ = take_pacing_wake();
}

/// A kick opens the window of a wrapped controller for a few datagrams beyond what is
/// in flight, whatever the controller says, and not twice in a row.
#[test]
fn a_kick_lets_a_few_packets_past_a_closed_window() {
    let now = Instant::now();
    let mtu = u64::from(MTU);
    for (inner, kind) in [
        (Some(bbr_factory()), "bbr"),
        (None, "cubic"),
        (
            Some(BrutalFactory::new(1_000_000) as SharedControllerFactory),
            "brutal",
        ),
    ] {
        let kick = Arc::new(PathKick::default());
        let factory = AckWitness::kicked(inner, kick.clone());
        let mut controller = factory.clone().build(now, MTU);
        let closed = controller.window();
        assert!(closed < u64::MAX / 2, "{kind}");
        assert!(!kick.open());

        // A window that is full and more: nothing was acknowledged for a while.
        let mut flight = 0;
        while flight <= closed {
            controller.on_sent(now, mtu, flight / mtu);
            flight += mtu;
        }
        let closed = controller.window();
        assert!(closed < u64::MAX / 2 && closed <= flight, "{kind}");

        assert!(kick.kick(), "{kind}");
        // quinn sends a datagram while what is in flight and the datagram stay below
        // the window, and reports a call's datagrams together after the last: the
        // window alone has to stop the third.
        let window = controller.window();
        assert_eq!(
            window,
            flight + (u64::from(KICK_PACKETS) + 1) * mtu,
            "{kind}"
        );
        let fit = (0..10)
            .take_while(|sent| flight + (sent + 1) * mtu < window)
            .count();
        assert_eq!(fit, KICK_PACKETS as usize, "{kind}");
        // A clone (quinn clones the controller for a new path) sees the same kick, with
        // nothing in flight on its path.
        let clone = controller.clone_box().window();
        assert!(
            clone >= (u64::from(KICK_PACKETS) + 1) * mtu && clone < u64::MAX / 2,
            "{kind}"
        );

        // One call with both datagrams ends the kick.
        controller.on_sent(now, fit as u64 * mtu, 100);
        flight += fit as u64 * mtu;
        assert!(!kick.open(), "{kind}");
        assert!(controller.window() <= flight, "{kind}");
        // More packets do not take the count below zero.
        controller.on_sent(now, mtu, 101);
        assert!(!kick.open());

        // Not again within a moment: a peer whose reply port somebody moves back and
        // forth must not be made to send a stream of packets.
        assert!(!kick.kick(), "{kind}");
        assert!(!kick.open(), "{kind}");
        assert_eq!(builds_brutal(&factory), kind == "brutal");
    }
    let kick = PathKick::default();
    assert!(kick.kick());
    std::thread::sleep(KICK_INTERVAL + Duration::from_millis(20));
    assert!(kick.kick());
    let _ = take_pacing_wake();
}

/// What a kick lets out is counted in datagrams, whatever the size of the packets and
/// however many a call sent, and from what is in flight as quinn last gave it.
#[test]
fn a_kick_counts_datagrams_and_follows_what_is_in_flight() {
    let now = Instant::now();
    let mtu = u64::from(MTU);
    let kick = Arc::new(PathKick::default());
    let factory = AckWitness::kicked(Some(bbr_factory()), kick.clone());
    let mut controller = factory.build(now, MTU);
    let room = (u64::from(KICK_PACKETS) + 1) * mtu;

    // An acknowledgement says what is in flight; a loss and a packet change it.
    controller.on_end_acks(now, 1_000_000, false, Some(1));
    controller.on_congestion_event(now, now, false, 100_000);
    controller.on_sent(now, 3 * mtu, 2);
    let flight = 900_000 + 3 * mtu;
    assert!(controller.window() < flight);

    assert!(kick.kick());
    assert_eq!(controller.window(), flight + room);
    // A small packet alone (an acknowledgement, the probe) is one datagram: one more
    // may follow it.
    controller.on_sent(now, 60, 3);
    assert!(kick.open());
    assert_eq!(controller.window(), flight + 60 + room - mtu);
    // A call that sent more than were left ends the kick all the same.
    controller.on_sent(now, 10 * mtu, 13);
    assert!(!kick.open());
    assert!(controller.window() < flight);
    let _ = take_pacing_wake();
}

/// The task that follows a kick with a probe is woken once per kick, also by a kick
/// that came before it waited.
#[tokio::test]
async fn a_kick_wakes_whoever_waits_for_it() {
    let kick = Arc::new(PathKick::default());
    assert!(
        tokio::time::timeout(Duration::from_millis(20), kick.kicked())
            .await
            .is_err()
    );
    assert!(kick.kick());
    tokio::time::timeout(Duration::from_secs(5), kick.kicked())
        .await
        .expect("the kick before the wait");
    assert!(
        tokio::time::timeout(Duration::from_millis(20), kick.kicked())
            .await
            .is_err()
    );
}

/// quinn tells nobody that a peer's address changed, but it makes the controller of
/// the new path: a clone for the same address with another port, which it asks for
/// its window at once, a new one from the factory otherwise. Whatever the factory
/// builds says so at once (the first controller of a connection as well: the
/// address tells whoever hears it that nothing changed); the clone quinn hands out
/// for `Connection::congestion_state`, which nobody asks for a window, says nothing.
///
/// quinn tells nobody either that it went back to the address before, when the new
/// one was not verified in time. It drops the path it leaves, and the controller
/// of a path says so when it is dropped; a clone that was no path does not.
#[tokio::test]
async fn a_controller_for_another_path_says_that_the_address_changed() {
    async fn changed(kick: &PathKick) -> bool {
        tokio::time::timeout(Duration::from_millis(20), kick.path_changes())
            .await
            .is_ok()
    }
    let now = Instant::now();
    let kick = Arc::new(PathKick::default());
    let factory = AckWitness::kicked(Some(bbr_factory()), kick.clone());
    // What `BudTransport::build` does to learn what the factory builds, and then
    // the controller of the first path: one sign for both, if nobody listened in
    // between.
    assert!(!builds_brutal(&factory));
    let first = factory.clone().build(now, MTU);
    assert!(changed(&kick).await);
    let _ = first.window();
    assert!(!changed(&kick).await);

    // What the datagram budget does every 50 ms on a Brutal connection.
    for _ in 0..3 {
        let _ = first.clone_box().into_any();
    }
    assert!(!changed(&kick).await);

    let other_port = first.clone_box();
    let _ = other_port.window();
    assert!(changed(&kick).await);
    let _ = other_port.window();
    assert!(!changed(&kick).await);

    let other_address = factory.build(now, MTU);
    assert!(changed(&kick).await);
    assert!(!changed(&kick).await);

    // The paths quinn leaves: the one it went back from,
    drop(other_port);
    assert!(changed(&kick).await);
    drop(other_address);
    assert!(changed(&kick).await);
    // and not what the datagram budget asked for and dropped,
    drop(first.clone_box());
    drop(first.clone_box().into_any());
    assert!(!changed(&kick).await);
    // but the wrapped controller of a path, also when somebody took it out.
    drop(first.into_any());
    assert!(changed(&kick).await);
}
