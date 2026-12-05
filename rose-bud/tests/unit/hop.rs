use super::*;

const SERVER: &str = "192.0.2.1:443";

fn ports(text: &str) -> PortSet {
    PortSet::parse(text).unwrap()
}

/// A hop over `set` that starts on `first`, with the handshake over, and the parts a
/// test looks at.
struct Rig {
    hop: Hop,
    start: Instant,
    outcome: Arc<ClientOutcome>,
    memory: Arc<HopMemory>,
    /// The state of the random numbers.
    counter: u32,
}

/// Reproducible numbers below `n` that do not fall into step with their use.
fn draw(state: &mut u32, n: u32) -> u32 {
    *state = state.wrapping_mul(1_103_515_245).wrapping_add(12_345);
    (*state >> 16) % n
}

impl Rig {
    fn with(config: HopConfig, memory: Arc<HopMemory>) -> Self {
        let start = Instant::now();
        let outcome = Arc::new(ClientOutcome::default());
        outcome.peer_finished.store(true, Ordering::Release);
        let mut counter = 0;
        let hop = Hop::new(
            SERVER.parse().unwrap(),
            config,
            outcome.clone(),
            memory.clone(),
            start,
            &mut |n| draw(&mut counter, n),
        );
        Self {
            hop,
            start,
            outcome,
            memory,
            counter,
        }
    }

    fn new(set: &str, first: u16, interval: Option<(u64, u64)>) -> Self {
        let mut config = HopConfig::new(ports(set));
        config.first_port = Some(first);
        config.interval =
            interval.map(|(low, high)| (Duration::from_millis(low), Duration::from_millis(high)));
        Self::with(config, Arc::default())
    }

    fn at(&self, millis: u64) -> Instant {
        self.start + Duration::from_millis(millis)
    }

    /// The port the datagram sent at `millis` goes to; the send succeeds.
    fn send(&mut self, millis: u64) -> u16 {
        let port = self.ask(millis);
        self.hop.sent(self.at(millis), 1);
        port
    }

    /// The port a datagram at `millis` would go to; the send does not happen.
    fn ask(&mut self, millis: u64) -> u16 {
        let now = self.at(millis);
        let counter = &mut self.counter;
        let addr = self.hop.destination(now, &mut |n| draw(counter, n));
        assert_eq!(addr.ip(), "192.0.2.1".parse::<IpAddr>().unwrap());
        addr.port()
    }

    /// A datagram from `port` was accepted.
    fn hear(&self, port: u16) {
        self.hop.shared().accepted_from(port);
    }

    fn stats(&self) -> HopStats {
        self.hop.shared().stats()
    }
}

#[test]
fn the_configuration_is_checked() {
    let config = HopConfig::new(ports("443,20000-20003"));
    assert!(config.validate(443).is_ok());
    assert!(config.validate(20002).is_ok());
    assert!(
        config.validate(444).is_err(),
        "the nominal port is outside the set"
    );
    assert!(
        HopConfig::new(ports("443")).validate(443).is_err(),
        "one port"
    );

    let mut bad = config.clone();
    bad.first_port = Some(1);
    assert!(bad.validate(443).is_err());
    let mut bad = config.clone();
    bad.silence = Some(Duration::ZERO);
    assert!(bad.validate(443).is_err());
    let mut bad = config.clone();
    bad.interval = Some((Duration::from_secs(5), Duration::from_secs(4)));
    assert!(bad.validate(443).is_err());
    let mut bad = config.clone();
    bad.interval = Some((Duration::ZERO, Duration::from_secs(4)));
    assert!(bad.validate(443).is_err());

    let mut off = config;
    off.interval = None;
    off.silence = None;
    assert!(off.validate(443).is_ok());
}

#[test]
fn the_first_port_is_random_unless_given() {
    let mut seen = std::collections::HashSet::new();
    for seed in 0..64u32 {
        let hop = Hop::new(
            SERVER.parse().unwrap(),
            HopConfig::new(ports("443,20000-20002")),
            Arc::default(),
            Arc::default(),
            Instant::now(),
            &mut |n| seed % n,
        );
        seen.insert(hop.shared().stats().current_port);
    }
    assert_eq!(seen.len(), 4, "every port can be the first: {seen:?}");

    let rig = Rig::new("443,20000-20002", 20001, None);
    assert_eq!(rig.stats().current_port, 20001);
    assert_eq!(rig.hop.shared().canonical(), SERVER.parse().unwrap());
}

#[test]
fn a_scheduled_change_comes_at_the_drawn_time() {
    // The interval is exactly one second.
    let mut rig = Rig::new("443,20000-20002", 443, Some((1000, 1000)));
    for millis in [0, 10, 500, 999] {
        assert_eq!(rig.send(millis), 443);
        rig.hear(443);
    }
    let next = rig.send(1000);
    assert_ne!(next, 443, "the new port differs from the old one");
    assert_eq!(rig.stats().scheduled, 1);
    assert_eq!(rig.stats().current_port, next);
    assert_eq!(rig.hop.shared().generation(), 1);
    // The next one a second after that, not earlier.
    rig.hear(next);
    assert_eq!(rig.send(1999), next);
    rig.hear(next);
    assert_ne!(rig.send(2000), next);
    assert_eq!(rig.stats().scheduled, 2);
    assert_eq!((rig.stats().silence, rig.stats().unacked), (0, 0));
}

#[test]
fn the_drawn_time_lies_in_the_range() {
    for seed in [0u32, 1, 499, 500, 501, 12345] {
        let outcome = Arc::new(ClientOutcome::default());
        outcome.peer_finished.store(true, Ordering::Release);
        let mut config = HopConfig::new(ports("1-8"));
        config.interval = Some((Duration::from_millis(1000), Duration::from_millis(1500)));
        config.first_port = Some(1);
        let start = Instant::now();
        let mut rng = |n: u32| seed % n;
        let mut hop = Hop::new(
            SERVER.parse().unwrap(),
            config,
            outcome,
            Arc::default(),
            start,
            &mut rng,
        );
        let mut changed_at = None;
        for millis in (0..2000).step_by(10) {
            let now = start + Duration::from_millis(millis);
            hop.shared().accepted_from(1);
            if hop.destination(now, &mut rng).port() != 1 {
                changed_at = Some(millis);
                break;
            }
            hop.sent(now, 1);
        }
        let changed_at = changed_at.expect("a change within two seconds");
        assert!(
            (1000..=1500).contains(&changed_at),
            "seed {seed}: {changed_at}"
        );
    }
}

#[test]
fn no_scheduled_change_before_the_handshake_is_over() {
    let mut rig = Rig::new("443,20000-20002", 443, Some((1000, 1000)));
    rig.outcome.peer_finished.store(false, Ordering::Release);
    rig.hear(443);
    assert_eq!(rig.send(5000), 443);
    assert_eq!(rig.stats().scheduled, 0);
    rig.outcome.peer_finished.store(true, Ordering::Release);
    rig.hear(443);
    assert_ne!(rig.send(5001), 443);
    assert_eq!(rig.stats().scheduled, 1);
}

#[test]
fn without_an_interval_nothing_is_scheduled() {
    let mut rig = Rig::new("443,20000-20002", 443, None);
    for millis in (0..100_000).step_by(1000) {
        assert_eq!(rig.send(millis), 443);
        rig.hear(443);
    }
    assert_eq!(rig.stats().changes(), 0);
}

#[test]
fn a_thousand_changes_use_every_port() {
    let mut rig = Rig::new("1-8", 1, Some((10, 10)));
    let mut seen = std::collections::HashSet::new();
    let mut previous = 1;
    for step in 1..=1000u64 {
        rig.hear(previous);
        let port = rig.send(step * 10);
        assert_ne!(port, previous, "a change always moves");
        seen.insert(port);
        previous = port;
    }
    assert_eq!(seen.len(), 8);
    assert_eq!(rig.stats().scheduled, 1000);
}

#[test]
fn a_set_of_one_port_never_changes() {
    let mut rig = Rig::new("443", 443, Some((10, 10)));
    for millis in (0..10_000).step_by(100) {
        // Nothing answers either.
        assert_eq!(rig.send(millis), 443);
    }
    assert_eq!(rig.stats().changes(), 0);
    assert_eq!(rig.hop.shared().generation(), 0);
}

#[test]
fn silence_needs_three_datagrams_and_the_time_since_the_third() {
    // One old datagram, then five more within 100 ms: no change, however long ago the
    // first one was.
    let mut rig = Rig::new("443,20000-20002", 443, None);
    assert_eq!(rig.send(0), 443);
    for millis in [10_000, 10_020, 10_040, 10_060, 10_080] {
        assert_eq!(rig.send(millis), 443);
    }
    assert_eq!(rig.stats().silence, 0);
    // The third datagram left at 10 020. Just before two seconds after it: nothing.
    assert_eq!(rig.send(12_019), 443);
    // Two seconds after it: the next datagram goes elsewhere.
    let next = rig.send(12_020);
    assert_ne!(next, 443);
    assert_eq!(rig.stats().silence, 1);
    assert_eq!(rig.stats().scheduled, 0);

    // Two datagrams are never enough.
    let mut rig = Rig::new("443,20000-20002", 443, None);
    rig.send(0);
    rig.send(1);
    assert_eq!(rig.ask(60_000), 443);
    assert_eq!(rig.stats().silence, 0);
}

/// A socket that segments sends several datagrams in one call. They count as what
/// they are.
#[test]
fn datagrams_sent_in_one_call_count_one_by_one() {
    let mut rig = Rig::new("443,20000-20002", 443, None);
    assert_eq!(rig.ask(0), 443);
    rig.hop.sent(rig.at(0), 10);
    assert_eq!(rig.ask(1_999), 443);
    assert_ne!(rig.send(2_000), 443);
    assert_eq!(rig.stats().silence, 1);

    // The time counts from the call that sent the third, not from a later one.
    let mut rig = Rig::new("443,20000-20002", 443, None);
    rig.send(0);
    assert_eq!(rig.ask(1_000), 443);
    rig.hop.sent(rig.at(1_000), 2);
    assert_eq!(rig.ask(1_500), 443);
    rig.hop.sent(rig.at(1_500), 10);
    assert_eq!(rig.ask(2_999), 443);
    assert_ne!(rig.send(3_000), 443);
}

#[test]
fn a_change_is_taken_by_the_fourth_datagram_at_the_earliest() {
    let mut rig = Rig::new("443,20000-20002", 443, None);
    rig.send(0);
    rig.send(1);
    // The third datagram itself still goes to the old port, whenever it is sent.
    assert_eq!(rig.send(50_000), 443);
    assert_eq!(rig.send(51_999), 443);
    assert_ne!(rig.send(52_000), 443);
}

#[test]
fn an_answer_from_the_current_port_resets_the_rule() {
    let mut rig = Rig::new("443,20000-20002", 443, None);
    for millis in [0, 1, 2] {
        rig.send(millis);
    }
    rig.hear(443);
    assert_eq!(rig.send(5000), 443, "the answer came in time");
    // The count starts again: two more datagrams make three since the answer.
    rig.send(5001);
    rig.send(5002);
    assert_eq!(rig.send(7001), 443);
    assert_ne!(rig.send(7002), 443);
    assert_eq!(rig.stats().silence, 1);
}

#[test]
fn an_answer_from_another_port_does_not_count() {
    let mut rig = Rig::new("443,20000-20002", 443, None);
    for millis in [0, 1, 2] {
        rig.send(millis);
    }
    // Datagrams from the other ports of the set are delivered, but say nothing about
    // the port in use.
    for port in [20000, 20001, 20002] {
        rig.hear(port);
    }
    assert_ne!(rig.send(2002), 443);
    assert_eq!(rig.stats().silence, 1);
}

#[test]
fn an_answer_from_the_port_just_left_does_not_count_for_the_new_one() {
    let mut rig = Rig::new("443,20000-20002", 443, Some((1000, 1000)));
    rig.hear(443);
    rig.send(0);
    // A datagram from 443 is accepted, then the scheduled change comes before the send
    // path looked at it.
    rig.hear(443);
    let next = rig.send(1000);
    assert_ne!(next, 443);
    rig.send(1001);
    rig.send(1002);
    assert_ne!(rig.send(3002), next, "the new port never answered");
    assert_eq!(rig.stats().silence, 1);
}

#[test]
fn a_send_that_did_not_happen_is_not_counted() {
    let mut rig = Rig::new("443,20000-20002", 443, None);
    for millis in 0..50 {
        assert_eq!(rig.ask(millis), 443);
    }
    assert_eq!(rig.ask(60_000), 443);
    assert_eq!(rig.stats().silence, 0);
}

#[test]
fn without_a_threshold_a_silent_port_is_kept() {
    let mut config = HopConfig::new(ports("443,20000-20002"));
    config.first_port = Some(443);
    config.interval = None;
    config.silence = None;
    let mut rig = Rig::with(config, Arc::default());
    for millis in (0..600_000).step_by(1000) {
        assert_eq!(rig.send(millis), 443);
    }
    assert_eq!(rig.stats().changes(), 0);
}

/// Sends three datagrams from `millis` on and the fourth two seconds later: the
/// datagram rule fires. Returns the new port.
fn go_silent(rig: &mut Rig, millis: u64) -> u16 {
    let before = rig.stats().silence;
    rig.send(millis);
    rig.send(millis + 1);
    rig.send(millis + 2);
    let port = rig.send(millis + 2002);
    assert_eq!(rig.stats().silence, before + 1);
    port
}

#[test]
fn a_dead_port_is_avoided_once_the_next_one_answered() {
    let mut rig = Rig::new("1-3", 1, Some((10, 10)));
    let next = go_silent(&mut rig, 0);
    assert_ne!(next, 1);
    // Not yet on the list: the next port has not answered.
    assert!(
        rig.memory
            .avoided(rig.hop.shared().ip, rig.at(2010))
            .is_empty()
    );
    rig.hear(next);
    let mut previous = rig.send(2010);
    assert_eq!(previous, next, "the answer does not move the client");
    assert_eq!(rig.memory.avoided(rig.hop.shared().ip, rig.at(2010)), [1]);
    // Scheduled changes every 10 ms now pass port 1 over.
    for step in 1..=200u64 {
        rig.hear(previous);
        let port = rig.send(2010 + step * 10);
        assert_ne!(port, 1, "step {step}");
        assert_ne!(port, previous);
        previous = port;
    }
    // After ten minutes it is drawn again.
    let later = 2010 + AVOID_TIME.as_millis() as u64;
    let mut seen = std::collections::HashSet::new();
    for step in 0..200u64 {
        rig.hear(previous);
        previous = rig.send(later + step * 10);
        seen.insert(previous);
    }
    assert!(seen.contains(&1));
}

#[test]
fn an_outage_of_the_whole_path_costs_one_port_at_most() {
    let mut rig = Rig::new("1-4", 1, None);
    // Nothing answers on any port for a while.
    let mut millis = 0;
    let mut last = 1;
    let mut left = Vec::new();
    for _ in 0..6 {
        left.push(last);
        last = go_silent(&mut rig, millis);
        millis += 3000;
    }
    assert!(
        rig.memory
            .avoided(rig.hop.shared().ip, rig.at(millis))
            .is_empty()
    );
    // The path is back: the port in use answers. Only the one left last is avoided.
    rig.hear(last);
    rig.send(millis);
    assert_eq!(
        rig.memory.avoided(rig.hop.shared().ip, rig.at(millis)),
        [*left.last().unwrap()]
    );
}

#[test]
fn when_every_other_port_is_avoided_they_are_used_all_the_same() {
    let memory = Arc::new(HopMemory::default());
    let ip: IpAddr = "192.0.2.1".parse().unwrap();
    let mut config = HopConfig::new(ports("1-3"));
    config.first_port = Some(1);
    config.interval = Some((Duration::from_millis(10), Duration::from_millis(10)));
    let mut rig = Rig::with(config, memory.clone());
    memory.avoid(ip, 2, rig.at(1_000_000));
    memory.avoid(ip, 3, rig.at(1_000_000));
    rig.hear(1);
    let next = rig.send(10);
    assert!(next == 2 || next == 3);
    // An answer from an avoided port takes it off the list.
    rig.hear(next);
    rig.send(11);
    assert!(!memory.avoided(ip, rig.at(11)).contains(&next));
}

#[test]
fn a_new_connection_does_not_start_on_an_avoided_port() {
    let memory = Arc::new(HopMemory::default());
    let ip: IpAddr = "192.0.2.1".parse().unwrap();
    let now = Instant::now();
    memory.avoid(ip, 1, now + AVOID_TIME);
    memory.avoid(ip, 3, now + AVOID_TIME);
    // Another address with the same ports is not concerned.
    memory.avoid("192.0.2.2".parse().unwrap(), 2, now + AVOID_TIME);
    for seed in 0..32u32 {
        let hop = Hop::new(
            SERVER.parse().unwrap(),
            HopConfig::new(ports("1-3")),
            Arc::default(),
            memory.clone(),
            now,
            &mut |n| seed % n,
        );
        assert_eq!(hop.shared().stats().current_port, 2);
    }
    // All avoided: any port.
    memory.avoid(ip, 2, now + AVOID_TIME);
    let hop = Hop::new(
        SERVER.parse().unwrap(),
        HopConfig::new(ports("1-3")),
        Arc::default(),
        memory,
        now,
        &mut |n| 1 % n,
    );
    assert!((1..=3).contains(&hop.shared().stats().current_port));
}

#[test]
fn a_request_to_leave_changes_port_once() {
    let mut rig = Rig::new("443,20000-20002", 443, None);
    rig.hear(443);
    rig.send(0);
    let shared = rig.hop.shared().clone();
    shared.request_leave(shared.generation());
    let next = rig.send(10);
    assert_ne!(next, 443);
    assert_eq!(rig.stats().unacked, 1);
    assert_eq!(shared.generation(), 1);
    // The request is used up.
    assert_eq!(rig.send(11), next);
    // A request that names a port already left does nothing.
    shared.request_leave(0);
    assert_eq!(rig.send(12), next);
    assert_eq!(rig.stats().unacked, 1);
    assert_eq!(shared.generation(), 1);
}

#[test]
fn a_change_clears_the_datagram_rule() {
    let mut rig = Rig::new("443,20000-20002", 443, None);
    rig.send(0);
    rig.send(1);
    rig.send(2);
    // The tunnel asks first; the datagram rule, which would fire with the same
    // datagram, does not fire as well.
    let shared = rig.hop.shared().clone();
    shared.request_leave(0);
    let next = rig.send(5000);
    assert_ne!(next, 443);
    assert_eq!((rig.stats().unacked, rig.stats().silence), (1, 0));
    // On the new port the count starts at one.
    rig.send(5001);
    assert_eq!(rig.send(9000), next);
    assert_ne!(rig.send(11_001), next);
    assert_eq!(rig.stats().silence, 1);
}

#[test]
fn the_shared_part_tells_server_datagrams_apart() {
    let rig = Rig::new("443,20000-20002", 443, None);
    let shared = rig.hop.shared();
    assert_eq!(
        shared.server_port("192.0.2.1:20001".parse().unwrap()),
        Some(20001)
    );
    assert_eq!(
        shared.server_port("192.0.2.1:443".parse().unwrap()),
        Some(443)
    );
    assert_eq!(shared.server_port("192.0.2.1:444".parse().unwrap()), None);
    assert_eq!(shared.server_port("192.0.2.9:443".parse().unwrap()), None);
    // An IPv4 peer shows up IPv4-mapped on a dual-stack socket.
    assert_eq!(
        shared.server_port("[::ffff:192.0.2.1]:20000".parse().unwrap()),
        Some(20000)
    );
    shared.note_ack();
    shared.note_ack();
    assert_eq!(shared.acked(), 2);
    shared.note_probe();
    assert_eq!(shared.stats().probes, 1);
}

#[test]
fn random_numbers_stay_below_the_bound() {
    for bound in [1u32, 2, 3, 1000] {
        for _ in 0..200 {
            assert!(random_below(bound) < bound);
        }
    }
    assert_eq!(random_below(0), 0);
}
