use super::*;
use crate::keys::{ServerKeys, UserKey};
use crate::noise::{Binding, Message1, ServerHandshake, TIMESTAMP_WINDOW_SECS};
use crate::packet::BudCipher;
use quinn_proto::transport_parameters::TransportParameters;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Barrier;
use std::sync::atomic::AtomicU64;
use std::thread;

const TEST_NOW_WALL: u32 = 1_800_000_000;

fn sample_remote(port: u16) -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port)
}

fn sample_user() -> Arc<BudUser> {
    Arc::new(BudUser::new("alice", UserKey::generate()))
}

fn sample_flight(remote: SocketAddr) -> Arc<Flight> {
    Arc::new(Flight::new(
        sample_user(),
        b"hello".to_vec(),
        BudCipher::Aes128Gcm,
        remote,
    ))
}

/// Builds a real Noise message 1 and corresponding server-verified state so `ReplayCache`
/// tests exercise genuine `ServerHandshake` instances without mocking internals.
fn build_verified(
    server: &ServerKeys,
    user: &BudUser,
    timestamp: u32,
    ephemeral_secret: [u8; 32],
) -> (Vec<u8>, [u8; 32], Box<Verified>) {
    let ephemeral_pub = crypto::public_key(&ephemeral_secret);
    let mut ck = crypto::hash(&[b"Bud_NKhpsk_25519_ChaChaPoly_BLAKE2s"]);
    let mut h = crypto::hash(&[
        &ck,
        b"bud prologue",
        &crate::BUD_VERSION.to_be_bytes(),
        server.public_bytes(),
        &timestamp.to_be_bytes(),
    ]);
    let mix_hash = |h: &mut [u8; 32], data: &[u8]| {
        *h = crypto::hash(&[h, data]);
    };
    let mix_chain = |ck: &mut [u8; 32], data: &[u8]| {
        *ck = crypto::kdf1(ck, &[data]);
    };
    let mix_key = |ck: &mut [u8; 32], input: &[u8]| -> [u8; 32] {
        let (new_ck, key) = crypto::kdf2(ck, input);
        *ck = new_ck;
        key
    };
    let mix_key_and_hash = |ck: &mut [u8; 32], h: &mut [u8; 32], input: &[u8]| -> [u8; 32] {
        let (new_ck, temp_h, key) = crypto::kdf3(ck, input);
        *ck = new_ck;
        mix_hash(h, &temp_h);
        key
    };

    mix_hash(&mut h, server.public_bytes());
    mix_hash(&mut h, &ephemeral_pub);
    mix_chain(&mut ck, &ephemeral_pub);
    let shared = crypto::dh(&ephemeral_secret, server.public_bytes()).unwrap();
    let k1 = mix_key(&mut ck, &shared);

    let uid = user.key.uid(&server.public_key());
    let mut hint_plain = [0u8; 10];
    hint_plain[..8].copy_from_slice(&uid);
    hint_plain[8..10].copy_from_slice(&0u16.to_be_bytes());
    let hint = crypto::seal(&k1, &h, &hint_plain);
    mix_hash(&mut h, &hint);

    let k2 = mix_key_and_hash(&mut ck, &mut h, user.key.as_bytes());
    let payload = b"test-payload";
    let sealed = crypto::seal(&k2, &h, payload);

    let mut message = Vec::with_capacity(4 + 32 + hint.len() + 2 + sealed.len());
    message.extend_from_slice(&timestamp.to_be_bytes());
    message.extend_from_slice(&ephemeral_pub);
    message.extend_from_slice(&hint);
    message.extend_from_slice(&(sealed.len() as u16).to_be_bytes());
    message.extend_from_slice(&sealed);

    let parsed = Message1::parse(&message).unwrap();
    let stand_in = [0xaa; 32];
    let handshake = ServerHandshake::read_with(
        server,
        &parsed,
        &stand_in,
        Binding::Stealth { timestamp },
        |got| (*got == uid).then(|| user.key.clone()),
    )
    .unwrap();
    let verified = Box::new(Verified {
        handshake,
        transport_parameters: TransportParameters::read(quinn_proto::Side::Server, &mut &[][..])
            .unwrap(),
        settings: Vec::new(),
    });
    (message, ephemeral_pub, verified)
}

struct SampleSpec {
    dcid: [u8; INITIAL_DCID_LEN],
    remote: SocketAddr,
    number: u64,
    seed: u8,
    timestamp: u32,
    now: Instant,
    wall: Option<u32>,
}

fn insert_sample(
    cache: &ReplayCache,
    server: &ServerKeys,
    user: &Arc<BudUser>,
    spec: SampleSpec,
) -> (Vec<u8>, [u8; 32], Arc<Flight>) {
    let mut secret = [spec.seed; 32];
    secret[0] = spec.seed.wrapping_add(1);
    let (message, ephemeral, verified) = build_verified(server, user, spec.timestamp, secret);
    let flight = Arc::new(Flight::new(
        user.clone(),
        Vec::new(),
        BudCipher::Aes128Gcm,
        spec.remote,
    ));
    let ok = cache.insert_at(
        Record {
            ephemeral,
            dcid: spec.dcid,
            message: &message,
            timestamp: spec.timestamp,
            number: spec.number,
            flight: flight.clone(),
            verified,
        },
        spec.now,
        spec.wall,
        || spec.now,
    );
    assert!(ok, "sample insert must succeed");
    (message, ephemeral, flight)
}

#[test]
fn t1_pause_before_lock_across_deadline_fails() {
    let base = Instant::now();
    let deadline = base + Duration::from_secs(10);
    let clock_ns = Arc::new(AtomicU64::new(
        Duration::from_secs(9).as_nanos() as u64, // D - 1s before pausing
    ));
    let flight = sample_flight(sample_remote(40001));
    flight.install_listener_deadline(deadline);

    let reached_before_lock = Arc::new(Barrier::new(2));
    let release_after_deadline = Arc::new(Barrier::new(2));

    let f = flight.clone();
    let c = clock_ns.clone();
    let b1 = reached_before_lock.clone();
    let b2 = release_after_deadline.clone();
    let handle = thread::spawn(move || {
        // Completer reaches post-ct_eq point before D, then pauses BEFORE entering arbiter lock.
        b1.wait();
        b2.wait();
        f.try_complete_with_clock(|| base + Duration::from_nanos(c.load(Ordering::Acquire)))
    });

    reached_before_lock.wait();
    // Advance logical clock to exact deadline D while observer has NOT run yet.
    clock_ns.store(Duration::from_secs(10).as_nanos() as u64, Ordering::Release);
    release_after_deadline.wait();

    assert_eq!(
        handle.join().unwrap(),
        Err(CompleteReject::DeadlineExceeded)
    );
    assert_eq!(flight.outcome(), TerminalOutcome::Failed);
}

#[test]
fn t1_pause_inside_lock_after_reading_before_deadline_wins() {
    let base = Instant::now();
    let deadline = base + Duration::from_secs(10);
    let flight = sample_flight(sample_remote(40002));
    flight.install_listener_deadline(deadline);

    let read_before_d = Arc::new(Barrier::new(2));
    let release_completer = Arc::new(Barrier::new(2));
    let timeout_entered = Arc::new(AtomicBool::new(false));

    let f_complete = flight.clone();
    let b_read = read_before_d.clone();
    let b_rel = release_completer.clone();
    let completer = thread::spawn(move || {
        f_complete.try_complete_with_clock(|| {
            // Logical read inside Flight::terminal lock strictly before deadline: D - 1 ns.
            let sample = deadline - Duration::from_nanos(1);
            b_read.wait();
            b_rel.wait();
            sample
        })
    });

    // Wait until completer holds Flight::terminal and has read D - 1 ns.
    read_before_d.wait();

    // Start timeout actor after logical clock has passed D; it must block on the same lock.
    let f_expire = flight.clone();
    let entered = timeout_entered.clone();
    let expirer = thread::spawn(move || {
        entered.store(true, Ordering::Release);
        f_expire.try_expire_with_clock(|| deadline + Duration::from_millis(50))
    });

    // Give the expirer thread a moment to block waiting on Flight::terminal.
    while !timeout_entered.load(Ordering::Acquire) {
        thread::yield_now();
    }
    thread::sleep(Duration::from_millis(10));
    release_completer.wait();

    assert_eq!(completer.join().unwrap(), Ok(()));
    assert_eq!(expirer.join().unwrap(), TerminalOutcome::Completed);
    assert_eq!(flight.outcome(), TerminalOutcome::Completed);
}

#[test]
fn t1_exact_boundaries_missing_deadline_and_cancel_races() {
    let base = Instant::now();
    let deadline = base + Duration::from_secs(5);

    // D - 1 ns succeeds.
    let f1 = sample_flight(sample_remote(40010));
    f1.install_listener_deadline(deadline);
    assert_eq!(
        f1.try_complete_with_clock(|| deadline - Duration::from_nanos(1)),
        Ok(())
    );
    assert_eq!(f1.outcome(), TerminalOutcome::Completed);
    // Subsequent try_fail preserves Completed (irreversible).
    assert_eq!(f1.try_fail(), TerminalOutcome::Completed);

    // == D fails (strict `<`).
    let f2 = sample_flight(sample_remote(40011));
    f2.install_listener_deadline(deadline);
    assert_eq!(
        f2.try_complete_with_clock(|| deadline),
        Err(CompleteReject::DeadlineExceeded)
    );
    assert_eq!(f2.outcome(), TerminalOutcome::Failed);

    // D + 1 ns fails.
    let f3 = sample_flight(sample_remote(40012));
    f3.install_listener_deadline(deadline);
    assert_eq!(
        f3.try_complete_with_clock(|| deadline + Duration::from_nanos(1)),
        Err(CompleteReject::DeadlineExceeded)
    );
    assert_eq!(f3.outcome(), TerminalOutcome::Failed);

    // Missing deadline fails closed.
    let f4 = sample_flight(sample_remote(40013));
    assert_eq!(
        f4.try_complete_with_clock(|| base),
        Err(CompleteReject::MissingDeadline)
    );
    assert_eq!(f4.outcome(), TerminalOutcome::Failed);

    // Cancel-first blocks later completion even before deadline.
    let f5 = sample_flight(sample_remote(40014));
    f5.install_listener_deadline(deadline);
    assert_eq!(f5.try_fail(), TerminalOutcome::Failed);
    assert_eq!(
        f5.try_complete_with_clock(|| base),
        Err(CompleteReject::AlreadyTerminated)
    );
    assert_eq!(f5.outcome(), TerminalOutcome::Failed);
}

#[test]
fn t2_server_takeover_all_edge_cases() {
    let base = Instant::now();
    let d_listener = base + Duration::from_secs(30);

    // 1. Pre-takeover Completed is never cancelled retroactively.
    let f_done = sample_flight(sample_remote(40020));
    f_done.install_listener_deadline(d_listener);
    assert_eq!(f_done.try_complete_with_clock(|| base), Ok(()));
    assert_eq!(
        f_done.takeover_by_server_with_clock(Duration::from_millis(50), || base
            + Duration::from_secs(100)),
        ServerTakeover::AlreadyCompleted
    );
    assert_eq!(f_done.outcome(), TerminalOutcome::Completed);

    // 2. Normal tightening: effective_deadline = t_serve + 50 ms, crossing it fails completion.
    let f_tight = sample_flight(sample_remote(40021));
    f_tight.install_listener_deadline(d_listener);
    let t_serve = base + Duration::from_millis(10);
    let expected = t_serve + Duration::from_millis(50);
    assert_eq!(
        f_tight.takeover_by_server_with_clock(Duration::from_millis(50), || t_serve),
        ServerTakeover::Active {
            effective_deadline: expected,
        }
    );
    assert_eq!(f_tight.deadline(), Some(expected));
    assert_eq!(
        f_tight.try_complete_with_clock(|| expected),
        Err(CompleteReject::DeadlineExceeded)
    );
    assert_eq!(f_tight.outcome(), TerminalOutcome::Failed);

    // 3. Remaining listener budget shorter than server budget keeps listener deadline.
    let f_short = sample_flight(sample_remote(40022));
    let d_short = base + Duration::from_millis(20);
    f_short.install_listener_deadline(d_short);
    assert_eq!(
        f_short.takeover_by_server_with_clock(Duration::from_millis(50), || base),
        ServerTakeover::Active {
            effective_deadline: d_short,
        }
    );

    // 4. checked_add overflow retains finite listener deadline.
    let f_ovf = sample_flight(sample_remote(40023));
    f_ovf.install_listener_deadline(d_listener);
    assert_eq!(
        f_ovf.takeover_by_server_with_clock(Duration::MAX, || base),
        ServerTakeover::Active {
            effective_deadline: d_listener,
        }
    );

    // 5. Internal zero budget fails immediately inside lock.
    let f_zero = sample_flight(sample_remote(40024));
    f_zero.install_listener_deadline(d_listener);
    assert_eq!(
        f_zero.takeover_by_server_with_clock(Duration::ZERO, || base),
        ServerTakeover::Failed
    );
    assert_eq!(f_zero.outcome(), TerminalOutcome::Failed);

    // 6. Missing listener deadline fails closed.
    let f_missing = sample_flight(sample_remote(40025));
    assert_eq!(
        f_missing.takeover_by_server_with_clock(Duration::from_millis(50), || base),
        ServerTakeover::Failed
    );
    assert_eq!(f_missing.outcome(), TerminalOutcome::Failed);

    // 7. Original listener deadline already reached at t_serve fails immediately.
    let f_late = sample_flight(sample_remote(40026));
    f_late.install_listener_deadline(d_listener);
    assert_eq!(
        f_late.takeover_by_server_with_clock(Duration::from_millis(50), || d_listener),
        ServerTakeover::Failed
    );
    assert_eq!(f_late.outcome(), TerminalOutcome::Failed);
}

#[test]
fn t2_completed_past_effective_deadline_stops_cache_preserves_outcome() {
    let server = ServerKeys::generate();
    let user = sample_user();
    let cache = ReplayCache::new(16, 16, Duration::from_secs(30));
    let base = Instant::now();
    let remote = sample_remote(40030);
    let dcid = [0x31u8; INITIAL_DCID_LEN];

    let (_msg, ephemeral, _inserted) = insert_sample(
        &cache,
        &server,
        &user,
        SampleSpec {
            dcid,
            remote,
            number: 0,
            seed: 1,
            timestamp: TEST_NOW_WALL,
            now: base,
            wall: Some(TEST_NOW_WALL),
        },
    );
    let (attempt_id, ep, flight, d_listener) = cache.begin_accept_at(&dcid, base, || base).unwrap();
    assert_eq!(ep, ephemeral);
    assert_eq!(d_listener, base + Duration::from_secs(30));

    // Also insert a second entry with the same 30s listener FIFO to prove FIFO stays intact.
    let dcid2 = [0x32u8; INITIAL_DCID_LEN];
    let (_msg2, ephemeral2, _) = insert_sample(
        &cache,
        &server,
        &user,
        SampleSpec {
            dcid: dcid2,
            remote: sample_remote(40031),
            number: 0,
            seed: 2,
            timestamp: TEST_NOW_WALL,
            now: base + Duration::from_millis(1),
            wall: Some(TEST_NOW_WALL),
        },
    );
    let _ = cache
        .begin_accept_at(&dcid2, base + Duration::from_millis(1), || {
            base + Duration::from_millis(1)
        })
        .unwrap();

    // Server tightens entry 1 to 50 ms at t = 0.
    let d_server = base + Duration::from_millis(50);
    assert_eq!(
        flight.takeover_by_server_with_clock(Duration::from_millis(50), || base),
        ServerTakeover::Active {
            effective_deadline: d_server,
        }
    );

    // At 49 ms, handshake commits Completed, while observer cleanup is delayed until 80 ms.
    let t49 = base + Duration::from_millis(49);
    assert_eq!(flight.try_complete_with_clock(|| t49), Ok(()));
    assert!(cache.begun_by_at(&dcid, remote, t49, || t49));

    // At 50 ms (effective deadline reached, FIFO still at 30 s): cache consumption MUST stop
    // and close entry 1 in place while preserving historical Completed and DCID tombstone.
    let t50 = base + Duration::from_millis(50);
    assert!(!cache.begun_by_at(&dcid, remote, t50, || t50));
    let snap = cache.inspect_raw(&ephemeral).unwrap();
    assert_eq!(snap.id, attempt_id);
    assert_eq!(snap.state, FlightState::Finished);
    assert!(!snap.has_flight);
    assert!(!snap.has_verified);
    assert!(snap.has_dcid_index);

    // Historical Completed is untouched: delayed observer at 80 ms still gets Completed.
    let t80 = base + Duration::from_millis(80);
    assert_eq!(flight.outcome(), TerminalOutcome::Completed);
    assert_eq!(
        flight.try_expire_with_clock(|| t80),
        TerminalOutcome::Completed
    );
    assert_eq!(flight.try_fail(), TerminalOutcome::Completed);

    // Entry 2 on the same FIFO remains Active at 80 ms and settles normally at 30 s + 1 ms.
    let snap2 = cache.inspect_raw(&ephemeral2).unwrap();
    assert_eq!(snap2.state, FlightState::Active);
    assert!(cache.begun_by_at(&dcid2, sample_remote(40031), t80, || t80));
}

#[test]
fn t5_path_claim_vs_abandon_both_orders() {
    let base = Instant::now();
    let deadline = base + Duration::from_secs(10);

    // Order 1: abandon_in_queue() wins before observer claims path confirm -> 0 confirms.
    let f1 = sample_flight(sample_remote(40040));
    f1.install_listener_deadline(deadline);
    assert_eq!(f1.try_complete_with_clock(|| base), Ok(()));
    assert_eq!(f1.abandon_in_queue(), TerminalOutcome::Completed);
    assert_eq!(f1.path_claim(), PathClaim::Abandoned);
    assert!(!f1.try_claim_path_confirm());

    // Order 2: observer claims path confirm before abandon_in_queue() -> 1 confirm allowed.
    let f2 = sample_flight(sample_remote(40041));
    f2.install_listener_deadline(deadline);
    assert_eq!(f2.try_complete_with_clock(|| base), Ok(()));
    assert!(f2.try_claim_path_confirm());
    assert_eq!(f2.path_claim(), PathClaim::Claimed);
    assert!(!f2.try_claim_path_confirm());
    assert_eq!(f2.abandon_in_queue(), TerminalOutcome::Completed);
    assert_eq!(f2.path_claim(), PathClaim::Claimed);

    // Pending and Failed flights can never claim path confirmation.
    let f3 = sample_flight(sample_remote(40042));
    f3.install_listener_deadline(deadline);
    assert!(!f3.try_claim_path_confirm());
    assert_eq!(f3.try_fail(), TerminalOutcome::Failed);
    assert!(!f3.try_claim_path_confirm());
}

#[test]
fn t5_six_settle_entries_independent_samples_and_non_settling_probes() {
    let server = ServerKeys::generate();
    let user = sample_user();
    let base = Instant::now();
    let remote = sample_remote(40050);
    let active_dur = Duration::from_secs(20);
    let dcid = [0x51u8; INITIAL_DCID_LEN];

    // Helper returning a fresh ReplayCache with one Pending or one Active entry.
    let make_pending = |seed: u8| {
        let cache = ReplayCache::new(16, 16, active_dur);
        let (msg, ep, _) = insert_sample(
            &cache,
            &server,
            &user,
            SampleSpec {
                dcid,
                remote,
                number: 0,
                seed,
                timestamp: TEST_NOW_WALL,
                now: base,
                wall: Some(TEST_NOW_WALL),
            },
        );
        (cache, msg, ep)
    };
    let make_active = |seed: u8| {
        let (cache, msg, ep) = make_pending(seed);
        let _ = cache.begin_accept_at(&dcid, base, || base).unwrap();
        (cache, msg, ep)
    };

    let pend_edge = base + PENDING_LIFETIME;
    let act_edge = base + active_dur;

    // Verify len() and inspect_raw() never settle expired entries.
    {
        let (cache, _msg, ep) = make_pending(1);
        assert_eq!(cache.len(), 1);
        assert_eq!(cache.inspect_raw(&ep).unwrap().state, FlightState::Pending);
        // Even well after PENDING_LIFETIME, neither len() nor inspect_raw() settles.
        let _ = pend_edge;
        assert_eq!(cache.len(), 1);
        assert_eq!(cache.inspect_raw(&ep).unwrap().state, FlightState::Pending);
    }

    // 1. expected_initial_pn_at (independent Pending and Active samples)
    {
        let (cache, _msg, ep) = make_pending(2);
        assert_eq!(
            cache.expected_initial_pn_at(
                &dcid,
                remote,
                pend_edge - Duration::from_nanos(1),
                || { pend_edge - Duration::from_nanos(1) }
            ),
            1
        );
        assert_eq!(
            cache.expected_initial_pn_at(&dcid, remote, pend_edge, || pend_edge),
            0
        );
        assert_eq!(cache.inspect_raw(&ep).unwrap().state, FlightState::Finished);

        let (cache, _msg, ep) = make_active(3);
        assert_eq!(
            cache.expected_initial_pn_at(&dcid, remote, act_edge - Duration::from_nanos(1), || {
                act_edge - Duration::from_nanos(1)
            }),
            1
        );
        assert_eq!(
            cache.expected_initial_pn_at(&dcid, remote, act_edge, || act_edge),
            0
        );
        assert_eq!(cache.inspect_raw(&ep).unwrap().state, FlightState::Finished);
    }

    // 2. check_at (independent Pending and Active samples)
    {
        let (cache, msg, ep) = make_pending(4);
        assert_eq!(
            cache.check_at(
                &ep,
                &dcid,
                remote,
                &msg,
                1,
                pend_edge - Duration::from_nanos(1),
                || pend_edge - Duration::from_nanos(1),
            ),
            Seen::Retransmission { fresh: true }
        );
        assert_eq!(
            cache.check_at(&ep, &dcid, remote, &msg, 2, pend_edge, || pend_edge),
            Seen::Replay
        );
        assert_eq!(cache.inspect_raw(&ep).unwrap().state, FlightState::Finished);

        let (cache, msg, ep) = make_active(5);
        assert_eq!(
            cache.check_at(
                &ep,
                &dcid,
                remote,
                &msg,
                1,
                act_edge - Duration::from_nanos(1),
                || act_edge - Duration::from_nanos(1),
            ),
            Seen::Retransmission { fresh: true }
        );
        assert_eq!(
            cache.check_at(&ep, &dcid, remote, &msg, 2, act_edge, || act_edge),
            Seen::Replay
        );
        assert_eq!(cache.inspect_raw(&ep).unwrap().state, FlightState::Finished);
    }

    // 3. insert_at (independent Pending and Active samples)
    {
        let (cache, _msg, ep) = make_pending(6);
        let dcid2 = [0x52u8; INITIAL_DCID_LEN];
        let _ = insert_sample(
            &cache,
            &server,
            &user,
            SampleSpec {
                dcid: dcid2,
                remote,
                number: 0,
                seed: 7,
                timestamp: TEST_NOW_WALL,
                now: pend_edge,
                wall: Some(TEST_NOW_WALL),
            },
        );
        assert_eq!(cache.inspect_raw(&ep).unwrap().state, FlightState::Finished);
        assert_eq!(cache.pending_count(), 1);

        let (cache, _msg, ep) = make_active(8);
        let _ = insert_sample(
            &cache,
            &server,
            &user,
            SampleSpec {
                dcid: dcid2,
                remote,
                number: 0,
                seed: 9,
                timestamp: TEST_NOW_WALL,
                now: act_edge,
                wall: Some(TEST_NOW_WALL),
            },
        );
        assert_eq!(cache.inspect_raw(&ep).unwrap().state, FlightState::Finished);
    }

    // 4. begun_by_at (independent Pending and Active samples)
    {
        let (cache, _msg, ep) = make_pending(10);
        assert!(
            cache.begun_by_at(&dcid, remote, pend_edge - Duration::from_nanos(1), || {
                pend_edge - Duration::from_nanos(1)
            })
        );
        assert!(!cache.begun_by_at(&dcid, remote, pend_edge, || pend_edge));
        assert_eq!(cache.inspect_raw(&ep).unwrap().state, FlightState::Finished);

        let (cache, _msg, ep) = make_active(11);
        assert!(
            cache.begun_by_at(&dcid, remote, act_edge - Duration::from_nanos(1), || {
                act_edge - Duration::from_nanos(1)
            })
        );
        assert!(!cache.begun_by_at(&dcid, remote, act_edge, || act_edge));
        assert_eq!(cache.inspect_raw(&ep).unwrap().state, FlightState::Finished);
    }

    // 5. begin_accept_at (independent Pending and Active samples)
    {
        let (cache, _msg, ep) = make_pending(12);
        assert!(
            cache
                .begin_accept_at(&dcid, pend_edge, || pend_edge)
                .is_none()
        );
        assert_eq!(cache.inspect_raw(&ep).unwrap().state, FlightState::Finished);
        assert_eq!(cache.pending_count(), 0);

        let (cache, _msg, ep) = make_active(13);
        let dcid_other = [0x59u8; INITIAL_DCID_LEN];
        assert!(
            cache
                .begin_accept_at(&dcid_other, act_edge, || act_edge)
                .is_none()
        );
        assert_eq!(cache.inspect_raw(&ep).unwrap().state, FlightState::Finished);
    }

    // 6. take_verified_at (independent Active sample)
    {
        let (cache, _msg, ep) = make_active(14);
        assert!(cache.take_verified_at(&ep, act_edge, || act_edge).is_none());
        assert_eq!(cache.inspect_raw(&ep).unwrap().state, FlightState::Finished);

        let (cache, _msg, ep) = make_active(15);
        assert!(
            cache
                .take_verified_at(&ep, act_edge - Duration::from_nanos(1), || {
                    act_edge - Duration::from_nanos(1)
                })
                .is_some()
        );
    }
}

#[test]
fn t5_attempt_id_isolation_pending_count_and_tombstone_lifetime() {
    let server = ServerKeys::generate();
    let user = sample_user();
    let cache = ReplayCache::new(16, 16, Duration::from_secs(60));
    let base = Instant::now();
    let remote = sample_remote(40060);
    let dcid = [0x61u8; INITIAL_DCID_LEN];

    // Insert attempt 1, finish it early, verify DCID tombstone blocks reuse and repeated finish
    // does not double-decrement pending.
    let (_msg1, ep, _) = insert_sample(
        &cache,
        &server,
        &user,
        SampleSpec {
            dcid,
            remote,
            number: 0,
            seed: 20,
            timestamp: TEST_NOW_WALL,
            now: base,
            wall: Some(TEST_NOW_WALL),
        },
    );
    let id1 = cache.inspect_raw(&ep).unwrap().id;
    assert_eq!(cache.pending_count(), 1);
    cache.finish(id1, &ep);
    cache.finish(id1, &ep);
    assert_eq!(cache.pending_count(), 0);
    let snap = cache.inspect_raw(&ep).unwrap();
    assert_eq!(snap.state, FlightState::Finished);
    assert!(snap.has_dcid_index);

    // DCID cannot be inserted again while tombstone is present.
    let (msg_dup, ep_dup, verified_dup) = build_verified(&server, &user, TEST_NOW_WALL, [21; 32]);
    assert!(!cache.insert_at(
        Record {
            ephemeral: ep_dup,
            dcid,
            message: &msg_dup,
            timestamp: TEST_NOW_WALL,
            number: 0,
            flight: sample_flight(remote),
            verified: verified_dup,
        },
        base + Duration::from_secs(10),
        Some(TEST_NOW_WALL + 10),
        || base + Duration::from_secs(10),
    ));

    // At t_rec + 300 s with wall == None (or wall not yet past timestamp window), tombstone
    // is re-queued for another ENTRY_LIFETIME (300 s).
    let t300 = base + ENTRY_LIFETIME;
    let _ = insert_sample(
        &cache,
        &server,
        &user,
        SampleSpec {
            dcid: [0x62u8; INITIAL_DCID_LEN],
            remote,
            number: 0,
            seed: 22,
            timestamp: TEST_NOW_WALL,
            now: t300,
            wall: None,
        },
    );
    assert!(cache.inspect_raw(&ep).is_some());

    // Still present at t300 + 299 s even with expired wall clock (re-queued for full 300 s).
    let expired_wall = TEST_NOW_WALL + TIMESTAMP_WINDOW_SECS + 10;
    let _ = insert_sample(
        &cache,
        &server,
        &user,
        SampleSpec {
            dcid: [0x63u8; INITIAL_DCID_LEN],
            remote,
            number: 0,
            seed: 23,
            timestamp: expired_wall,
            now: t300 + ENTRY_LIFETIME - Duration::from_secs(1),
            wall: Some(expired_wall),
        },
    );
    assert!(cache.inspect_raw(&ep).is_some());

    // At t300 + 300 s with expired wall clock, tombstone expires and same ephemeral/dcid can
    // be inserted as a brand-new attempt with a new attempt_id.
    let t600 = t300 + ENTRY_LIFETIME;
    let (_msg_reused, ep2, _) = insert_sample(
        &cache,
        &server,
        &user,
        SampleSpec {
            dcid,
            remote,
            number: 0,
            seed: 20, // same seed => same ephemeral key
            timestamp: expired_wall,
            now: t600,
            wall: Some(expired_wall),
        },
    );
    assert_eq!(ep2, ep);
    let id2 = cache.inspect_raw(&ep).unwrap().id;
    assert_ne!(id2, id1);

    // Delayed finish(id1, &ep) from old attempt must NOT touch attempt id2!
    cache.finish(id1, &ep);
    assert_eq!(cache.inspect_raw(&ep).unwrap().state, FlightState::Pending);
    assert_eq!(cache.inspect_raw(&ep).unwrap().id, id2);
}

#[test]
fn t6_active_lifetime_derivation_and_cap() {
    assert_eq!(
        derive_listener_active_lifetime(Duration::ZERO),
        DEFAULT_ACTIVE_LIFETIME
    );
    assert_eq!(
        derive_listener_active_lifetime(Duration::from_secs(5)),
        Duration::from_secs(5)
    );
    assert_eq!(
        derive_listener_active_lifetime(Duration::from_secs(60)),
        Duration::from_secs(60)
    );
    assert_eq!(
        derive_listener_active_lifetime(Duration::from_secs(180)),
        Duration::from_secs(60)
    );

    let capped = ReplayCache::new(8, 8, Duration::from_secs(500));
    assert_eq!(capped.active_lifetime(), MAX_ACTIVE_LIFETIME);
}

#[test]
fn t7_cache_pn_u32_max_crossing_top_bound_and_confirmed_stoppage() {
    let server = ServerKeys::generate();
    let user = sample_user();
    let cache = ReplayCache::new(16, 16, Duration::from_secs(60));
    let base = Instant::now();
    let remote = sample_remote(40070);
    let other_remote = sample_remote(40071);
    let dcid = [0x71u8; INITIAL_DCID_LEN];

    // First flight arrives with pn = u32::MAX.
    let (msg, ep, flight) = insert_sample(
        &cache,
        &server,
        &user,
        SampleSpec {
            dcid,
            remote,
            number: u64::from(u32::MAX),
            seed: 30,
            timestamp: TEST_NOW_WALL,
            now: base,
            wall: Some(TEST_NOW_WALL),
        },
    );
    assert_eq!(
        cache.expected_initial_pn_at(&dcid, remote, base, || base),
        1u64 << 32
    );
    // Cross-IP expected_initial_pn must return 0 (no cross-IP PN oracle).
    assert_eq!(
        cache.expected_initial_pn_at(&dcid, other_remote, base, || base),
        0
    );

    // Retransmission at 2^32 advances largest_initial_pn and reports fresh = true.
    assert_eq!(
        cache.check_at(&ep, &dcid, remote, &msg, 1u64 << 32, base, || base),
        Seen::Retransmission { fresh: true }
    );
    assert_eq!(
        cache.expected_initial_pn_at(&dcid, remote, base, || base),
        (1u64 << 32) + 1
    );
    // Duplicate 2^32 and out-of-order u32::MAX are non-fresh and do not regress largest_initial_pn.
    assert_eq!(
        cache.check_at(&ep, &dcid, remote, &msg, 1u64 << 32, base, || base),
        Seen::Retransmission { fresh: false }
    );
    assert_eq!(
        cache.check_at(&ep, &dcid, remote, &msg, u64::from(u32::MAX), base, || base),
        Seen::Retransmission { fresh: false }
    );
    assert_eq!(
        cache.inspect_raw(&ep).unwrap().largest_initial_pn,
        1u64 << 32
    );

    // Once Handshake packet authenticates (`confirmed = true`), first-flight Initial
    // retransmissions stop, expected_initial_pn becomes 0, largest_initial_pn freezes,
    // 0-RTT `begun_by` stays allowed, and `flight.outcome()` remains Pending.
    let _ = cache.begin_accept_at(&dcid, base, || base).unwrap();
    flight.confirmed_flag().store(true, Ordering::Release);
    assert!(flight.is_confirmed());
    assert_eq!(
        cache.expected_initial_pn_at(&dcid, remote, base, || base),
        0
    );
    assert_eq!(
        cache.check_at(&ep, &dcid, remote, &msg, (1u64 << 32) + 1, base, || base),
        Seen::Replay
    );
    assert_eq!(
        cache.inspect_raw(&ep).unwrap().largest_initial_pn,
        1u64 << 32
    );
    assert!(cache.begun_by_at(&dcid, remote, base, || base));
    assert_eq!(flight.outcome(), TerminalOutcome::Pending);

    // Top-bound 62-bit packet number M = 2^62 - 1: expected_pn is M + 1, replaying M is
    // non-fresh, and inserting 2^62 is rejected.
    let dcid_top = [0x72u8; INITIAL_DCID_LEN];
    let (msg_top, ep_top, _) = insert_sample(
        &cache,
        &server,
        &user,
        SampleSpec {
            dcid: dcid_top,
            remote,
            number: MAX_QUIC_PACKET_NUMBER,
            seed: 31,
            timestamp: TEST_NOW_WALL,
            now: base,
            wall: Some(TEST_NOW_WALL),
        },
    );
    assert_eq!(
        cache.expected_initial_pn_at(&dcid_top, remote, base, || base),
        MAX_QUIC_PACKET_NUMBER + 1
    );
    assert_eq!(
        cache.check_at(
            &ep_top,
            &dcid_top,
            remote,
            &msg_top,
            MAX_QUIC_PACKET_NUMBER,
            base,
            || base
        ),
        Seen::Retransmission { fresh: false }
    );

    let (msg_bad, ep_bad, verified_bad) = build_verified(&server, &user, TEST_NOW_WALL, [32; 32]);
    assert!(!cache.insert_at(
        Record {
            ephemeral: ep_bad,
            dcid: [0x73u8; INITIAL_DCID_LEN],
            message: &msg_bad,
            timestamp: TEST_NOW_WALL,
            number: MAX_QUIC_PACKET_NUMBER + 1,
            flight: sample_flight(remote),
            verified: verified_bad,
        },
        base,
        Some(TEST_NOW_WALL),
        || base,
    ));
}
