use super::*;
use crate::config::zero_rtt_parameters;
use crate::crypto::random_array;
use crate::keys::{ServerKeys, UserKey};
use crate::noise::{ClientHandshake, Message1};
use quinn_proto::Side;

struct Sample {
    ephemeral: [u8; 32],
    dcid: [u8; INITIAL_DCID_LEN],
    flight: Arc<Flight>,
}

/// A verified first flight and the state that goes with it.
fn sample() -> (Sample, Box<Verified>) {
    let server = ServerKeys::generate();
    let user = UserKey::generate();
    let (_, message) = ClientHandshake::start(
        server.public_bytes(),
        &user,
        0,
        1_800_000_000,
        b"payload",
        random_array(),
    )
    .unwrap();
    let parsed = Message1::parse(&message).unwrap();
    let handshake = ServerHandshake::read(&server, &parsed, |_| Some(user.clone())).unwrap();
    let flight = Arc::new(Flight::new(
        Arc::new(BudUser::new("user", user)),
        b"hello".to_vec(),
        BudCipher::Aes128Gcm,
        "127.0.0.1:1000".parse().unwrap(),
    ));
    let transport_parameters =
        TransportParameters::read(Side::Server, &mut zero_rtt_parameters().as_slice()).unwrap();
    let verified = Box::new(Verified {
        handshake,
        transport_parameters,
        settings: b"settings".to_vec(),
    });
    (
        Sample {
            ephemeral: parsed.ephemeral,
            dcid: random_array(),
            flight,
        },
        verified,
    )
}

fn insert(cache: &ReplayCache, now: Instant) -> Option<Sample> {
    let (sample, verified) = sample();
    cache
        .insert(
            sample.ephemeral,
            sample.dcid,
            sample.flight.clone(),
            verified,
            now,
        )
        .then_some(sample)
}

#[test]
fn life_of_an_entry() {
    let cache = ReplayCache::new(16);
    let now = Instant::now();
    let (s, verified) = sample();
    let other_dcid = random_array();

    let remote = s.flight.remote;
    let elsewhere: SocketAddr = "127.0.0.1:1001".parse().unwrap();
    assert_eq!(cache.check(&s.ephemeral, &s.dcid, remote), Seen::New);
    assert!(!cache.begun_by(&s.dcid, remote));
    assert!(cache.begin_accept(&s.dcid).is_none());
    assert!(cache.take_verified(&s.ephemeral).is_none());

    assert!(cache.insert(s.ephemeral, s.dcid, s.flight.clone(), verified, now));
    assert_eq!(cache.len(), 1);
    // Pending: QUIC's own retransmissions pass, the same handshake message under another
    // connection id or from another address is a replay.
    assert_eq!(
        cache.check(&s.ephemeral, &s.dcid, remote),
        Seen::Retransmission
    );
    assert_eq!(cache.check(&s.ephemeral, &other_dcid, remote), Seen::Replay);
    assert_eq!(cache.check(&s.ephemeral, &s.dcid, elsewhere), Seen::Replay);
    assert!(cache.begun_by(&s.dcid, remote));
    assert!(!cache.begun_by(&s.dcid, elsewhere));
    assert!(!cache.begun_by(&other_dcid, remote));
    // The session cannot take the state before the accept loop claimed the connection.
    assert!(cache.take_verified(&s.ephemeral).is_none());

    // Accepting works once, and only with the full 16-byte id.
    assert!(cache.begin_accept(&s.dcid[..8]).is_none());
    assert!(cache.begin_accept(&other_dcid).is_none());
    let (ephemeral, flight) = cache.begin_accept(&s.dcid).unwrap();
    assert_eq!(ephemeral, s.ephemeral);
    assert!(Arc::ptr_eq(&flight, &s.flight));
    assert!(cache.begin_accept(&s.dcid).is_none());
    assert_eq!(
        cache.check(&s.ephemeral, &s.dcid, remote),
        Seen::Retransmission
    );
    assert_eq!(cache.check(&s.ephemeral, &s.dcid, elsewhere), Seen::Replay);
    assert!(cache.begun_by(&s.dcid, remote));

    // The verified state is handed out once.
    let (verified, flight) = cache.take_verified(&s.ephemeral).unwrap();
    assert_eq!(verified.settings, b"settings");
    assert!(Arc::ptr_eq(&flight, &s.flight));
    assert!(cache.take_verified(&s.ephemeral).is_none());

    // Finished: everything is a replay now, but the entry stays.
    cache.finish(&s.ephemeral);
    assert_eq!(cache.check(&s.ephemeral, &s.dcid, remote), Seen::Replay);
    assert_eq!(cache.check(&s.ephemeral, &other_dcid, remote), Seen::Replay);
    assert!(!cache.begun_by(&s.dcid, remote));
    assert!(cache.begin_accept(&s.dcid).is_none());
    assert_eq!(cache.len(), 1);
    // Finishing something unknown, or twice, is harmless.
    cache.finish(&s.ephemeral);
    cache.finish(&[0u8; 32]);
}

#[test]
fn finishing_before_the_session_started_drops_the_state() {
    let cache = ReplayCache::new(16);
    let s = insert(&cache, Instant::now()).unwrap();
    assert!(cache.begin_accept(&s.dcid).is_some());
    cache.finish(&s.ephemeral);
    assert!(cache.take_verified(&s.ephemeral).is_none());
}

#[test]
fn duplicates_are_refused() {
    let cache = ReplayCache::new(16);
    let now = Instant::now();
    let (a, verified_a) = sample();
    let (b, verified_b) = sample();
    let (c, verified_c) = sample();
    assert!(cache.insert(a.ephemeral, a.dcid, a.flight.clone(), verified_a, now));
    // Same ephemeral key under another connection id.
    assert!(!cache.insert(a.ephemeral, b.dcid, b.flight.clone(), verified_b, now));
    // Another ephemeral key under a connection id that is taken.
    assert!(!cache.insert(c.ephemeral, a.dcid, c.flight.clone(), verified_c, now));
    assert_eq!(cache.len(), 1);
    assert_eq!(
        cache.check(&c.ephemeral, &a.dcid, c.flight.remote),
        Seen::New
    );
    assert!(!cache.begun_by(&b.dcid, b.flight.remote));
}

#[test]
fn capacity_and_expiry() {
    let cache = ReplayCache::new(3);
    let start = Instant::now();
    let first = insert(&cache, start).unwrap();
    let second = insert(&cache, start + Duration::from_secs(100)).unwrap();
    let third = insert(&cache, start + Duration::from_secs(200)).unwrap();
    assert_eq!(cache.len(), 3);
    // Full: nothing is evicted early, new flights are turned away.
    assert!(insert(&cache, start + Duration::from_secs(250)).is_none());
    assert_eq!(cache.len(), 3);
    assert_eq!(
        cache.check(&first.ephemeral, &first.dcid, first.flight.remote),
        Seen::Retransmission
    );

    // Just before the first entry's lifetime ends it still counts.
    let almost = start + ENTRY_LIFETIME - Duration::from_millis(1);
    assert!(insert(&cache, almost).is_none());
    // At the end of its lifetime it makes room.
    let fourth = insert(&cache, start + ENTRY_LIFETIME).unwrap();
    assert_eq!(cache.len(), 3);
    assert_eq!(
        cache.check(&first.ephemeral, &first.dcid, first.flight.remote),
        Seen::New
    );
    assert!(!cache.begun_by(&first.dcid, first.flight.remote));
    assert_eq!(
        cache.check(&second.ephemeral, &second.dcid, second.flight.remote),
        Seen::Retransmission
    );

    // Much later everything old is gone at once, and the freed connection ids with it.
    let later = start + ENTRY_LIFETIME * 3;
    let fifth = insert(&cache, later).unwrap();
    assert_eq!(cache.len(), 1);
    for old in [&second, &third, &fourth] {
        assert_eq!(
            cache.check(&old.ephemeral, &old.dcid, old.flight.remote),
            Seen::New
        );
        assert!(cache.begin_accept(&old.dcid).is_none());
    }
    assert!(cache.begun_by(&fifth.dcid, fifth.flight.remote));

    // The entry lifetime covers the whole timestamp window on both sides.
    assert!(ENTRY_LIFETIME.as_secs() > 2 * u64::from(crate::noise::TIMESTAMP_WINDOW_SECS));
}

#[test]
fn confirmation_flag() {
    let (s, _) = sample();
    assert!(!s.flight.is_confirmed());
    s.flight.confirmed_flag().store(true, Ordering::Release);
    assert!(s.flight.is_confirmed());
}
