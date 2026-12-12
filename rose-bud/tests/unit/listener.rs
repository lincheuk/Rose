use super::*;
use crate::config::{BUD_VERSION, put_varint};
use crate::noise::ClientHandshake;
use crate::quarantine::FakeClock;

const W0: u64 = 1_800_000_000;

/// The payload of message 1: transport parameters with an empty
/// `initial_source_connection_id`, then the client's application bytes.
const PAYLOAD: &[u8] = b"\x00\x02\x0f\x00hello";

fn secs(seconds: u64) -> Duration {
    Duration::from_secs(seconds)
}

/// The filter of a listener on no socket, with the users `users`, at most
/// `per_user` entries and `in_flight` handshakes of one user, and `quarantine`.
fn filter(
    users: &[UserKey],
    per_user: usize,
    in_flight: usize,
    quarantine: Option<Quarantine>,
) -> ServerShared {
    let keys = ServerKeys::generate();
    let list = users
        .iter()
        .enumerate()
        .map(|(i, key)| BudUser::new(format!("user{i}"), key.clone()))
        .collect();
    let users = UserIndex::build(list, &keys.public_key()).unwrap();
    ServerShared {
        deployment: Deployment::new(&keys.public_key()),
        keys,
        cache: ReplayCache::new(1 << 12, 1 << 12, per_user, in_flight),
        accept_zero_rtt: true,
        users: RwLock::new(Arc::new(users)),
        quarantine,
        settings: ServerSettings::Static(Vec::new()),
        cid: CidAuthenticator::random(),
        stand_in: Zeroizing::new(crypto::random_array()),
        replies: None,
        counters: FilterCounters::default(),
        closed: AtomicBool::new(false),
    }
}

/// Message 1 of `user` to `shared`, stamped `timestamp`, carrying `payload`.
fn message1(shared: &ServerShared, user: &UserKey, timestamp: u64, payload: &[u8]) -> Vec<u8> {
    let public = shared.keys.public_key();
    let (_, message) = ClientHandshake::start(
        &public,
        user,
        0,
        timestamp as u32,
        payload,
        crypto::random_array(),
    )
    .unwrap();
    message
}

/// The first datagram of a client that carries `message` under `dcid`, as packet
/// number `number`, padded as QUIC pads it.
fn datagram(shared: &ServerShared, message: &[u8], dcid: &[u8; 16], number: u32) -> Vec<u8> {
    let mut frames = vec![0x06, 0x00];
    put_varint(&mut frames, message.len() as u64);
    frames.extend_from_slice(message);
    frames.resize(MIN_FIRST_DATAGRAM, 0);
    crate::packet::tests::client_initial(
        &shared.deployment,
        BUD_VERSION,
        dcid,
        &[],
        number,
        &frames,
    )
    .0
}

fn admit(shared: &ServerShared, datagram: &[u8], remote: &str, now: Instant, wall: u64) -> Admit {
    let header = LongHeader::parse(datagram).unwrap();
    shared.admit_first_flight_at(datagram, &header, remote.parse().unwrap(), now, Some(wall))
}

/// The filter's counters: accepted, malformed, stale, replayed, unauthenticated,
/// over quota, quarantined.
fn counted(shared: &ServerShared) -> [u64; 7] {
    let c = &shared.counters;
    [
        &c.accepted,
        &c.malformed,
        &c.stale,
        &c.replayed,
        &c.unauthenticated,
        &c.over_quota,
        &c.quarantined,
    ]
    .map(|counter| counter.load(Ordering::Relaxed))
}

const CLIENT: &str = "192.0.2.1:50000";

#[test]
fn quota_not_charged_before_sealed1() {
    let alice = UserKey::generate();
    let shared = filter(std::slice::from_ref(&alice), 1, 1, None);
    let now = Instant::now();
    let dcid = [7u8; 16];
    let real = message1(&shared, &alice, W0, PAYLOAD);

    // Alice's message 1 with everything after the hint replaced: nobody can open it,
    // and nobody is charged for it, however often it comes.
    let mut forged = real.clone();
    let tag = forged.len() - 1;
    for round in 0..11u8 {
        forged[tag] = real[tag] ^ (round + 1);
        let sent = datagram(&shared, &forged, &dcid, 0);
        assert_eq!(admit(&shared, &sent, CLIENT, now, W0), Admit::Drop);
    }
    assert_eq!(counted(&shared), [0, 0, 0, 0, 11, 0, 0]);
    assert_eq!(shared.cache.counts(), (0, 0));

    // Opened, but with a payload that is not one: not charged either.
    let unreadable = message1(&shared, &alice, W0, b"\xff");
    let sent = datagram(&shared, &unreadable, &[8; 16], 0);
    assert_eq!(admit(&shared, &sent, CLIENT, now, W0), Admit::Drop);
    assert_eq!(counted(&shared), [0, 1, 0, 0, 11, 0, 0]);

    // Alice's own flight is taken, her one entry.
    let first = datagram(&shared, &real, &dcid, 0);
    assert_eq!(
        admit(&shared, &first, CLIENT, now, W0),
        Admit::FirstFlight { fresh: true }
    );
    assert_eq!(shared.cache.counts(), (1, 1));
    // Sent again by QUIC, it passes and costs nothing more; a copy of the
    // datagram passes as nothing new.
    let again = datagram(&shared, &real, &dcid, 1);
    assert_eq!(
        admit(&shared, &again, CLIENT, now, W0),
        Admit::FirstFlight { fresh: true }
    );
    assert_eq!(
        admit(&shared, &first, CLIENT, now, W0),
        Admit::FirstFlight { fresh: false }
    );
    // From another address it is a replay, not one over her quota.
    assert_eq!(
        admit(&shared, &first, "192.0.2.2:50000", now, W0),
        Admit::Drop
    );
    // Another flight of hers under the connection id on record is not taken: it is
    // counted as a replay, not as one over her quota or the cache's.
    let other = message1(&shared, &alice, W0, PAYLOAD);
    let sent = datagram(&shared, &other, &dcid, 0);
    assert_eq!(admit(&shared, &sent, CLIENT, now, W0), Admit::Drop);
    // Another flight of hers is over the quota.
    let second = message1(&shared, &alice, W0, PAYLOAD);
    let sent = datagram(&shared, &second, &[9; 16], 0);
    assert_eq!(admit(&shared, &sent, CLIENT, now, W0), Admit::Drop);
    assert_eq!(counted(&shared), [1, 1, 0, 2, 11, 1, 0]);
    assert_eq!(shared.counters.overflow.load(Ordering::Relaxed), 0);
    assert_eq!(shared.cache.counts(), (1, 1));
}

#[test]
fn removed_user_entries_expire() {
    let (alice, bob) = (UserKey::generate(), UserKey::generate());
    let shared = filter(&[alice.clone(), bob.clone()], 4, 4, None);
    let now = Instant::now();
    let message = message1(&shared, &alice, W0, PAYLOAD);
    let first = datagram(&shared, &message, &[7; 16], 0);
    assert_eq!(
        admit(&shared, &first, CLIENT, now, W0),
        Admit::FirstFlight { fresh: true }
    );

    // Alice goes. Her entry still keeps her flight from being taken again.
    let users = vec![BudUser::new("bob", bob)];
    *shared.users.write().unwrap() =
        Arc::new(UserIndex::build(users, &shared.keys.public_key()).unwrap());
    assert_eq!(
        admit(&shared, &first, "192.0.2.2:50000", now, W0),
        Admit::Drop
    );
    let fresh = message1(&shared, &alice, W0, PAYLOAD);
    let sent = datagram(&shared, &fresh, &[8; 16], 0);
    assert_eq!(admit(&shared, &sent, CLIENT, now, W0), Admit::Drop);
    assert_eq!(counted(&shared), [1, 0, 0, 1, 1, 0, 0]);
    assert_eq!(shared.cache.counts(), (1, 1));
    // And it expires as any other, with what it counted.
    let later = now + crate::flight::ENTRY_LIFETIME;
    assert_eq!(
        shared.cache.counts_after(later, Some(W0 as u32 + 1_000)),
        (0, 0)
    );
}

#[test]
fn quarantine_at_the_filter() {
    let alice = UserKey::generate();
    let t0 = Instant::now();
    let clock = Arc::new(FakeClock::new(t0, Some(W0)));
    let quarantine = Quarantine::new(t0, Some(W0), Clock::Fake(clock.clone()));
    let shared = filter(std::slice::from_ref(&alice), 16, 16, Some(quarantine));
    let mut dcid = 0u8;
    // A fresh flight of Alice's stamped `timestamp`, at `elapsed` seconds and `wall`
    // on both the caller's clocks and the quarantine's.
    let mut send = |elapsed: u64, wall: u64, timestamp: u64| {
        clock.set(t0 + secs(elapsed), Some(wall));
        dcid += 1;
        let message = message1(&shared, &alice, timestamp, PAYLOAD);
        let sent = datagram(&shared, &message, &[dcid; 16], 0);
        admit(&shared, &sent, CLIENT, t0 + secs(elapsed), wall)
    };
    let quarantined = |shared: &ServerShared| shared.quarantine.as_ref().unwrap().holds();

    assert_eq!(send(240, W0 + 240, W0 + 240), Admit::Drop);
    assert_eq!(send(241, W0 + 240, W0 + 240), Admit::Drop);
    // A stale flight is stale, not quarantined.
    assert_eq!(send(241, W0 + 240, W0 - 1_000), Admit::Drop);
    assert_eq!(counted(&shared), [0, 0, 1, 0, 0, 0, 2]);
    assert!(quarantined(&shared));
    assert_eq!(
        send(241, W0 + 241, W0 + 241),
        Admit::FirstFlight { fresh: true }
    );
    assert!(!quarantined(&shared));
    // Once over, over; but the floor holds for a wall clock that was set back.
    assert_eq!(
        send(250, W0 + 200, W0 + 200),
        Admit::FirstFlight { fresh: true }
    );
    assert_eq!(send(260, W0 + 100, W0 + 100), Admit::Drop);
    assert_eq!(counted(&shared), [2, 0, 1, 0, 0, 0, 3]);

    // Without a quarantine, taken at once.
    let open = filter(std::slice::from_ref(&alice), 16, 16, None);
    let message = message1(&open, &alice, W0, PAYLOAD);
    let sent = datagram(&open, &message, &[1; 16], 0);
    assert_eq!(
        admit(&open, &sent, CLIENT, Instant::now(), W0),
        Admit::FirstFlight { fresh: true }
    );
}

#[test]
fn server_checks_the_limits_of_one_user() {
    let config = |per_user, in_flight| {
        let mut config = crate::BudServerConfig::new(
            rose_core::Endpoint::new("127.0.0.1", 0),
            ServerKeys::generate(),
            vec![BudUser::new("alice", UserKey::generate())],
        )
        .with_replay_cache_per_user(per_user)
        .with_handshakes_per_user(in_flight);
        // Above anything a limit is cut down to, and no error.
        config.replay_cache_capacity = usize::MAX;
        config
    };
    assert!(crate::BudServer::new(config(1024, 64)).is_ok());
    assert!(crate::BudServer::new(config(usize::MAX, usize::MAX)).is_ok());
    assert!(matches!(
        crate::BudServer::new(config(0, 64)),
        Err(Error::Config(_))
    ));
    assert!(matches!(
        crate::BudServer::new(config(1024, 0)),
        Err(Error::Config(_))
    ));
}

#[cfg(feature = "h3")]
#[test]
fn h3_ignores_the_limits_of_the_replay_cache() {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/common/h3");
    let tls =
        rose_core::TlsConfig::from_pem_files(format!("{dir}/leaf.pem"), format!("{dir}/leaf.key"))
            .unwrap();
    let h3 = crate::H3ServerConfig::new(tls, dir, "/sync");
    let mut config = crate::BudServerConfig::new(
        rose_core::Endpoint::new("127.0.0.1", 0),
        ServerKeys::generate(),
        vec![BudUser::new("alice", UserKey::generate())],
    )
    .with_appearance(ServerAppearance::H3(h3))
    .with_replay_cache_per_user(0)
    .with_handshakes_per_user(0);
    config.replay_cache_capacity = 0;
    assert!(crate::BudServer::new(config).is_ok());
}
