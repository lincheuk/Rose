use super::*;
use crate::keys::UserKey;
use quinn_proto::Side;

const TIMESTAMP: u32 = 1_800_000_000;

/// Makes first flights as the socket filter would record them, each under keys of
/// its own.
struct Flights {
    next: u64,
    user: Arc<BudUser>,
}

impl Flights {
    fn new() -> Self {
        Self {
            next: 1,
            user: Arc::new(BudUser::new("someone", UserKey::generate())),
        }
    }

    /// A flight of the user `uid` stamped `timestamp`, with its ephemeral key and
    /// connection id.
    fn at(&mut self, uid: u8, timestamp: u32) -> (Record<'static>, [u8; 32], [u8; 16]) {
        let n = self.next;
        self.next += 1;
        let mut ephemeral = [0u8; 32];
        ephemeral[..8].copy_from_slice(&n.to_le_bytes());
        let mut dcid = [0xd0u8; INITIAL_DCID_LEN];
        dcid[..8].copy_from_slice(&n.to_le_bytes());
        let record = Record {
            ephemeral,
            dcid,
            message: b"message 1",
            timestamp,
            number: 0,
            flight: Arc::new(Flight::new(
                self.user.clone(),
                Vec::new(),
                BudCipher::Aes128Gcm,
                "192.0.2.1:4433".parse().unwrap(),
            )),
            verified: Box::new(Verified {
                handshake: ServerHandshake::placeholder([uid; UID_LEN]),
                transport_parameters: TransportParameters::read(
                    Side::Server,
                    &mut &[0x0f, 0x00][..],
                )
                .unwrap(),
                settings: Vec::new(),
            }),
        };
        (record, ephemeral, dcid)
    }

    fn of(&mut self, uid: u8) -> (Record<'static>, [u8; 32], [u8; 16]) {
        self.at(uid, TIMESTAMP)
    }
}

/// The wall clock at which every flight stamped [`TIMESTAMP`] has expired.
const LATER: Option<u32> = Some(TIMESTAMP + 1_000);

fn secs(seconds: u64) -> Duration {
    Duration::from_secs(seconds)
}

#[test]
fn per_user_quota_isolates() {
    let cache = ReplayCache::new(8, 100, 3, 3);
    let (mut flights, now) = (Flights::new(), Instant::now());
    let mut insert = |uid| cache.insert(flights.of(uid).0, now, None);
    for _ in 0..3 {
        assert_eq!(insert(1), Inserted::Yes);
    }
    assert_eq!(insert(1), Inserted::UserQuota);
    for _ in 0..3 {
        assert_eq!(insert(2), Inserted::Yes);
    }
    assert_eq!(insert(3), Inserted::Yes);
    assert_eq!(insert(3), Inserted::Yes);
    // Full now. A user at the limit hears about the limit; everybody else that
    // the cache is full.
    assert_eq!(insert(1), Inserted::UserQuota);
    assert_eq!(insert(4), Inserted::Full);
    assert_eq!(cache.counts(), (8, 3));
    cache.check_invariants();

    // Too many waiting to be accepted, after the user's limits.
    let cache = ReplayCache::new(100, 2, 10, 10);
    let mut insert = |uid| cache.insert(flights.of(uid).0, now, None);
    assert_eq!(insert(1), Inserted::Yes);
    assert_eq!(insert(2), Inserted::Yes);
    assert_eq!(insert(3), Inserted::PendingFull);
    cache.check_invariants();
}

#[test]
fn in_flight_quota_releases() {
    let cache = ReplayCache::new(100, 100, 10, 2);
    let (mut flights, now) = (Flights::new(), Instant::now());
    let (first, ephemeral, dcid) = flights.of(1);
    assert_eq!(cache.insert(first, now, None), Inserted::Yes);
    assert_eq!(cache.insert(flights.of(1).0, now, None), Inserted::Yes);
    assert_eq!(
        cache.insert(flights.of(1).0, now, None),
        Inserted::UserInFlight
    );
    // Accepted is still in flight; over is not.
    assert!(cache.begin_accept(&dcid, now).is_some());
    assert_eq!(
        cache.insert(flights.of(1).0, now, None),
        Inserted::UserInFlight
    );
    cache.finish(&ephemeral);
    cache.check_invariants();
    assert_eq!(cache.insert(flights.of(1).0, now, None), Inserted::Yes);
    assert_eq!(
        cache.insert(flights.of(1).0, now, None),
        Inserted::UserInFlight
    );
    // A flight that waited too long to be accepted is over as well.
    let later = now + PENDING_LIFETIME;
    assert_eq!(cache.insert(flights.of(1).0, later, None), Inserted::Yes);
    cache.check_invariants();
    assert_eq!(cache.counts(), (4, 1));
}

#[test]
fn finish_is_idempotent() {
    let cache = ReplayCache::new(100, 100, 10, 10);
    let (mut flights, now) = (Flights::new(), Instant::now());

    // Over by waiting, then finished.
    let (record, waited, _) = flights.of(1);
    assert_eq!(cache.insert(record, now, None), Inserted::Yes);
    let later = now + PENDING_LIFETIME;
    cache.counts_after(later, None);
    cache.finish(&waited);
    cache.check_invariants();

    // Finished twice.
    let (record, twice, dcid) = flights.of(1);
    assert_eq!(cache.insert(record, later, None), Inserted::Yes);
    assert!(cache.begin_accept(&dcid, later).is_some());
    cache.finish(&twice);
    cache.finish(&twice);
    cache.check_invariants();

    // Accepted, expired while its handshake ran, finished late.
    let (record, gone, dcid) = flights.of(1);
    assert_eq!(cache.insert(record, later, None), Inserted::Yes);
    assert!(cache.begin_accept(&dcid, later).is_some());
    assert_eq!(cache.counts_after(later + ENTRY_LIFETIME, LATER), (0, 0));
    cache.finish(&gone);
    cache.finish(&[0xee; 32]);
    cache.check_invariants();
}

#[test]
fn counts_reclaimed_on_expire() {
    let cache = ReplayCache::new(100, 100, 10, 10);
    let (mut flights, now) = (Flights::new(), Instant::now());
    for uid in [1, 1, 1, 2, 2] {
        assert_eq!(cache.insert(flights.of(uid).0, now, None), Inserted::Yes);
    }
    let later = now + ENTRY_LIFETIME;
    // Reading the counts lets nothing go, however old the entries are.
    assert_eq!(cache.counts(), (5, 2));
    // A wall clock that gives no time keeps every entry for another lifetime: one
    // that calls them too old a second later finds them in it still.
    assert_eq!(cache.counts_after(later, None), (5, 2));
    assert_eq!(cache.counts_after(later + secs(1), LATER), (5, 2));
    // So does one that calls the timestamps fresh.
    let again = later + ENTRY_LIFETIME;
    assert_eq!(cache.counts_after(again, Some(TIMESTAMP)), (5, 2));
    cache.check_invariants();
    // Then they go, with what they counted.
    let gone = again + ENTRY_LIFETIME;
    assert_eq!(cache.counts_after(gone, LATER), (0, 0));
    cache.check_invariants();
    // The users can fill their share again.
    for _ in 0..10 {
        assert_eq!(cache.insert(flights.of(1).0, gone, LATER), Inserted::Yes);
    }

    // Expired entries go when the next flight is recorded.
    let cache = ReplayCache::new(100, 100, 10, 10);
    for uid in [1, 2, 2] {
        assert_eq!(cache.insert(flights.of(uid).0, now, None), Inserted::Yes);
    }
    assert_eq!(cache.insert(flights.of(3).0, later, LATER), Inserted::Yes);
    assert_eq!(cache.counts(), (1, 1));
    cache.check_invariants();
}

#[test]
fn duplicates_are_not_recorded() {
    let cache = ReplayCache::new(100, 100, 10, 10);
    let (mut flights, now) = (Flights::new(), Instant::now());
    let (record, ephemeral, dcid) = flights.of(1);
    assert_eq!(cache.insert(record, now, None), Inserted::Yes);
    // The same ephemeral key, or the same connection id, under another flight.
    let (mut same_key, _, _) = flights.of(1);
    same_key.ephemeral = ephemeral;
    assert_eq!(cache.insert(same_key, now, None), Inserted::Duplicate);
    let (mut same_id, _, _) = flights.of(2);
    same_id.dcid = dcid;
    assert_eq!(cache.insert(same_id, now, None), Inserted::Duplicate);
    // Charged to nobody.
    assert_eq!(cache.counts(), (1, 1));
    cache.check_invariants();
}

#[test]
fn invariants_hold_under_churn() {
    // xorshift64, fixed seed: the same sequence every run.
    let mut state = 0x9e37_79b9_7f4a_7c15u64;
    let mut random = move |bound: u64| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state % bound
    };
    let cache = ReplayCache::new(64, 16, 12, 5);
    let mut flights = Flights::new();
    let start = Instant::now();
    let (mut elapsed, mut wall) = (0u64, TIMESTAMP);
    let mut known: Vec<([u8; 32], [u8; 16])> = Vec::new();
    let mut outcomes = [0usize; 6];
    for _ in 0..10_000 {
        let now = start + secs(elapsed);
        match random(10) {
            0..=3 => {
                let uid = random(6) as u8;
                // Stamped up to a window either side of the wall clock.
                let timestamp = wall.wrapping_add(random(241) as u32).wrapping_sub(120);
                let (record, ephemeral, dcid) = flights.at(uid, timestamp);
                let inserted = cache.insert(record, now, Some(wall));
                outcomes[inserted as usize] += 1;
                if inserted == Inserted::Yes {
                    known.push((ephemeral, dcid));
                }
            }
            4 | 5 if !known.is_empty() => {
                let (_, dcid) = known[random(known.len() as u64) as usize];
                let _ = cache.begin_accept(&dcid, now);
            }
            6 | 7 if !known.is_empty() => {
                let (ephemeral, _) = known[random(known.len() as u64) as usize];
                cache.finish(&ephemeral);
            }
            8 => {
                let step = random(30);
                elapsed += step;
                // Now and then the wall clock is set back, or gives no time.
                wall = match random(20) {
                    0 => wall.wrapping_sub(200),
                    _ => wall.wrapping_add(step as u32),
                };
                let gives = random(10) != 0;
                cache.counts_after(start + secs(elapsed), gives.then_some(wall));
            }
            _ => {
                let _ = cache.counts();
            }
        }
        cache.check_invariants();
    }
    // Every outcome but a duplicate came up.
    for (outcome, count) in outcomes.iter().enumerate() {
        assert!(
            outcome == Inserted::Duplicate as usize || *count > 0,
            "{outcomes:?}"
        );
    }
}

#[test]
fn limits_are_clamped() {
    // A user's share above the cache is the cache; handshakes above the share are it.
    let cache = ReplayCache::new(4, 100, 10, 20);
    assert_eq!((cache.per_user, cache.in_flight_per_user), (4, 4));
    let (mut flights, now) = (Flights::new(), Instant::now());
    for _ in 0..4 {
        assert_eq!(cache.insert(flights.of(1).0, now, None), Inserted::Yes);
    }
    assert_eq!(
        cache.insert(flights.of(1).0, now, None),
        Inserted::UserQuota
    );
    let cache = ReplayCache::new(usize::MAX, usize::MAX, 1024, 64);
    assert_eq!((cache.per_user, cache.in_flight_per_user), (1024, 64));
}
