use super::*;
use crate::keys::{ServerKeys, UserKey};

fn users(count: usize) -> Vec<BudUser> {
    (0..count)
        .map(|i| BudUser::new(format!("user{i}"), UserKey::generate()))
        .collect()
}

/// Whether `resolved` is what a lookup of `user`, at `index`, gives.
fn found(resolved: &Resolved, user: &BudUser, index: usize) -> bool {
    bool::from(resolved.found)
        && *resolved.key_bytes() == *user.key.as_bytes()
        && resolved.user as usize == index
}

#[test]
fn user_index_edges() {
    let server = ServerKeys::generate().public_key();
    let stand_in: [u8; 32] = crypto::random_array();
    for count in [1, 2, 3, 4, 5, 8, 9, 100, 10_000] {
        let list = users(count);
        let index = UserIndex::build(list.clone(), &server).unwrap();
        // Half full at most, a power of two.
        assert!(index.bucket_count() * SLOTS >= 2 * count, "{count}");
        assert!(index.bucket_count().is_power_of_two(), "{count}");
        for (position, user) in list.iter().enumerate() {
            let resolved = index.resolve(&user.key.uid(&server), &stand_in);
            assert!(
                found(&resolved, user, position),
                "{count} users, user {position}"
            );
            assert_eq!(index.user(resolved.user).name, user.name);
        }
        // Ids nobody has, the one of zeros that an empty slot holds among them.
        let mut unknown: Vec<[u8; UID_LEN]> = (0..64).map(|_| crypto::random_array()).collect();
        unknown.push([0; UID_LEN]);
        for uid in &unknown {
            let resolved = index.resolve(uid, &stand_in);
            assert!(!bool::from(resolved.found), "{count} users, {uid:?}");
            assert_eq!(*resolved.key_bytes(), stand_in);
        }
    }

    assert!(matches!(
        UserIndex::build(Vec::new(), &server),
        Err(Error::MissingUsers)
    ));
    assert!(matches!(validate(&[], &server), Err(Error::MissingUsers)));
    let mut list = users(3);
    list.push(BudUser::new("again", list[1].key.clone()));
    assert!(matches!(
        UserIndex::build(list.clone(), &server),
        Err(Error::DuplicateUser)
    ));
    assert!(matches!(
        validate(&list, &server),
        Err(Error::DuplicateUser)
    ));
    assert!(validate(&list[..3], &server).is_ok());
}

#[test]
fn user_index_swap() {
    let server = ServerKeys::generate().public_key();
    let stand_in: [u8; 32] = crypto::random_array();
    let list = users(3);
    let old = Arc::new(UserIndex::build(list[..2].to_vec(), &server).unwrap());
    let new = UserIndex::build(list[1..].to_vec(), &server).unwrap();
    let uid = |i: usize| list[i].key.uid(&server);

    // The first user is gone from the new table, the third is new in it.
    assert!(!bool::from(new.resolve(&uid(0), &stand_in).found));
    assert!(found(&new.resolve(&uid(1), &stand_in), &list[1], 0));
    assert!(found(&new.resolve(&uid(2), &stand_in), &list[2], 1));
    // What was found in the old table is still found there, by the same index.
    let resolved = old.resolve(&uid(0), &stand_in);
    assert!(found(&resolved, &list[0], 0));
    drop(new);
    assert_eq!(old.user(resolved.user).name, list[0].name);
    assert!(!bool::from(old.resolve(&uid(2), &stand_in).found));
}
