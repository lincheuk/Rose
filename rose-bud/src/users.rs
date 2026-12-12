//! The users of a server by their id, found at one and the same cost for every id.
//!
//! A first flight names its user by an 8-byte id, and the server takes that user's
//! key for the rest of message 1, or a stand-in key of its own for an id nobody has
//! ([`crate::noise::ServerHandshake::read_resolved`]). Whoever holds the server
//! public key can send ids of their choice and time the answers, so how the key is
//! found must not depend on whether there is one: a hash map's probe sequence,
//! early return and the reference count of a user found all did, measurably once a
//! server has a thousand users (section 6 of the 1.1 report, F6-1).
//!
//! The table here has buckets of eight slots, and every id has two buckets that
//! are its own. A lookup reads both of them whole, sixteen slots, and picks the key
//! out of them with constant-time selects: the memory it touches and the work it
//! does are the same for an id that is there and one that is not. The user's
//! [`BudUser`] is not touched at all; the caller takes it by the index the lookup
//! returns, and only once message 1 has been opened.

use crate::crypto;
use crate::keys::{ServerPublicKey, UID_LEN};
use crate::listener::BudUser;
use crate::{Error, Result};
use std::sync::Arc;
use subtle::{Choice, ConditionallySelectable, ConstantTimeEq};
use zeroize::{Zeroize, Zeroizing};

/// Slots of a bucket.
const SLOTS: usize = 8;
/// Fresh hash keys tried at one size of the table before it is doubled.
const ATTEMPTS: usize = 8;

/// One user's place: the key as four words, so that a select moves eight bytes at
/// a time, the id, and where the user is in [`UserIndex::users`].
#[derive(Clone, Copy, Default)]
struct Slot {
    key: [u64; 4],
    uid: [u8; UID_LEN],
    user: u32,
    used: u8,
}

/// Eight slots, 384 bytes: six cache lines, and a bucket never shares one.
#[derive(Clone, Default)]
#[repr(C, align(64))]
struct Bucket([Slot; SLOTS]);

/// Every bucket wipes the keys it held as it goes, the ones of a table that was
/// given up while it was built included.
impl Drop for Bucket {
    fn drop(&mut self) {
        for slot in &mut self.0 {
            slot.key.zeroize();
            slot.uid.zeroize();
        }
    }
}

/// What a lookup found: the key to open message 1 with (the stand-in when the id is
/// nobody's), whether the id is somebody's, and whose ([`UserIndex::user`]; zero when
/// nobody's, which means nothing then).
pub(crate) struct Resolved {
    pub(crate) key: Zeroizing<[u64; 4]>,
    pub(crate) found: Choice,
    pub(crate) user: u32,
}

impl Resolved {
    /// The result of a lookup that was done some other way: `key`, or `stand_in`
    /// when there is none.
    #[cfg(test)]
    pub(crate) fn of(key: Option<&[u8; 32]>, stand_in: &[u8; 32]) -> Self {
        Self {
            key: Zeroizing::new(words(key.unwrap_or(stand_in))),
            found: Choice::from(u8::from(key.is_some())),
            user: 0,
        }
    }

    /// The key as the 32 bytes it was made of.
    pub(crate) fn key_bytes(&self) -> Zeroizing<[u8; 32]> {
        let mut bytes = Zeroizing::new([0u8; 32]);
        for (chunk, word) in bytes.chunks_exact_mut(8).zip(self.key.iter()) {
            chunk.copy_from_slice(&word.to_le_bytes());
        }
        bytes
    }
}

/// 32 key bytes as four little-endian words.
fn words(bytes: &[u8; 32]) -> [u64; 4] {
    let mut words = [0u64; 4];
    for (word, chunk) in words.iter_mut().zip(bytes.chunks_exact(8)) {
        let mut eight = [0u8; 8];
        eight.copy_from_slice(chunk);
        *word = u64::from_le_bytes(eight);
    }
    words
}

/// Two rounds of xor-shift and multiplication by an odd number, as in SplitMix64,
/// with the multipliers keyed. Each step is a bijection of `u64`; the shifts carry
/// the high bits of `z` down and the multiplications carry the low bits up, so every
/// bit of the input bears on the high bits of the output, which are the ones a
/// bucket is taken from. (A plain product, whose bits depend only on the input bits
/// at or below them, would leave the high bits of an id out of the high bits that
/// count.) No cryptographic strength is asked of it: the keys are random and kept,
/// and a table is built whatever the ids are.
fn mix(mut z: u64, p: u64, q: u64) -> u64 {
    z = (z ^ (z >> 30)).wrapping_mul(p | 1);
    z = (z ^ (z >> 27)).wrapping_mul(q | 1);
    z ^ (z >> 31)
}

/// The users of a listener by their id.
pub(crate) struct UserIndex {
    /// Random per table, three for each of the two bucket choices.
    keys: [u64; 6],
    /// `64 - log2(buckets)`: a bucket number is the top bits of a hash.
    shift: u32,
    buckets: Box<[Bucket]>,
    users: Vec<Arc<BudUser>>,
}

impl UserIndex {
    /// The table of `users`, whose ids belong to the server key `server_public`.
    /// Fails for an empty list ([`Error::MissingUsers`]) and for two users with one
    /// id ([`Error::DuplicateUser`]).
    pub(crate) fn build(users: Vec<BudUser>, server_public: &ServerPublicKey) -> Result<Self> {
        let uids = checked_uids(&users, server_public)?;
        let users: Vec<Arc<BudUser>> = users.into_iter().map(Arc::new).collect();
        // Half full at most: two choices of eight slots then place everybody with
        // keys that are not unlucky, and the next keys are tried when they are.
        let mut count = users
            .len()
            .div_ceil(SLOTS / 2)
            .max(2)
            .checked_next_power_of_two()
            .ok_or(Error::Config("too many users"))?;
        loop {
            for _ in 0..ATTEMPTS {
                if let Some(index) = Self::place(&users, &uids, count) {
                    return Ok(Self { users, ..index });
                }
            }
            count = count
                .checked_mul(2)
                .ok_or(Error::Config("too many users"))?;
        }
    }

    /// One try at a table of `count` buckets under fresh keys. `None` when some user
    /// finds both of its buckets full; what was built is wiped as it is dropped.
    fn place(users: &[Arc<BudUser>], uids: &[[u8; UID_LEN]], count: usize) -> Option<Self> {
        let random: [u8; 48] = crypto::random_array();
        let mut keys = [0u64; 6];
        for (key, chunk) in keys.iter_mut().zip(random.chunks_exact(8)) {
            let mut eight = [0u8; 8];
            eight.copy_from_slice(chunk);
            *key = u64::from_le_bytes(eight);
        }
        let mut index = Self {
            keys,
            shift: 64 - count.trailing_zeros(),
            buckets: vec![Bucket::default(); count].into_boxed_slice(),
            users: Vec::new(),
        };
        let mut filled = vec![0usize; count];
        for (position, (user, uid)) in users.iter().zip(uids).enumerate() {
            let (b1, b2) = index.buckets_of(uid);
            let bucket = if filled[b2] < filled[b1] { b2 } else { b1 };
            if filled[bucket] == SLOTS {
                return None;
            }
            let slot = &mut index.buckets[bucket].0[filled[bucket]];
            slot.key = words(user.key.as_bytes());
            slot.uid = *uid;
            // `build` made sure that every position fits.
            slot.user = u32::try_from(position).ok()?;
            slot.used = 1;
            filled[bucket] += 1;
        }
        Some(index)
    }

    /// The two buckets of `uid`: two different ones, found without a branch.
    fn buckets_of(&self, uid: &[u8; UID_LEN]) -> (usize, usize) {
        let x = u64::from_le_bytes(*uid);
        let k = &self.keys;
        let b1 = mix(x ^ k[0], k[1], k[2]) >> self.shift;
        let b2 = mix(x ^ k[3], k[4], k[5]) >> self.shift;
        // There are two buckets at least, so the neighbour of a bucket is one.
        let b2 = b2 ^ u64::from(b2.ct_eq(&b1).unwrap_u8());
        (b1 as usize, b2 as usize)
    }

    /// The key of `uid`, or `stand_in` for an id nobody has, at the same cost: both
    /// buckets of the id are read whole and the key is selected in constant time.
    pub(crate) fn resolve(&self, uid: &[u8; UID_LEN], stand_in: &[u8; 32]) -> Resolved {
        let (b1, b2) = self.buckets_of(uid);
        let mut key = Zeroizing::new(words(stand_in));
        let mut user = 0u32;
        let mut found = Choice::from(0);
        for bucket in [b1, b2] {
            for slot in &self.buckets[bucket].0 {
                // An empty slot holds the id of zeros: it must not match that id.
                let hit = slot.used.ct_eq(&1) & slot.uid[..].ct_eq(&uid[..]);
                for (word, own) in key.iter_mut().zip(&slot.key) {
                    word.conditional_assign(own, hit);
                }
                user.conditional_assign(&slot.user, hit);
                found |= hit;
            }
        }
        Resolved { key, found, user }
    }

    /// The user at `index`, as [`UserIndex::resolve`] gave it.
    pub(crate) fn user(&self, index: u32) -> &Arc<BudUser> {
        &self.users[index as usize]
    }

    /// Number of buckets.
    #[cfg(test)]
    fn bucket_count(&self) -> usize {
        self.buckets.len()
    }
}

/// Checks `users` as [`UserIndex::build`] does, without building a table.
pub(crate) fn validate(users: &[BudUser], server_public: &ServerPublicKey) -> Result<()> {
    checked_uids(users, server_public).map(drop)
}

/// The ids of `users`, in their order, once it is clear that there are some, that
/// no two are the same and that each one's position fits a slot.
fn checked_uids(users: &[BudUser], server_public: &ServerPublicKey) -> Result<Vec<[u8; UID_LEN]>> {
    if users.is_empty() {
        return Err(Error::MissingUsers);
    }
    if u32::try_from(users.len()).is_err() {
        return Err(Error::Config("too many users"));
    }
    let uids: Vec<[u8; UID_LEN]> = users
        .iter()
        .map(|user| user.key.uid(server_public))
        .collect();
    let mut sorted = uids.clone();
    sorted.sort_unstable();
    if sorted.windows(2).any(|pair| pair[0] == pair[1]) {
        return Err(Error::DuplicateUser);
    }
    Ok(uids)
}

#[cfg(test)]
#[path = "../tests/unit/users.rs"]
mod tests;
