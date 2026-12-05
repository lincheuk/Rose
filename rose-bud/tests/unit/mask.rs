use super::*;
use ctr::cipher::{KeyIvInit, StreamCipher};

fn data(len: usize, seed: u8, first: u8) -> Vec<u8> {
    let mut out: Vec<u8> = (0..len)
        .map(|i| (i as u8).wrapping_mul(37).wrapping_add(seed))
        .collect();
    out[0] = first;
    out
}

#[test]
fn round_trip_for_every_length() {
    let mask = Mask::new(&[0x42; 16]);
    for len in MIN_SHORT_DATAGRAM..=1500 {
        let plain = data(len, len as u8, 0x40 | (len as u8 & 0x3f));
        let mut wire = plain.clone();
        assert!(mask.mask(&mut wire));
        assert_eq!(mask.unmask(&mut wire), Some(Shape::Short), "length {len}");
        assert_eq!(wire, plain);
    }
    for len in MIN_LONG_DATAGRAM..=1500 {
        let plain = data(len, len as u8, 0xc0 | (len as u8 & 0x3f));
        let mut wire = plain.clone();
        assert!(mask.mask(&mut wire));
        assert_eq!(mask.unmask(&mut wire), Some(Shape::Long), "length {len}");
        assert_eq!(wire, plain);
    }
}

#[test]
fn coverage_of_the_mask() {
    let mask = Mask::new(&[0x42; 16]);

    // Short header: exactly the first 16 bytes change, by AES(MK, last 16 bytes).
    let plain = data(200, 1, 0x41);
    let mut wire = plain.clone();
    assert!(mask.mask(&mut wire));
    assert_eq!(wire[16..], plain[16..]);
    let block = mask.first_block(&plain[184..]);
    for i in 0..16 {
        assert_eq!(wire[i], plain[i] ^ block[i]);
    }

    // Long header: everything but the last 16 bytes changes, by AES-128-CTR with a
    // big-endian 128-bit counter that starts at the last 16 bytes.
    let plain = data(1200, 2, 0xc3);
    let mut wire = plain.clone();
    assert!(mask.mask(&mut wire));
    assert_eq!(wire[1184..], plain[1184..]);
    let mut reference = plain[..1184].to_vec();
    let start: &[u8; 16] = plain[1184..].try_into().unwrap();
    let mut ctr = ctr::Ctr128BE::<Aes128>::new((&[0x42u8; 16]).into(), start.into());
    ctr.apply_keystream(&mut reference);
    assert_eq!(wire[..1184], reference[..]);
    // Both shapes share the first keystream block, which is how the receiver can tell
    // them apart before it knows which one it has.
    let block = mask.first_block(&plain[1184..]);
    assert_eq!(wire[0], plain[0] ^ block[0]);
}

#[test]
fn counter_wraps_like_a_128_bit_integer() {
    let mask = Mask::new(&[9; 16]);
    let mut plain = data(400, 3, 0xc0);
    plain[384..].fill(0xff);
    let mut wire = plain.clone();
    assert!(mask.mask(&mut wire));
    let mut reference = plain[..384].to_vec();
    let mut ctr = ctr::Ctr128BE::<Aes128>::new((&[9u8; 16]).into(), (&[0xffu8; 16]).into());
    ctr.apply_keystream(&mut reference);
    assert_eq!(wire[..384], reference[..]);
    assert_eq!(mask.unmask(&mut wire), Some(Shape::Long));
    assert_eq!(wire, plain);
}

#[test]
fn too_short_datagrams() {
    let mask = Mask::new(&[1; 16]);
    for len in 1..MIN_SHORT_DATAGRAM {
        let plain = data(len, 0, 0x40);
        let mut wire = plain.clone();
        assert!(!mask.mask(&mut wire), "length {len}");
        assert_eq!(wire, plain, "an unmaskable datagram is left untouched");
        assert_eq!(mask.unmask(&mut wire), None);
    }
    assert!(!mask.mask(&mut []));
    assert_eq!(mask.unmask(&mut []), None);
    // A long header needs 48 bytes.
    for len in MIN_SHORT_DATAGRAM..MIN_LONG_DATAGRAM {
        let plain = data(len, 0, 0xc0);
        let mut wire = plain.clone();
        assert!(!mask.mask(&mut wire), "length {len}");
        assert_eq!(wire, plain);
    }
    // Something that unmasks to a long header but is shorter than 48 bytes is refused.
    let mut refused = 0;
    for seed in 0..=255u8 {
        let mut wire = data(40, seed, seed);
        if mask.unmask(&mut wire).is_none() {
            refused += 1;
        }
    }
    assert!((64..192).contains(&refused), "{refused}");
}

#[test]
fn masked_bytes_depend_on_key_and_sample() {
    let plain = data(100, 5, 0x40);
    let mut a = plain.clone();
    let mut b = plain.clone();
    assert!(Mask::new(&[1; 16]).mask(&mut a));
    assert!(Mask::new(&[2; 16]).mask(&mut b));
    assert_ne!(a[..16], b[..16]);

    let mut other = plain.clone();
    other[99] ^= 1;
    let mut c = other.clone();
    assert!(Mask::new(&[1; 16]).mask(&mut c));
    assert_ne!(a[..16], c[..16]);
}
