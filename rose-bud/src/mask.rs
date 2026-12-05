//! The datagram mask of the stealth skin.
//!
//! Every UDP datagram is XORed with an AES-128 keystream keyed by the deployment mask key
//! and seeded by the datagram's own last 16 bytes (the AEAD tag of its last QUIC packet).
//! The mask adds no bytes:
//!
//! * short-header datagrams: the first 16 bytes are XORed with `AES(MK, sample)`;
//! * long-header datagrams: everything except the last 16 bytes is XORed with AES-128-CTR
//!   whose first counter block is `sample`, so coalesced packet headers are covered too.
//!
//! The first keystream block is the same in both cases, which lets the receiver unmask the
//! first byte before it knows which case applies.

use aes::cipher::{BlockCipherEncrypt, KeyInit};
use aes::{Aes128, Block};

/// Length of the sample at the end of each datagram.
pub(crate) const SAMPLE_LEN: usize = 16;
/// Shortest short-header datagram that can be masked.
pub const MIN_SHORT_DATAGRAM: usize = 32;
/// Shortest long-header datagram that can be masked.
pub const MIN_LONG_DATAGRAM: usize = 48;

/// Number of counter blocks encrypted per AES call.
const BATCH: usize = 8;

/// The shape of a datagram, read from the top bit of its first (unmasked) byte.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Shape {
    Short,
    Long,
}

#[derive(Clone)]
pub(crate) struct Mask {
    cipher: Aes128,
}

impl Mask {
    pub(crate) fn new(key: &[u8; 16]) -> Self {
        Self {
            cipher: Aes128::new(key.into()),
        }
    }

    fn first_block(&self, sample: &[u8]) -> [u8; 16] {
        let mut block = Block::from(<[u8; 16]>::try_from(sample).expect("16-byte sample"));
        self.cipher.encrypt_block(&mut block);
        block.into()
    }

    /// AES-128-CTR with a 128-bit big-endian counter starting at `sample`.
    fn apply_ctr(&self, sample: &[u8], body: &mut [u8]) {
        let mut counter = u128::from_be_bytes(sample.try_into().expect("16-byte sample"));
        for chunk in body.chunks_mut(16 * BATCH) {
            let blocks_needed = chunk.len().div_ceil(16);
            let mut blocks = [Block::default(); BATCH];
            for block in &mut blocks[..blocks_needed] {
                *block = counter.to_be_bytes().into();
                counter = counter.wrapping_add(1);
            }
            self.cipher.encrypt_blocks(&mut blocks[..blocks_needed]);
            for (byte, key) in chunk.iter_mut().zip(blocks.iter().flatten()) {
                *byte ^= key;
            }
        }
    }

    /// Masks one outgoing datagram in place.
    ///
    /// Returns `false`, leaving the datagram untouched, if it is too short to mask; such a
    /// datagram must not be sent.
    pub(crate) fn mask(&self, datagram: &mut [u8]) -> bool {
        let len = datagram.len();
        if len < MIN_SHORT_DATAGRAM {
            return false;
        }
        let long = datagram[0] & 0x80 != 0;
        if long && len < MIN_LONG_DATAGRAM {
            return false;
        }
        let (body, sample) = datagram.split_at_mut(len - SAMPLE_LEN);
        if long {
            self.apply_ctr(sample, body);
        } else {
            let block = self.first_block(sample);
            for (byte, key) in body[..16].iter_mut().zip(block) {
                *byte ^= key;
            }
        }
        true
    }

    /// Unmasks one incoming datagram in place and reports its shape.
    ///
    /// Returns `None` if the datagram is too short to have been produced by [`Mask::mask`];
    /// its contents are then unspecified and it must be dropped.
    pub(crate) fn unmask(&self, datagram: &mut [u8]) -> Option<Shape> {
        let len = datagram.len();
        if len < MIN_SHORT_DATAGRAM {
            return None;
        }
        let (body, sample) = datagram.split_at_mut(len - SAMPLE_LEN);
        let block = self.first_block(sample);
        if (body[0] ^ block[0]) & 0x80 == 0 {
            for (byte, key) in body[..16].iter_mut().zip(block) {
                *byte ^= key;
            }
            Some(Shape::Short)
        } else {
            if len < MIN_LONG_DATAGRAM {
                return None;
            }
            self.apply_ctr(sample, body);
            Some(Shape::Long)
        }
    }
}

#[cfg(test)]
#[path = "../tests/unit/mask.rs"]
mod tests;
