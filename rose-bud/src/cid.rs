//! Server connection ids: 8 bytes, half random, half a keyed check value.

use aes::Aes128;
use aes::cipher::{BlockCipherEncrypt, KeyInit};
use quinn_proto::{ConnectionId, ConnectionIdGenerator, InvalidCid};
use std::time::Duration;

/// Length of every connection id a Bud server issues.
pub(crate) const SERVER_CID_LEN: usize = 8;
const NONCE_LEN: usize = 4;

/// Recognises connection ids issued by this server process.
///
/// The key is private to the server (it is not derived from the deployment key), so
/// holders of the server public key cannot mint ids that pass the check.
#[derive(Clone)]
pub(crate) struct CidAuthenticator {
    cipher: Aes128,
}

impl CidAuthenticator {
    pub(crate) fn new(key: &[u8; 16]) -> Self {
        Self {
            cipher: Aes128::new(key.into()),
        }
    }

    fn check_value(&self, nonce: &[u8]) -> [u8; SERVER_CID_LEN - NONCE_LEN] {
        let mut block = [0u8; 16];
        block[..NONCE_LEN].copy_from_slice(nonce);
        self.cipher.encrypt_block((&mut block).into());
        let mut out = [0u8; SERVER_CID_LEN - NONCE_LEN];
        out.copy_from_slice(&block[..SERVER_CID_LEN - NONCE_LEN]);
        out
    }

    /// Builds the connection id for a 4-byte nonce.
    pub(crate) fn issue(&self, nonce: [u8; NONCE_LEN]) -> [u8; SERVER_CID_LEN] {
        let mut cid = [0u8; SERVER_CID_LEN];
        cid[..NONCE_LEN].copy_from_slice(&nonce);
        cid[NONCE_LEN..].copy_from_slice(&self.check_value(&nonce));
        cid
    }

    /// Whether `cid` was issued under this key. A random 8-byte value passes with
    /// probability 2^-32; a replayed id always passes, so this is a cheap filter for junk
    /// and not a liveness check.
    pub(crate) fn is_issued(&self, cid: &[u8]) -> bool {
        cid.len() == SERVER_CID_LEN
            && crate::crypto::ct_eq(&self.check_value(&cid[..NONCE_LEN]), &cid[NONCE_LEN..])
    }
}

/// quinn connection id generator for the server endpoint.
pub(crate) struct BudCidGenerator {
    authenticator: CidAuthenticator,
}

impl BudCidGenerator {
    pub(crate) fn new(authenticator: CidAuthenticator) -> Self {
        Self { authenticator }
    }
}

impl ConnectionIdGenerator for BudCidGenerator {
    fn generate_cid(&mut self) -> ConnectionId {
        ConnectionId::new(&self.authenticator.issue(crate::crypto::random_array()))
    }

    /// Always fails, on purpose.
    ///
    /// quinn-proto 0.11.19 calls `validate` in exactly one place (`Endpoint::handle`): for
    /// a short-header packet that matches no connection, a failed validation means "drop
    /// silently" and a successful one means "answer with a stateless reset". A keyed check
    /// cannot tell a replayed old packet from a live one, so the only way to never emit a
    /// stateless reset is to fail unconditionally. The keyed check itself is applied
    /// earlier, in the socket filter.
    fn validate(&self, _cid: &ConnectionId) -> Result<(), InvalidCid> {
        Err(InvalidCid)
    }

    fn cid_len(&self) -> usize {
        SERVER_CID_LEN
    }

    fn cid_lifetime(&self) -> Option<Duration> {
        None
    }
}

#[cfg(test)]
#[path = "../tests/unit/cid.rs"]
mod tests;
