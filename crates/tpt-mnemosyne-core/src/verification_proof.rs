//! The opaque proof a `tpt-logic` verification produced.
//!
//! The core never reads these bytes. It only hashes them, so the proof format
//! stays with `tpt-logic` (see `tpt-mnemosyne-logic`). An entry binds to its proof
//! through [`VerificationProof::digest`], which is what `proof_ref` holds.

use alloc::vec::Vec;

use tpt_mnemosyne_crypto::{sha256, Digest};

/// Opaque proof bytes, as produced by the verifier. The core does not parse them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerificationProof(pub Vec<u8>);

impl VerificationProof {
    /// Wraps proof bytes.
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    /// The bytes, as produced by the verifier.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// SHA-256 of the proof bytes: the value an entry's `proof_ref` must equal.
    pub fn digest(&self) -> Digest {
        sha256(&self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_digest_follows_the_bytes() {
        let a = VerificationProof::new(alloc::vec![1, 2, 3]);
        let b = VerificationProof::new(alloc::vec![1, 2, 3]);
        let c = VerificationProof::new(alloc::vec![1, 2, 4]);
        assert_eq!(a.digest(), b.digest());
        assert_ne!(a.digest(), c.digest());
        assert_eq!(a.as_bytes(), &[1, 2, 3]);
    }
}
