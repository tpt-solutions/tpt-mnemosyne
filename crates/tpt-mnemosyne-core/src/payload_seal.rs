//! The encryption seam for entry payloads.
//!
//! Payloads pass through a [`PayloadSeal`] before they are stored. In v0.1.0 the
//! only implementation is [`Plaintext`], which does nothing. The seam is here so
//! that encryption can be added later without changing the entry layout or the
//! Merkle structure. Crypto-shredding (Phase 5) builds on this seam.
//!
//! The seal must be deterministic if the same entry is to produce the same leaf
//! hash each time. A randomised cipher therefore needs a nonce recorded in the payload.

use alloc::vec::Vec;

/// Transforms payload bytes on the way into the log, and back out.
pub trait PayloadSeal {
    /// Turns plaintext into the bytes that are stored.
    fn seal(&self, plaintext: &[u8]) -> Vec<u8>;

    /// Recovers the plaintext. Returns `None` if the bytes cannot be opened.
    fn open(&self, sealed: &[u8]) -> Option<Vec<u8>>;
}

/// The v0.1.0 seal: stores payloads as they are.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Plaintext;

impl PayloadSeal for Plaintext {
    fn seal(&self, plaintext: &[u8]) -> Vec<u8> {
        plaintext.to_vec()
    }

    fn open(&self, sealed: &[u8]) -> Option<Vec<u8>> {
        Some(sealed.to_vec())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A toy reversible seal, to show the trait can carry a transformation.
    struct XorSeal(u8);

    impl PayloadSeal for XorSeal {
        fn seal(&self, p: &[u8]) -> Vec<u8> {
            p.iter().map(|b| b ^ self.0).collect()
        }
        fn open(&self, s: &[u8]) -> Option<Vec<u8>> {
            Some(s.iter().map(|b| b ^ self.0).collect())
        }
    }

    #[test]
    fn plaintext_is_the_identity() {
        let p = b"case note";
        assert_eq!(Plaintext.open(&Plaintext.seal(p)).unwrap(), p);
    }

    #[test]
    fn a_transforming_seal_round_trips_and_changes_the_stored_bytes() {
        let s = XorSeal(0x5a);
        let stored = s.seal(b"case note");
        assert_ne!(stored, b"case note");
        assert_eq!(s.open(&stored).unwrap(), b"case note");
    }
}
