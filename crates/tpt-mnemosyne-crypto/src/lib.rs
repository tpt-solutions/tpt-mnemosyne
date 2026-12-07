//! Cryptographic primitives for tpt-mnemosyne: SHA-256 and an RFC 6962 Merkle tree.
//!
//! Zero dependencies, `no_std` (with `alloc`). The SHA-256 implementation is
//! in-house so the licence and supply-chain question does not arise.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod merkle;
pub mod sha256;

pub use merkle::{Digest, MerkleTree};
pub use sha256::sha256;
