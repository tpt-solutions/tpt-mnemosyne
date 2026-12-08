//! Append-only, Merkle-sealed memory log for AI agents.
//!
//! - Entries can only be appended. There is no update or delete operation.
//! - Each entry's canonical encoding is hashed into a Merkle tree. The root seals
//!   the whole history.
//! - Anyone holding a root can check an entry (inclusion proof), or check that a
//!   newer root extends an older one (consistency proof). Rewritten or truncated
//!   history fails the second check.
//! - An entry is *verified* only if it carries a proof reference (a hash of the
//!   `tpt-logic` certificate that allowed the decision). Unverified entries are
//!   stored but must not be treated as facts.
//!
//! Zero dependencies beyond `tpt-mnemosyne-crypto`, `no_std` (with `alloc`).
//!
//! # Example
//!
//! ```
//! use tpt_mnemosyne_core::{AgentId, MemoryEntry, MemoryLog, SessionId, KIND_NOTE};
//!
//! let mut log = MemoryLog::new();
//! let entry = MemoryEntry::new(1, AgentId([1; 32]), SessionId([2; 16]), KIND_NOTE, b"hello".to_vec());
//! let index = log.append(entry);
//!
//! // A proof that entry `index` is in the log, checkable without the rest of the log.
//! let proof = log.prove(index as usize).unwrap();
//! assert!(proof.verify());
//! ```

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

pub mod memory_entry;
pub mod memory_log;
pub mod payload_seal;
pub mod proof;
pub mod verification_proof;

pub use memory_entry::{
    AgentId, MemoryEntry, SessionId, KIND_DECISION, KIND_NOTE, KIND_REVOCATION,
};
pub use memory_log::MemoryLog;
pub use payload_seal::{PayloadSeal, Plaintext};
pub use proof::MemoryProof;
pub use verification_proof::VerificationProof;
