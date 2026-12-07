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
//! Zero dependencies, `no_std` (with `alloc`).

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::vec::Vec;

use tpt_mnemosyne_crypto::merkle::{leaf_hash, verify_consistency, verify_inclusion};
use tpt_mnemosyne_crypto::{Digest, MerkleTree};

/// Entry kind: a decision that was checked by `tpt-logic`.
pub const KIND_DECISION: u16 = 1;
/// Entry kind: a revocation of an earlier capability or decision.
pub const KIND_REVOCATION: u16 = 2;
/// Entry kind: a free-form note. Never verified unless it carries a proof.
pub const KIND_NOTE: u16 = 0;

/// One memory entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MemoryEntry {
    /// Logical clock supplied by the caller. Not wall-clock time.
    pub timestamp: u64,
    /// Entry kind, for example [`KIND_DECISION`].
    pub kind: u16,
    /// Hash of the `tpt-logic` certificate that verified this entry, if any.
    pub proof_ref: Option<Digest>,
    /// The content. Its meaning is set by the kind.
    pub payload: Vec<u8>,
}

impl MemoryEntry {
    /// Creates an entry with no proof. It is unverified until a proof is attached.
    pub fn new(timestamp: u64, kind: u16, payload: Vec<u8>) -> Self {
        Self {
            timestamp,
            kind,
            proof_ref: None,
            payload,
        }
    }

    /// Creates an entry that refers to the certificate that verified it.
    pub fn verified(timestamp: u64, kind: u16, payload: Vec<u8>, proof_ref: Digest) -> Self {
        Self {
            timestamp,
            kind,
            proof_ref: Some(proof_ref),
            payload,
        }
    }

    /// Whether the entry carries a proof reference.
    ///
    /// This only checks that a reference exists. Checking the certificate itself
    /// is the job of `tpt-logic`.
    pub fn is_verified(&self) -> bool {
        self.proof_ref.is_some()
    }

    /// Canonical encoding. Fixed-width big-endian integers and a length-prefixed
    /// payload, so two different entries never encode to the same bytes.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(8 + 2 + 1 + 32 + 8 + self.payload.len());
        out.extend_from_slice(&self.timestamp.to_be_bytes());
        out.extend_from_slice(&self.kind.to_be_bytes());
        match &self.proof_ref {
            None => out.push(0),
            Some(p) => {
                out.push(1);
                out.extend_from_slice(p);
            }
        }
        out.extend_from_slice(&(self.payload.len() as u64).to_be_bytes());
        out.extend_from_slice(&self.payload);
        out
    }

    /// The leaf hash of this entry.
    pub fn leaf(&self) -> Digest {
        leaf_hash(&self.encode())
    }

    /// Decodes the output of [`MemoryEntry::encode`]. Returns `None` if the bytes
    /// are not exactly one canonical encoding.
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let timestamp = u64::from_be_bytes(bytes.get(0..8)?.try_into().ok()?);
        let kind = u16::from_be_bytes(bytes.get(8..10)?.try_into().ok()?);
        let (proof_ref, mut pos) = match *bytes.get(10)? {
            0 => (None, 11),
            1 => {
                let mut p = [0u8; 32];
                p.copy_from_slice(bytes.get(11..43)?);
                (Some(p), 43)
            }
            _ => return None,
        };
        let len = u64::from_be_bytes(bytes.get(pos..pos + 8)?.try_into().ok()?);
        pos += 8;
        let payload = bytes.get(pos..)?;
        if payload.len() as u64 != len {
            return None;
        }
        Some(Self {
            timestamp,
            kind,
            proof_ref,
            payload: payload.to_vec(),
        })
    }
}

/// An append-only log of memory entries, sealed by a Merkle root.
#[derive(Clone, Debug, Default)]
pub struct MemoryLog {
    entries: Vec<MemoryEntry>,
    tree: MerkleTree,
}

impl MemoryLog {
    /// Creates an empty log.
    pub fn new() -> Self {
        Self::default()
    }

    /// Appends an entry and returns its index.
    pub fn append(&mut self, entry: MemoryEntry) -> u64 {
        let leaf = entry.leaf();
        self.entries.push(entry);
        self.tree.push(leaf)
    }

    /// Number of entries.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether the log is empty.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// The entry at `index`.
    pub fn get(&self, index: usize) -> Option<&MemoryEntry> {
        self.entries.get(index)
    }

    /// All entries, in append order.
    pub fn entries(&self) -> &[MemoryEntry] {
        &self.entries
    }

    /// Entries that carry a proof reference. Use these as context for an agent,
    /// so unverified content cannot pass as verified fact.
    pub fn verified_entries(&self) -> impl Iterator<Item = (usize, &MemoryEntry)> {
        self.entries
            .iter()
            .enumerate()
            .filter(|(_, e)| e.is_verified())
    }

    /// The current root. It seals every entry so far.
    pub fn root(&self) -> Digest {
        self.tree.root()
    }

    /// The root the log had when it held `size` entries.
    pub fn root_at(&self, size: usize) -> Option<Digest> {
        self.tree.root_at(size)
    }

    /// Inclusion proof for the entry at `index`, against the current root.
    pub fn prove_inclusion(&self, index: usize) -> Option<Vec<Digest>> {
        self.tree.inclusion_proof(index)
    }

    /// Consistency proof from a log of `old_size` entries to the current log.
    pub fn prove_consistency(&self, old_size: usize) -> Option<Vec<Digest>> {
        self.tree.consistency_proof(old_size)
    }

    /// Consistency proof between two earlier sizes of this log.
    pub fn prove_extension(&self, old_size: usize, new_size: usize) -> Option<Vec<Digest>> {
        self.tree.consistency_proof_between(old_size, new_size)
    }

    /// Inclusion proof for the entry at `index`, against the root of the first `size` entries.
    pub fn prove_inclusion_at(&self, index: usize, size: usize) -> Option<Vec<Digest>> {
        self.tree.inclusion_proof_at(index, size)
    }

    /// Checks that `entry` is at `index` in the log whose root is `root` and size is `size`.
    pub fn verify_entry(
        entry: &MemoryEntry,
        index: u64,
        size: u64,
        proof: &[Digest],
        root: &Digest,
    ) -> bool {
        verify_inclusion(&entry.leaf(), index, size, proof, root)
    }

    /// Checks that the log with root `new_root` and `new_size` entries extends the
    /// log with root `old_root` and `old_size` entries.
    pub fn verify_extension(
        old_size: u64,
        old_root: &Digest,
        new_size: u64,
        new_root: &Digest,
        proof: &[Digest],
    ) -> bool {
        verify_consistency(old_size, new_size, old_root, new_root, proof)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    fn decision(i: u64) -> MemoryEntry {
        MemoryEntry::verified(
            i,
            KIND_DECISION,
            vec![i as u8; (i as usize % 5) + 1],
            [i as u8; 32],
        )
    }

    fn log_of(n: u64) -> MemoryLog {
        let mut log = MemoryLog::new();
        for i in 0..n {
            log.append(decision(i));
        }
        log
    }

    #[test]
    fn append_returns_sequential_indices() {
        let mut log = MemoryLog::new();
        for i in 0..10 {
            assert_eq!(log.append(decision(i)), i);
        }
        assert_eq!(log.len(), 10);
    }

    #[test]
    fn every_entry_has_a_valid_inclusion_proof() {
        let log = log_of(25);
        let root = log.root();
        for i in 0..log.len() {
            let proof = log.prove_inclusion(i).unwrap();
            let entry = log.get(i).unwrap();
            assert!(MemoryLog::verify_entry(entry, i as u64, 25, &proof, &root));
        }
    }

    #[test]
    fn altered_entry_fails_inclusion() {
        let log = log_of(8);
        let root = log.root();
        let proof = log.prove_inclusion(3).unwrap();
        let mut forged = log.get(3).unwrap().clone();
        forged.payload[0] ^= 1;
        assert!(!MemoryLog::verify_entry(&forged, 3, 8, &proof, &root));
        // Stripping the proof reference, to make an entry look unverified or
        // verified differently, also changes the leaf.
        let mut stripped = log.get(3).unwrap().clone();
        stripped.proof_ref = None;
        assert!(!MemoryLog::verify_entry(&stripped, 3, 8, &proof, &root));
    }

    #[test]
    fn history_rewrite_is_detected_by_consistency() {
        let original = log_of(10);
        let old_root = original.root_at(6).unwrap();

        // An attacker rebuilds the log, changing entry 2.
        let mut rewritten = MemoryLog::new();
        for i in 0..10 {
            let e = if i == 2 {
                MemoryEntry::verified(2, KIND_DECISION, vec![0xFF], [0xEE; 32])
            } else {
                decision(i)
            };
            rewritten.append(e);
        }
        let proof = rewritten.prove_consistency(6).unwrap();
        assert!(!MemoryLog::verify_extension(
            6,
            &old_root,
            10,
            &rewritten.root(),
            &proof
        ));

        // The honest log extends its own earlier root.
        let honest = original.prove_consistency(6).unwrap();
        assert!(MemoryLog::verify_extension(6, &old_root, 10, &original.root(), &honest));
    }

    #[test]
    fn truncation_is_detected() {
        let full = log_of(10);
        let old_root = full.root_at(10).unwrap();
        // A log that claims to be shorter than the one we sealed cannot be a
        // consistent extension of it.
        let short = log_of(7);
        let proof = short.prove_consistency(7).unwrap();
        assert!(!MemoryLog::verify_extension(10, &old_root, 7, &short.root(), &proof));
    }

    #[test]
    fn appending_changes_the_root_and_keeps_prefixes() {
        let mut log = log_of(4);
        let before = log.root();
        log.append(decision(4));
        assert_ne!(log.root(), before);
        assert_eq!(log.root_at(4).unwrap(), before);
    }

    #[test]
    fn only_entries_with_a_proof_reference_are_verified() {
        let mut log = MemoryLog::new();
        log.append(MemoryEntry::new(0, KIND_NOTE, b"user said so".to_vec()));
        log.append(decision(1));
        log.append(MemoryEntry::new(2, KIND_DECISION, b"no certificate".to_vec()));
        let verified: Vec<usize> = log.verified_entries().map(|(i, _)| i).collect();
        assert_eq!(verified, vec![1]);
    }

    #[test]
    fn root_is_deterministic() {
        assert_eq!(log_of(17).root(), log_of(17).root());
        assert_eq!(MemoryLog::new().root(), tpt_mnemosyne_crypto::sha256(&[]));
    }

    #[test]
    fn decode_round_trips_and_rejects_malformed_bytes() {
        let verified = decision(3);
        let note = MemoryEntry::new(9, KIND_NOTE, Vec::new());
        for e in [verified, note] {
            assert_eq!(MemoryEntry::decode(&e.encode()), Some(e.clone()));
            let mut extra = e.encode();
            extra.push(0);
            assert_eq!(MemoryEntry::decode(&extra), None, "trailing byte");
            let short = &e.encode()[..e.encode().len() - 1];
            if !e.payload.is_empty() {
                assert_eq!(MemoryEntry::decode(short), None, "truncated");
            }
        }
        let mut bad_flag = MemoryEntry::new(1, KIND_NOTE, vec![1]).encode();
        bad_flag[10] = 2;
        assert_eq!(MemoryEntry::decode(&bad_flag), None);
        assert_eq!(MemoryEntry::decode(&[]), None);
    }

    #[test]
    fn encoding_distinguishes_entries() {
        // Without a length prefix these two would collide.
        let a = MemoryEntry::new(1, KIND_NOTE, vec![1, 2]);
        let b = MemoryEntry::new(1, KIND_NOTE, vec![1, 2, 0]);
        assert_ne!(a.encode(), b.encode());
        assert_ne!(a.leaf(), b.leaf());
    }
}
