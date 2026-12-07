//! The append-only, Merkle-sealed log of memory entries.

use alloc::vec::Vec;

use tpt_mnemosyne_crypto::merkle_tree::{verify_consistency, verify_inclusion};
use tpt_mnemosyne_crypto::{Digest, MerkleTree};

use crate::memory_entry::MemoryEntry;
use crate::proof::MemoryProof;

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

    /// A self-contained proof for the entry at `index`, against the current root.
    pub fn prove(&self, index: usize) -> Option<MemoryProof> {
        let entry = self.entries.get(index)?.clone();
        Some(MemoryProof {
            index: index as u64,
            entry,
            merkle_path: self.tree.inclusion_proof(index)?,
            tree_size: self.len() as u64,
            merkle_root: self.root(),
        })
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
    use crate::memory_entry::{AgentId, SessionId, KIND_DECISION, KIND_NOTE};
    use alloc::vec;

    const AGENT: AgentId = AgentId([7; 32]);
    const SESSION: SessionId = SessionId([9; 16]);

    fn decision(i: u64) -> MemoryEntry {
        MemoryEntry::verified(
            i,
            AGENT,
            SESSION,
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
    fn memory_proof_verifies_on_its_own_and_fails_when_altered() {
        let log = log_of(13);
        for i in 0..log.len() {
            let proof = log.prove(i).unwrap();
            assert!(proof.verify());
            assert_eq!(proof.tree_size, 13);
            assert_eq!(proof.merkle_root, log.root());
        }
        let mut forged = log.prove(5).unwrap();
        forged.entry.payload[0] ^= 1;
        assert!(!forged.verify());
        let mut moved = log.prove(5).unwrap();
        moved.index = 6;
        assert!(!moved.verify());
        assert!(log.prove(13).is_none());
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
        // Changing the author changes the leaf too.
        let mut reassigned = log.get(3).unwrap().clone();
        reassigned.agent_id = AgentId([1; 32]);
        assert!(!MemoryLog::verify_entry(&reassigned, 3, 8, &proof, &root));
    }

    #[test]
    fn history_rewrite_is_detected_by_consistency() {
        let original = log_of(10);
        let old_root = original.root_at(6).unwrap();

        // An attacker rebuilds the log, changing entry 2.
        let mut rewritten = MemoryLog::new();
        for i in 0..10 {
            let e = if i == 2 {
                MemoryEntry::verified(2, AGENT, SESSION, KIND_DECISION, vec![0xFF], [0xEE; 32])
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
        assert!(MemoryLog::verify_extension(
            6,
            &old_root,
            10,
            &original.root(),
            &honest
        ));
    }

    #[test]
    fn truncation_is_detected() {
        let full = log_of(10);
        let old_root = full.root_at(10).unwrap();
        // A log that claims to be shorter than the one we sealed cannot be a
        // consistent extension of it.
        let short = log_of(7);
        let proof = short.prove_consistency(7).unwrap();
        assert!(!MemoryLog::verify_extension(
            10,
            &old_root,
            7,
            &short.root(),
            &proof
        ));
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
        log.append(MemoryEntry::new(
            0,
            AGENT,
            SESSION,
            KIND_NOTE,
            b"user said so".to_vec(),
        ));
        log.append(decision(1));
        log.append(MemoryEntry::new(
            2,
            AGENT,
            SESSION,
            KIND_DECISION,
            b"no certificate".to_vec(),
        ));
        let verified: Vec<usize> = log.verified_entries().map(|(i, _)| i).collect();
        assert_eq!(verified, vec![1]);
    }

    #[test]
    fn root_is_deterministic() {
        assert_eq!(log_of(17).root(), log_of(17).root());
        assert_eq!(MemoryLog::new().root(), tpt_mnemosyne_crypto::sha256(&[]));
    }
}
