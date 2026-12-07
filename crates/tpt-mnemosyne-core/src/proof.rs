//! Self-contained proofs that an entry is in a sealed log.

use alloc::vec::Vec;

use tpt_mnemosyne_crypto::merkle_tree::verify_inclusion;
use tpt_mnemosyne_crypto::Digest;

use crate::memory_entry::MemoryEntry;

/// A proof that one entry sits at `index` in a log of `tree_size` entries whose
/// Merkle root is `merkle_root`.
///
/// The proof carries everything needed to check it: the entry, its position, the
/// sibling hashes (`merkle_path`), and the size and root it is checked against.
/// Checking it needs no log and no store.
///
/// The root does not commit to `tree_size` by itself. Compare `tree_size` and
/// `merkle_root` with a signed checkpoint before relying on the result (see
/// `tpt-mnemosyne-query`'s proof verification).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MemoryProof {
    /// Position of the entry in the log.
    pub index: u64,
    /// The entry being proved.
    pub entry: MemoryEntry,
    /// Sibling hashes from the leaf up to the root.
    pub merkle_path: Vec<Digest>,
    /// Number of entries in the tree the proof is against.
    pub tree_size: u64,
    /// Expected root of the tree of `tree_size` entries.
    pub merkle_root: Digest,
}

impl MemoryProof {
    /// Returns `true` if the entry is at `index` in the tree of `tree_size` entries
    /// with root `merkle_root`.
    pub fn verify(&self) -> bool {
        verify_inclusion(
            &self.entry.leaf(),
            self.index,
            self.tree_size,
            &self.merkle_path,
            &self.merkle_root,
        )
    }
}
