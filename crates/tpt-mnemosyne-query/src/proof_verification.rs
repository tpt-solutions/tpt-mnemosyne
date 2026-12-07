//! Independent verification of memory proofs.
//!
//! A proof is checked against a [`Seal`] taken from a trusted, signed checkpoint.
//! Nothing here touches a store or a log, so an external auditor can run it with
//! only the proof and the checkpoint.

use tpt_mnemosyne_core::MemoryProof;

use crate::Seal;

/// Returns `true` if `proof` shows its entry is in the sealed log.
///
/// The proof must name the same size and root as the seal, and its Merkle path
/// must reproduce that root. Checking the size is what stops a valid path from one
/// log size being accepted for another.
pub fn verify_against_seal(proof: &MemoryProof, seal: &Seal) -> bool {
    proof.tree_size == seal.size && proof.merkle_root == seal.root && proof.verify()
}
