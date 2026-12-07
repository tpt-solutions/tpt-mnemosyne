//! Query execution: capability-checked search and seal-bound context building.

use alloc::vec::Vec;

use tpt_mnemosyne_core::{MemoryLog, MemoryProof};

use crate::{check_grant, matches, Query, QueryError, ReadCapability, Seal};

/// Runs a query over the whole log. Proofs are against the current root.
///
/// Results are in timestamp order, with log order breaking ties.
pub fn search(
    log: &MemoryLog,
    cap: &ReadCapability,
    q: &Query,
) -> Result<Vec<MemoryProof>, QueryError> {
    check_grant(cap, q)?;
    let mut hits = Vec::new();
    for (i, entry) in log.entries().iter().enumerate() {
        if matches(cap, q, entry) {
            let proof = log.prove(i).ok_or(QueryError::ProofFailed(i as u64))?;
            hits.push(proof);
        }
    }
    hits.sort_by_key(|p| p.entry.timestamp);
    Ok(hits)
}

/// Builds an agent's context from the history covered by `seal`.
///
/// - The log must match the seal: its first `seal.size` entries must have root `seal.root`.
///   Otherwise [`QueryError::SealMismatch`].
/// - Only entries inside the seal are read. Entries appended after it are not
///   trusted until a newer checkpoint covers them.
/// - Only verified entries (with a proof reference) are included, whatever the query says.
/// - Every item is checked against the seal before it is returned.
pub fn build_context(
    log: &MemoryLog,
    seal: Seal,
    cap: &ReadCapability,
    q: &Query,
) -> Result<Vec<MemoryProof>, QueryError> {
    check_grant(cap, q)?;
    if (log.len() as u64) < seal.size || log.root_at(seal.size as usize) != Some(seal.root) {
        return Err(QueryError::SealMismatch);
    }
    let mut verified_q = q.clone();
    verified_q
        .content_filter
        .get_or_insert_with(Default::default)
        .verified_only = true;

    let mut hits = Vec::new();
    for (i, entry) in log.entries()[..seal.size as usize].iter().enumerate() {
        if !matches(cap, &verified_q, entry) {
            continue;
        }
        let index = i as u64;
        let merkle_path = log
            .prove_inclusion_at(i, seal.size as usize)
            .ok_or(QueryError::ProofFailed(index))?;
        let proof = MemoryProof {
            index,
            entry: entry.clone(),
            merkle_path,
            tree_size: seal.size,
            merkle_root: seal.root,
        };
        if !proof.verify() {
            return Err(QueryError::ProofFailed(index));
        }
        hits.push(proof);
    }
    hits.sort_by_key(|p| p.entry.timestamp);
    Ok(hits)
}
