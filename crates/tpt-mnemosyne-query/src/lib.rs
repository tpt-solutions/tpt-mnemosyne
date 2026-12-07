//! Capability-scoped queries over a `tpt-mnemosyne` log, and agent context.
//!
//! Two rules are enforced here:
//!
//! 1. **Capability scope.** A query runs inside a [`ReadCapability`]: a set of entry
//!    kinds and a time window. A query that asks for a kind outside the capability
//!    is refused. Results are never widened beyond it.
//! 2. **Context only from verified, sealed history.** [`build_context`] reads only
//!    entries that the seal covers, and only entries that carry a proof reference.
//!    Each item is checked against the seal before it is returned. If the log no
//!    longer matches the seal, nothing is returned. Unverified notes never enter an
//!    agent's context, even if the caller asks for them.
//!
//! Every returned [`Hit`] carries an inclusion proof, so a caller can check each
//! item against a root it trusts without the rest of the log.
//!
//! Zero dependencies beyond the core crates. Proof generation is O(n) per hit.

use tpt_mnemosyne_core::{MemoryEntry, MemoryLog};
use tpt_mnemosyne_crypto::Digest;

/// Permission to read entries of some kinds within a time window.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReadCapability {
    kinds: Vec<u16>,
    window: (u64, u64),
}

impl ReadCapability {
    /// Grants read access to `kinds` for timestamps in `window` (inclusive).
    pub fn new(kinds: &[u16], window: (u64, u64)) -> Self {
        let mut kinds = kinds.to_vec();
        kinds.sort_unstable();
        kinds.dedup();
        Self { kinds, window }
    }

    pub fn allows_kind(&self, kind: u16) -> bool {
        self.kinds.binary_search(&kind).is_ok()
    }

    pub fn allows_time(&self, timestamp: u64) -> bool {
        timestamp >= self.window.0 && timestamp <= self.window.1
    }
}

/// A query. Every field is an extra filter on top of the capability.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Query {
    /// Only these kinds. Each must be granted by the capability.
    pub kinds: Option<Vec<u16>>,
    /// Only timestamps in this window (inclusive).
    pub window: Option<(u64, u64)>,
    /// Only entries with a proof reference.
    pub verified_only: bool,
    /// Only entries whose payload contains this byte string.
    pub payload_contains: Option<Vec<u8>>,
}

/// A checkpoint's size and root. Build it from a verified checkpoint.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Seal {
    pub size: u64,
    pub root: Digest,
}

/// One result: the entry, its position, and its inclusion proof.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Hit {
    pub index: u64,
    pub entry: MemoryEntry,
    /// Proof against the root of the tree of `size` entries that `proof_size` names.
    pub proof: Vec<Digest>,
    /// Number of entries in the tree the proof is against.
    pub proof_size: u64,
}

/// Errors from queries and context building.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QueryError {
    /// The query asks for a kind the capability does not grant.
    KindNotGranted(u16),
    /// The log does not match the seal: it is shorter, or its history differs.
    SealMismatch,
    /// An entry inside the seal failed its inclusion proof. This should not happen
    /// for a log that matches its seal, and it is reported rather than hidden.
    ProofFailed(u64),
}

impl std::fmt::Display for QueryError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            QueryError::KindNotGranted(k) => write!(f, "kind {k} is not granted to this capability"),
            QueryError::SealMismatch => f.write_str("log does not match the seal"),
            QueryError::ProofFailed(i) => write!(f, "entry {i} failed its inclusion proof"),
        }
    }
}

impl std::error::Error for QueryError {}

fn check_kinds(cap: &ReadCapability, q: &Query) -> Result<(), QueryError> {
    if let Some(kinds) = &q.kinds {
        for &k in kinds {
            if !cap.allows_kind(k) {
                return Err(QueryError::KindNotGranted(k));
            }
        }
    }
    Ok(())
}

fn matches(cap: &ReadCapability, q: &Query, entry: &MemoryEntry) -> bool {
    if !cap.allows_kind(entry.kind) || !cap.allows_time(entry.timestamp) {
        return false;
    }
    if let Some(kinds) = &q.kinds {
        if !kinds.contains(&entry.kind) {
            return false;
        }
    }
    if let Some((from, to)) = q.window {
        if entry.timestamp < from || entry.timestamp > to {
            return false;
        }
    }
    if q.verified_only && !entry.is_verified() {
        return false;
    }
    if let Some(needle) = &q.payload_contains {
        if !contains(&entry.payload, needle) {
            return false;
        }
    }
    true
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    needle.is_empty() || haystack.windows(needle.len()).any(|w| w == needle)
}

/// Runs a query over the whole log. Proofs are against the current root.
pub fn search(log: &MemoryLog, cap: &ReadCapability, q: &Query) -> Result<Vec<Hit>, QueryError> {
    check_kinds(cap, q)?;
    let size = log.len();
    let mut hits = Vec::new();
    for (i, entry) in log.entries().iter().enumerate() {
        if matches(cap, q, entry) {
            let proof = log.prove_inclusion(i).ok_or(QueryError::ProofFailed(i as u64))?;
            hits.push(Hit {
                index: i as u64,
                entry: entry.clone(),
                proof,
                proof_size: size as u64,
            });
        }
    }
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
) -> Result<Vec<Hit>, QueryError> {
    check_kinds(cap, q)?;
    if (log.len() as u64) < seal.size || log.root_at(seal.size as usize) != Some(seal.root) {
        return Err(QueryError::SealMismatch);
    }
    let mut verified_q = q.clone();
    verified_q.verified_only = true;

    let mut hits = Vec::new();
    for (i, entry) in log.entries()[..seal.size as usize].iter().enumerate() {
        if !matches(cap, &verified_q, entry) {
            continue;
        }
        let index = i as u64;
        let proof = log
            .prove_inclusion_at(i, seal.size as usize)
            .ok_or(QueryError::ProofFailed(index))?;
        if !MemoryLog::verify_entry(entry, index, seal.size, &proof, &seal.root) {
            return Err(QueryError::ProofFailed(index));
        }
        hits.push(Hit {
            index,
            entry: entry.clone(),
            proof,
            proof_size: seal.size,
        });
    }
    Ok(hits)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tpt_mnemosyne_core::{KIND_DECISION, KIND_NOTE, KIND_REVOCATION};

    fn history() -> MemoryLog {
        let mut log = MemoryLog::new();
        // Indices 0..12: decisions at even indices with a proof, notes at odd indices.
        for i in 0..12u64 {
            let e = if i % 2 == 0 {
                MemoryEntry::verified(i * 10, KIND_DECISION, format!("route {i}").into_bytes(), [i as u8; 32])
            } else {
                MemoryEntry::new(i * 10, KIND_NOTE, format!("user said {i}").into_bytes())
            };
            log.append(e);
        }
        log.append(MemoryEntry::verified(120, KIND_REVOCATION, b"revoke".to_vec(), [9; 32]));
        log
    }

    fn all_granted() -> ReadCapability {
        ReadCapability::new(&[KIND_NOTE, KIND_DECISION, KIND_REVOCATION], (0, u64::MAX))
    }

    fn seal_of(log: &MemoryLog, size: usize) -> Seal {
        Seal {
            size: size as u64,
            root: log.root_at(size).unwrap(),
        }
    }

    #[test]
    fn search_filters_by_kind_window_and_payload() {
        let log = history();
        let cap = all_granted();
        let hits = search(&log, &cap, &Query { kinds: Some(vec![KIND_DECISION]), ..Default::default() }).unwrap();
        assert_eq!(hits.len(), 6);
        let hits = search(&log, &cap, &Query { window: Some((30, 50)), ..Default::default() }).unwrap();
        assert_eq!(hits.iter().map(|h| h.index).collect::<Vec<_>>(), vec![3, 4, 5]);
        let hits = search(
            &log,
            &cap,
            &Query {
                payload_contains: Some(b"said 7".to_vec()),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].index, 7);
    }

    #[test]
    fn every_search_hit_proves_against_the_current_root() {
        let log = history();
        let root = log.root();
        for hit in search(&log, &all_granted(), &Query::default()).unwrap() {
            assert!(MemoryLog::verify_entry(&hit.entry, hit.index, hit.proof_size, &hit.proof, &root));
        }
    }

    #[test]
    fn capability_refuses_kinds_it_does_not_grant() {
        let log = history();
        let cap = ReadCapability::new(&[KIND_DECISION], (0, u64::MAX));
        let err = search(&log, &cap, &Query { kinds: Some(vec![KIND_NOTE]), ..Default::default() }).unwrap_err();
        assert_eq!(err, QueryError::KindNotGranted(KIND_NOTE));
        // Without an explicit kind filter, results are limited to the granted kinds.
        let hits = search(&log, &cap, &Query::default()).unwrap();
        assert!(hits.iter().all(|h| h.entry.kind == KIND_DECISION));
    }

    #[test]
    fn capability_window_limits_results_even_when_the_query_is_wider() {
        let log = history();
        let cap = ReadCapability::new(&[KIND_NOTE, KIND_DECISION], (20, 40));
        let hits = search(&log, &cap, &Query { window: Some((0, u64::MAX)), ..Default::default() }).unwrap();
        assert_eq!(hits.iter().map(|h| h.index).collect::<Vec<_>>(), vec![2, 3, 4]);
    }

    #[test]
    fn context_contains_only_verified_entries_inside_the_seal() {
        let log = history(); // 13 entries
        let seal = seal_of(&log, 10);
        let ctx = build_context(&log, seal, &all_granted(), &Query::default()).unwrap();
        // Indices 0..10 inside the seal, verified ones only: 0,2,4,6,8.
        assert_eq!(ctx.iter().map(|h| h.index).collect::<Vec<_>>(), vec![0, 2, 4, 6, 8]);
        assert!(ctx.iter().all(|h| h.entry.is_verified()));
        for hit in &ctx {
            assert!(MemoryLog::verify_entry(&hit.entry, hit.index, seal.size, &hit.proof, &seal.root));
        }
    }

    #[test]
    fn context_ignores_verified_only_false_and_never_admits_notes() {
        let log = history();
        let seal = seal_of(&log, 13);
        let q = Query { verified_only: false, ..Default::default() };
        let ctx = build_context(&log, seal, &all_granted(), &q).unwrap();
        assert!(ctx.iter().all(|h| h.entry.is_verified()));
        assert!(!ctx.iter().any(|h| h.entry.kind == KIND_NOTE));
    }

    #[test]
    fn context_refuses_a_log_that_no_longer_matches_the_seal() {
        let log = history();
        let seal = seal_of(&log, 10);
        // A rewritten copy of the same history, with entry 4 altered.
        let mut rewritten = MemoryLog::new();
        for (i, e) in log.entries().iter().enumerate() {
            if i == 4 {
                rewritten.append(MemoryEntry::verified(40, KIND_DECISION, b"forged".to_vec(), [7; 32]));
            } else {
                rewritten.append(e.clone());
            }
        }
        assert_eq!(
            build_context(&rewritten, seal, &all_granted(), &Query::default()),
            Err(QueryError::SealMismatch)
        );
    }

    #[test]
    fn context_refuses_a_log_shorter_than_the_seal() {
        let log = history();
        let seal = seal_of(&log, 13);
        let short = {
            let mut s = MemoryLog::new();
            for e in &log.entries()[..8] {
                s.append(e.clone());
            }
            s
        };
        assert_eq!(
            build_context(&short, seal, &all_granted(), &Query::default()),
            Err(QueryError::SealMismatch)
        );
    }

    #[test]
    fn context_respects_the_capability_window() {
        let log = history();
        let seal = seal_of(&log, 13);
        let cap = ReadCapability::new(&[KIND_DECISION, KIND_REVOCATION], (50, 120));
        let ctx = build_context(&log, seal, &cap, &Query::default()).unwrap();
        assert_eq!(ctx.iter().map(|h| h.index).collect::<Vec<_>>(), vec![6, 8, 10, 12]);
        let ctx = build_context(&log, seal, &cap, &Query { kinds: Some(vec![KIND_REVOCATION]), ..Default::default() }).unwrap();
        assert_eq!(ctx.iter().map(|h| h.index).collect::<Vec<_>>(), vec![12]);
    }
}
