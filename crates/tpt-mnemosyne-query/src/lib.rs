//! Capability-scoped queries over a `tpt-mnemosyne` log, and agent context.
//!
//! Three rules are enforced here:
//!
//! 1. **Capability scope.** A query runs inside a [`ReadCapability`], which names
//!    one agent, a set of entry kinds, and a time window. A query for another
//!    agent, or for a kind outside the capability, is refused. Results are never
//!    widened beyond the capability.
//! 2. **Chronological, reproducible results.** Results are sorted by timestamp,
//!    with log order breaking ties.
//! 3. **Context only from verified, sealed history.** [`build_context`] reads only
//!    entries inside the seal that carry a proof reference, and checks each one
//!    against the seal before returning it. If the log no longer matches the seal,
//!    nothing is returned.
//!
//! Every result is a [`tpt_mnemosyne_core::MemoryProof`], so a caller can check it against a root it
//! trusts without the rest of the log. See [`proof_verification`].
//!
//! Zero dependencies beyond the core crates. Proof generation is O(n) per call.

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

pub mod proof_verification;
pub mod query;

use alloc::vec::Vec;

use tpt_mnemosyne_core::{AgentId, MemoryEntry, SessionId};
use tpt_mnemosyne_crypto::Digest;

pub use proof_verification::verify_against_seal;
pub use query::{build_context, search};

/// Permission to read one agent's entries of some kinds within a time window.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReadCapability {
    agent: AgentId,
    kinds: Vec<u16>,
    window: (u64, u64),
}

impl ReadCapability {
    /// Grants read access to `agent`'s entries of `kinds`, with timestamps in
    /// `window` (inclusive).
    pub fn new(agent: AgentId, kinds: &[u16], window: (u64, u64)) -> Self {
        let mut kinds = kinds.to_vec();
        kinds.sort_unstable();
        kinds.dedup();
        Self {
            agent,
            kinds,
            window,
        }
    }

    /// The agent whose entries this capability reads.
    pub fn agent(&self) -> AgentId {
        self.agent
    }

    /// Whether `kind` is granted.
    pub fn allows_kind(&self, kind: u16) -> bool {
        self.kinds.binary_search(&kind).is_ok()
    }

    /// Whether `timestamp` is inside the granted window.
    pub fn allows_time(&self, timestamp: u64) -> bool {
        timestamp >= self.window.0 && timestamp <= self.window.1
    }
}

/// Extra filters on top of the capability. Every field narrows the result.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ContentFilter {
    /// Only these kinds. Each must be granted by the capability.
    pub kinds: Option<Vec<u16>>,
    /// Only entries that carry a proof reference.
    pub verified_only: bool,
    /// Only entries whose payload contains this byte string.
    pub payload_contains: Option<Vec<u8>>,
}

/// A query. `agent_id` must match the capability's agent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Query {
    /// The agent whose memories are requested.
    pub agent_id: AgentId,
    /// Only entries from this session. `None` means any session.
    pub session_id: Option<SessionId>,
    /// Only timestamps in this window (inclusive).
    pub time_range: (u64, u64),
    /// Optional content filter.
    pub content_filter: Option<ContentFilter>,
}

impl Query {
    /// A query for every entry of `agent_id`, in any session and any time.
    pub fn for_agent(agent_id: AgentId) -> Self {
        Self {
            agent_id,
            session_id: None,
            time_range: (0, u64::MAX),
            content_filter: None,
        }
    }
}

/// A checkpoint's size and root. Build it from a verified checkpoint.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Seal {
    /// Number of entries the checkpoint covers.
    pub size: u64,
    /// Merkle root over those entries.
    pub root: Digest,
}

/// Errors from queries and context building.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QueryError {
    /// The query names an agent other than the capability's agent.
    AgentNotGranted,
    /// The query asks for a kind the capability does not grant.
    KindNotGranted(u16),
    /// The log does not match the seal: it is shorter, or its history differs.
    SealMismatch,
    /// An entry inside the seal failed its inclusion proof. This should not happen
    /// for a log that matches its seal, and it is reported rather than hidden.
    ProofFailed(u64),
}

impl core::fmt::Display for QueryError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            QueryError::AgentNotGranted => {
                f.write_str("query names an agent the capability does not grant")
            }
            QueryError::KindNotGranted(k) => {
                write!(f, "kind {k} is not granted to this capability")
            }
            QueryError::SealMismatch => f.write_str("log does not match the seal"),
            QueryError::ProofFailed(i) => write!(f, "entry {i} failed its inclusion proof"),
        }
    }
}

/// Whether `entry` passes the capability and the query. Does not check the seal.
pub(crate) fn matches(cap: &ReadCapability, q: &Query, entry: &MemoryEntry) -> bool {
    if entry.agent_id != cap.agent()
        || !cap.allows_kind(entry.kind)
        || !cap.allows_time(entry.timestamp)
    {
        return false;
    }
    if let Some(session) = q.session_id {
        if entry.session_id != session {
            return false;
        }
    }
    if entry.timestamp < q.time_range.0 || entry.timestamp > q.time_range.1 {
        return false;
    }
    if let Some(filter) = &q.content_filter {
        if let Some(kinds) = &filter.kinds {
            if !kinds.contains(&entry.kind) {
                return false;
            }
        }
        if filter.verified_only && !entry.is_verified() {
            return false;
        }
        if let Some(needle) = &filter.payload_contains {
            if !contains(&entry.payload, needle) {
                return false;
            }
        }
    }
    true
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    needle.is_empty() || haystack.windows(needle.len()).any(|w| w == needle)
}

/// Checks the query against the capability before any entry is read.
pub(crate) fn check_grant(cap: &ReadCapability, q: &Query) -> Result<(), QueryError> {
    if q.agent_id != cap.agent() {
        return Err(QueryError::AgentNotGranted);
    }
    if let Some(filter) = &q.content_filter {
        if let Some(kinds) = &filter.kinds {
            for &k in kinds {
                if !cap.allows_kind(k) {
                    return Err(QueryError::KindNotGranted(k));
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::format;
    use alloc::vec;
    use tpt_mnemosyne_core::{MemoryLog, MemoryProof, KIND_DECISION, KIND_NOTE, KIND_REVOCATION};

    const ME: AgentId = AgentId([1; 32]);
    const OTHER: AgentId = AgentId([2; 32]);
    const SESSION: SessionId = SessionId([5; 16]);

    fn history() -> MemoryLog {
        let mut log = MemoryLog::new();
        // Indices 0..12: decisions at even indices with a proof, notes at odd indices.
        for i in 0..12u64 {
            let e = if i % 2 == 0 {
                MemoryEntry::verified(
                    i * 10,
                    ME,
                    SESSION,
                    KIND_DECISION,
                    format!("route {i}").into_bytes(),
                    [i as u8; 32],
                )
            } else {
                MemoryEntry::new(
                    i * 10,
                    ME,
                    SESSION,
                    KIND_NOTE,
                    format!("user said {i}").into_bytes(),
                )
            };
            log.append(e);
        }
        log.append(MemoryEntry::verified(
            120,
            ME,
            SESSION,
            KIND_REVOCATION,
            b"revoke".to_vec(),
            [9; 32],
        ));
        // Index 13: another agent's decision, which ME must never see.
        log.append(MemoryEntry::verified(
            130,
            OTHER,
            SESSION,
            KIND_DECISION,
            b"not yours".to_vec(),
            [8; 32],
        ));
        log
    }

    fn all_granted() -> ReadCapability {
        ReadCapability::new(
            ME,
            &[KIND_NOTE, KIND_DECISION, KIND_REVOCATION],
            (0, u64::MAX),
        )
    }

    fn seal_of(log: &MemoryLog, size: usize) -> Seal {
        Seal {
            size: size as u64,
            root: log.root_at(size).unwrap(),
        }
    }

    fn indices(proofs: &[MemoryProof]) -> Vec<u64> {
        proofs.iter().map(|p| p.index).collect()
    }

    fn filtered(f: ContentFilter) -> Query {
        Query {
            content_filter: Some(f),
            ..Query::for_agent(ME)
        }
    }

    #[test]
    fn search_filters_by_kind_time_and_payload() {
        let log = history();
        let cap = all_granted();
        let hits = search(
            &log,
            &cap,
            &filtered(ContentFilter {
                kinds: Some(vec![KIND_DECISION]),
                ..Default::default()
            }),
        )
        .unwrap();
        assert_eq!(hits.len(), 6);
        let q = Query {
            time_range: (30, 50),
            ..Query::for_agent(ME)
        };
        assert_eq!(indices(&search(&log, &cap, &q).unwrap()), vec![3, 4, 5]);
        let hits = search(
            &log,
            &cap,
            &filtered(ContentFilter {
                payload_contains: Some(b"said 7".to_vec()),
                ..Default::default()
            }),
        )
        .unwrap();
        assert_eq!(indices(&hits), vec![7]);
    }

    #[test]
    fn search_filters_by_session() {
        let log = history();
        let other_session = SessionId([6; 16]);
        let q = Query {
            session_id: Some(other_session),
            ..Query::for_agent(ME)
        };
        assert!(search(&log, &all_granted(), &q).unwrap().is_empty());
        let q = Query {
            session_id: Some(SESSION),
            ..Query::for_agent(ME)
        };
        assert_eq!(search(&log, &all_granted(), &q).unwrap().len(), 13);
    }

    #[test]
    fn results_are_in_timestamp_order() {
        let mut log = MemoryLog::new();
        // Appended out of timestamp order.
        for ts in [30u64, 10, 20, 10] {
            log.append(MemoryEntry::new(ts, ME, SESSION, KIND_NOTE, vec![ts as u8]));
        }
        let hits = search(&log, &all_granted(), &Query::for_agent(ME)).unwrap();
        let ts: Vec<u64> = hits.iter().map(|p| p.entry.timestamp).collect();
        assert_eq!(ts, vec![10, 10, 20, 30]);
        // Ties keep log order: the first 10 (index 1) comes before the second (index 3).
        assert_eq!(indices(&hits), vec![1, 3, 2, 0]);
    }

    #[test]
    fn every_search_hit_is_a_valid_memory_proof_against_the_current_root() {
        let log = history();
        let root = log.root();
        let hits = search(&log, &all_granted(), &Query::for_agent(ME)).unwrap();
        assert_eq!(hits.len(), 13);
        for hit in &hits {
            assert!(hit.verify());
            assert_eq!(hit.merkle_root, root);
            assert_eq!(hit.tree_size, 14);
        }
    }

    #[test]
    fn a_query_for_another_agent_is_refused() {
        let log = history();
        let err = search(&log, &all_granted(), &Query::for_agent(OTHER)).unwrap_err();
        assert_eq!(err, QueryError::AgentNotGranted);
    }

    #[test]
    fn results_never_include_another_agents_entries() {
        let log = history();
        let hits = search(&log, &all_granted(), &Query::for_agent(ME)).unwrap();
        assert!(hits.iter().all(|p| p.entry.agent_id == ME));
        assert!(!indices(&hits).contains(&13));
    }

    #[test]
    fn capability_refuses_kinds_it_does_not_grant() {
        let log = history();
        let cap = ReadCapability::new(ME, &[KIND_DECISION], (0, u64::MAX));
        let q = filtered(ContentFilter {
            kinds: Some(vec![KIND_NOTE]),
            ..Default::default()
        });
        assert_eq!(
            search(&log, &cap, &q).unwrap_err(),
            QueryError::KindNotGranted(KIND_NOTE)
        );
        // Without an explicit kind filter, results are limited to the granted kinds.
        let hits = search(&log, &cap, &Query::for_agent(ME)).unwrap();
        assert!(hits.iter().all(|p| p.entry.kind == KIND_DECISION));
    }

    #[test]
    fn capability_window_limits_results_even_when_the_query_is_wider() {
        let log = history();
        let cap = ReadCapability::new(ME, &[KIND_NOTE, KIND_DECISION], (20, 40));
        let q = Query {
            time_range: (0, u64::MAX),
            ..Query::for_agent(ME)
        };
        assert_eq!(indices(&search(&log, &cap, &q).unwrap()), vec![2, 3, 4]);
    }

    #[test]
    fn context_contains_only_verified_entries_inside_the_seal() {
        let log = history();
        let seal = seal_of(&log, 10);
        let ctx = build_context(&log, seal, &all_granted(), &Query::for_agent(ME)).unwrap();
        // Indices 0..10 inside the seal, verified ones only: 0,2,4,6,8.
        assert_eq!(indices(&ctx), vec![0, 2, 4, 6, 8]);
        assert!(ctx.iter().all(|p| p.entry.is_verified()));
        for p in &ctx {
            assert!(verify_against_seal(p, &seal));
        }
    }

    #[test]
    fn context_ignores_verified_only_false_and_never_admits_notes() {
        let log = history();
        let seal = seal_of(&log, 13);
        let q = filtered(ContentFilter {
            verified_only: false,
            ..Default::default()
        });
        let ctx = build_context(&log, seal, &all_granted(), &q).unwrap();
        assert!(ctx.iter().all(|p| p.entry.is_verified()));
        assert!(!ctx.iter().any(|p| p.entry.kind == KIND_NOTE));
    }

    #[test]
    fn context_refuses_a_log_that_no_longer_matches_the_seal() {
        let log = history();
        let seal = seal_of(&log, 10);
        // A rewritten copy of the same history, with entry 4 altered.
        let mut rewritten = MemoryLog::new();
        for (i, e) in log.entries().iter().enumerate() {
            if i == 4 {
                rewritten.append(MemoryEntry::verified(
                    40,
                    ME,
                    SESSION,
                    KIND_DECISION,
                    b"forged".to_vec(),
                    [7; 32],
                ));
            } else {
                rewritten.append(e.clone());
            }
        }
        assert_eq!(
            build_context(&rewritten, seal, &all_granted(), &Query::for_agent(ME)),
            Err(QueryError::SealMismatch)
        );
    }

    #[test]
    fn context_refuses_a_log_shorter_than_the_seal() {
        let log = history();
        let seal = seal_of(&log, 13);
        let mut short = MemoryLog::new();
        for e in &log.entries()[..8] {
            short.append(e.clone());
        }
        assert_eq!(
            build_context(&short, seal, &all_granted(), &Query::for_agent(ME)),
            Err(QueryError::SealMismatch)
        );
    }

    #[test]
    fn context_respects_the_capability_window() {
        let log = history();
        let seal = seal_of(&log, 13);
        let cap = ReadCapability::new(ME, &[KIND_DECISION, KIND_REVOCATION], (50, 120));
        let ctx = build_context(&log, seal, &cap, &Query::for_agent(ME)).unwrap();
        assert_eq!(indices(&ctx), vec![6, 8, 10, 12]);
        let q = filtered(ContentFilter {
            kinds: Some(vec![KIND_REVOCATION]),
            ..Default::default()
        });
        assert_eq!(
            indices(&build_context(&log, seal, &cap, &q).unwrap()),
            vec![12]
        );
    }

    #[test]
    fn a_proof_is_rejected_against_the_wrong_seal() {
        let log = history();
        let seal = seal_of(&log, 13);
        let proof = search(&log, &all_granted(), &Query::for_agent(ME))
            .unwrap()
            .remove(0);
        // Same root, different size: the proof must not pass.
        let wrong_size = Seal {
            size: 12,
            root: seal.root,
        };
        assert!(!verify_against_seal(&proof, &wrong_size));
        assert!(verify_against_seal(
            &proof,
            &Seal {
                size: 14,
                root: log.root()
            }
        ));
    }
}
