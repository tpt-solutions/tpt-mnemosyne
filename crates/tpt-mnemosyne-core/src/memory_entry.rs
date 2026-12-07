//! A single memory entry and the identifiers it carries.

use alloc::vec::Vec;

use tpt_mnemosyne_crypto::merkle_tree::leaf_hash;
use tpt_mnemosyne_crypto::Digest;

/// Entry kind: a free-form note. Never verified unless it carries a proof.
pub const KIND_NOTE: u16 = 0;
/// Entry kind: a decision that was checked by `tpt-logic`.
pub const KIND_DECISION: u16 = 1;
/// Entry kind: a revocation of an earlier capability or decision.
pub const KIND_REVOCATION: u16 = 2;

/// Identity of the agent that wrote an entry: 32 bytes, the public key of its identity.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AgentId(pub [u8; 32]);

/// Identifier of the session an entry belongs to.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SessionId(pub [u8; 16]);

/// One memory entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MemoryEntry {
    /// Logical clock supplied by the caller. Not wall-clock time.
    pub timestamp: u64,
    /// The agent that wrote the entry.
    pub agent_id: AgentId,
    /// The session the entry was written in.
    pub session_id: SessionId,
    /// Entry kind, for example [`KIND_DECISION`].
    pub kind: u16,
    /// Hash of the `tpt-logic` certificate that verified this entry, if any.
    pub proof_ref: Option<Digest>,
    /// The content. Its meaning is set by the kind.
    pub payload: Vec<u8>,
}

impl MemoryEntry {
    /// Creates an entry with no proof. It is unverified until a proof is attached.
    pub fn new(
        timestamp: u64,
        agent_id: AgentId,
        session_id: SessionId,
        kind: u16,
        payload: Vec<u8>,
    ) -> Self {
        Self {
            timestamp,
            agent_id,
            session_id,
            kind,
            proof_ref: None,
            payload,
        }
    }

    /// Creates an entry that refers to the certificate that verified it.
    pub fn verified(
        timestamp: u64,
        agent_id: AgentId,
        session_id: SessionId,
        kind: u16,
        payload: Vec<u8>,
        proof_ref: Digest,
    ) -> Self {
        Self {
            timestamp,
            agent_id,
            session_id,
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
    ///
    /// Layout: timestamp (8) | agent_id (32) | session_id (16) | kind (2) |
    /// proof flag (1) [| proof_ref (32)] | payload length (8) | payload.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(8 + 32 + 16 + 2 + 1 + 32 + 8 + self.payload.len());
        out.extend_from_slice(&self.timestamp.to_be_bytes());
        out.extend_from_slice(&self.agent_id.0);
        out.extend_from_slice(&self.session_id.0);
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
        let mut agent = [0u8; 32];
        agent.copy_from_slice(bytes.get(8..40)?);
        let mut session = [0u8; 16];
        session.copy_from_slice(bytes.get(40..56)?);
        let kind = u16::from_be_bytes(bytes.get(56..58)?.try_into().ok()?);
        let (proof_ref, mut pos) = match *bytes.get(58)? {
            0 => (None, 59),
            1 => {
                let mut p = [0u8; 32];
                p.copy_from_slice(bytes.get(59..91)?);
                (Some(p), 91)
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
            agent_id: AgentId(agent),
            session_id: SessionId(session),
            kind,
            proof_ref,
            payload: payload.to_vec(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    const AGENT: AgentId = AgentId([3; 32]);
    const SESSION: SessionId = SessionId([4; 16]);

    #[test]
    fn decode_round_trips_and_rejects_malformed_bytes() {
        let verified = MemoryEntry::verified(3, AGENT, SESSION, KIND_DECISION, vec![1, 2], [5; 32]);
        let note = MemoryEntry::new(9, AGENT, SESSION, KIND_NOTE, Vec::new());
        for e in [verified, note] {
            let bytes = e.encode();
            assert_eq!(MemoryEntry::decode(&bytes), Some(e.clone()));
            let mut extra = bytes.clone();
            extra.push(0);
            assert_eq!(MemoryEntry::decode(&extra), None, "trailing byte");
            if !e.payload.is_empty() {
                assert_eq!(
                    MemoryEntry::decode(&bytes[..bytes.len() - 1]),
                    None,
                    "truncated"
                );
            }
        }
        let mut bad_flag = MemoryEntry::new(1, AGENT, SESSION, KIND_NOTE, vec![1]).encode();
        bad_flag[58] = 2;
        assert_eq!(MemoryEntry::decode(&bad_flag), None);
        assert_eq!(MemoryEntry::decode(&[]), None);
    }

    #[test]
    fn encoding_distinguishes_entries() {
        // Without a length prefix these two would collide.
        let a = MemoryEntry::new(1, AGENT, SESSION, KIND_NOTE, vec![1, 2]);
        let b = MemoryEntry::new(1, AGENT, SESSION, KIND_NOTE, vec![1, 2, 0]);
        assert_ne!(a.encode(), b.encode());
        assert_ne!(a.leaf(), b.leaf());
        // The author is part of the entry.
        let c = MemoryEntry::new(1, AgentId([8; 32]), SESSION, KIND_NOTE, vec![1, 2]);
        assert_ne!(a.leaf(), c.leaf());
    }
}
