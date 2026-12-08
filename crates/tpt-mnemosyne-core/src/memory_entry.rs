//! A single memory entry and the identifiers it carries.

use alloc::vec::Vec;

use tpt_mnemosyne_crypto::merkle_tree::leaf_hash;
use tpt_mnemosyne_crypto::{sha256, Digest};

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

/// An Ed25519 signature: 64 bytes.
pub type EntrySignature = [u8; 64];

/// One memory entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MemoryEntry {
    /// Logical clock supplied by the caller. Not wall-clock time.
    pub timestamp: u64,
    /// The agent that wrote the entry. For a signed entry, this is the signing key.
    pub agent_id: AgentId,
    /// The session the entry was written in.
    pub session_id: SessionId,
    /// Entry kind, for example [`KIND_DECISION`].
    pub kind: u16,
    /// Hash of the `tpt-logic` certificate that verified this entry, if any.
    pub proof_ref: Option<Digest>,
    /// The content. Its meaning is set by the kind.
    pub payload: Vec<u8>,
    /// The agent's signature over [`MemoryEntry::signing_digest`], if signed.
    pub signature: Option<EntrySignature>,
}

/// Cursor over a canonical encoding. Every read is bounds-checked.
struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let end = self.pos.checked_add(n)?;
        let out = self.bytes.get(self.pos..end)?;
        self.pos = end;
        Some(out)
    }

    fn array<const N: usize>(&mut self) -> Option<[u8; N]> {
        let mut out = [0u8; N];
        out.copy_from_slice(self.take(N)?);
        Some(out)
    }

    fn u64(&mut self) -> Option<u64> {
        Some(u64::from_be_bytes(self.array()?))
    }

    fn u16(&mut self) -> Option<u16> {
        Some(u16::from_be_bytes(self.array()?))
    }

    /// Reads a one-byte presence flag: `0` absent, `1` present. Anything else is malformed.
    fn flag(&mut self) -> Option<bool> {
        match self.take(1)?[0] {
            0 => Some(false),
            1 => Some(true),
            _ => None,
        }
    }
}

impl MemoryEntry {
    /// Creates an entry with no proof and no signature. It is unverified until a proof is attached.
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
            signature: None,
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
            signature: None,
        }
    }

    /// Whether the entry carries a proof reference.
    ///
    /// This only checks that a reference exists. Checking the certificate itself
    /// is the job of `tpt-logic`.
    pub fn is_verified(&self) -> bool {
        self.proof_ref.is_some()
    }

    /// Canonical encoding of every field, signature included.
    ///
    /// Layout: timestamp (8) | agent_id (32) | session_id (16) | kind (2) |
    /// proof flag (1) [| proof_ref (32)] | signature flag (1) [| signature (64)] |
    /// payload length (8) | payload.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = self.encode_head();
        match &self.signature {
            None => out.push(0),
            Some(sig) => {
                out.push(1);
                out.extend_from_slice(sig);
            }
        }
        out.extend_from_slice(&(self.payload.len() as u64).to_be_bytes());
        out.extend_from_slice(&self.payload);
        out
    }

    /// Digest that a signature covers: the SHA-256 of every field except the signature.
    pub fn signing_digest(&self) -> Digest {
        let mut unsigned = self.clone();
        unsigned.signature = None;
        sha256(&unsigned.encode())
    }

    /// Fields before the signature, in canonical order.
    fn encode_head(&self) -> Vec<u8> {
        let mut out =
            Vec::with_capacity(8 + 32 + 16 + 2 + 1 + 32 + 1 + 64 + 8 + self.payload.len());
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
        out
    }

    /// The leaf hash of this entry. It covers the signature, so changing a signature changes the root.
    pub fn leaf(&self) -> Digest {
        leaf_hash(&self.encode())
    }

    /// Decodes the output of [`MemoryEntry::encode`]. Returns `None` if the bytes
    /// are not exactly one canonical encoding.
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let mut r = Reader { bytes, pos: 0 };
        let timestamp = r.u64()?;
        let agent_id = AgentId(r.array()?);
        let session_id = SessionId(r.array()?);
        let kind = r.u16()?;
        let proof_ref = if r.flag()? { Some(r.array()?) } else { None };
        let signature = if r.flag()? { Some(r.array()?) } else { None };
        let len = r.u64()?;
        let payload = r.bytes.get(r.pos..)?;
        if payload.len() as u64 != len {
            return None;
        }
        Some(Self {
            timestamp,
            agent_id,
            session_id,
            kind,
            proof_ref,
            payload: payload.to_vec(),
            signature,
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
        let mut signed = MemoryEntry::new(9, AGENT, SESSION, KIND_NOTE, vec![7]);
        signed.signature = Some([6; 64]);
        let note = MemoryEntry::new(9, AGENT, SESSION, KIND_NOTE, Vec::new());
        for e in [verified, signed, note] {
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
        // The proof flag sits at offset 58.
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

    #[test]
    fn the_signing_digest_excludes_the_signature_but_the_leaf_includes_it() {
        let mut e = MemoryEntry::new(1, AGENT, SESSION, KIND_NOTE, vec![1]);
        let digest = e.signing_digest();
        let leaf = e.leaf();
        e.signature = Some([9; 64]);
        assert_eq!(e.signing_digest(), digest, "the signature is not signed");
        assert_ne!(e.leaf(), leaf, "the signature is sealed into the root");
    }
}
