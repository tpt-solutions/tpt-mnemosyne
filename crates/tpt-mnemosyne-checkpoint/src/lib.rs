//! Signed checkpoints and audit bundles for `tpt-mnemosyne`.
//!
//! A checkpoint is `(size, root)`, signed with an Ed25519 key through `tpt-sign`.
//! The signature covers the canonical encoding of both fields, so the size is
//! bound to the root. A proof checked against a signed checkpoint can no longer be
//! valid for a different number of entries. This closes the gap noted in
//! `tpt-mnemosyne-crypto`, where a root alone does not commit to a size.
//!
//! Audit bundles carry one signed checkpoint and the entries it seals. An auditor
//! imports the bundle with a trusted key, and the importer checks the signature,
//! rebuilds the log, and checks that the rebuilt size and root match the checkpoint.
//!
//! This crate depends on `tpt-sign` and `tpt-primitives`, the TPT signing layer.
//! The core crates stay dependency-free.

#![warn(missing_docs)]

use std::fmt;

use serde::{Deserialize, Serialize};
use tpt_mnemosyne_core::{MemoryEntry, MemoryLog};
use tpt_mnemosyne_crypto::Digest;
use tpt_primitives::id::IdClass;
use tpt_primitives::{Canonical, CanonicalError, Identified};
pub use tpt_sign::{PublicKey, SignError, Signed, Signer};

/// Identity class for checkpoints. Its domain label keeps a checkpoint signature from
/// being replayed as a signature over any other TPT object.
pub struct CheckpointClass;

impl IdClass for CheckpointClass {
    const DOMAIN: &'static str = "tpt.mnemosyne.checkpoint.v1";
}

/// The seal over a log: how many entries it has and the Merkle root over them.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Checkpoint {
    /// Number of entries the checkpoint covers.
    pub size: u64,
    /// Merkle root over those entries.
    pub root: Digest,
}

impl Checkpoint {
    /// The checkpoint for the log as it is now.
    pub fn of(log: &MemoryLog) -> Self {
        Self {
            size: log.len() as u64,
            root: log.root(),
        }
    }
}

impl Canonical for Checkpoint {
    const SCHEMA_VERSION: u16 = 1;
}

impl Identified for Checkpoint {
    type Id = CheckpointClass;
}

/// A checkpoint with the signer's key and signature.
pub type SignedCheckpoint = Signed<Checkpoint>;

/// Errors from checking a checkpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CheckpointError {
    /// The checkpoint was signed by a key other than the trusted one.
    UnexpectedSigner,
    /// The signature does not verify over this size and root.
    BadSignature(SignError),
}

impl fmt::Display for CheckpointError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CheckpointError::UnexpectedSigner => {
                f.write_str("checkpoint signed by an untrusted key")
            }
            CheckpointError::BadSignature(e) => write!(f, "checkpoint signature: {e}"),
        }
    }
}

impl std::error::Error for CheckpointError {}

/// Default number of entries between checkpoints.
pub const DEFAULT_CHECKPOINT_INTERVAL: u64 = 1000;

/// Whether a checkpoint is due: the log is non-empty and its size is a multiple
/// of `interval`. An `interval` of zero never makes a checkpoint due.
pub fn checkpoint_due(log: &MemoryLog, interval: u64) -> bool {
    interval > 0 && !log.is_empty() && (log.len() as u64) % interval == 0
}

/// Seals the current state of `log` with `signer`.
pub fn seal(signer: &Signer, log: &MemoryLog) -> SignedCheckpoint {
    signer.sign(Checkpoint::of(log))
}

/// Checks a signed checkpoint against a trusted key and returns the checkpoint.
pub fn verify(
    signed: &SignedCheckpoint,
    trusted: &PublicKey,
) -> Result<Checkpoint, CheckpointError> {
    if &signed.signer != trusted {
        return Err(CheckpointError::UnexpectedSigner);
    }
    signed.verify().map_err(CheckpointError::BadSignature)?;
    Ok(signed.object)
}

/// Whether `log` is the log this checkpoint sealed, or a longer log that extends it.
/// It compares the root of the log's first `size` entries with the checkpoint root.
pub fn matches_log(checkpoint: &Checkpoint, log: &MemoryLog) -> bool {
    log.len() as u64 >= checkpoint.size
        && log.root_at(checkpoint.size as usize) == Some(checkpoint.root)
}

/// Checks that `entry` is at `index` in the log that `checkpoint` sealed.
pub fn verify_entry(
    checkpoint: &Checkpoint,
    entry: &MemoryEntry,
    index: u64,
    proof: &[Digest],
) -> bool {
    MemoryLog::verify_entry(entry, index, checkpoint.size, proof, &checkpoint.root)
}

/// Checks that the log sealed by `new` extends the log sealed by `old`.
pub fn verify_extension(old: &Checkpoint, new: &Checkpoint, proof: &[Digest]) -> bool {
    MemoryLog::verify_extension(old.size, &old.root, new.size, &new.root, proof)
}

// ---- Audit bundles ----

const MAGIC: &[u8; 8] = b"MNEMOAUD";

/// Errors from exporting or importing an audit bundle.
#[derive(Debug)]
pub enum AuditError {
    /// The log in hand does not match the checkpoint it would be exported with.
    LogDoesNotMatch,
    /// The checkpoint signature is missing, malformed or forged.
    Checkpoint(CheckpointError),
    /// The bundle's canonical checkpoint bytes do not decode or verify.
    Canonical(CanonicalError),
    /// The bundle is malformed.
    Format(&'static str),
    /// The entries do not rebuild the sealed size and root.
    RootMismatch,
}

impl fmt::Display for AuditError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AuditError::LogDoesNotMatch => f.write_str("log does not match the checkpoint"),
            AuditError::Checkpoint(e) => write!(f, "{e}"),
            AuditError::Canonical(e) => write!(f, "checkpoint encoding: {e:?}"),
            AuditError::Format(m) => write!(f, "malformed audit bundle: {m}"),
            AuditError::RootMismatch => f.write_str("entries do not rebuild the sealed root"),
        }
    }
}

impl std::error::Error for AuditError {}

fn put_u32(out: &mut Vec<u8>, n: usize) -> Result<(), AuditError> {
    let n = u32::try_from(n).map_err(|_| AuditError::Format("record too large"))?;
    out.extend_from_slice(&n.to_be_bytes());
    Ok(())
}

/// Exports the entries sealed by `signed` as a self-contained bundle.
///
/// Layout: `MNEMOAUD`, then the checkpoint's canonical bytes (length-prefixed,
/// u32 BE), then the entry count (u64 BE), then each entry's canonical bytes
/// (length-prefixed). The bundle is written only after the signature is checked
/// and the log is confirmed to match.
pub fn export(signed: &SignedCheckpoint, log: &MemoryLog) -> Result<Vec<u8>, AuditError> {
    signed
        .verify()
        .map_err(|e| AuditError::Checkpoint(CheckpointError::BadSignature(e)))?;
    if !matches_log(&signed.object, log) {
        return Err(AuditError::LogDoesNotMatch);
    }
    let mut out = Vec::new();
    out.extend_from_slice(MAGIC);
    let cp_bytes = signed.canonical_bytes();
    put_u32(&mut out, cp_bytes.len())?;
    out.extend_from_slice(&cp_bytes);
    out.extend_from_slice(&signed.object.size.to_be_bytes());
    for entry in &log.entries()[..signed.object.size as usize] {
        let body = entry.encode();
        put_u32(&mut out, body.len())?;
        out.extend_from_slice(&body);
    }
    Ok(out)
}

/// Imports a bundle, checking it against a trusted key. Returns the signed checkpoint
/// and the rebuilt log. The log is accepted only if its size and root match the checkpoint.
pub fn import(
    bytes: &[u8],
    trusted: &PublicKey,
) -> Result<(SignedCheckpoint, MemoryLog), AuditError> {
    let mut cur = Cursor { bytes, pos: 0 };
    if cur.take(8)? != MAGIC {
        return Err(AuditError::Format("bad magic"));
    }
    let cp_len = cur.u32()? as usize;
    let cp_bytes = cur.take(cp_len)?;
    // Decoding a signed checkpoint verifies its signature.
    let signed = SignedCheckpoint::from_canonical_bytes(cp_bytes).map_err(AuditError::Canonical)?;
    if &signed.signer != trusted {
        return Err(AuditError::Checkpoint(CheckpointError::UnexpectedSigner));
    }
    let count = cur.u64()?;
    if count != signed.object.size {
        return Err(AuditError::Format("entry count does not match checkpoint"));
    }

    let mut log = MemoryLog::new();
    for _ in 0..count {
        let len = cur.u32()? as usize;
        let body = cur.take(len)?;
        let entry = MemoryEntry::decode(body).ok_or(AuditError::Format("undecodable entry"))?;
        log.append(entry);
    }
    if cur.pos != bytes.len() {
        return Err(AuditError::Format("trailing bytes"));
    }
    if !matches_log(&signed.object, &log) {
        return Err(AuditError::RootMismatch);
    }
    Ok((signed, log))
}

struct Cursor<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], AuditError> {
        let end = self
            .pos
            .checked_add(n)
            .ok_or(AuditError::Format("length overflow"))?;
        let slice = self
            .bytes
            .get(self.pos..end)
            .ok_or(AuditError::Format("truncated"))?;
        self.pos = end;
        Ok(slice)
    }

    fn u32(&mut self) -> Result<u32, AuditError> {
        let b = self.take(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn u64(&mut self) -> Result<u64, AuditError> {
        let b = self.take(8)?;
        let mut a = [0u8; 8];
        a.copy_from_slice(b);
        Ok(u64::from_be_bytes(a))
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn checkpoints_fall_due_every_interval_entries() {
        let interval = 4;
        let mut log = MemoryLog::new();
        assert!(
            !checkpoint_due(&log, interval),
            "an empty log has nothing to seal"
        );
        let mut due_at = Vec::new();
        for i in 0..12u64 {
            log.append(tpt_mnemosyne_core::MemoryEntry::new(
                i,
                tpt_mnemosyne_core::AgentId([1; 32]),
                tpt_mnemosyne_core::SessionId([2; 16]),
                tpt_mnemosyne_core::KIND_NOTE,
                vec![i as u8],
            ));
            if checkpoint_due(&log, interval) {
                due_at.push(log.len());
            }
        }
        assert_eq!(due_at, [4, 8, 12]);
        assert!(
            !checkpoint_due(&log, 0),
            "a zero interval disables checkpoints"
        );
        assert_eq!(DEFAULT_CHECKPOINT_INTERVAL, 1000);
    }

    use super::*;
    use tpt_mnemosyne_core::{AgentId, SessionId, KIND_DECISION, KIND_NOTE};

    const AGENT: AgentId = AgentId([1; 32]);
    const SESSION: SessionId = SessionId([2; 16]);

    fn signer(seed: u8) -> Signer {
        Signer::from_seed([seed; 32])
    }

    fn log_of(n: u64) -> MemoryLog {
        let mut log = MemoryLog::new();
        for i in 0..n {
            let kind = if i % 3 == 0 { KIND_NOTE } else { KIND_DECISION };
            let e = if kind == KIND_NOTE {
                MemoryEntry::new(i, AGENT, SESSION, kind, format!("note {i}").into_bytes())
            } else {
                MemoryEntry::verified(
                    i,
                    AGENT,
                    SESSION,
                    kind,
                    format!("decision {i}").into_bytes(),
                    [i as u8; 32],
                )
            };
            log.append(e);
        }
        log
    }

    #[test]
    fn sealed_checkpoint_verifies_with_the_trusted_key_only() {
        let key = signer(1);
        let log = log_of(10);
        let signed = seal(&key, &log);
        assert_eq!(verify(&signed, &key.public_key()), Ok(Checkpoint::of(&log)));
        assert_eq!(
            verify(&signed, &signer(2).public_key()),
            Err(CheckpointError::UnexpectedSigner)
        );
    }

    #[test]
    fn signature_binds_the_size_not_just_the_root() {
        let key = signer(1);
        let log = log_of(10);
        let mut forged = seal(&key, &log);
        // Claim the same root for a different size. The signature must fail.
        forged.object.size = 9;
        assert!(matches!(
            verify(&forged, &key.public_key()),
            Err(CheckpointError::BadSignature(_))
        ));
    }

    #[test]
    fn proofs_are_checked_against_the_sealed_size_and_root() {
        let log = log_of(12);
        let cp = Checkpoint::of(&log);
        let proof = log.prove_inclusion(5).unwrap();
        assert!(verify_entry(&cp, log.get(5).unwrap(), 5, &proof));
        // A proof from the 12-entry log does not verify against the genuine 11-entry seal.
        let eleven = Checkpoint::of(&log_of(11));
        assert!(!verify_entry(&eleven, log.get(5).unwrap(), 5, &proof));
    }

    #[test]
    fn extension_between_two_checkpoints() {
        let log = log_of(20);
        let old = Checkpoint::of(&log_of(7));
        let new = Checkpoint::of(&log);
        let proof = log.prove_extension(7, 20).unwrap();
        assert!(verify_extension(&old, &new, &proof));

        // A log that rewrote entry 3 cannot extend the earlier checkpoint.
        let mut rewritten = MemoryLog::new();
        for (i, e) in log.entries().iter().enumerate() {
            if i == 3 {
                rewritten.append(MemoryEntry::new(
                    3,
                    AGENT,
                    SESSION,
                    KIND_NOTE,
                    b"rewritten".to_vec(),
                ));
            } else {
                rewritten.append(e.clone());
            }
        }
        let bad_proof = rewritten.prove_extension(7, 20).unwrap();
        let bad_new = Checkpoint::of(&rewritten);
        assert!(!verify_extension(&old, &bad_new, &bad_proof));
    }

    #[test]
    fn matches_log_accepts_the_sealed_prefix_and_later_extensions() {
        let log = log_of(10);
        let cp = Checkpoint::of(&log_of(6));
        assert!(
            matches_log(&cp, &log),
            "a longer log that extends the seal matches"
        );
        assert!(
            !matches_log(&Checkpoint::of(&log), &log_of(9)),
            "a shorter log does not"
        );
    }

    #[test]
    fn audit_bundle_round_trips_and_rebuilds_the_same_log() {
        let key = signer(4);
        let log = log_of(15);
        let signed = seal(&key, &log);
        let bundle = export(&signed, &log).unwrap();
        let (got_cp, rebuilt) = import(&bundle, &key.public_key()).unwrap();
        assert_eq!(got_cp, signed);
        assert_eq!(rebuilt.root(), log.root());
        assert_eq!(rebuilt.len(), log.len());
        assert_eq!(rebuilt.get(4), log.get(4));
    }

    #[test]
    fn audit_bundle_exports_only_the_sealed_prefix() {
        let key = signer(4);
        let full = log_of(15);
        let early = log_of(8);
        let signed = seal(&key, &early);
        // The full log extends the checkpoint, so only its first 8 entries are exported.
        let bundle = export(&signed, &full).unwrap();
        let (_, rebuilt) = import(&bundle, &key.public_key()).unwrap();
        assert_eq!(rebuilt.root(), early.root());
    }

    #[test]
    fn audit_bundle_rejects_wrong_key_tampering_and_truncation() {
        let key = signer(4);
        let log = log_of(6);
        let signed = seal(&key, &log);
        let bundle = export(&signed, &log).unwrap();

        assert!(matches!(
            import(&bundle, &signer(5).public_key()),
            Err(AuditError::Checkpoint(CheckpointError::UnexpectedSigner))
        ));

        // Flip a byte in the last entry: it still decodes, but the root no longer matches.
        let mut tampered = bundle.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 1;
        assert!(matches!(
            import(&tampered, &key.public_key()),
            Err(AuditError::RootMismatch)
        ));

        // Flip a byte inside the signed checkpoint: the signature check fails first.
        let mut forged_cp = bundle.clone();
        let cp_start = 8 + 4;
        forged_cp[cp_start + 5] ^= 1;
        assert!(import(&forged_cp, &key.public_key()).is_err());

        assert!(matches!(
            import(&bundle[..bundle.len() - 3], &key.public_key()),
            Err(AuditError::Format(_))
        ));
        let mut extra = bundle.clone();
        extra.push(0);
        assert!(matches!(
            import(&extra, &key.public_key()),
            Err(AuditError::Format("trailing bytes"))
        ));
        assert!(matches!(
            import(b"not a bundle", &key.public_key()),
            Err(AuditError::Format(_))
        ));
    }

    #[test]
    fn every_single_byte_corruption_of_a_bundle_is_rejected() {
        let key = signer(6);
        let log = log_of(4);
        let bundle = export(&seal(&key, &log), &log).unwrap();
        let trusted = key.public_key();
        for i in 0..bundle.len() {
            for bit in [0x01u8, 0x80] {
                let mut bad = bundle.clone();
                bad[i] ^= bit;
                assert!(
                    import(&bad, &trusted).is_err(),
                    "corruption at byte {i} with mask {bit:#x} was accepted"
                );
            }
        }
    }

    #[test]
    fn export_refuses_a_log_that_does_not_match_the_checkpoint() {
        let key = signer(4);
        let signed = seal(&key, &log_of(5));
        assert!(matches!(
            export(&signed, &log_of(4)),
            Err(AuditError::LogDoesNotMatch)
        ));
        let mut altered = MemoryLog::new();
        for i in 0..5u64 {
            altered.append(MemoryEntry::new(i, AGENT, SESSION, KIND_NOTE, vec![9]));
        }
        assert!(matches!(
            export(&signed, &altered),
            Err(AuditError::LogDoesNotMatch)
        ));
    }
}
