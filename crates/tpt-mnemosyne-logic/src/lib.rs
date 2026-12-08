//! Binds `tpt-logic` verifications to `tpt-mnemosyne` decision entries.
//!
//! An agent proposes an action. The action is recorded as a [`KIND_DECISION`]
//! entry only if `tpt-logic` proves its contract. The entry carries both the
//! action and the proof, so an auditor can check the record later:
//!
//! - Payload: `action length (4, big-endian) | action bytes | proof bytes`.
//! - `proof_ref` is the SHA-256 of the proof bytes.
//! - The proof bytes are `SHA-256(contract source) (32) | tpt-logic Proof encoding`.
//!   The contract digest binds the exact contract text that was verified.
//!
//! A failed verification returns an error and records nothing. That is the point:
//! an unproven action never reaches the log.
//!
//! [`recheck`] re-runs the verifier on the contract text. The auditor needs only the
//! entry and the contract. If the verifier reproduces the proof bytes, the decision
//! is confirmed.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::fmt;

use tpt_logic_parser::parse_contract;
use tpt_logic_solver::{verify, ContractViolation};
use tpt_mnemosyne_core::{AgentId, MemoryEntry, SessionId, VerificationProof, KIND_DECISION};
use tpt_mnemosyne_crypto::sha256;

/// Errors from verifying, recording, or rechecking a decision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LogicError {
    /// The contract text does not parse.
    Parse(String),
    /// The contract is not entailed. The action must not be recorded.
    Violated(String),
    /// The entry's payload is not a decision encoding.
    Malformed,
    /// The entry's `proof_ref` does not match its stored proof.
    ProofRefMismatch,
    /// The proof was made for a different contract text.
    ContractMismatch,
    /// Re-running the verifier does not reproduce the stored proof.
    NotReproduced,
}

impl fmt::Display for LogicError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LogicError::Parse(m) => write!(f, "contract does not parse: {m}"),
            LogicError::Violated(m) => write!(f, "action violates its contract: {m}"),
            LogicError::Malformed => f.write_str("entry is not a decision encoding"),
            LogicError::ProofRefMismatch => {
                f.write_str("proof_ref does not match the stored proof")
            }
            LogicError::ContractMismatch => f.write_str("proof was made for a different contract"),
            LogicError::NotReproduced => f.write_str("the verifier does not reproduce the proof"),
        }
    }
}

impl std::error::Error for LogicError {}

/// The verified proof for a contract. Fails unless every `ensures` constraint is entailed.
pub fn prove(contract_src: &str) -> Result<VerificationProof, LogicError> {
    let contract = parse_contract(contract_src).map_err(|e| LogicError::Parse(e.to_string()))?;
    let proof = verify(&contract).map_err(|e| LogicError::Violated(describe(&e)))?;
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&sha256(contract_src.as_bytes()));
    bytes.extend_from_slice(&proof.to_bytes());
    Ok(VerificationProof::new(bytes))
}

/// Records `action` as a decision, if its contract is proven.
///
/// The entry is built but not stored: the caller writes it through its store, so
/// the write guard and the log still apply.
pub fn record_decision(
    contract_src: &str,
    timestamp: u64,
    agent: AgentId,
    session: SessionId,
    action: &[u8],
) -> Result<MemoryEntry, LogicError> {
    let proof = prove(contract_src)?;
    let mut payload = Vec::with_capacity(4 + action.len() + proof.as_bytes().len());
    payload.extend_from_slice(&(action.len() as u32).to_be_bytes());
    payload.extend_from_slice(action);
    payload.extend_from_slice(proof.as_bytes());
    Ok(MemoryEntry::verified(
        timestamp,
        agent,
        session,
        KIND_DECISION,
        payload,
        proof.digest(),
    ))
}

/// Splits a decision entry into its action bytes and its proof.
///
/// Checks that the proof matches `proof_ref`. It does not check the contract:
/// use [`recheck`] for that.
pub fn open_decision(entry: &MemoryEntry) -> Result<(Vec<u8>, VerificationProof), LogicError> {
    if entry.kind != KIND_DECISION {
        return Err(LogicError::Malformed);
    }
    let p = &entry.payload;
    let len = u32::from_be_bytes(
        p.get(0..4)
            .ok_or(LogicError::Malformed)?
            .try_into()
            .unwrap(),
    ) as usize;
    let action = p.get(4..4 + len).ok_or(LogicError::Malformed)?;
    let proof_bytes = p.get(4 + len..).ok_or(LogicError::Malformed)?;
    if proof_bytes.len() < 32 {
        return Err(LogicError::Malformed);
    }
    let proof = VerificationProof::new(proof_bytes.to_vec());
    if Some(proof.digest()) != entry.proof_ref {
        return Err(LogicError::ProofRefMismatch);
    }
    Ok((action.to_vec(), proof))
}

/// Re-runs the verifier on `contract_src` and checks that it reproduces the entry's proof.
///
/// Succeeds only if the contract text is the one the proof names, and the verifier
/// still derives that same proof from it.
pub fn recheck(entry: &MemoryEntry, contract_src: &str) -> Result<(), LogicError> {
    let (_, stored) = open_decision(entry)?;
    if stored.as_bytes()[..32] != sha256(contract_src.as_bytes()) {
        return Err(LogicError::ContractMismatch);
    }
    let fresh = prove(contract_src)?;
    if fresh != stored {
        return Err(LogicError::NotReproduced);
    }
    Ok(())
}

fn describe(e: &ContractViolation) -> String {
    e.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    const AGENT: AgentId = AgentId([4; 32]);
    const SESSION: SessionId = SessionId([5; 16]);

    /// The requires pin the confidence at 0.96, so the ensures (>= 0.95) is entailed.
    const PROVABLE: &str = r#"{
      "requires": [ { "terms": [ { "coeff": "1", "var": "diagnosis_confidence" } ],
                      "constant": "-0.96", "op": "==" } ],
      "ensures":  [ { "label": "C1",
                      "terms": [ { "coeff": "1", "var": "diagnosis_confidence" } ],
                      "constant": "-0.95", "op": ">=" } ]
    }"#;

    /// Requires 0.94, ensures >= 0.95: not entailed.
    const VIOLATED: &str = r#"{
      "requires": [ { "terms": [ { "coeff": "1", "var": "diagnosis_confidence" } ],
                      "constant": "-0.94", "op": "==" } ],
      "ensures":  [ { "label": "C1",
                      "terms": [ { "coeff": "1", "var": "diagnosis_confidence" } ],
                      "constant": "-0.95", "op": ">=" } ]
    }"#;

    #[test]
    fn a_proven_action_is_recorded_with_its_proof() {
        let e = record_decision(PROVABLE, 7, AGENT, SESSION, b"flag for human review").unwrap();
        assert_eq!(e.kind, KIND_DECISION);
        let (action, proof) = open_decision(&e).unwrap();
        assert_eq!(action, b"flag for human review");
        assert_eq!(Some(proof.digest()), e.proof_ref);
    }

    #[test]
    fn an_unproven_action_records_nothing() {
        let err = record_decision(VIOLATED, 7, AGENT, SESSION, b"release record").unwrap_err();
        assert!(matches!(err, LogicError::Violated(_)), "got {err}");
    }

    #[test]
    fn a_contract_that_does_not_parse_is_refused() {
        let err = record_decision("{ not a contract", 1, AGENT, SESSION, b"x").unwrap_err();
        assert!(matches!(err, LogicError::Parse(_)), "got {err}");
    }

    #[test]
    fn recheck_reproduces_the_proof_from_the_contract_text() {
        let e = record_decision(PROVABLE, 7, AGENT, SESSION, b"act").unwrap();
        assert_eq!(recheck(&e, PROVABLE), Ok(()));
    }

    #[test]
    fn recheck_refuses_a_different_contract_text() {
        let e = record_decision(PROVABLE, 7, AGENT, SESSION, b"act").unwrap();
        // Same meaning, different bytes: the contract digest no longer matches.
        let edited = format!("{PROVABLE} ");
        assert_eq!(recheck(&e, &edited), Err(LogicError::ContractMismatch));
    }

    #[test]
    fn a_tampered_proof_is_caught_by_proof_ref() {
        let mut e = record_decision(PROVABLE, 7, AGENT, SESSION, b"act").unwrap();
        let last = e.payload.len() - 1;
        e.payload[last] ^= 1;
        assert_eq!(open_decision(&e), Err(LogicError::ProofRefMismatch));
    }

    #[test]
    fn a_payload_with_a_wrong_action_length_is_malformed() {
        let mut e = record_decision(PROVABLE, 7, AGENT, SESSION, b"act").unwrap();
        e.payload[3] = 200; // claims a longer action than the payload holds
        assert_eq!(open_decision(&e), Err(LogicError::Malformed));
    }

    #[test]
    fn the_decision_survives_a_log_and_an_audit() {
        use tpt_mnemosyne_core::MemoryLog;
        let mut log = MemoryLog::new();
        log.append(MemoryEntry::new(0, AGENT, SESSION, 0, b"a note".to_vec()));
        log.append(record_decision(PROVABLE, 1, AGENT, SESSION, b"act").unwrap());
        let proof = log.prove(1).unwrap();
        assert!(proof.verify());
        assert_eq!(recheck(&proof.entry, PROVABLE), Ok(()));
    }
}
