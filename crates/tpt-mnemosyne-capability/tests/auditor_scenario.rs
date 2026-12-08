//! Scenario: an agent writes signed decisions under a capability, seals its log,
//! and an external auditor verifies a past decision from the exported bundle alone.

use std::path::PathBuf;

use tpt_mnemosyne_capability::{
    issue, read_capability, sign_entry, verify_chain, verify_entry_signature, GuardedStore, Signer,
};
use tpt_mnemosyne_checkpoint as checkpoint;
use tpt_mnemosyne_core::{AgentId, MemoryEntry, SessionId, KIND_DECISION, KIND_NOTE};
use tpt_mnemosyne_query::{build_context, verify_against_seal, ContentFilter, Query, Seal};
use tpt_mnemosyne_store::{FileStore, Store};

const SESSION: SessionId = SessionId([7; 16]);

fn temp_path(name: &str) -> PathBuf {
    let mut p = std::env::temp_dir();
    p.push(format!("mnemo-audit-{}-{name}.log", std::process::id()));
    let _ = std::fs::remove_file(&p);
    p
}

#[test]
fn an_auditor_verifies_a_past_decision_from_the_sealed_bundle() {
    let authority = Signer::from_seed([1; 32]);
    let agent = Signer::from_seed([2; 32]);
    let agent_id = AgentId(*agent.public_key().as_bytes());

    // The authority grants the agent decisions and notes, for a bounded window.
    let grant = issue(
        &authority,
        agent_id,
        &[KIND_NOTE, KIND_DECISION],
        (0, 1_000),
        1_000,
    );
    let chain = vec![grant];

    // The agent writes through the guard into a file-backed store.
    let path = temp_path("case");
    let (file, _) = FileStore::open(&path).unwrap();
    let mut store = GuardedStore::new(file, authority.public_key(), chain.clone());
    for ts in 1..=4u64 {
        let kind = if ts == 3 { KIND_DECISION } else { KIND_NOTE };
        let mut e = MemoryEntry::new(
            ts,
            agent_id,
            SESSION,
            kind,
            format!("step {ts}").into_bytes(),
        );
        if kind == KIND_DECISION {
            e = MemoryEntry::verified(
                ts,
                agent_id,
                SESSION,
                kind,
                b"flag for human review".to_vec(),
                [0xAB; 32],
            );
        }
        store.write(sign_entry(&agent, e)).unwrap();
    }
    // An out-of-grant write is refused and never reaches the log.
    let refused = MemoryEntry::new(5, agent_id, SESSION, 9, b"not granted".to_vec());
    assert!(store.write(sign_entry(&agent, refused)).is_err());
    assert_eq!(store.log().len(), 4);

    // The agent seals its log and exports the sealed bundle.
    let signed = checkpoint::seal(&agent, store.log());
    let bundle = checkpoint::export(&signed, store.log()).unwrap();
    drop(store);
    let _ = std::fs::remove_file(&path);

    // --- The auditor: has the agent's public key, the grant chain, and the bundle.
    let trusted = agent.public_key();
    let (sealed, log) = checkpoint::import(&bundle, &trusted).unwrap();
    let cp = checkpoint::verify(&sealed, &trusted).unwrap();
    let seal = Seal {
        size: cp.size,
        root: cp.root,
    };

    let claims = verify_chain(&chain, &authority.public_key(), 500).unwrap();
    let cap = read_capability(&claims);
    let query = Query {
        agent_id,
        session_id: Some(SESSION),
        time_range: (0, u64::MAX),
        content_filter: Some(ContentFilter {
            verified_only: true,
            ..Default::default()
        }),
    };
    let hits = build_context(&log, seal, &cap, &query).unwrap();
    assert_eq!(hits.len(), 1, "exactly the one verified decision");
    let decision = &hits[0];

    assert_eq!(decision.entry.payload, b"flag for human review");
    assert!(
        verify_against_seal(decision, &seal),
        "proof checks against the signed checkpoint"
    );
    assert!(
        verify_entry_signature(&decision.entry).is_ok(),
        "entry is signed by the agent"
    );

    // A bundle with one flipped byte is rejected outright.
    let mut tampered = bundle.clone();
    let mid = tampered.len() / 2;
    tampered[mid] ^= 0x01;
    assert!(checkpoint::import(&tampered, &trusted).is_err());

    // A bundle sealed by someone else's key is rejected.
    let impostor = Signer::from_seed([9; 32]);
    assert!(checkpoint::import(&bundle, &impostor.public_key()).is_err());
}
