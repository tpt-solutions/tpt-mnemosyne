//! Property tests for the log and its Merkle seal.

use proptest::prelude::*;
use tpt_mnemosyne_core::{AgentId, MemoryEntry, MemoryLog, SessionId, KIND_DECISION, KIND_NOTE};

fn entry_strategy() -> impl Strategy<Value = MemoryEntry> {
    (
        any::<u64>(),
        any::<[u8; 32]>(),
        any::<[u8; 16]>(),
        prop_oneof![Just(KIND_NOTE), Just(KIND_DECISION), Just(2u16)],
        proptest::option::of(any::<[u8; 32]>()),
        proptest::collection::vec(any::<u8>(), 0..64),
    )
        .prop_map(|(ts, agent, session, kind, proof, payload)| {
            let mut e = MemoryEntry::new(ts, AgentId(agent), SessionId(session), kind, payload);
            e.proof_ref = proof;
            e
        })
}

fn log_from(entries: &[MemoryEntry]) -> MemoryLog {
    let mut log = MemoryLog::new();
    for e in entries {
        log.append(e.clone());
    }
    log
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]

    /// The same entry sequence always produces the same root.
    #[test]
    fn same_sequence_same_root(entries in proptest::collection::vec(entry_strategy(), 0..40)) {
        let a = log_from(&entries);
        let b = log_from(&entries);
        prop_assert_eq!(a.root(), b.root());
        prop_assert_eq!(a.len(), entries.len());
    }

    /// Appending leaves every earlier prefix root unchanged, and the new log
    /// extends the old one (consistency proof verifies).
    #[test]
    fn appending_changes_only_the_new_path(
        entries in proptest::collection::vec(entry_strategy(), 1..40),
        extra in entry_strategy(),
    ) {
        let before = log_from(&entries);
        let mut after = before.clone();
        after.append(extra);
        let n = before.len();
        for k in 0..=n {
            prop_assert_eq!(before.root_at(k), after.root_at(k));
        }
        let old_root = before.root();
        let proof = after.prove_consistency(n).unwrap();
        prop_assert!(MemoryLog::verify_extension(
            n as u64, &old_root, after.len() as u64, &after.root(), &proof
        ));
    }

    /// Every entry of a log has a proof that verifies, and the proof fails for any other index.
    #[test]
    fn every_entry_proves_and_only_at_its_own_index(
        entries in proptest::collection::vec(entry_strategy(), 1..40),
    ) {
        let log = log_from(&entries);
        let size = log.len() as u64;
        for i in 0..log.len() {
            let proof = log.prove(i).unwrap();
            prop_assert!(proof.verify());
            prop_assert_eq!(proof.tree_size, size);
            let other = (i as u64 + 1) % size;
            if other != i as u64 {
                let mut moved = proof.clone();
                moved.index = other;
                prop_assert!(!moved.verify());
            }
        }
    }

    /// Any single-bit change to an entry's canonical encoding breaks its proof.
    #[test]
    fn any_single_bit_change_breaks_verification(
        entries in proptest::collection::vec(entry_strategy(), 1..20),
        pick in any::<prop::sample::Index>(),
        bit in any::<prop::sample::Index>(),
    ) {
        let log = log_from(&entries);
        let i = pick.index(log.len());
        let proof = log.prove(i).unwrap();
        let mut bytes = proof.entry.encode();
        let b = bit.index(bytes.len() * 8);
        bytes[b / 8] ^= 1 << (b % 8);
        match MemoryEntry::decode(&bytes) {
            // The flipped bytes are no longer a canonical entry: nothing to check.
            None => {}
            Some(forged) => {
                let mut bad = proof.clone();
                bad.entry = forged;
                prop_assert!(!bad.verify());
            }
        }
    }

    /// Canonical encoding round-trips for every entry.
    #[test]
    fn encoding_round_trips(entry in entry_strategy()) {
        prop_assert_eq!(MemoryEntry::decode(&entry.encode()), Some(entry));
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    /// Decoding arbitrary bytes never panics. It returns an entry only for a
    /// canonical encoding, which then re-encodes to the same bytes.
    #[test]
    fn decode_never_panics_and_accepts_only_canonical_bytes(bytes in proptest::collection::vec(any::<u8>(), 0..256)) {
        if let Some(entry) = MemoryEntry::decode(&bytes) {
            prop_assert_eq!(entry.encode(), bytes);
        }
    }
}
