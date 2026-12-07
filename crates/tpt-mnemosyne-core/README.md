# tpt-mnemosyne-core

The memory log at the centre of [tpt-mnemosyne](../../README.md). An append-only sequence of agent entries, sealed by a Merkle tree, so that nothing already written can be altered, removed or reordered without detection.

This crate is `no_std` (with `alloc`) and depends only on [`tpt-mnemosyne-crypto`](../tpt-mnemosyne-crypto/README.md).

## What it provides

| Item | Purpose |
|---|---|
| `MemoryLog` | The log. `append`, `get`, `entries`, `root`, `root_at`, and proof generation |
| `MemoryEntry` | One entry: caller timestamp, agent, session, kind, optional proof reference, payload |
| `MemoryEntry::encode` / `decode` | Canonical encoding. Fixed-width big-endian integers and a length-prefixed payload. Two different entries never encode to the same bytes |
| `MemoryEntry::verified` / `is_verified` | An entry is *verified* only if it carries a proof reference |
| `MemoryLog::verified_entries` | Iterates the verified entries only |
| `MemoryProof` | A self-contained proof that an entry is in a sealed log. Checkable with `verify()` and no log |
| `AgentId`, `SessionId` | Identifiers recorded on each entry |
| `KIND_NOTE`, `KIND_DECISION`, `KIND_REVOCATION` | Built-in entry kinds. The kind sets the meaning of the payload |
| `prove_inclusion`, `prove_consistency`, `prove_extension`, `prove_inclusion_at` | Raw Merkle paths, for callers that handle the proof format themselves |
| `MemoryLog::verify_entry`, `MemoryLog::verify_extension` | Stateless checks against a size and root |

## Design

- **Append-only by type.** `MemoryLog` has no update or delete method.
- **Sealed history.** The root covers every entry. Two logs that differ in any earlier entry have different roots.
- **Consistency.** A newer root can be checked against an older one. A rewritten or truncated history fails that check.
- **Verified versus recorded.** Entries are stored whether or not they are verified. Callers who want facts filter with `verified_entries()`, or use the query crate's context builder.
- **Caller clock.** `timestamp` is a logical clock supplied by the caller. The crate never reads wall-clock time, which keeps it `no_std` and deterministic.

## Example

```rust
use tpt_mnemosyne_core::{AgentId, MemoryEntry, MemoryLog, SessionId, KIND_NOTE};

let mut log = MemoryLog::new();
let entry = MemoryEntry::new(1, AgentId([1; 32]), SessionId([2; 16]), KIND_NOTE, b"hello".to_vec());
let index = log.append(entry);

// A proof that entry `index` is in the log, checkable without the rest of the log.
let proof = log.prove(index as usize).unwrap();
assert!(proof.verify());
```

This is also the crate-level doctest, so `cargo test` checks it.

## Limits

- **In memory.** The log holds every entry in memory. Persistence is the job of [`tpt-mnemosyne-store`](../tpt-mnemosyne-store/README.md).
- **Proof generation is O(n)** per call. Appends and root reads are O(log n).
- **A bare root does not commit to the entry count.** Verify proofs against a signed checkpoint, which binds size and root together. See [`tpt-mnemosyne-checkpoint`](../tpt-mnemosyne-checkpoint/README.md).
- **A proof reference is not checked here.** `proof_ref` shows that a certificate was attached. Checking the certificate belongs to `tpt-logic`.
- **No access control.** Anyone with the log can read it and append to it. Write authorisation is in [`tpt-mnemosyne-capability`](../tpt-mnemosyne-capability/README.md), and read scoping is in [`tpt-mnemosyne-query`](../tpt-mnemosyne-query/README.md).

## Features

None. The crate has no Cargo features.

## Test

```
cargo test -p tpt-mnemosyne-core
```

- A doctest for the example above.
- Property tests (`proptest`) in `tests/property_tests.rs`: root determinism, prefix stability under append, inclusion for every index, rejection of single-bit tampering, and encoding round trips.
- Unit tests for append order, inclusion for every entry, altered and stripped entries failing, rewrite and truncation detection, the verified filter, and canonical decoding.

## Minimum supported Rust version

1.85, from the workspace `rust-version`.

## Licence

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
