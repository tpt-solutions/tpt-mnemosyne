# tpt-mnemosyne

Verifiable agent memory: an append-only log of agent decisions, sealed by a Merkle tree. Nothing already written can be altered, removed or reordered without detection.

This is not a vector database. It is a cryptographic ledger for agent cognition.

Part of the [tpt-singularity](../tpt-singularity/README.md) stack (Layer 2). Specification: [spec.txt](spec.txt). Crate-level gap spec: `tpt-singularity/GAPS/tpt-mnemosyne-spec.md`.

## Crates

| Crate | Purpose | Status |
|---|---|---|
| `tpt-mnemosyne-crypto` | SHA-256 and SHA-512 (both in-house), and RFC 6962 Merkle tree: leaf and node hashing, incremental append, inclusion and consistency proofs, including proofs against any earlier size | Implemented, tested |
| `tpt-mnemosyne-core` | `MemoryEntry` and `MemoryLog`: append-only log, canonical encoding and decoding, verified-entry filter, proofs against the current root or an earlier prefix | Implemented, tested. No dependencies |
| `tpt-mnemosyne-store` | The `Store` trait (`write()` only), in-memory and file backends: fsync on every write, torn-tail recovery, corruption detection | Implemented, tested (uses std) |
| `tpt-mnemosyne-checkpoint` | Ed25519-signed checkpoints over `(size, root)`, through `tpt-sign`. Audit export and import | Implemented, tested. Depends on `tpt-sign` and `tpt-primitives` |
| `tpt-mnemosyne-query` | Agent-scoped queries that return `MemoryProof`s, a standalone proof verifier, and agent context built only from verified entries inside a seal | Implemented, tested. No dependencies beyond the core crates |
| `tpt-mnemosyne-capability` | Signed, delegable capability tokens (`tpt-sign` keys), per-entry signing, and a `GuardedStore` that refuses unauthorised writes | Implemented, tested |
| `tpt-mnemosyne-net` | Log replication over TCP. A client checks the node's signed checkpoint, a consistency proof, and the replayed root before it writes | Implemented, tested |
| `tpt-mnemosyne-tensor` | Bit-exact `f64` matrix entries, viewed through `tpt-ml-proven-core`'s `DenseView` | Implemented, tested |
| `tpt-mnemosyne-audit` | Command-line audit log: `append` a signed entry, `export` a sealed bundle, `verify` an entry with only a trusted key | Implemented, tested end to end |
| `tpt-mnemosyne-logic` | Records an action as a decision only when its `tpt-logic` contract is entailed; stores the proof with it and can recheck it from the contract text | Implemented, tested |

## Guarantees

- **Append-only.** There is no update or delete operation on `MemoryLog`, and the file store only appends.
- **Sealed history.** The Merkle root covers every entry. Two logs that differ in any earlier entry have different roots.
- **Signed size and root.** A checkpoint signs `(size, root)` together, so a proof can't be valid for a different entry count. Checkpoints are signed with the TPT signing layer (`tpt-sign`, Ed25519) and verified against a trusted key.
- **Rewrite detection.** A consistency proof between two signed checkpoints shows that the newer log extends the older one. A rewritten or truncated history fails it.
- **Inclusion proofs.** A caller holding a checkpoint can check that one entry is in the sealed log, without the rest of the log.
- **Audit bundles.** `export` writes the sealed prefix and its signed checkpoint as one file. `import` checks the signature against a trusted key, rebuilds the log, and rejects it unless its size and root match. Every single-byte corruption of a bundle is rejected (tested exhaustively for a small log).
- **Verified entries only as context.** An entry is verified only if it carries a `proof_ref`. `build_context` reads only verified entries inside a seal, checks each against the seal, and refuses to run if the log no longer matches the seal. Unverified notes never reach an agent through it.
- **Capability-scoped reads.** A `ReadCapability` limits the kinds and time window a query may read. A query for an unlisted kind is refused.

## Limits

- A bare root does not commit to the entry count. Verify proofs against a signed checkpoint, not against a root taken on its own. The `crypto` crate's inclusion check takes the size as an argument for this reason.
- The log is held in memory. The file store keeps a full copy on disk, and reopening replays it.
- Proof generation is O(n) per call. Appends and root reads are O(log n).
- A `proof_ref` shows that a certificate was attached. It does not check the certificate. That is `tpt-logic`'s job.
- Checkpoints prove that a key signed a size and root. They do not say who the key belongs to. That mapping belongs to `tpt-identity`.
- Audit bundles carry no proofs. An auditor rebuilds the log from the bundle and checks the root, which needs the whole sealed prefix.
- `build_context` proves each item against the seal, but a single item cannot be checked without the seal. Callers should keep the checkpoint they read against.

## Design choices

- **Zero dependencies.** SHA-256 is implemented in this repo, so no third-party crate enters the supply chain. Its output is checked against NIST vectors and a reference implementation.
- **`no_std` with `alloc`.** Both crates build without the standard library.
- **Domain separation.** Leaves hash as `SHA-256(0x00 || data)` and nodes as `SHA-256(0x01 || left || right)`, which prevents leaf/node confusion.
- **Canonical encoding.** Fixed-width big-endian integers and a length-prefixed payload. Two different entries never encode to the same bytes.

## Quickstart

Add the core crate and write an entry, then prove it is in the log:

```rust
use tpt_mnemosyne_core::{AgentId, MemoryEntry, MemoryLog, SessionId, KIND_NOTE};

let mut log = MemoryLog::new();
let entry = MemoryEntry::new(1, AgentId([1; 32]), SessionId([2; 16]), KIND_NOTE, b"hello".to_vec());
let index = log.append(entry);

let proof = log.prove(index as usize).unwrap();
assert!(proof.verify());
```

This snippet is the crate's doctest, so `cargo test` checks it.

For persistence, open a `tpt_mnemosyne_store::FileStore` and call `write()`. Each write is fsynced before it returns.

## Test

```
cargo test --workspace          # 110 tests
cargo clippy --workspace --all-targets -- -D warnings
cargo deny check licenses       # uses deny.toml (same policy as tpt-singularity)
```

Tests cover:

- **crypto (17):** SHA-256 and SHA-512 vectors (NIST, padding boundaries, checked against Python), incremental root against the reference tree for sizes 0 to 70, inclusion and consistency proofs for every size up to 40, prefix proofs, and rejection of rewritten, truncated and tampered history.
- **core (17):** a doctest, 5 property tests (proptest), and unit tests for append order, inclusion for every entry, altered and stripped entries failing, rewrite and truncation detection, the verified filter, and canonical decoding.
- **store (6):** a memory backend, reopen with the same root, torn-tail recovery, torn length header, structural corruption, and payload tampering changing the root.
- **checkpoint (10):** signature verification against the trusted key only, size binding (changing the size breaks the signature), proofs checked against the sealed size, extension between checkpoints, audit round trip, wrong-key and tampering rejection, and every single-byte corruption of a bundle rejected.
- **query (14):** agent scoping, timestamp ordering, search filters, proofs against the current root, capability refusal and window limits, context admitting only verified entries inside the seal, and refusal when the log no longer matches the seal.

## Dependencies

- `tpt-mnemosyne-core` and `tpt-mnemosyne-crypto` have no third-party dependencies.
- `tpt-mnemosyne-checkpoint` depends on `tpt-sign` and `tpt-primitives` (sibling repository `tpt-primitives`, licence `MIT OR Apache-2.0`). Through `tpt-sign`, it pulls in third-party Ed25519 and curve crates (`ed25519-dalek`, `curve25519-dalek`, `sha2`, `zeroize`, `serde`). They pass the licence gate, but they are external cryptographic code. The spec asks for pure-Rust, in-house Ed25519; this is an open decision, tracked in `todo.md`.

## Licence

`MIT OR Apache-2.0`. See [LICENSE-MIT](LICENSE-MIT) and [LICENSE-APACHE](LICENSE-APACHE).
