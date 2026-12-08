# Changelog

All notable changes to this project are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

Work towards v0.1.0. Not yet tagged.

### Added

- `tpt-mnemosyne-crypto`: SHA-512 (NIST FIPS 180-4 vectors, including the one-million-`a` message).
- `tpt-mnemosyne-core`: `AgentId` and `SessionId`. `MemoryEntry` now records the agent and session that wrote it, and its canonical encoding includes both.
- `tpt-mnemosyne-core`: `MemoryProof`, a self-contained proof (entry, index, Merkle path, tree size, root) that verifies with `verify()` and no log.
- `tpt-mnemosyne-core`: `MemoryLog::prove(index)` returns a `MemoryProof` against the current root.
- `tpt-mnemosyne-core`: property tests (`proptest`) for root determinism, prefix stability under append, per-index proofs, single-bit tampering, and encoding round-trips.
- `tpt-mnemosyne-store`: the `Store` trait, with `write()` as its only mutating operation. `MemoryStore` (in memory) and `FileStore` (file-backed) implement it.
- `tpt-mnemosyne-query`: `ContentFilter` and `Query { agent_id, session_id, time_range, content_filter }`. Results are `MemoryProof`s, sorted by timestamp.
- `tpt-mnemosyne-query`: `verify_against_seal`, an independent check of a proof against a checkpoint's size and root.
- `tpt-mnemosyne-query`: `QueryError::AgentNotGranted`. A capability now names one agent, and a query for any other agent is refused.
- `tpt-mnemosyne-core`: `MemoryEntry` carries an optional Ed25519 signature by its author's key. It covers the SHA-256 of every other field, and the leaf hash covers the signature too. `signing_digest()` gives the signed bytes.
- `tpt-mnemosyne-capability`: signed, delegable capability tokens (`issue`, `delegate`, `verify_chain`), with delegation that may only narrow scope, and a `GuardedStore` write guard.
- `tpt-mnemosyne-capability`: `sign_entry` and `verify_entry_signature`. `authorize_write` refuses unsigned, tampered, or re-attributed entries.
- `tpt-mnemosyne-store`: `impl Store for FileStore`, so the write guard works over the file backend.
- Scenario test (`tests/auditor_scenario.rs`): an agent writes signed decisions through the guard into a file store, seals and exports the log, and an auditor verifies one decision from the bundle alone. Tampered and impostor bundles are rejected.
- `tpt-mnemosyne-net`: log replication over TCP. A client checks the node's signed checkpoint, a consistency proof from its own size, and the replayed root before it writes anything. Covers an empty client, incremental catch-up, failover to a second node, refusal of a rewritten history, untrusted keys, tampered entries and proofs, truncated responses, and oversized counts.
- `tpt-mnemosyne-logic`: `record_decision` records an action only when its `tpt-logic` contract is entailed. The entry carries the action and the proof, `recheck` reruns the verifier on the contract text, and tampered payloads are caught by `proof_ref`.
- `tpt-mnemosyne-core`: `VerificationProof` (opaque proof bytes with a SHA-256 `digest()`) and a `PayloadSeal` trait with a `Plaintext` identity implementation, as the encryption seam.
- `tpt-mnemosyne-tensor`: `f64` matrices as bit-exact entries of kind `KIND_TENSOR`, viewed through `tpt-ml-proven-core`'s `DenseView`. Decoding copies into a `Vec<f64>`, because the payload is big-endian and the crate forbids `unsafe`.
- `tpt-mnemosyne-audit`: a command-line tool with `append`, `export` and `verify`. `append` takes a lock file, so concurrent callers queue.
- CI workflow: format, clippy, `cargo deny`, tests on x86_64, aarch64, Windows and macOS, a `no_std` build for `thumbv6m-none-eabi`, and tests on RISC-V under QEMU via `cross`.
- `rust-toolchain.toml` pinning Rust 1.100.0.
- `#![warn(missing_docs)]` on every crate, and rustdoc for every public item.
- `ARCHITECTURE.md`, the specification reformatted as Markdown.

### Changed

- `MemoryEntry::new` and `MemoryEntry::verified` take `agent_id` and `session_id`. The canonical encoding now includes a signature field, so logs written by earlier layouts are not readable. No release had shipped.
- `tpt-mnemosyne-crypto`: `merkle` is now `merkle_tree`, matching the specification's layout.
- `tpt-mnemosyne-store`: `FileStore::append` is now `FileStore::write`.
- `tpt-mnemosyne-query`: `ReadCapability::new` takes the agent. `Hit` is replaced by `MemoryProof`.

### Fixed

- The file-store crash-simulation tests wrote to the start of the file instead of appending to it.

## [0.0.0] (pre-release)

- Initial workspace: SHA-256, RFC 6962-style Merkle tree, core log, file store, Ed25519-signed checkpoints and audit bundles through `tpt-sign`, and capability-scoped queries.
