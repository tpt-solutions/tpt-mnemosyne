# tpt-mnemosyne: Project Todo

Source: spec.txt (v0.1.0). Maintainer: TPT Solutions. License: MIT OR Apache-2.0.
Last reconciled with the repo: 2026-12-08.

## Decisions Locked In

- Dependency policy: MIT, BSD, Zlib, or zero-dependency crates. Dual `MIT OR Apache-2.0` crates are allowed (elect MIT). Apache-2.0-only and GPL/AGPL are banned.
- Dev-dependencies: `proptest` (MIT OR Apache-2.0) allowed for tests only.
- Core and crypto: `#![no_std]` + `alloc`. Zero external dependencies, except the tpt-* crates.
- tpt-* crates are real dependencies from Phase 1 (tpt-rust6, tpt-identity, tpt-logic, tpt-kernel, tpt-swarm, tpt-crucible-alloy, tpt-ml-proven). Each must be checked against the license policy before use.
- Ed25519 is implemented in pure Rust, which requires SHA-512 as well as SHA-256.
- v0.1.0 storage scope: in-memory, file-based, and network (tpt-swarm).
- v0.1.0 capabilities: real enforcement via tpt-identity.
- Out of v0.1.0: recursive upgrade verification (spec section 4) and regulatory compliance work. Both are in Phase 5.
- Merkle: one log per agent, RFC 6962-style leaf/node domain separation, odd leaf promoted unchanged.
- Checkpoints: signed every N entries (N configurable, default 1000).
- Signatures cover the entry hash over all fields except the signature.
- VerificationProof is an opaque byte wrapper in core, so tpt-logic remains a separate concern.
- Immutability vs. privacy: v0.1.0 leaves an encryption seam in the data model. Crypto-shredding is in Phase 5.
- Assumption: tpt-mnemosyne is the whole platform in this repo.

## Open Conflicts (decide before Phase 1b)

- Signing: the checkpoint crate signs through `tpt-sign` (with `tpt-primitives`), not an in-house Ed25519 and not `tpt-identity`. The Ed25519 and tpt-identity items in Phase 1b are unchecked until this is decided.
- Merkle shape: the decision says "odd leaf promoted unchanged", but the code follows the RFC 6962 split structure. Confirm which one is intended.
- Workspace size: the root workspace has five crates (`crypto`, `core`, `store`, `checkpoint`, `query`), not the four named in Phase 0.

## Phase 0: Repository Setup

- [ ] Run `git init` in the repo root
- [x] Create root `Cargo.toml` as a workspace with the crates (five, including `tpt-mnemosyne-checkpoint`)
- [ ] Create `rust-toolchain.toml` pinning a stable toolchain
- [x] Add `LICENSE-MIT` and `LICENSE-APACHE`
- [ ] Add `README.md` (overview and quickstart): overview and crate table done, quickstart missing
- [ ] Add `ARCHITECTURE.md` (copy of spec.txt, reformatted)
- [ ] Add `.gitignore` (`target/`, editor files): `target/` present, editor files missing
- [x] Add `deny.toml`: allow MIT, BSD-2/3-Clause, Zlib, and `MIT OR Apache-2.0`; deny Apache-2.0-only, GPL, and AGPL; fail on unknown licenses
- [ ] Add `.github/workflows/ci.yml`: build, test, clippy, fmt, `cargo deny check`
- [ ] Add per-crate `Cargo.toml` files with license fields and `no_std` settings: license fields done; `no_std` only on `core` and `crypto`, and `store` uses std
- [ ] Create the empty source files listed in spec section 7
- [ ] Confirm the tpt-* crate sources are available and record their paths and licenses

## Phase 1: Core and Crypto (Weeks 1-3)

### 1a. tpt-mnemosyne-core

- [ ] Define the `AgentId`, `SessionId`, `Hash256`, and `Signature` types: only a `Digest` alias exists
- [ ] Define `MemoryContent` with `Text`, `Tensor`, `Structured`, and `Proof` variants: entries use a `u16` kind and raw payload bytes instead
- [ ] Define `VerificationProof` as an opaque byte wrapper
- [x] Define `MemoryEntry` (`memory_entry.rs`): done in `tpt-mnemosyne-core/src/lib.rs`, with no separate file
- [x] Define `MemoryLog` with `entries`, `merkle_root`, and `sequence_number` (`memory_log.rs`): done in `tpt-mnemosyne-core/src/lib.rs`, with no separate file
- [ ] Define `MemoryProof` (`proof.rs`): proofs are raw `Vec<Digest>` values
- [ ] Add an encryption seam to the content model (payload wrapper; plaintext for now)
- [x] Add `#![no_std]` with `extern crate alloc` (core and crypto)

### 1b. tpt-mnemosyne-crypto

- [x] Implement SHA-256 (`sha256.rs`) and test against NIST vectors
- [ ] Implement SHA-512 (internal to Ed25519) and test against NIST vectors
- [ ] Implement Ed25519 (`ed25519.rs`): field arithmetic, point operations, sign, verify, and key handling (see Open Conflicts: currently signing goes through `tpt-sign`)
- [ ] Test Ed25519 against RFC 8032 test vectors
- [x] Implement the incremental Merkle tree (`merkle_tree.rs`): leaf/node domain separation, odd-leaf promotion, and recompute only the affected path (implemented in `merkle.rs`; odd-leaf rule needs confirming, see Open Conflicts)
- [ ] Implement checkpoint signing of the Merkle root every N entries: `seal()` signs on demand, with no N-entry policy yet
- [ ] Constant-time review of Ed25519 scalar and field code
- [ ] Wire the tpt-identity key type into signing (`Signature` and key types): signing uses `tpt-sign` for now

### 1c. Tests

- [ ] Property tests: the same entry sequence produces the same Merkle root every time: current tests are unit tests, and `proptest` is not yet a dev-dependency
- [ ] Property tests: appending changes only the affected path
- [ ] Property tests: any single-bit change breaks verification: exhaustive single-byte corruption test exists for audit bundles, not a property test
- [ ] Property tests: Ed25519 sign then verify round-trip, and rejection of tampered messages
- [ ] Unit tests for each hash and signature primitive: SHA-256 covered; signature primitives pending

### Milestone 1

- [x] You can create a memory log, append entries, and verify the Merkle root

## Phase 2: Store and Query (Weeks 4-6)

### 2a. tpt-mnemosyne-store

- [ ] Define the store trait with `write()` only: no `update()` or `delete()`: `FileStore` has `append()`, but no trait exists
- [ ] Implement `memory_backend.rs` for tests and short-lived sessions
- [x] Implement `file_backend.rs`: append-only file log with fsync and crash-safe framing (implemented in `store/src/lib.rs`: `sync_all` on append, torn-tail recovery)
- [x] Add a recovery routine that verifies the file on open and rejects tampered files
- [ ] Zero-copy reads through tpt-rust6 abstractions
- [ ] Capability check on `write()`: the agent must hold a token for the target memory frame

### 2b. tpt-mnemosyne-query

- [ ] Implement `query(agent_id, session_id, time_range, content_filter)` as specified: `search(log, cap, query)` exists, with no agent or session parameters
- [ ] Define `ContentFilter` and `QueryError`: `QueryError` exists; `ContentFilter` is currently the `Query` struct's fields
- [ ] Generate `MemoryProof` for each returned entry (`query.rs`): each `Hit` carries an inclusion proof, but there is no `MemoryProof` type
- [ ] Implement `proof_verification.rs`: an independent verifier that needs no store access
- [ ] Return results in chronological order by timestamp: results are in log order; timestamp ordering not confirmed
- [ ] Capability enforcement: callers see only their own memories or those delegated to them: `ReadCapability` limits kinds and time window only, with no agent scoping

### 2c. Capability tokens (shared, via tpt-identity)

- [ ] Define the capability token format (signed by tpt-identity keys): `ReadCapability` is an in-process scope, not a signed token
- [ ] Implement issue, verify, and expiry checks
- [ ] Implement delegation: an agent can grant a sub-capability to another agent
- [ ] Tests: no ambient authority; a delegated token cannot be widened

### Milestone 2

- [ ] You can persist memories to disk and query them with cryptographic proofs: persistence and inclusion proofs work; the query API is missing agent/session scoping and signed capabilities

## Phase 3: Integration and The Wedge (Weeks 7-9)

### 3a. Network backend

- [ ] Implement the network storage backend over tpt-swarm nodes
- [ ] Replicate entries and verify Merkle roots across nodes
- [ ] Test with two or more nodes, including node failure and recovery

### 3b. Kernel and logic integration

- [ ] Wire the store as a user-space service in tpt-kernel with granted write frames
- [ ] Integrate with tpt-logic: store the `VerificationProof` alongside each action
- [ ] Use tpt-ml-proven tensor types for `MemoryContent::Tensor`

### 3c. The wedge

- [ ] Wire tpt-mnemosyne into tpt-police or tpt-healthcare-nz (pick one, confirm with maintainer)
- [ ] Implement the verification loop from spec section 3: case file, summary, action, proof, append, sign
- [ ] Scenario test: an external auditor queries a past memory and verifies the proof successfully

### Milestone 3

- [ ] The first real-world audit trail is mathematically proven

## Phase 4: Hardening and v0.1.0 Release

- [ ] Cross-architecture determinism: CI builds and tests on x86_64, ARM (aarch64), and RISC-V
- [ ] RISC-V test runs under QEMU in CI
- [ ] Fuzz the file backend parser and the proof verifier
- [ ] Independent review of the Ed25519 and SHA implementations
- [ ] `cargo deny check` passes in CI with no license violations: `deny.toml` exists; CI does not
- [ ] Documentation: rustdoc for every public item, README quickstart, ARCHITECTURE.md
- [ ] Changelog and version tag v0.1.0
- [ ] Confirm LICENSE-MIT and LICENSE-APACHE are in every crate

## Phase 5: Post-v0.1.0 (rough outline)

- [ ] Recursive upgrade verification: old tpt-logic verifies new tpt-logic contracts, and both are recorded (spec section 4)
- [ ] Privacy: crypto-shredding of encrypted payloads to address right-to-correction and erasure (NZ Privacy Act 2020 and similar)
- [ ] Regulatory mapping for tpt-healthcare-nz, tpt-police, tpt-payments, and tpt-flight-control
- [ ] Deeper tpt-kernel integration and capability delegation across agents
- [ ] Performance work on the Merkle tree and zero-copy reads at scale
- [ ] External security audit
