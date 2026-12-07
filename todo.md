# tpt-mnemosyne: Project Todo

Source: spec.txt (v0.1.0). Maintainer: TPT Solutions. License: MIT OR Apache-2.0.
Last reconciled with the repo: 2026-12-08 (second pass).

Status at last pass: 66 tests pass (`cargo test --workspace`), clippy and fmt are clean, `cargo deny check licenses` passes. The full `cargo deny check` fails on one sibling-repo manifest (see Blocked: tpt-sign).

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

## Open Conflicts (need a decision from the maintainer)

- **Signing backend.** The checkpoint crate signs through `tpt-sign`, which uses `ed25519-dalek` (an external crypto library). The spec and the locked decision say pure-Rust, in-house Ed25519, and the spec forbids external crypto libraries. The spec also says signing integrates with tpt-identity, which is not in this workspace. Options: (a) implement in-house Ed25519 as locked, then swap `tpt-sign` out; (b) keep `tpt-sign` for now and record an exception; (c) wait for tpt-identity. **Blocks:** Ed25519, signature types, capability tokens, and the constant-time review.
- **Merkle shape.** The decision says "odd leaf promoted unchanged", but the code follows the RFC 6962 split (largest power of two). Confirm which is intended.
- **Signature type on entries.** The spec's `MemoryEntry` has `hash` and `signature` fields. The current entry has neither: the leaf hash is computed from the encoding, and entries are not signed individually. Confirm whether per-entry signatures are wanted.
- **MemoryContent.** The spec has `Text / Tensor / Structured / Proof` variants. The entry uses a `kind` tag and a raw payload. Confirm whether the variants are wanted.

## Blocked: external repositories not in this workspace

These need sibling repos that are not in `c:\Programming\2 WIP` (checked 2026-12-08): tpt-identity, tpt-rust6, tpt-swarm, tpt-kernel, tpt-ml-proven, tpt-crucible-alloy, tpt-police, tpt-healthcare-nz. Present: tpt-primitives (with tpt-sign), and tpt-logic.

- **tpt-sign is not publishable as-is.** Its manifest has `tpt-primitives = { path = ... }` with no version, and it does not set `publish = false`. `cargo deny check` fails on it. Fix in the tpt-primitives repo: add `publish = false` to tpt-sign, or pin a version on the path dependency.

## Phase 0: Repository Setup

- [x] Run `git init` in the repo root (initialised; nothing committed yet)
- [x] Create root `Cargo.toml` as a workspace with the crates (five, including `tpt-mnemosyne-checkpoint`)
- [x] Create `rust-toolchain.toml` pinning a stable toolchain (1.100.0)
- [x] Add `LICENSE-MIT` and `LICENSE-APACHE`
- [x] Add `README.md` (overview, quickstart, crate table, test counts, dependency note)
- [x] Add `ARCHITECTURE.md` (copy of spec.txt, reformatted)
- [x] Add `.gitignore` (`target/`, editor files)
- [x] Add `deny.toml`: allow MIT, BSD-2/3-Clause, Zlib, and `MIT OR Apache-2.0`; deny Apache-2.0-only, GPL, and AGPL; fail on unknown licenses (`allow-wildcard-paths` set; see Blocked)
- [x] Add `.github/workflows/ci.yml`: build, test, clippy, fmt, `cargo deny check`. Written but not run on GitHub. The deny step fails until tpt-sign is fixed.
- [x] Add per-crate `Cargo.toml` files with license fields and `no_std` settings: `no_std` on `core`, `crypto`, and `query`. `store` and `checkpoint` use std by design.
- [x] Create the empty source files listed in spec section 7 (`ed25519.rs` is a placeholder, and `merkle.rs` was renamed `merkle_tree.rs`). Root `tests/` holds empty placeholders; the property tests live in `crates/tpt-mnemosyne-core/tests/`.
- [ ] Confirm the tpt-* crate sources are available and record their paths and licenses. Done for tpt-primitives and tpt-sign (licence `MIT OR Apache-2.0`, path dependencies). Not done for tpt-logic (present, not reviewed), and the rest are blocked (see above).

## Phase 1: Core and Crypto (Weeks 1-3)

### 1a. tpt-mnemosyne-core

- [x] Define the `AgentId`, `SessionId`, `Hash256`, and `Signature` types. `AgentId` and `SessionId` done. `Hash256` is the existing `Digest` alias. `Signature` is blocked on the signing decision.
- [ ] Define `MemoryContent` with `Text`, `Tensor`, `Structured`, and `Proof` variants (see Open Conflicts)
- [ ] Define `VerificationProof` as an opaque byte wrapper (`proof_ref` is a 32-byte hash; the wrapper is not yet defined)
- [x] Define `MemoryEntry` (`memory_entry.rs`), with `agent_id` and `session_id`
- [x] Define `MemoryLog` with `entries`, `merkle_root`, and `sequence_number` (`memory_log.rs`). The root is computed; `sequence_number` is `len()`.
- [x] Define `MemoryProof` (`proof.rs`), self-contained with `verify()`
- [ ] Add an encryption seam to the content model (payload wrapper; plaintext for now)
- [x] Add `#![no_std]` with `extern crate alloc` (core, crypto, and query; builds for `thumbv6m-none-eabi`)

### 1b. tpt-mnemosyne-crypto

- [x] Implement SHA-256 (`sha256.rs`) and test against NIST vectors
- [x] Implement SHA-512 (`sha512.rs`, internal to Ed25519) and test against NIST vectors (FIPS 180-4 vectors, including the million-`a` message)
- [ ] Implement Ed25519 (`ed25519.rs`): blocked on the signing decision (see Open Conflicts)
- [ ] Test Ed25519 against RFC 8032 test vectors: blocked, as above
- [x] Implement the incremental Merkle tree (`merkle_tree.rs`): leaf/node domain separation, odd-leaf promotion, and recompute only the affected path. The odd-leaf rule needs confirming (see Open Conflicts).
- [x] Implement checkpoint signing of the Merkle root every N entries. `checkpoint_due(log, interval)` with a default of 1000 (in `tpt-mnemosyne-checkpoint`).
- [ ] Constant-time review of Ed25519 scalar and field code: blocked on in-house Ed25519
- [ ] Wire the tpt-identity key type into signing (`Signature` and key types): blocked (tpt-identity not present)

### 1c. Tests

- [x] Property tests: the same entry sequence produces the same Merkle root every time (`core/tests/property_tests.rs`)
- [x] Property tests: appending changes only the affected path. Tested as prefix-root stability plus a verifying consistency proof. It does not check the internal node set directly.
- [x] Property tests: any single-bit change breaks verification (over the canonical encoding)
- [ ] Property tests: Ed25519 sign then verify round-trip, and rejection of tampered messages: blocked
- [x] Unit tests for each hash primitive (SHA-256, SHA-512). Signature primitives: blocked.

### Milestone 1

- [x] You can create a memory log, append entries, and verify the Merkle root

## Phase 2: Store and Query (Weeks 4-6)

### 2a. tpt-mnemosyne-store

- [x] Define the store trait with `write()` only: no `update()` or `delete()` (`Store` in `lib.rs`)
- [x] Implement `memory_backend.rs` for tests and short-lived sessions
- [x] Implement `file_backend.rs`: append-only file log with fsync and crash-safe framing
- [x] Add a recovery routine that verifies the file on open and rejects tampered files
- [ ] Zero-copy reads through tpt-rust6 abstractions: blocked (tpt-rust6 not present)
- [ ] Capability check on `write()`: the agent must hold a token for the target memory frame: blocked on 2c

### 2b. tpt-mnemosyne-query

- [x] Implement `query(agent_id, session_id, time_range, content_filter)` as specified (`search` in `query.rs`)
- [x] Define `ContentFilter` and `QueryError`
- [x] Generate `MemoryProof` for each returned entry (`query.rs`)
- [x] Implement `proof_verification.rs`: an independent verifier that needs no store access (`verify_against_seal`)
- [x] Return results in chronological order by timestamp (stable: log order breaks ties)
- [ ] Capability enforcement: callers see only their own memories or those delegated to them. Own-memory half done (`AgentNotGranted`, and results filtered to the capability's agent). Delegation is blocked on 2c.

### 2c. Capability tokens (shared, via tpt-identity)

- [ ] Define the capability token format (signed by tpt-identity keys). Blocked: tpt-identity not present, and the signing decision is open. The current `ReadCapability` is an in-process scope, not a signed token.
- [ ] Implement issue, verify, and expiry checks: blocked, as above
- [ ] Implement delegation: an agent can grant a sub-capability to another agent: blocked, as above
- [ ] Tests: no ambient authority; a delegated token cannot be widened: blocked, as above

### Milestone 2

- [x] You can persist memories to disk and query them with cryptographic proofs (own-agent queries; signed capabilities are in 2c)

## Phase 3: Integration and The Wedge (Weeks 7-9)

### 3a. Network backend

- [ ] Implement the network storage backend over tpt-swarm nodes: blocked (tpt-swarm not present)
- [ ] Replicate entries and verify Merkle roots across nodes: blocked, as above
- [ ] Test with two or more nodes, including node failure and recovery: blocked, as above

### 3b. Kernel and logic integration

- [ ] Wire the store as a user-space service in tpt-kernel with granted write frames: blocked (tpt-kernel not present)
- [ ] Integrate with tpt-logic: store the `VerificationProof` alongside each action. tpt-logic is present, but its proof format has not been read. The entry's `proof_ref` (32-byte hash) is the current attachment point. Needs a decision on what tpt-logic emits.
- [ ] Use tpt-ml-proven tensor types for `MemoryContent::Tensor`: blocked (tpt-ml-proven not present)

### 3c. The wedge

- [ ] Wire tpt-mnemosyne into tpt-police or tpt-healthcare-nz (pick one, confirm with maintainer): blocked (neither repo is present)
- [ ] Implement the verification loop from spec section 3: case file, summary, action, proof, append, sign: blocked, as above
- [ ] Scenario test: an external auditor queries a past memory and verifies the proof successfully. The proof-and-verify half is covered by the query and checkpoint tests; the scenario needs the wedge repo.

### Milestone 3

- [ ] The first real-world audit trail is mathematically proven: blocked on 3c

## Phase 4: Hardening and v0.1.0 Release

- [ ] Cross-architecture determinism: CI builds and tests on x86_64, ARM (aarch64), and RISC-V. The CI jobs are written (x86_64, aarch64, Windows, macOS, RISC-V via `cross`). None has run.
- [ ] RISC-V test runs under QEMU in CI. Written as a `cross test` job. Not run; the checkpoint crate's `tpt-sign` dependency has not been checked under `cross`.
- [ ] Fuzz the file backend parser and the proof verifier. Partial: proptest no-panic properties exist for the entry decoder and the file open path. `cargo-fuzz` (nightly) is not set up.
- [ ] Independent review of the Ed25519 and SHA implementations: needs a human reviewer; Ed25519 is not yet written
- [ ] `cargo deny check` passes in CI with no license violations. The licence gate passes. The full check fails on the tpt-sign manifest (see Blocked).
- [x] Documentation: rustdoc for every public item (`#![warn(missing_docs)]` on every crate, clean), README quickstart (a doctest checks it), ARCHITECTURE.md
- [ ] Changelog and version tag v0.1.0. `CHANGELOG.md` written under Unreleased. The tag is not created: it is an outward release action and needs your go-ahead.
- [x] Confirm LICENSE-MIT and LICENSE-APACHE are in every crate

## Phase 5: Post-v0.1.0 (rough outline)

- [ ] Recursive upgrade verification: old tpt-logic verifies new tpt-logic contracts, and both are recorded (spec section 4)
- [ ] Privacy: crypto-shredding of encrypted payloads to address right-to-correction and erasure (NZ Privacy Act 2020 and similar)
- [ ] Regulatory mapping for tpt-healthcare-nz, tpt-police, tpt-payments, and tpt-flight-control
- [ ] Deeper tpt-kernel integration and capability delegation across agents
- [ ] Performance work on the Merkle tree and zero-copy reads at scale
- [ ] External security audit (an external party, not something this repo can complete)
