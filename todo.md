# tpt-mnemosyne: Project Todo

Source: spec.txt (v0.1.0). Maintainer: TPT Solutions. License: MIT OR Apache-2.0.
Last reconciled with the repo: 2026-12-08 (third pass).

Status at last pass: 110 tests pass (`cargo test --workspace`), clippy and fmt are clean, `cargo deny check licenses` passes. The full `cargo deny check` fails on one sibling-repo manifest (see Blocked: tpt-sign).

## Decisions Locked In

- Dependency policy: MIT, BSD, Zlib, or zero-dependency crates. Dual `MIT OR Apache-2.0` crates are allowed (elect MIT). Apache-2.0-only and GPL/AGPL are banned.
- Dev-dependencies: `proptest` (MIT OR Apache-2.0) allowed for tests only.
- Core and crypto: `#![no_std]` + `alloc`. Zero external dependencies, except the tpt-* crates.
- tpt-* crates are real dependencies from Phase 1 (tpt-rust6, tpt-identity, tpt-logic, tpt-kernel, tpt-swarm, tpt-crucible-alloy, tpt-ml-proven). Each must be checked against the license policy before use.
- Entries are signed (decided 2026-12-08): each entry may carry an Ed25519 signature by its author's key, over the SHA-256 of every other field. The leaf hash covers the signature, so a changed signature changes the root.
- Ed25519 is implemented in pure Rust, which requires SHA-512 as well as SHA-256. **Exception (decided 2026-12-08):** signing goes through `tpt-sign` (`ed25519-dalek`) for now. The in-house Ed25519 is deferred, and the exception is recorded here until it is replaced.
- v0.1.0 storage scope: in-memory, file-based, and network (tpt-swarm).
- v0.1.0 capabilities: real enforcement. Tokens are signed with `tpt-sign` keys for now (`tpt-mnemosyne-capability`). Switching to tpt-identity is deferred: tpt-identity is Go, so it needs a service boundary, not a crate dependency.
- Out of v0.1.0: recursive upgrade verification (spec section 4) and regulatory compliance work. Both are in Phase 5.
- Merkle: one log per agent, RFC 6962-style leaf/node domain separation, with the RFC 6962 split (each range splits at its largest power of two). Decided 2026-12-08: the spec's "odd leaf promoted unchanged" wording is replaced by this shape, because it is the standard, interoperable one (RFC 6962 / 9162 verifiers accept it).
- Checkpoints: signed every N entries (N configurable, default 1000).
- Signatures cover the entry hash over all fields except the signature.
- VerificationProof is an opaque byte wrapper in core, so tpt-logic remains a separate concern.
- Immutability vs. privacy: v0.1.0 leaves an encryption seam in the data model. Crypto-shredding is in Phase 5.
- Assumption: tpt-mnemosyne is the whole platform in this repo.

## Open Conflicts (need a decision from the maintainer)

- **Per-entry signatures:** resolved. Entries carry an optional signature (see Decisions).
- **MemoryContent (recommendation applied 2026-12-08):** keep the `kind` tag and raw payload. The spec's `Text / Tensor / Structured / Proof` variants are kinds over the payload, so the spec's variants are documented as kinds rather than an enum. Tell me if you want the enum instead.
- **Edge storage claim (recommendation applied 2026-12-08):** the file backend is self-contained. tpt-crucible-alloy (in the tpt-crucible repo) is a microcontroller partitioning and firmware generator with no storage API, so it is not a dependency. Noted in ARCHITECTURE.md; spec.txt is unchanged.

## Repos (cloned 2026-12-08 as siblings of this repo, from github.com/tpt-solutions)

- **Licence fixes (2026-12-09):** tpt-swarm and tpt-healthcare-nz are now dual MIT OR Apache-2.0. Each has `LICENSE-APACHE` (the former `LICENSE`), a new `LICENSE-MIT`, and a README licence section and badge updated to match. tpt-healthcare-nz keeps the holder named in its NOTICE, "tpt-healthcare-nz contributors". TPT Solutions is the sole codeowner with no other contributors, so no consent is needed. Both repos are committed and pushed.

- **tpt-rust6** (Rust, MIT OR Apache-2.0): **not used** (recommendation applied). Its zero-copy I/O crate `tpt-io` pulls in arrow, parquet, hdf5 and serde_json. The store already returns borrowed `&MemoryEntry` values, which is the zero-copy read the spec asks for.
- **tpt-kernel** (Rust, MIT OR Apache-2.0): deferred. Wiring needs a running kernel, which this environment cannot run. `tpt-k-ipc-cap` (kernel capability tokens) is the relevant crate when that work starts.
- **tpt-ml-proven** (Rust, MIT OR Apache-2.0): `tpt-ml-proven-core` is `no_std`, has no dependencies, and provides `DenseView`, a borrowed matrix view. Recommendation for `MemoryContent::Tensor`: store tensors as little-endian `f64` payload with a shape header, and use `DenseView` in consumers. Not yet wired in.
- **tpt-swarm** (now MIT OR Apache-2.0, see above): usable under the policy. Not used for the network backend: its `p2p` crate is a libp2p gossipsub client for model updates, and gossip is the wrong shape for ordered, proof-checked log sync. Decision: std TCP (see 3a).
- **tpt-identity** (Go, MIT OR Apache-2.0): cannot be a Rust crate dependency. Would need a service or protocol boundary. Deferred; see v0.1.0 capabilities above.
- **tpt-police** (TypeScript / Next.js, MIT): wired to the chain (3c). Changes are local and uncommitted: `src/lib/mnemosyne.ts` (new) and `src/lib/audit.ts`. The Next.js build and the Prisma path are not verified here, because there is no `node_modules` or database.
- **tpt-healthcare-nz** (now MIT OR Apache-2.0, see above): not used. Not a wedge target; tpt-police is.
- **tpt-crucible-alloy** (in `tpt-crucible`, MIT OR Apache-2.0): no storage or mnemosyne integration. See Open Conflicts.

## Blocked

- **tpt-sign was not publishable as-is (resolved 2026-12-09).** Its manifest had `tpt-primitives = { path = ... }` with no version, and no `publish = false`. Recommendation applied: `publish = false` added to `tpt-primitives/crates/tpt-sign/Cargo.toml`. That edit is uncommitted in the tpt-primitives repo. `cargo deny check` now passes in full.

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
- [x] Confirm the tpt-* crate sources are available and record their paths and licenses. Done for tpt-primitives, tpt-sign (licence `MIT OR Apache-2.0`, path dependencies) and tpt-logic (`MIT OR Apache-2.0`, path dependencies for parser and solver). The rest are blocked or not used (see above).

## Phase 1: Core and Crypto (Weeks 1-3)

### 1a. tpt-mnemosyne-core

- [x] Define the `AgentId`, `SessionId`, `Hash256`, and `Signature` types. `AgentId` and `SessionId` done. `Hash256` is the existing `Digest` alias. `Signature` comes from `tpt-sign` (the recorded exception); no core type is added yet.
- [x] Define `MemoryContent` with `Text`, `Tensor`, `Structured`, and `Proof` variants: resolved by recommendation. The content model is a `kind` tag over a raw payload, and the spec's variants are documented as kinds (see Open Conflicts).
- [x] Define `VerificationProof` as an opaque byte wrapper (`verification_proof.rs`; `digest()` is the SHA-256 used as `proof_ref`)
- [x] Define `MemoryEntry` (`memory_entry.rs`), with `agent_id` and `session_id`
- [x] Define `MemoryLog` with `entries`, `merkle_root`, and `sequence_number` (`memory_log.rs`). The root is computed; `sequence_number` is `len()`.
- [x] Define `MemoryProof` (`proof.rs`), self-contained with `verify()`
- [x] Add an encryption seam to the content model (`PayloadSeal` trait in `payload_seal.rs`, with a `Plaintext` identity impl; the seal is not yet applied to stored entries, and crypto-shredding is Phase 5)
- [x] Add `#![no_std]` with `extern crate alloc` (core, crypto, and query; builds for `thumbv6m-none-eabi`)

### 1b. tpt-mnemosyne-crypto

- [x] Implement SHA-256 (`sha256.rs`) and test against NIST vectors
- [x] Implement SHA-512 (`sha512.rs`, internal to Ed25519) and test against NIST vectors (FIPS 180-4 vectors, including the million-`a` message)
- [ ] Implement Ed25519 (`ed25519.rs`): deferred. Signing uses `tpt-sign` as a recorded exception (see Decisions).
- [ ] Test Ed25519 against RFC 8032 test vectors: deferred with in-house Ed25519
- [x] Implement the incremental Merkle tree (`merkle_tree.rs`): leaf/node domain separation, RFC 6962 split, and recompute only the affected path. (Odd-leaf wording replaced by the RFC 6962 split; see Decisions.)
- [x] Implement checkpoint signing of the Merkle root every N entries. `checkpoint_due(log, interval)` with a default of 1000 (in `tpt-mnemosyne-checkpoint`).
- [ ] Constant-time review of Ed25519 scalar and field code: deferred with in-house Ed25519
- [ ] Wire the tpt-identity key type into signing (`Signature` and key types): deferred. tpt-identity is Go; signing uses `tpt-sign` keys (see Decisions).

### 1c. Tests

- [x] Property tests: the same entry sequence produces the same Merkle root every time (`core/tests/property_tests.rs`)
- [x] Property tests: appending changes only the affected path. Tested as prefix-root stability plus a verifying consistency proof. It does not check the internal node set directly.
- [x] Property tests: any single-bit change breaks verification (over the canonical encoding)
- [ ] Property tests: Ed25519 sign then verify round-trip, and rejection of tampered messages: deferred with in-house Ed25519
- [x] Unit tests for each hash primitive (SHA-256, SHA-512). Signature primitives: deferred.

### Milestone 1

- [x] You can create a memory log, append entries, and verify the Merkle root

## Phase 2: Store and Query (Weeks 4-6)

### 2a. tpt-mnemosyne-store

- [x] Define the store trait with `write()` only: no `update()` or `delete()` (`Store` in `lib.rs`)
- [x] Implement `memory_backend.rs` for tests and short-lived sessions
- [x] Implement `file_backend.rs`: append-only file log with fsync and crash-safe framing
- [x] Add a recovery routine that verifies the file on open and rejects tampered files
- [x] Zero-copy reads: resolved by recommendation. tpt-rust6 is not used (its I/O crate pulls in arrow, parquet and hdf5). The store returns borrowed `&MemoryEntry` values.
- [x] Capability check on `write()`: the agent must hold a token for the target memory frame (`GuardedStore` in `tpt-mnemosyne-capability`; the guard runs before the inner store)

### 2b. tpt-mnemosyne-query

- [x] Implement `query(agent_id, session_id, time_range, content_filter)` as specified (`search` in `query.rs`)
- [x] Define `ContentFilter` and `QueryError`
- [x] Generate `MemoryProof` for each returned entry (`query.rs`)
- [x] Implement `proof_verification.rs`: an independent verifier that needs no store access (`verify_against_seal`)
- [x] Return results in chronological order by timestamp (stable: log order breaks ties)
- [x] Capability enforcement: callers see only their own memories or those delegated to them. Own-memory half done (`AgentNotGranted`, results filtered to the capability's agent). Delegated reads are covered by the capability chain: a delegated grant yields a `ReadCapability` for its grantee.

### 2c. Capability tokens (`tpt-mnemosyne-capability`, signed with tpt-sign keys)

- [x] Define the capability token format. `Token = Signed<Claims>`: grantee key, kinds, window, expiry. Signed with `tpt-sign` keys (recorded exception). tpt-identity keys are deferred.
- [x] Implement issue, verify, and expiry checks (`issue`, `verify_chain`; `now` is supplied by the caller)
- [x] Implement delegation: an agent can grant a sub-capability to another agent (`delegate`; only the grantee may sign, and the grant may only narrow)
- [x] Tests: no ambient authority; a delegated token cannot be widened (8 tests, including untrusted roots, tampering, expiry, widening, forged links and the write guard)

### Milestone 2

- [x] You can persist memories to disk and query them with cryptographic proofs, under signed capabilities

## Phase 3: Integration and The Wedge (Weeks 7-9)

### 3a. Network backend (`tpt-mnemosyne-net`, std TCP)

- [x] Implement the network storage backend. Decision (recommended, applied): std TCP, not tpt-swarm (see Repos).
- [x] Replicate entries and verify Merkle roots across nodes: the client checks the node's signed checkpoint, a consistency proof from its size, and the replayed root before it writes
- [x] Test with two or more nodes, including node failure and recovery: failover from a dead node to one that extends the client's log, refusal of a rewritten history, and a file-store pull that survives reopen

### 3b. Kernel and logic integration

- [ ] Wire the store as a user-space service in tpt-kernel with granted write frames: deferred. The kernel cannot run here. `tpt-k-ipc-cap` is the relevant crate when this starts.
- [x] Integrate with tpt-logic: store the `VerificationProof` alongside each action (`tpt-mnemosyne-logic`). `record_decision` parses and verifies the contract with `tpt-logic`, and records a `KIND_DECISION` entry only if it is entailed. The payload carries the action and `SHA-256(contract) | Proof::to_bytes()`, and `proof_ref` is the digest of the proof. `recheck` re-runs the verifier on the contract text and requires the same bytes. The entry is built, not written: callers write it through the guarded store. Decision: the tpt-logic proof format is used as is, and the contract digest is prepended.
- [x] Use tpt-ml-proven tensor types for `MemoryContent::Tensor`: `tpt-mnemosyne-tensor` stores bit-exact `f64` matrices and views them through `DenseView`. Decoding copies, because the payload is big-endian and the crate forbids `unsafe`.

### 3c. The wedge

- [x] Wire tpt-mnemosyne into tpt-police (tpt-healthcare-nz is out for policy reasons; the licence is now fixed, so it is usable again if you want it). Done locally in tpt-police: `writeAuditLog` appends every audit record to the chain first, and refuses the action if the append fails. The Next.js build and Prisma path are not verified here.
- [ ] Implement the verification loop from spec section 3: case file, summary, action, proof, append, sign. Partly done: the audit chain covers the append, sign and proof steps. tpt-police has no AI case-summary agent, so the case-file and tpt-logic verification steps have no code path yet.
- [x] Scenario test: an external auditor queries a past memory and verifies the proof successfully. Covered twice: `tests/auditor_scenario.rs` in the capability crate, and an end-to-end run of `tpt-mnemosyne-audit` (append, export, verify, plus wrong-key, tampered, out-of-range and usage refusals).

### Milestone 3

- [ ] The first real-world audit trail is mathematically proven: in progress. The chain is wired into tpt-police and verified through the CLI, but not yet run against a live deployment, and the case-file loop in 3c is missing.

## Phase 4: Hardening and v0.1.0 Release

- [ ] Cross-architecture determinism: CI builds and tests on x86_64, ARM (aarch64), and RISC-V. The CI jobs are written (x86_64, aarch64, Windows, macOS, RISC-V via `cross`). Partly run: `cargo check --workspace` passes for `aarch64-unknown-linux-gnu` and `riscv64gc-unknown-linux-gnu` (2026-12-09). Tests have not run on those targets; that needs QEMU or `cross`, and this machine has Docker but no `cross` install.
- [ ] RISC-V test runs under QEMU in CI. Written as a `cross test` job. Not run. The `tpt-sign` dependency type-checks for riscv64, but its tests have not run under `cross`.
- [ ] Fuzz the file backend parser and the proof verifier. Partial: proptest no-panic properties exist for the entry decoder and the file open path. `cargo-fuzz` (nightly) is not set up.
- [ ] Independent review of the Ed25519 and SHA implementations: needs a human reviewer; in-house Ed25519 is deferred
- [x] `cargo deny check` passes with no licence violations. The full check passes (advisories, bans, licences, sources), since the tpt-sign manifest fix (see Blocked). CI has not run it yet.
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
