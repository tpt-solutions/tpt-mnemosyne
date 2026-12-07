# tpt-mnemosyne-query

Reads for [tpt-mnemosyne](../../README.md): capability-scoped search over a memory log, a standalone proof verifier, and agent context built only from verified, sealed entries.

Every result is a `MemoryProof`, so a caller can check it against a root it trusts without holding the rest of the log. The crate is `no_std` (with `alloc`) and depends only on the core crates.

## The three rules

1. **Capability scope.** A query runs inside a `ReadCapability`. The capability names one agent, a set of entry kinds, and a time window. A query for another agent, or for a kind outside the capability, is refused with an error. Results are never widened past the capability.
2. **Reproducible order.** Results are sorted by timestamp, with log order breaking ties.
3. **Context only from verified, sealed history.** `build_context` reads only entries inside a seal that carry a proof reference. It checks each one against the seal before returning it. If the log no longer matches the seal, it returns nothing.

## What it provides

| Item | Purpose |
|---|---|
| `ReadCapability::new(agent, &kinds, window)` | The read scope. Kinds are sorted and de-duplicated |
| `Query { agent_id, session_id, time_range, content_filter }` | What to fetch. `Query::for_agent(id)` matches everything for that agent |
| `ContentFilter { kinds, verified_only, payload_contains }` | Narrowing filters. Each field only narrows the result |
| `search(&log, &cap, &query)` | Capability-checked search. Proofs are against the current root |
| `Seal { size, root }` | A checkpoint's size and root. Build it from a verified checkpoint |
| `build_context(&log, seal, &cap, &query)` | Verified entries inside the seal, each with a proof against the seal |
| `verify_against_seal(&proof, &seal)` | Independent check of one proof. Needs only the proof and the seal |
| `QueryError` | `AgentNotGranted`, `KindNotGranted(kind)`, `SealMismatch`, `ProofFailed(index)` |

## Example

```rust
use tpt_mnemosyne_core::{AgentId, MemoryEntry, MemoryLog, SessionId, KIND_DECISION, KIND_NOTE};
use tpt_mnemosyne_query::{search, Query, ReadCapability};

let agent = AgentId([1; 32]);
let mut log = MemoryLog::new();
log.append(MemoryEntry::new(10, agent, SessionId([2; 16]), KIND_DECISION, b"ship v0.1".to_vec()));
log.append(MemoryEntry::new(11, agent, SessionId([2; 16]), KIND_NOTE, b"draft notes".to_vec()));

// May read this agent's decisions, from time 0 to 100.
let cap = ReadCapability::new(agent, &[KIND_DECISION], (0, 100));
let hits = search(&log, &cap, &Query::for_agent(agent)).unwrap();

assert_eq!(hits.len(), 1);
assert!(hits[0].verify());
```

## Verifying a proof later

An auditor who has a signed checkpoint can check a proof without the log:

```rust
use tpt_mnemosyne_query::{verify_against_seal, Seal};

let seal = Seal { size: checkpoint.size, root: checkpoint.root };
assert!(verify_against_seal(&hit, &seal));
```

Take `size` and `root` from a checkpoint whose signature you have checked. See [`tpt-mnemosyne-checkpoint`](../tpt-mnemosyne-checkpoint/README.md).

## Limits

- **Search is O(n)** in log length. Each hit's proof is generated on demand.
- **`build_context` reads only the seal.** Entries appended after the seal are ignored until a newer checkpoint covers them.
- **`verified_only` checks presence, not truth.** An entry is verified if it carries a proof reference. The crate does not check the certificate behind it. That is `tpt-logic`'s job.
- **Capabilities are plain values here.** This crate does not check that a capability was issued to the caller. For signed, delegable capabilities, see [`tpt-mnemosyne-capability`](../tpt-mnemosyne-capability/README.md).
- **Single agent per capability.** A capability names one agent. Reading several agents needs several capabilities.

## Features

None. The crate has no Cargo features.

## Test

```
cargo test -p tpt-mnemosyne-query
```

- Agent scoping, and refusal of another agent's query.
- Refusal of a kind the capability does not grant.
- Time-window limits.
- Timestamp ordering.
- Search filters.
- Proofs against the current root.
- `build_context` admits only verified entries inside the seal.
- `build_context` refuses when the log no longer matches the seal.

## Minimum supported Rust version

1.85, from the workspace `rust-version`.

## Licence

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
