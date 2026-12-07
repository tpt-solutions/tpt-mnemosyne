# tpt-mnemosyne-capability

Signed, delegable capability tokens for [tpt-mnemosyne](../../README.md). A token grants one agent read and write scope over a memory log. Tokens form chains that start at a trusted root key, and a holder can pass on part of its grant, never more.

It provides two things:

- **A verifiable grant.** `verify_chain` checks a chain against a root key and a logical time, and returns the final grant as `Claims`. `read_capability` turns that grant into the query crate's `ReadCapability`.
- **A write guard.** `GuardedStore` wraps any `Store`. A write reaches the inner store only if the chain allows it, so the check cannot be skipped by calling the store directly.

Keys come from the TPT signing layer, [`tpt-sign`](../../../tpt-primitives/crates/tpt-sign). This crate depends on `tpt-sign`, `tpt-primitives`, and the other tpt-mnemosyne crates.

## Rules

Every check in the chain is enforced:

1. **Trusted root.** The first token must be signed by the root key the verifier trusts.
2. **Holder signs.** Each delegated token is signed by the key that equals the previous grantee's `AgentId`.
3. **No widening.** A delegated token's kinds and window must sit inside its parent's, and its expiry must be no later. Otherwise `CapError::Widened`.
4. **Expiry.** Every token must be unexpired at the `now` the caller supplies. The crate never reads a clock.
5. **Write guard.** A write is allowed only if the entry's author is the chain's final grantee, its kind is granted, and its timestamp is inside the window.

Each token signs a `Claims` value under its own domain (`tpt.mnemosyne.capability.v1`), so a capability signature cannot be replayed as a signature over another TPT object.

## What it provides

| Item | Purpose |
|---|---|
| `Claims { grantee, kinds, window, expires }` | What a token grants |
| `Token` | `Signed<Claims>` |
| `issue(&signer, grantee, &kinds, window, expires)` | Signs a root token |
| `delegate(&holder, &parent, grantee, &kinds, window, expires)` | Signs a narrower token for another agent. The holder must be the parent's grantee |
| `verify_chain(&chain, &root_key, now)` | Checks the chain and returns the leaf `Claims` |
| `read_capability(&claims)` | The read scope for `tpt-mnemosyne-query` |
| `authorize_write(&chain, &root_key, &entry)` | Checks one entry against the chain |
| `GuardedStore::new(store, root_key, chain)` | A `Store` that refuses out-of-scope writes |
| `GuardError::{Denied, Store}` | Refused by the guard, or failed in the inner store |
| `CapError` | `EmptyChain`, `UntrustedRoot`, `BadSignature`, `WrongHolder`, `Widened`, `Expired`, `OutOfScope`, `NotHolder` |
| `Signer`, `PublicKey`, `Signed`, `SignError` | Re-exported from `tpt-sign` |

## Example

```rust
use tpt_mnemosyne_capability::{issue, read_capability, verify_chain, Signer};
use tpt_mnemosyne_core::{AgentId, KIND_DECISION};

let root = Signer::from_seed([1; 32]);
let root_key = root.public_key();

// The root grants agent 7 decisions only, from time 0 to 100, until time 1000.
let token = issue(&root, AgentId([7; 32]), &[KIND_DECISION], (0, 100), 1000);

// At logical time 500, the chain is valid and yields the grant.
let claims = verify_chain(&[token.clone()], &root_key, 500).unwrap();
let read = read_capability(&claims);
assert!(read.allows_kind(KIND_DECISION));
```

Writing through the guard:

```rust
use tpt_mnemosyne_capability::GuardedStore;
use tpt_mnemosyne_core::{MemoryEntry, SessionId};
use tpt_mnemosyne_store::{MemoryStore, Store};

let mut store = GuardedStore::new(MemoryStore::new(), root_key, vec![token]);

// Allowed: author 7, a granted kind, timestamp 50 inside the window.
let ok = MemoryEntry::new(50, AgentId([7; 32]), SessionId([1; 16]), KIND_DECISION, b"ok".to_vec());
store.write(ok).unwrap();

// Refused: author 8 is not the grantee. Nothing is written.
let bad = MemoryEntry::new(50, AgentId([8; 32]), SessionId([1; 16]), KIND_DECISION, b"no".to_vec());
assert!(store.write(bad).is_err());
```

## Limits

- **Logical time only.** `now` and entry timestamps are whatever the caller uses. The crate does not check them against a wall clock, and it cannot detect a caller that lies about time.
- **Revocation is by expiry.** There is no revocation list. To revoke early, issue shorter expiries.
- **Guard covers the wrapper only.** `GuardedStore` protects writes made through it. `inner()` returns a shared reference, so it cannot write, but the unwrapped store must not be kept by anyone who should be bound by the guard.
- **Key-to-agent mapping is not checked.** A grant names an `AgentId`, which is a public key. Whether that key belongs to a real agent or person is for `tpt-identity`.
- **Not yet wired into the store.** The store crate's own `write()` has no capability check. Use `GuardedStore`. See `todo.md` for the remaining Phase 2c tasks.

## Features

None. The crate has no Cargo features.

## Test

```
cargo test -p tpt-mnemosyne-capability
```

Covered rules:

- Root issue, delegation, and verification of chains.
- Refusal of an untrusted root, a broken signature, the wrong holder, and widening.
- Expiry, and refusal by a non-holder to delegate.
- Write authorisation: wrong author, ungranted kind, and out-of-window timestamp.

## Minimum supported Rust version

1.85, from the workspace `rust-version`.

## Licence

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
