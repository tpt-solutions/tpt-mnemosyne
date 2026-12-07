# tpt-mnemosyne-checkpoint

Signed checkpoints and audit bundles for [tpt-mnemosyne](../../README.md).

A checkpoint is `(size, root)` for a memory log, signed with Ed25519 through the TPT signing layer ([`tpt-sign`](../../../tpt-primitives/crates/tpt-sign)). Because the signature covers both fields, a proof checked against a checkpoint cannot be valid for a different number of entries. A bare root does not commit to a size, and this crate closes that gap.

An audit bundle packs one signed checkpoint with the entries it seals. An auditor imports it with a trusted key and gets back a log that is known to match.

Unlike the core crates, this one depends on `tpt-sign` and `tpt-primitives`, so the core stays dependency-free.

## What it provides

| Item | Purpose |
|---|---|
| `Checkpoint { size, root }` | The signed content. `Checkpoint::of(&log)` takes a snapshot |
| `SignedCheckpoint` | `Signed<Checkpoint>`: the checkpoint plus its signer and signature |
| `seal(&signer, &log)` | Signs the current state of a log |
| `verify(&signed, &trusted_key)` | Checks the signature and the signer, then returns the `Checkpoint` |
| `matches_log(&checkpoint, &log)` | Whether `log` is the sealed log, or a longer log that extends it |
| `verify_entry(&checkpoint, &entry, index, &proof)` | Inclusion check against a sealed size and root |
| `verify_extension(&old, &new, &proof)` | Consistency check: the newer checkpoint extends the older one |
| `checkpoint_due(&log, interval)` | Whether the log has reached a multiple of `interval` |
| `DEFAULT_CHECKPOINT_INTERVAL` | 1000 entries |
| `export(&signed, &log)` | Writes an audit bundle as bytes |
| `import(&bytes, &trusted_key)` | Checks a bundle and rebuilds the log |
| `CheckpointError`, `AuditError` | Error types |

## Audit bundle layout

```
MNEMOAUD                             8 bytes, magic
checkpoint canonical bytes           u32 BE length, then the bytes
entry count                          u64 BE
each entry canonical bytes           u32 BE length, then the bytes
```

`export` checks the signature and confirms the log matches before it writes anything. `import` checks the magic, verifies the checkpoint signature against the trusted key, rebuilds the log from the entries, and accepts it only if the rebuilt size and root equal the checkpoint's. A bundle that fails any step is rejected with an error. It is never partly imported.

## Example

```rust
use tpt_mnemosyne_checkpoint::{export, import, seal, verify, Signer};
use tpt_mnemosyne_core::{AgentId, MemoryEntry, MemoryLog, SessionId, KIND_NOTE};

let signer = Signer::from_seed([9; 32]);
let trusted = signer.public_key();

let mut log = MemoryLog::new();
log.append(MemoryEntry::new(1, AgentId([1; 32]), SessionId([2; 16]), KIND_NOTE, b"a".to_vec()));
let signed = seal(&signer, &log);
let checkpoint = verify(&signed, &trusted).unwrap();

// Export the sealed history, then import it with the trusted key.
let bundle = export(&signed, &log).unwrap();
let (imported, rebuilt) = import(&bundle, &trusted).unwrap();
assert_eq!(verify(&imported, &trusted).unwrap(), checkpoint);
assert_eq!(rebuilt.root(), checkpoint.root);
```

Keep `signer`'s seed secret. Anyone with the seed can sign checkpoints.

## Limits

- **Signatures show who signed, not who they are.** A checkpoint proves that the holder of a key signed a size and root. Mapping keys to people or agents belongs to `tpt-identity`.
- **Trust is the caller's job.** `verify` and `import` check against whichever key the caller passes. Pin the key you trust. Do not take it from the bundle.
- **Bundles carry no proofs.** An auditor rebuilds the whole sealed prefix to check the root. That costs O(n) in the number of entries.
- **Export needs the log in hand.** It cannot produce a bundle from a checkpoint alone.
- **Depends on a sibling checkout.** The `tpt-sign` and `tpt-primitives` dependencies are path dependencies to `../../../tpt-primitives`. The crate does not build from a copy of this repository alone.

## Features

None. The crate has no Cargo features.

## Test

```
cargo test -p tpt-mnemosyne-checkpoint
```

- Signature verification against the trusted key only.
- Size binding: changing the size breaks the signature.
- Inclusion proofs checked against the sealed size.
- Extension between checkpoints.
- Audit round trip.
- Rejection of a wrong key and of tampering.
- Every single-byte corruption of a small bundle is rejected.

## Minimum supported Rust version

1.85, from the workspace `rust-version`.

## Licence

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
