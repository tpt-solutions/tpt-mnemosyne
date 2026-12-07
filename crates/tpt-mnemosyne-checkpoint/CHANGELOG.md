# Changelog

All notable changes to `tpt-mnemosyne-checkpoint` are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the crate follows
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

Work towards v0.1.0. Not yet tagged.

### Added

- `Checkpoint { size, root }` and `SignedCheckpoint`, signed with Ed25519 through `tpt-sign`. The signature covers the canonical encoding of both fields, so the size is bound to the root.
- `seal`, `verify` (checks the signer against a trusted key), and `matches_log`.
- `verify_entry` (inclusion against a sealed size and root) and `verify_extension` (consistency between two checkpoints).
- `checkpoint_due` and `DEFAULT_CHECKPOINT_INTERVAL` (1000 entries).
- Audit bundles: `export` writes the sealed prefix under the `MNEMOAUD` magic with its signed checkpoint, and `import` rebuilds the log and accepts it only if its size and root match.
- `CheckpointError` and `AuditError`.

## [0.0.0] (pre-release)

### Added

- Signed checkpoints and audit export and import, through the TPT signing layer.
