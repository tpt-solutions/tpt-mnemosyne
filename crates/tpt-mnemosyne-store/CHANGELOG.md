# Changelog

All notable changes to `tpt-mnemosyne-store` are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the crate follows
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

Work towards v0.1.0. Not yet tagged.

### Added

- The `Store` trait, with `write()` as its only mutating operation and no update or delete.
- `MemoryStore`, an in-memory backend for tests and short-lived sessions.
- `FileStore`, an append-only file backend. Each write is fsynced before it returns.
- Torn-tail recovery on `FileStore::open`, reported in `RecoveryReport { recovered, truncated_bytes }`. Structural damage is an error (`StoreError::Corrupt`), never silently repaired.
- `MAX_RECORD_BYTES` (16 MiB) and `StoreError::EntryTooLarge`.

### Changed

- `FileStore::append` is now `FileStore::write`, to match the `Store` trait.

### Fixed

- The crash-simulation tests wrote to the start of the file instead of appending to it.

## [0.0.0] (pre-release)

### Added

- File-backed persistence of the core log, with the file format `[u32 BE length][canonical entry bytes]`.
