# Changelog

All notable changes to `tpt-mnemosyne-query` are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the crate follows
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

Work towards v0.1.0. Not yet tagged.

### Added

- `ContentFilter { kinds, verified_only, payload_contains }` and `Query { agent_id, session_id, time_range, content_filter }`, with `Query::for_agent`.
- `search`, a capability-checked query over the whole log. Results are proofs against the current root, sorted by timestamp.
- `build_context`, which returns only verified entries inside a `Seal`, checks each against the seal, and refuses if the log no longer matches it.
- `verify_against_seal`, an independent check of one `MemoryProof` against a `Seal`, with no store or log.
- `QueryError::AgentNotGranted`. A capability names one agent, and a query for any other agent is refused.
- `QueryError::KindNotGranted` and `QueryError::SealMismatch`.

### Changed

- `ReadCapability::new` takes the agent. Its kinds are sorted and de-duplicated.
- Results are `MemoryProof`s. The earlier `Hit` type is removed.

## [0.0.0] (pre-release)

### Added

- Capability-scoped queries over the core log.
