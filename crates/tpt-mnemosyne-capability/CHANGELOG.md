# Changelog

All notable changes to `tpt-mnemosyne-capability` are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the crate follows
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

Work towards v0.1.0. Not yet tagged.

### Added

- `Claims { grantee, kinds, window, expires }` and `Token = Signed<Claims>`, signed under the domain `tpt.mnemosyne.capability.v1`.
- `issue`, which signs a root token for an agent.
- `delegate`, which signs a narrower token for another agent. The holder must be the parent's grantee.
- `verify_chain`, which checks a chain against a trusted root key at a logical time, and returns the leaf grant. It enforces the trusted root, holder signatures, no widening, and expiry.
- `read_capability`, which turns a verified grant into the query crate's `ReadCapability`.
- `authorize_write`, which checks an entry's author, kind and timestamp against a chain.
- `GuardedStore`, a `Store` wrapper that refuses out-of-scope writes with `GuardError::Denied`.
- `CapError` with `EmptyChain`, `UntrustedRoot`, `BadSignature`, `WrongHolder`, `Widened`, `Expired`, `OutOfScope` and `NotHolder`.
