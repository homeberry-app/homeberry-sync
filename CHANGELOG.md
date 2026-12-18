# Changelog

## [Unreleased]

### Added
- Merged `homeberry-relay` (`prism-relay` `0.2.0`, `PRLY0001` blind TLS 1.3 rendezvous tunnel, MIT) into `crates/homeberry-relay` alongside its Dockerfile, `PROTOCOL.md`, `SECURITY.md`, and integration tests, with `#![forbid(unsafe_code)]`.

## [0.1.1] - 2026-11-30

### Changed
- Made the `homeberry-sync-relay` Axum/SQLite server optional behind the default `server` feature so embedders that bring their own HTTP router or SQLite stack can depend on `PresenceHub` with `default-features = false`.

## [0.1.0] - 2026-11-30

### Added
- `HBSYNC01` protocol specification (`PROTOCOL.md`).
- `homeberry-sync-core`: `RootKey`, HKDF-SHA256 domain-separated capability & key derivation, `ChaCha20-Poly1305` authenticated envelopes with channel + sequence AAD, `zeroize` key hygiene on drop, and wire DTOs.
- `homeberry-sync-crdt`: Generic block-oriented CRDT document engine built on `yrs` with concurrent character-level text splicing, state-vector diffs, and bounded payload checks.
- `homeberry-sync-relay`: Embeddable Axum zero-knowledge relay router, SQLite/in-memory mailbox store with monotonic sequence checks and revocation, long-poll `/wait` notifications, 15s TTL `PresenceHub`, and standalone CLI server with graceful shutdown.
- `homeberry-sync-client`: Async Rust client + runnable `two_peer_collab` live collaboration demo.
