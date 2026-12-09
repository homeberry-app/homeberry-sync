---
name: homeberry-sync
description: Build, audit, or integrate with homeberry-sync — the Rust 2024 end-to-end encrypted Yjs (yrs) CRDT collaboration engine and zero-knowledge HBSYNC01 relay server powering Homeberry (homeberry-app/homeberry-sync).
---

# `homeberry-sync` (`homeberry-app/homeberry-sync`)

End-to-end encrypted, local-first CRDT collaboration engine and zero-knowledge relay (`MIT OR Apache-2.0`, Rust Edition 2024, protocol `HBSYNC01`) powering [Homeberry](https://homeberry.app).

## Workspace Crates

- `crates/homeberry-sync-core` — Cryptographic primitives & `HBSYNC01` wire envelope: `RootKey` / `ChannelKeys` (auto-zeroized via `zeroize`), HKDF-SHA256 domain separation, `channel_id = SHA-256(capability_secret)`, ChaCha20Poly1305 AEAD with authenticated AAD
- `crates/homeberry-sync-crdt` — Offline-first `yrs` (Yjs v1 binary format) `SyncDocument` with ordered UUID blocks, character-level concurrent merging, state-vector diffs, and bounded payload limits
- `crates/homeberry-sync-relay` — Embeddable Axum + bundled SQLite zero-knowledge relay (`homeberry_sync_relay::router(state)`) with opaque monotonic mailboxes, `/wait` long-poll wakeups, and 15-second TTL `PresenceHub`
- `crates/homeberry-sync-client` — Async HTTP/relay client for peers and integration tests

## Protocol Reference

Read `PROTOCOL.md` before changing any envelope byte layout, HKDF domain string, AAD binding, or mailbox sequence check.

## Verified Commands

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --locked
```

## Security & Cryptographic Invariants

1. **Zero-knowledge relay boundary:** The relay MUST verify mailbox authorization strictly via derived capability tokens without ever receiving plaintext documents, cursors, or content encryption keys.
2. **Key hygiene:** Keep `zeroize` drop guards on `RootKey` and `ChannelKeys`; never serialize raw key material into logs, error messages, or Debug output.
3. **Protocol compatibility:** Changes to `HBSYNC01` framing or `yrs` encoding must remain backwards-compatible or explicitly bump the protocol version in `PROTOCOL.md` and tests.
