# homeberry-sync

**End-to-end encrypted, local-first CRDT collaboration & zero-knowledge relay in Rust.**

Extracted from [Homeberry](https://homeberry.app) — the offline-first personal & family workspace for iPhone, iPad, and Mac.

```
  Peer A (iOS / Mac / Rust)                       Peer B (iOS / Mac / Rust)
  ┌───────────────────────┐                       ┌───────────────────────┐
  │  Local yrs CRDT Doc   │                       │  Local yrs CRDT Doc   │
  │  ChaCha20-Poly1305    │                       │  ChaCha20-Poly1305    │
  └──────────┬────────────┘                       └───────────▲───────────┘
             │ HBSYNC01 ciphertext                            │ HBSYNC01 ciphertext
             │ (server never sees plaintext)                  │
             ▼                                                │
  ┌───────────────────────────────────────────────────────────────────────┐
  │                 homeberry-sync-relay (Axum + SQLite)                  │
  │   • Capability-hashed mailboxes      • Long-poll notifications        │
  │   • Ephemeral 15s PresenceHub        • Zero plaintext / zero keys     │
  └───────────────────────────────────────────────────────────────────────┘
```

## Why `homeberry-sync`?

- **Zero-knowledge by construction:** Channel IDs are `SHA-256(capability_secret)`. Content keys are HKDF-derived independently from mailbox capabilities. The relay never sees plaintext documents, cursors, or keys.
- **True offline-first CRDTs:** Powered by `yrs` (Yjs in Rust) with character-level text merging, ordered blocks with stable UUIDs, and arbitrary JSON metadata.
- **Live presence included:** Ephemeral encrypted presence heartbeats for live cursors, typing indicators, and block drag states.
- **Embeddable or standalone:** Mount the Axum `Router` inside your own server, or run `homeberry-sync-relay` as a single self-hosted binary.
- **Permissive licensing:** Dual-licensed under `MIT OR Apache-2.0`.

## Workspace Crates

| Crate | Purpose |
|---|---|
| `homeberry-sync-core` | HKDF-SHA256 key derivation, `HBSYNC01` ChaCha20-Poly1305 envelopes, wire types |
| `homeberry-sync-crdt` | Generic block-based CRDT document engine built on `yrs` |
| `homeberry-sync-relay` | Zero-knowledge Axum relay & `PresenceHub` (SQLite or in-memory) + CLI binary |
| `homeberry-sync-client` | Async Rust client for encrypted mailbox sync & live presence |

## Quickstart

Run the full test suite:

```bash
cargo test --workspace
```

Run the live two-peer encrypted collaboration demo (spins up an in-process zero-knowledge relay, connects Alice & Bob, edits concurrently offline, syncs through the relay, exchanges encrypted presence, and proves deterministic convergence):

```bash
cargo run -p homeberry-sync-client --example two_peer_collab
```

Run a standalone self-hosted relay server:

```bash
cargo run -p homeberry-sync-relay -- --bind 127.0.0.1:8787 --db ./relay.sqlite
```

## Protocol Specification

See [PROTOCOL.md](./PROTOCOL.md) for the complete wire format, HKDF domain separation, AEAD AAD construction, HTTP endpoints, and threat model.

## License

Licensed under either of [Apache License, Version 2.0](./LICENSE-APACHE) or [MIT License](./LICENSE-MIT) at your option.
