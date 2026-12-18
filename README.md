<p align="center">
  <a href="https://homeberry.app">
    <img src="./assets/homeberry-symbol.svg" width="84" height="84" alt="Homeberry" />
  </a>
</p>

<h1 align="center">homeberry-sync</h1>

<p align="center">
  <strong>End-to-end encrypted, local-first CRDT collaboration &amp; zero-knowledge relay in Rust.</strong><br />
  Powering live family collaboration, offline sync, and encrypted presence in <a href="https://homeberry.app">Homeberry</a>.
</p>

<p align="center">
  <a href="https://github.com/homeberry-app/homeberry-sync/actions/workflows/ci.yml">
    <img src="https://img.shields.io/github/actions/workflow/status/homeberry-app/homeberry-sync/ci.yml?branch=main&style=flat-square&label=CI" alt="CI" />
  </a>
  <img src="https://img.shields.io/badge/protocol-HBSYNC01-b51752?style=flat-square" alt="Protocol HBSYNC01" />
  <img src="https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-2d6a4f?style=flat-square" alt="License: MIT OR Apache-2.0" />
  <img src="https://img.shields.io/badge/rust-2024%20edition-f4a261?style=flat-square" alt="Rust 2024" />
</p>

---

## Architecture

`homeberry-sync` lets peers edit rich block documents offline in a local **`yrs` (Yjs)** CRDT and converge seamlessly over a **zero-knowledge relay** that never sees plaintext documents, cursors, or keys.

```text
  Peer A (iOS / macOS / Rust)                      Peer B (iOS / macOS / Rust)
  ┌──────────────────────────┐                     ┌──────────────────────────┐
  │  SyncDocument (yrs CRDT) │                     │  SyncDocument (yrs CRDT) │
  │  HKDF + ChaCha20Poly1305 │                     │  HKDF + ChaCha20Poly1305 │
  └────────────┬─────────────┘                     └────────────▲─────────────┘
               │ HBSYNC01 ciphertext                            │ HBSYNC01 ciphertext
               │ (channel_id = SHA-256(capability))             │ (authenticated AAD)
               ▼                                                │
  ┌───────────────────────────────────────────────────────────────────────────┐
  │                    homeberry-sync-relay (Axum + SQLite)                   │
  │  • Opaque monotonic mailboxes       • Long-poll wakeups (/wait)           │
  │  • 15s TTL PresenceHub              • Zero plaintext / zero key storage   │
  └───────────────────────────────────────────────────────────────────────────┘
```

## Highlights

- **Zero-knowledge by construction:** Channel IDs are `SHA-256(capability_secret)`. Mailbox capabilities and ChaCha20-Poly1305 content keys are domain-separated via HKDF-SHA256 — the relay verifies authorization without ever being able to decrypt a single byte.
- **Memory-safe key hygiene:** `RootKey` and `ChannelKeys` automatically zeroize key material on drop (`zeroize`).
- **True offline-first CRDTs:** Built on `yrs` (Yjs v1 binary format) with ordered UUID blocks, character-level concurrent text merging, state-vector diffs, and bounded payload limits.
- **Live encrypted presence:** Ephemeral, 15-second TTL presence rooms for real-time cursors, typing indicators, and block drag states.
- **Embeddable or standalone:** Mount `homeberry_sync_relay::router(state)` inside any Axum server (as Homeberry Hub does in production), or run `homeberry-sync-relay` as a single self-hosted binary.

## Workspace Crates

| Crate | Description |
|---|---|
| [`homeberry-sync-core`](./crates/homeberry-sync-core) | `RootKey`, HKDF-SHA256 capability derivation, `HBSYNC01` ChaCha20-Poly1305 envelopes, wire DTOs |
| [`homeberry-sync-crdt`](./crates/homeberry-sync-crdt) | Generic block-oriented CRDT document engine built on `yrs` |
| [`homeberry-sync-relay`](./crates/homeberry-sync-relay) | Embeddable Axum zero-knowledge relay, SQLite mailbox store, `PresenceHub`, and CLI server |
| [`homeberry-sync-client`](./crates/homeberry-sync-client) | Async Rust client for encrypted mailbox sync, long-poll wait, and live presence |
| [`homeberry-relay` (`prism-relay`)](./crates/homeberry-relay) | Stateless blind TLS 1.3 TCP rendezvous tunnel (`PRLY0001`, MIT) for away-from-home access to a self-hosted Homeberry Hub |

## Quickstart

### 1. Run the two-peer encrypted collab demo

Spins up an in-process zero-knowledge relay, pairs Alice & Bob with a shared 256-bit `RootKey`, performs concurrent offline character edits, syncs encrypted envelopes through the relay, exchanges encrypted cursor presence, and verifies deterministic convergence:

```bash
cargo run -p homeberry-sync-client --example two_peer_collab
```

### 2. Run a self-hosted relay server

```bash
cargo run --release -p homeberry-sync-relay -- --bind 0.0.0.0:8787 --db ./relay.sqlite
```

### 3. Embed inside your own Axum app

```rust
use homeberry_sync_relay::{RelayState, router, store::RelayStore};

let state = RelayState::new(RelayStore::open("./relay.sqlite")?);
let app = router(state);
```

## Security & Protocol Specification

- **[PROTOCOL.md](./PROTOCOL.md)** — Full `HBSYNC01` binary envelope layout, HKDF domain separation, HTTP endpoints, and threat model.
- **[crates/homeberry-relay/PROTOCOL.md](./crates/homeberry-relay/PROTOCOL.md)** — `PRLY0001` blind TLS 1.3 rendezvous tunnel wire format, bounds, and threat model.
- **[SECURITY.md](./SECURITY.md)** — Vulnerability reporting and security guarantees.
- **[CONTRIBUTING.md](./CONTRIBUTING.md)** — Development workflow and PR guidelines.

## Used in Production

`homeberry-sync` is extracted from and actively used inside **[Homeberry](https://homeberry.app)** — the private, offline-first family workspace for iPhone, iPad, Mac, and self-hosted Homeberry Hub.

## License

Dual-licensed under either of:

- [Apache License, Version 2.0](./LICENSE-APACHE)
- [MIT License](./LICENSE-MIT)

at your option. (`crates/homeberry-relay` is licensed under the [MIT License](./crates/homeberry-relay/LICENSE).)
