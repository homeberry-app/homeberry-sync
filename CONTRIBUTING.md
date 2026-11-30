# Contributing to `homeberry-sync`

Thanks for your interest in contributing!

## Development Setup

Requirements:
- Rust stable toolchain (edition 2024) with `rustfmt` and `clippy`

Run all checks locally before opening a pull request:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo doc --no-deps --workspace
cargo run -p homeberry-sync-client --example two_peer_collab
```

## Design Principles

1. **Zero-knowledge relay invariant:** Never log, persist, or require plaintext content or decryption keys on the relay server.
2. **Protocol compatibility:** Changes to the `HBSYNC01` envelope or HTTP endpoints must be documented in `PROTOCOL.md` and covered by round-trip tests.
3. **Permissive dependencies:** Keep dependencies compatible with `MIT OR Apache-2.0`.

## Licensing

By submitting a contribution, you agree that your work will be dual-licensed under `MIT OR Apache-2.0`, matching the repository license.
