# Security Policy

## Scope

`homeberry-sync` provides end-to-end encrypted (`ChaCha20-Poly1305` + `HKDF-SHA256`) mailbox sync, CRDT document merging, and ephemeral presence routing under the `HBSYNC01` protocol.

Security-sensitive components include:
- Key derivation and envelope authentication (`crates/homeberry-sync-core`)
- Capability verification, replay protection, and revocation (`crates/homeberry-sync-relay`)
- Untrusted CRDT binary update decoding and payload bounds (`crates/homeberry-sync-crdt`)

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.

Instead, email **security@homeberry.app** (or use GitHub Private Vulnerability Reporting on this repository) with:
- A description of the vulnerability and affected crate/version
- Steps to reproduce or a proof-of-concept test
- Any suggested mitigation

We will acknowledge receipt within 48 hours and coordinate a fix and disclosure timeline.
