# Homeberry Sync Protocol (`HBSYNC01`)

This document specifies the **Homeberry Sync** wire protocol for end-to-end encrypted, local-first CRDT collaboration, opaque store-and-forward mailboxes, and ephemeral live presence.

## 1. Design Goals & Threat Model

- **Zero-knowledge relay:** A relay server routes and temporarily stores encrypted envelopes without ever learning document contents, block structure, user names, cursor positions, or decryption keys.
- **Capability-based access:** Knowledge of a channel's 256-bit capability secret authorizes access to that channel's mailbox or presence room. The server indexes channels by `SHA-256(capability_secret)` — never storing the raw secret.
- **Offline-first convergence:** Peers edit locally in a `yrs` (Yjs) CRDT document and exchange compact state updates whenever they meet over LAN or through a relay.
- **Monotonic replay protection:** Envelopes embed a big-endian `u64` sequence number bound into AEAD associated data (AAD) alongside the channel ID. Stale or cross-channel replayed envelopes are rejected.

### What the Relay Can See
- Channel IDs (`hex(SHA-256(capability_secret))`), opaque ciphertext sizes, sequence numbers, and request timing.

### What the Relay Cannot See
- Plaintext document content, edit diffs, titles, metadata, or live presence payloads (names, avatars, cursors, drag state).
- Any root shared key or content encryption key.

---

## 2. Key Derivation (HKDF-SHA256)

Given a 32-byte shared `RootKey` (e.g. exchanged via QR code or device pairing) and a UTF-8 `namespace` (e.g. `"space:<uuid>"` or `"doc:<uuid>"`), peers deterministically derive independent domain-separated subkeys using **HKDF-SHA256**:

| Purpose | HKDF Info | Output |
|---|---|---|
| Mailbox capability secret | `homeberry-sync:v1:mailbox-secret:<namespace>` | 32 bytes (hex-encoded as 64 ASCII chars) |
| Mailbox channel ID | `SHA-256(utf8(mailbox_secret_hex))` | 32 bytes (hex-encoded) |
| Content encryption key | `homeberry-sync:v1:content-key:<namespace>` | 32 bytes (ChaCha20-Poly1305 key) |
| Presence capability | `homeberry-sync:v1:presence-cap:<namespace>` | 32 bytes (hex-encoded) |
| Presence channel ID | `SHA-256(utf8(presence_cap_hex))` | 32 bytes (hex-encoded) |
| Presence encryption key | `homeberry-sync:v1:presence-key:<namespace>` | 32 bytes (ChaCha20-Poly1305 key) |

Because `mailbox_secret` and `content_key` are cryptographically independent, presenting `mailbox_secret` to the relay proves authorization to read/write the mailbox without revealing the key needed to decrypt its bytes.

---

## 3. Encrypted Envelope Format (`HBSYNC01`)

Every mailbox payload is a self-describing binary envelope:

```
+----------------+----------------+----------------+-------------------------+------------------+
| Magic (8 B)    | Sequence (8 B) | Nonce (12 B)   | Ciphertext (N bytes)    | Poly1305 Tag 16B |
| "HBSYNC01"     | u64 big-endian | random CSPRNG  | ChaCha20-Poly1305       | (appended)       |
+----------------+----------------+----------------+-------------------------+------------------+
```

- **Minimum size:** `8 + 8 + 12 + 16 = 44 bytes`.
- **Maximum size:** `64 MiB + 128 bytes` (configurable on relay).
- **AEAD:** `ChaCha20-Poly1305` (RFC 8439) with:
  - `key = content_key` (32 bytes)
  - `nonce = random 12 bytes`
  - `AAD = b"HBSYNC01" || channel_id_utf8 || sequence_be_bytes`

Binding `channel_id` and `sequence` into AAD prevents an adversarial relay from transplanting an envelope from one channel or sequence slot into another.

---

## 4. Relay HTTP API

All endpoints authenticate the channel via the `X-Homeberry-Capability: <64-hex-secret>` header. The relay verifies `SHA-256(secret) == channel_id` in constant time.

| Method | Path | Description |
|---|---|---|
| `GET` | `/v1/relay/{channel_id}/head` | Returns `RelayHead` JSON (`sequence`, `digest`, `bytes`, `available`, `revoked`). |
| `PUT` | `/v1/relay/{channel_id}/body?sequence={n}` | Uploads an `HBSYNC01` envelope. Rejects if `sequence < current`, revoked, or header sequence mismatches. Idempotent for identical `(sequence, digest)`. |
| `GET` | `/v1/relay/{channel_id}/body` | Downloads the latest opaque `HBSYNC01` envelope bytes. |
| `POST` | `/v1/relay/{channel_id}/ack` | Acknowledges receipt of a specific `{ sequence, digest }`. Only clears storage if no newer sequence has arrived. |
| `POST` | `/v1/relay/{channel_id}/revoke` | Permanently revokes the channel mailbox and wipes stored ciphertext. |
| `GET` | `/v1/relay/{channel_id}/wait?after={seq}&timeout_ms={ms}` | Long-polls until `sequence > after` or timeout expires, returning the latest `RelayHead`. |

---

## 5. Ephemeral Presence API

| Method | Path | Description |
|---|---|---|
| `POST` | `/v1/presence/{channel_id}/heartbeat` | Submits `{ sender, ciphertext, leaving }` (authenticated via `X-Homeberry-Capability`). Returns active peer records (`sender`, `ciphertext`, `age_ms`) excluding the caller. |

- Presence entries live strictly in memory with a **15-second TTL**.
- Maximum **32 peers per channel** and **8 KiB per encrypted presence payload**.
- Presence payloads are encrypted client-side with `presence_key` using the same `HBSYNC01` envelope format (`sequence = 0`) and base64-encoded.

---

## 6. CRDT Document Model (`homeberry-sync-crdt`)

Documents are built on **`yrs` (Yjs v1 binary format)** with a root structure:
- `blocks`: `YArray` of block `YMap`s, each containing:
  - `id`: stable UUID string
  - `kind`: arbitrary block type tag (e.g. `"paragraph"`, `"heading:1"`, `"checklist:false"`)
  - `text`: `YText` supporting concurrent character-level UTF-16/UTF-8 splices
  - `attrs`: optional JSON string for block-level attributes (links, metadata)
- `meta`: `YMap` of arbitrary JSON values (document title, cover, recurrence, custom app metadata)

Peers exchange `yrs` v1 updates (`encode_state`, `encode_diff(&remote_sv)`) inside `HBSYNC01` envelopes. Applying any set of updates in any order converges deterministically on every device.
