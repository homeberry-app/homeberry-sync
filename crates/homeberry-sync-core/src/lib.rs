//! Zero-knowledge envelope cryptography, HKDF capability derivation, and wire types
//! for the Homeberry Sync (`HBSYNC01`) protocol.

#![forbid(unsafe_code)]

use base64::Engine as _;
use chacha20poly1305::{
    ChaCha20Poly1305, Nonce,
    aead::{Aead, KeyInit, Payload},
};
use hkdf::Hkdf;
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use zeroize::Zeroize;

/// 8-byte binary envelope magic header (`HBSYNC01`).
pub const ENVELOPE_MAGIC: &[u8; 8] = b"HBSYNC01";

/// Minimum valid envelope size: 8 (magic) + 8 (sequence) + 12 (nonce) + 16 (Poly1305 tag).
pub const MIN_ENVELOPE_BYTES: usize = 44;

/// Default maximum relay envelope size (64 MiB + 128 bytes).
pub const MAX_RELAY_BYTES: usize = 64 * 1024 * 1024 + 128;

/// HTTP header carrying the 64-char hex capability secret.
pub const CAPABILITY_HEADER: &str = "x-homeberry-capability";

#[derive(Debug, Error)]
pub enum SyncCoreError {
    #[error("invalid capability secret or channel digest")]
    InvalidCapability,
    #[error("invalid HBSYNC01 envelope framing")]
    InvalidEnvelope,
    #[error("envelope sequence mismatch: expected {expected}, found {found}")]
    SequenceMismatch { expected: u64, found: u64 },
    #[error("authenticated encryption failed")]
    CryptoFailure,
}

/// 32-byte shared root secret (e.g., exchanged via QR code or device pairing).
#[derive(Clone, PartialEq, Eq)]
pub struct RootKey([u8; 32]);

impl RootKey {
    /// Generates a fresh 256-bit random root key using the OS CSPRNG.
    pub fn generate() -> Self {
        let mut bytes = [0u8; 32];
        OsRng.fill_bytes(&mut bytes);
        Self(bytes)
    }

    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub fn from_hex(encoded: &str) -> Result<Self, SyncCoreError> {
        let raw = hex::decode(encoded).map_err(|_| SyncCoreError::InvalidCapability)?;
        let bytes: [u8; 32] = raw
            .try_into()
            .map_err(|_| SyncCoreError::InvalidCapability)?;
        Ok(Self(bytes))
    }

    pub fn to_hex(&self) -> String {
        hex::encode(self.0)
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Derives independent mailbox and presence credentials for a channel namespace.
    pub fn derive_channel(&self, namespace: &str) -> ChannelKeys {
        let mailbox_secret =
            hex::encode(self.hkdf_32(&format!("homeberry-sync:v1:mailbox-secret:{namespace}")));
        let mailbox_channel_id = sha256_hex(mailbox_secret.as_bytes());
        let content_key = self.hkdf_32(&format!("homeberry-sync:v1:content-key:{namespace}"));

        let presence_secret =
            hex::encode(self.hkdf_32(&format!("homeberry-sync:v1:presence-cap:{namespace}")));
        let presence_channel_id = sha256_hex(presence_secret.as_bytes());
        let presence_key = self.hkdf_32(&format!("homeberry-sync:v1:presence-key:{namespace}"));

        ChannelKeys {
            mailbox_channel_id,
            mailbox_secret,
            content_key,
            presence_channel_id,
            presence_secret,
            presence_key,
        }
    }

    fn hkdf_32(&self, info: &str) -> [u8; 32] {
        let hk = Hkdf::<Sha256>::new(None, &self.0);
        let mut okm = [0u8; 32];
        hk.expand(info.as_bytes(), &mut okm)
            .expect("32-byte HKDF-SHA256 output is always valid");
        okm
    }
}

impl Drop for RootKey {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl std::fmt::Debug for RootKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RootKey([REDACTED])")
    }
}

/// Domain-separated credentials derived from a `RootKey` for a single sync channel.
#[derive(Clone)]
pub struct ChannelKeys {
    pub mailbox_channel_id: String,
    pub mailbox_secret: String,
    pub content_key: [u8; 32],
    pub presence_channel_id: String,
    pub presence_secret: String,
    pub presence_key: [u8; 32],
}

impl ChannelKeys {
    /// Seals plaintext bytes into an authenticated `HBSYNC01` mailbox envelope.
    pub fn seal_mailbox(&self, sequence: u64, plaintext: &[u8]) -> Result<Vec<u8>, SyncCoreError> {
        seal_envelope(
            &self.content_key,
            &self.mailbox_channel_id,
            sequence,
            plaintext,
        )
    }

    /// Opens and authenticates an `HBSYNC01` mailbox envelope, returning `(sequence, plaintext)`.
    pub fn open_mailbox(&self, envelope: &[u8]) -> Result<(u64, Vec<u8>), SyncCoreError> {
        open_envelope(&self.content_key, &self.mailbox_channel_id, envelope)
    }

    /// Seals an arbitrary serializable presence payload into base64-encoded `HBSYNC01` ciphertext.
    pub fn seal_presence<T: Serialize>(&self, payload: &T) -> Result<String, SyncCoreError> {
        let json = serde_json::to_vec(payload).map_err(|_| SyncCoreError::CryptoFailure)?;
        let env = seal_envelope(&self.presence_key, &self.presence_channel_id, 0, &json)?;
        Ok(base64::engine::general_purpose::STANDARD.encode(env))
    }

    /// Opens and deserializes a base64-encoded `HBSYNC01` presence payload.
    pub fn open_presence<T: for<'de> Deserialize<'de>>(
        &self,
        ciphertext_b64: &str,
    ) -> Result<T, SyncCoreError> {
        let raw = base64::engine::general_purpose::STANDARD
            .decode(ciphertext_b64)
            .map_err(|_| SyncCoreError::InvalidEnvelope)?;
        let (_seq, json) = open_envelope(&self.presence_key, &self.presence_channel_id, &raw)?;
        serde_json::from_slice(&json).map_err(|_| SyncCoreError::InvalidEnvelope)
    }
}

impl Drop for ChannelKeys {
    fn drop(&mut self) {
        self.mailbox_secret.zeroize();
        self.content_key.zeroize();
        self.presence_secret.zeroize();
        self.presence_key.zeroize();
    }
}

impl std::fmt::Debug for ChannelKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChannelKeys")
            .field("mailbox_channel_id", &self.mailbox_channel_id)
            .field("presence_channel_id", &self.presence_channel_id)
            .finish_non_exhaustive()
    }
}

/// Computes lowercase hex SHA-256 digest.
pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// Verifies that a 64-char hex capability secret hashes to the given `channel_id`.
pub fn verify_capability(channel_id: &str, secret: &str) -> Result<(), SyncCoreError> {
    if secret.len() != 64 || !secret.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(SyncCoreError::InvalidCapability);
    }
    let computed = sha256_hex(secret.as_bytes());
    if !constant_time_eq(computed.as_bytes(), channel_id.as_bytes()) {
        return Err(SyncCoreError::InvalidCapability);
    }
    Ok(())
}

/// Extracts the embedded big-endian sequence number from an `HBSYNC01` envelope header
/// without decrypting its contents.
pub fn peek_envelope_sequence(envelope: &[u8]) -> Result<u64, SyncCoreError> {
    if envelope.len() < MIN_ENVELOPE_BYTES || &envelope[..8] != ENVELOPE_MAGIC {
        return Err(SyncCoreError::InvalidEnvelope);
    }
    let seq_bytes: [u8; 8] = envelope[8..16]
        .try_into()
        .map_err(|_| SyncCoreError::InvalidEnvelope)?;
    Ok(u64::from_be_bytes(seq_bytes))
}

/// Encrypts `plaintext` with `ChaCha20-Poly1305` and frames it as an `HBSYNC01` envelope.
pub fn seal_envelope(
    key: &[u8; 32],
    channel_id: &str,
    sequence: u64,
    plaintext: &[u8],
) -> Result<Vec<u8>, SyncCoreError> {
    let cipher = ChaCha20Poly1305::new(key.into());
    let mut nonce_bytes = [0u8; 12];
    OsRng.fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from_slice(&nonce_bytes);
    let aad = build_aad(channel_id, sequence);
    let ciphertext = cipher
        .encrypt(
            nonce,
            Payload {
                msg: plaintext,
                aad: &aad,
            },
        )
        .map_err(|_| SyncCoreError::CryptoFailure)?;

    let mut out = Vec::with_capacity(8 + 8 + 12 + ciphertext.len());
    out.extend_from_slice(ENVELOPE_MAGIC);
    out.extend_from_slice(&sequence.to_be_bytes());
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// Decrypts and authenticates an `HBSYNC01` envelope, returning `(sequence, plaintext)`.
pub fn open_envelope(
    key: &[u8; 32],
    channel_id: &str,
    envelope: &[u8],
) -> Result<(u64, Vec<u8>), SyncCoreError> {
    let sequence = peek_envelope_sequence(envelope)?;
    let nonce = Nonce::from_slice(&envelope[16..28]);
    let ciphertext = &envelope[28..];
    let aad = build_aad(channel_id, sequence);
    let cipher = ChaCha20Poly1305::new(key.into());
    let plaintext = cipher
        .decrypt(
            nonce,
            Payload {
                msg: ciphertext,
                aad: &aad,
            },
        )
        .map_err(|_| SyncCoreError::CryptoFailure)?;
    Ok((sequence, plaintext))
}

fn build_aad(channel_id: &str, sequence: u64) -> Vec<u8> {
    let mut aad = Vec::with_capacity(8 + channel_id.len() + 8);
    aad.extend_from_slice(ENVELOPE_MAGIC);
    aad.extend_from_slice(channel_id.as_bytes());
    aad.extend_from_slice(&sequence.to_be_bytes());
    aad
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

// --- Wire DTOs ---

/// Metadata describing the latest encrypted snapshot in a relay mailbox.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RelayHead {
    pub sequence: u64,
    pub digest: String,
    pub bytes: u64,
    pub available: bool,
    pub revoked: bool,
}

/// Request body for acknowledging a specific relay snapshot.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RelayAckRequest {
    pub sequence: u64,
    pub digest: String,
}

/// Request body for an ephemeral encrypted presence heartbeat.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PresenceHeartbeatRequest {
    pub sender: String,
    #[serde(default)]
    pub ciphertext: Option<String>,
    #[serde(default)]
    pub leaving: bool,
}

/// A single active remote peer's encrypted presence record.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PresencePeerRecord {
    pub sender: String,
    pub ciphertext: String,
    pub age_ms: u64,
}

/// Response body returned from a presence heartbeat.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PresenceHeartbeatResponse {
    pub peers: Vec<PresencePeerRecord>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn root_key_derives_distinct_verifiable_capabilities() {
        let root = RootKey::generate();
        let ch_a = root.derive_channel("space:alpha");
        let ch_b = root.derive_channel("space:beta");

        assert_ne!(ch_a.mailbox_channel_id, ch_b.mailbox_channel_id);
        assert_ne!(ch_a.content_key, ch_b.content_key);
        assert_ne!(ch_a.mailbox_secret, ch_a.presence_secret);
        assert!(verify_capability(&ch_a.mailbox_channel_id, &ch_a.mailbox_secret).is_ok());
        assert!(verify_capability(&ch_a.presence_channel_id, &ch_a.presence_secret).is_ok());
        assert!(verify_capability(&ch_a.mailbox_channel_id, &ch_b.mailbox_secret).is_err());
    }

    #[test]
    fn envelope_round_trip_and_aad_tamper_rejection() {
        let root = RootKey::generate();
        let ch = root.derive_channel("doc:groceries");
        let other = root.derive_channel("doc:other");

        let env = ch.seal_mailbox(7, b"milk, eggs, sourdough").unwrap();
        assert_eq!(peek_envelope_sequence(&env).unwrap(), 7);

        let (seq, pt) = ch.open_mailbox(&env).unwrap();
        assert_eq!(seq, 7);
        assert_eq!(pt, b"milk, eggs, sourdough");

        // Cross-channel replay must fail AAD + key verification.
        assert!(other.open_mailbox(&env).is_err());

        // Tampering with embedded sequence must fail AAD verification.
        let mut tampered = env.clone();
        tampered[8..16].copy_from_slice(&8u64.to_be_bytes());
        assert!(ch.open_mailbox(&tampered).is_err());
    }

    #[test]
    fn presence_seal_and_open_round_trip() {
        #[derive(Debug, Serialize, Deserialize, PartialEq)]
        struct Cursor {
            name: String,
            offset: usize,
        }

        let root = RootKey::generate();
        let ch = root.derive_channel("doc:weekend");
        let sealed = ch
            .seal_presence(&Cursor {
                name: "Alice".into(),
                offset: 42,
            })
            .unwrap();
        let opened: Cursor = ch.open_presence(&sealed).unwrap();
        assert_eq!(
            opened,
            Cursor {
                name: "Alice".into(),
                offset: 42
            }
        );
    }
}
