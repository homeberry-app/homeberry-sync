//! In-memory, TTL-bounded zero-knowledge presence hub.

use homeberry_sync_core::{PresencePeerRecord, sha256_hex, verify_capability};
use std::{
    collections::HashMap,
    time::{Duration, Instant},
};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum PresenceError {
    #[error("invalid presence capability")]
    Unauthorized,
    #[error("invalid presence parameters")]
    InvalidParams,
    #[error("presence payload exceeds 8 KiB limit")]
    PayloadTooLarge,
    #[error("presence capacity reached")]
    CapacityReached,
}

#[derive(Default)]
pub struct PresenceHub {
    channels: HashMap<String, PresenceChannel>,
}

struct PresenceChannel {
    capability_hash: String,
    peers: HashMap<String, PresenceRecord>,
}

struct PresenceRecord {
    ciphertext: String,
    updated_at: Instant,
}

impl PresenceHub {
    pub const TTL: Duration = Duration::from_secs(15);
    pub const MAX_CHANNELS: usize = 512;
    pub const MAX_PEERS_PER_CHANNEL: usize = 32;
    pub const MAX_CIPHERTEXT_BYTES: usize = 8192;

    /// Strict `HBSYNC01` presence heartbeat where `channel_id` must equal `SHA-256(capability)`.
    pub fn heartbeat(
        &mut self,
        channel_id: &str,
        capability: &str,
        sender: &str,
        ciphertext: Option<String>,
        leaving: bool,
    ) -> Result<Vec<PresencePeerRecord>, PresenceError> {
        verify_capability(channel_id, capability).map_err(|_| PresenceError::Unauthorized)?;
        self.heartbeat_bound(channel_id, capability, sender, ciphertext, leaving)
    }

    /// Presence heartbeat for arbitrary channel identifiers bound to the SHA-256 digest
    /// of the capability presented by the first active peer (used by legacy/named rooms).
    pub fn heartbeat_bound(
        &mut self,
        channel: &str,
        capability: &str,
        sender: &str,
        ciphertext: Option<String>,
        leaving: bool,
    ) -> Result<Vec<PresencePeerRecord>, PresenceError> {
        if capability.len() < 16 || sender.is_empty() || sender.len() > 64 {
            return Err(PresenceError::InvalidParams);
        }

        let now = Instant::now();
        self.channels.retain(|_, ch| {
            ch.peers
                .retain(|_, rec| now.duration_since(rec.updated_at) < Self::TTL);
            !ch.peers.is_empty()
        });

        let cap_hash = sha256_hex(capability.as_bytes());
        if let Some(existing) = self.channels.get(channel)
            && existing.capability_hash != cap_hash
        {
            return Err(PresenceError::Unauthorized);
        }

        if !self.channels.contains_key(channel) {
            if leaving {
                return Ok(Vec::new());
            }
            if self.channels.len() >= Self::MAX_CHANNELS {
                return Err(PresenceError::CapacityReached);
            }
            self.channels.insert(
                channel.to_owned(),
                PresenceChannel {
                    capability_hash: cap_hash,
                    peers: HashMap::new(),
                },
            );
        }

        let entry = self.channels.get_mut(channel).unwrap();
        if leaving {
            entry.peers.remove(sender);
        } else if let Some(ct) = ciphertext.filter(|s| !s.is_empty()) {
            if ct.len() > Self::MAX_CIPHERTEXT_BYTES {
                return Err(PresenceError::PayloadTooLarge);
            }
            if !entry.peers.contains_key(sender) && entry.peers.len() >= Self::MAX_PEERS_PER_CHANNEL
            {
                return Err(PresenceError::CapacityReached);
            }
            entry.peers.insert(
                sender.to_owned(),
                PresenceRecord {
                    ciphertext: ct,
                    updated_at: now,
                },
            );
        }

        let remote_peers = entry
            .peers
            .iter()
            .filter(|(id, _)| id.as_str() != sender)
            .map(|(id, rec)| PresencePeerRecord {
                sender: id.clone(),
                ciphertext: rec.ciphertext.clone(),
                age_ms: now.duration_since(rec.updated_at).as_millis() as u64,
            })
            .collect();

        if entry.peers.is_empty() {
            self.channels.remove(channel);
        }
        Ok(remote_peers)
    }
}
