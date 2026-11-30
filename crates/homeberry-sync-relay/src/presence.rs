//! In-memory, TTL-bounded zero-knowledge presence hub.

use homeberry_sync_core::{PresencePeerRecord, verify_capability};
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
    channels: HashMap<String, HashMap<String, PresenceRecord>>,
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

    pub fn heartbeat(
        &mut self,
        channel_id: &str,
        capability: &str,
        sender: &str,
        ciphertext: Option<String>,
        leaving: bool,
    ) -> Result<Vec<PresencePeerRecord>, PresenceError> {
        verify_capability(channel_id, capability).map_err(|_| PresenceError::Unauthorized)?;
        if sender.is_empty() || sender.len() > 64 {
            return Err(PresenceError::InvalidParams);
        }

        let now = Instant::now();
        self.channels.retain(|_, peers| {
            peers.retain(|_, rec| now.duration_since(rec.updated_at) < Self::TTL);
            !peers.is_empty()
        });

        if !self.channels.contains_key(channel_id) {
            if leaving {
                return Ok(Vec::new());
            }
            if self.channels.len() >= Self::MAX_CHANNELS {
                return Err(PresenceError::CapacityReached);
            }
            self.channels.insert(channel_id.to_owned(), HashMap::new());
        }

        let peers_map = self.channels.get_mut(channel_id).unwrap();
        if leaving {
            peers_map.remove(sender);
        } else if let Some(ct) = ciphertext.filter(|s| !s.is_empty()) {
            if ct.len() > Self::MAX_CIPHERTEXT_BYTES {
                return Err(PresenceError::PayloadTooLarge);
            }
            if !peers_map.contains_key(sender) && peers_map.len() >= Self::MAX_PEERS_PER_CHANNEL {
                return Err(PresenceError::CapacityReached);
            }
            peers_map.insert(
                sender.to_owned(),
                PresenceRecord {
                    ciphertext: ct,
                    updated_at: now,
                },
            );
        }

        let remote_peers = peers_map
            .iter()
            .filter(|(id, _)| id.as_str() != sender)
            .map(|(id, rec)| PresencePeerRecord {
                sender: id.clone(),
                ciphertext: rec.ciphertext.clone(),
                age_ms: now.duration_since(rec.updated_at).as_millis() as u64,
            })
            .collect();

        if peers_map.is_empty() {
            self.channels.remove(channel_id);
        }
        Ok(remote_peers)
    }
}
