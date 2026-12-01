//! Async client for end-to-end encrypted Homeberry Sync mailboxes & live presence.

#![forbid(unsafe_code)]

use homeberry_sync_core::{
    CAPABILITY_HEADER, ChannelKeys, PresenceHeartbeatRequest, PresenceHeartbeatResponse,
    RelayAckRequest, RelayHead, SyncCoreError,
};
use homeberry_sync_crdt::{CrdtError, SyncDocument};
use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum SyncClientError {
    #[error("network error: {0}")]
    Http(#[from] reqwest::Error),
    #[error("relay rejected request with HTTP {status}: {body}")]
    RelayStatus { status: u16, body: String },
    #[error("crypto error: {0}")]
    Crypto(#[from] SyncCoreError),
    #[error("crdt error: {0}")]
    Crdt(#[from] CrdtError),
}

/// Decrypted presence record from a remote peer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemotePresence<T> {
    pub sender: String,
    pub payload: T,
    pub age_ms: u64,
}

/// End-to-end encrypted client for a single `homeberry-sync` channel.
#[derive(Clone)]
pub struct RelayChannelClient {
    base_url: String,
    keys: ChannelKeys,
    http: reqwest::Client,
}

impl RelayChannelClient {
    pub fn new(base_url: impl Into<String>, keys: ChannelKeys) -> Self {
        Self {
            base_url: base_url.into().trim_end_matches('/').to_owned(),
            keys,
            http: reqwest::Client::new(),
        }
    }

    pub fn keys(&self) -> &ChannelKeys {
        &self.keys
    }

    /// Queries the latest encrypted mailbox head metadata.
    pub async fn head(&self) -> Result<RelayHead, SyncClientError> {
        let url = format!(
            "{}/v1/relay/{}/head",
            self.base_url, self.keys.mailbox_channel_id
        );
        let res = self
            .http
            .get(url)
            .header(CAPABILITY_HEADER, &self.keys.mailbox_secret)
            .send()
            .await?;
        parse_json(res).await
    }

    /// Long-polls until `sequence > after` or `timeout_ms` elapses.
    pub async fn wait_for_update(
        &self,
        after: u64,
        timeout_ms: u64,
    ) -> Result<RelayHead, SyncClientError> {
        let url = format!(
            "{}/v1/relay/{}/wait?after={after}&timeout_ms={timeout_ms}",
            self.base_url, self.keys.mailbox_channel_id
        );
        let res = self
            .http
            .get(url)
            .header(CAPABILITY_HEADER, &self.keys.mailbox_secret)
            .send()
            .await?;
        parse_json(res).await
    }

    /// Encrypts and pushes a CRDT document's full state to the relay mailbox at `sequence`.
    pub async fn push_document(
        &self,
        sequence: u64,
        doc: &SyncDocument,
    ) -> Result<RelayHead, SyncClientError> {
        let state = doc.encode_state();
        self.push_bytes(sequence, &state).await
    }

    /// Encrypts arbitrary plaintext bytes into an `HBSYNC01` envelope and uploads it.
    pub async fn push_bytes(
        &self,
        sequence: u64,
        plaintext: &[u8],
    ) -> Result<RelayHead, SyncClientError> {
        let envelope = self.keys.seal_mailbox(sequence, plaintext)?;
        let url = format!(
            "{}/v1/relay/{}/body?sequence={sequence}",
            self.base_url, self.keys.mailbox_channel_id
        );
        let res = self
            .http
            .put(url)
            .header(CAPABILITY_HEADER, &self.keys.mailbox_secret)
            .body(envelope)
            .send()
            .await?;
        parse_json(res).await
    }

    /// Downloads, authenticates, and decrypts the latest mailbox envelope.
    pub async fn pull_bytes(&self) -> Result<Option<(u64, Vec<u8>)>, SyncClientError> {
        let url = format!(
            "{}/v1/relay/{}/body",
            self.base_url, self.keys.mailbox_channel_id
        );
        let res = self
            .http
            .get(url)
            .header(CAPABILITY_HEADER, &self.keys.mailbox_secret)
            .send()
            .await?;
        if res.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if !res.status().is_success() {
            let status = res.status().as_u16();
            let body = res.text().await.unwrap_or_default();
            return Err(SyncClientError::RelayStatus { status, body });
        }
        let raw = res.bytes().await?;
        let opened = self.keys.open_mailbox(&raw)?;
        Ok(Some(opened))
    }

    /// Pulls the latest encrypted CRDT update from the relay and merges it into `doc`.
    pub async fn pull_into_document(
        &self,
        doc: &mut SyncDocument,
    ) -> Result<Option<u64>, SyncClientError> {
        match self.pull_bytes().await? {
            Some((seq, bytes)) => {
                doc.apply_update(&bytes)?;
                Ok(Some(seq))
            }
            None => Ok(None),
        }
    }

    /// Acknowledges a specific snapshot so the relay can reclaim storage.
    pub async fn ack(&self, sequence: u64, digest: String) -> Result<RelayHead, SyncClientError> {
        let url = format!(
            "{}/v1/relay/{}/ack",
            self.base_url, self.keys.mailbox_channel_id
        );
        let res = self
            .http
            .post(url)
            .header(CAPABILITY_HEADER, &self.keys.mailbox_secret)
            .json(&RelayAckRequest { sequence, digest })
            .send()
            .await?;
        parse_json(res).await
    }

    /// Permanently revokes the channel mailbox.
    pub async fn revoke(&self) -> Result<RelayHead, SyncClientError> {
        let url = format!(
            "{}/v1/relay/{}/revoke",
            self.base_url, self.keys.mailbox_channel_id
        );
        let res = self
            .http
            .post(url)
            .header(CAPABILITY_HEADER, &self.keys.mailbox_secret)
            .send()
            .await?;
        parse_json(res).await
    }

    /// Sends an encrypted presence heartbeat and returns decrypted active remote peers.
    pub async fn heartbeat_presence<T>(
        &self,
        sender: &str,
        payload: Option<&T>,
        leaving: bool,
    ) -> Result<Vec<RemotePresence<T>>, SyncClientError>
    where
        T: Serialize + for<'de> Deserialize<'de>,
    {
        let ciphertext = match payload {
            Some(p) if !leaving => Some(self.keys.seal_presence(p)?),
            _ => None,
        };
        let url = format!(
            "{}/v1/presence/{}/heartbeat",
            self.base_url, self.keys.presence_channel_id
        );
        let res = self
            .http
            .post(url)
            .header(CAPABILITY_HEADER, &self.keys.presence_secret)
            .json(&PresenceHeartbeatRequest {
                sender: sender.to_owned(),
                ciphertext,
                leaving,
            })
            .send()
            .await?;
        let resp: PresenceHeartbeatResponse = parse_json(res).await?;
        let mut peers = Vec::with_capacity(resp.peers.len());
        for peer in resp.peers {
            if let Ok(decoded) = self.keys.open_presence::<T>(&peer.ciphertext) {
                peers.push(RemotePresence {
                    sender: peer.sender,
                    payload: decoded,
                    age_ms: peer.age_ms,
                });
            }
        }
        Ok(peers)
    }
}

async fn parse_json<T: for<'de> Deserialize<'de>>(
    res: reqwest::Response,
) -> Result<T, SyncClientError> {
    if !res.status().is_success() {
        let status = res.status().as_u16();
        let body = res.text().await.unwrap_or_default();
        return Err(SyncClientError::RelayStatus { status, body });
    }
    Ok(res.json().await?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use homeberry_sync_core::RootKey;
    use homeberry_sync_crdt::Block;
    use homeberry_sync_relay::{RelayState, router};
    use tokio::net::TcpListener;
    use uuid::Uuid;

    #[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
    struct LiveCursor {
        name: String,
        block_index: usize,
        offset: usize,
    }

    #[tokio::test]
    async fn end_to_end_encrypted_crdt_and_presence_round_trip() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let state = RelayState::in_memory().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, router(state)).await.unwrap();
        });
        let base_url = format!("http://{addr}");

        let root = RootKey::generate();
        let keys = root.derive_channel("space:family-weekend");
        let alice_client = RelayChannelClient::new(&base_url, keys.clone());
        let bob_client = RelayChannelClient::new(&base_url, keys);

        let doc_id = Uuid::new_v4();
        let block_id = Uuid::new_v4();
        let mut alice_doc = SyncDocument::new(doc_id, 1);
        alice_doc
            .insert_block(0, &Block::with_id(block_id, "checklist:false", "Pack tent"))
            .unwrap();

        // Alice publishes encrypted snapshot #1.
        let h1 = alice_client.push_document(1, &alice_doc).await.unwrap();
        assert_eq!(h1.sequence, 1);
        assert!(h1.available);

        // Bob pulls encrypted snapshot #1 and merges into an empty local doc.
        let mut bob_doc = SyncDocument::new(doc_id, 2);
        let pulled = bob_client.pull_into_document(&mut bob_doc).await.unwrap();
        assert_eq!(pulled, Some(1));
        assert_eq!(bob_doc.snapshot(), alice_doc.snapshot());

        // Both edit concurrently offline.
        alice_doc
            .splice_text(block_id, 9, 0, " and sleeping bags")
            .unwrap();
        bob_doc.splice_text(block_id, 0, 0, "Urgent: ").unwrap();

        // Bob pushes #2, Alice pulls #2, Alice pushes merged #3, Bob pulls #3.
        bob_client.push_document(2, &bob_doc).await.unwrap();
        alice_client
            .pull_into_document(&mut alice_doc)
            .await
            .unwrap();
        alice_client.push_document(3, &alice_doc).await.unwrap();
        bob_client.pull_into_document(&mut bob_doc).await.unwrap();

        assert_eq!(alice_doc.snapshot(), bob_doc.snapshot());
        assert_eq!(
            alice_doc.snapshot().blocks[0].text,
            "Urgent: Pack tent and sleeping bags"
        );

        // Live encrypted presence exchange.
        let _ = alice_client
            .heartbeat_presence(
                "alice-iphone",
                Some(&LiveCursor {
                    name: "Alice".into(),
                    block_index: 0,
                    offset: 12,
                }),
                false,
            )
            .await
            .unwrap();
        let bob_sees = bob_client
            .heartbeat_presence(
                "bob-mac",
                Some(&LiveCursor {
                    name: "Bob".into(),
                    block_index: 0,
                    offset: 4,
                }),
                false,
            )
            .await
            .unwrap();
        assert_eq!(bob_sees.len(), 1);
        assert_eq!(bob_sees[0].payload.name, "Alice");
        assert_eq!(bob_sees[0].payload.offset, 12);
    }
}
