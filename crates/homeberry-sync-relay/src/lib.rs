//! Embeddable Axum zero-knowledge relay & live presence server for Homeberry Sync.

#![forbid(unsafe_code)]

pub mod presence;
#[cfg(feature = "server")]
pub mod store;

#[cfg(feature = "server")]
mod server {
    use crate::presence::{PresenceError, PresenceHub};
    use crate::store::{RelayStore, RelayStoreError};
    use axum::{
        Json, Router,
        body::Bytes,
        extract::{DefaultBodyLimit, Path, Query, State},
        http::{HeaderMap, StatusCode, header},
        response::{IntoResponse, Response},
        routing::{get, post, put},
    };
    use homeberry_sync_core::{
        CAPABILITY_HEADER, MAX_RELAY_BYTES, PresenceHeartbeatRequest, PresenceHeartbeatResponse,
        RelayAckRequest, RelayHead,
    };
    use serde::Deserialize;
    use std::{
        sync::{Arc, Mutex},
        time::Duration,
    };
    use tokio::sync::broadcast;

    #[derive(Clone, Debug)]
    struct ChannelEvent {
        channel_id: String,
        sequence: u64,
    }

    #[derive(Clone)]
    pub struct RelayState {
        store: Arc<Mutex<RelayStore>>,
        presence: Arc<Mutex<PresenceHub>>,
        events: broadcast::Sender<ChannelEvent>,
    }

    impl RelayState {
        pub fn new(store: RelayStore) -> Self {
            let (events, _) = broadcast::channel(256);
            Self {
                store: Arc::new(Mutex::new(store)),
                presence: Arc::new(Mutex::new(PresenceHub::default())),
                events,
            }
        }

        pub fn in_memory() -> Result<Self, RelayStoreError> {
            Ok(Self::new(RelayStore::open_in_memory()?))
        }
    }

    /// Builds an embeddable Axum [`Router`] implementing the `HBSYNC01` relay & presence API.
    pub fn router(state: RelayState) -> Router {
        Router::new()
            .route("/health", get(|| async { "ok" }))
            .route("/v1/relay/{channel_id}/head", get(get_head))
            .route("/v1/relay/{channel_id}/body", put(put_body).get(get_body))
            .route("/v1/relay/{channel_id}/ack", post(post_ack))
            .route("/v1/relay/{channel_id}/revoke", post(post_revoke))
            .route("/v1/relay/{channel_id}/wait", get(wait_for_update))
            .route("/v1/presence/{channel_id}/heartbeat", post(post_heartbeat))
            .layer(DefaultBodyLimit::max(MAX_RELAY_BYTES))
            .with_state(state)
    }

    fn capability_header(headers: &HeaderMap) -> Result<&str, StatusCode> {
        headers
            .get(CAPABILITY_HEADER)
            .and_then(|v| v.to_str().ok())
            .ok_or(StatusCode::UNAUTHORIZED)
    }

    fn map_store_error(err: RelayStoreError) -> (StatusCode, String) {
        let status = match err {
            RelayStoreError::Unauthorized => StatusCode::UNAUTHORIZED,
            RelayStoreError::InvalidEnvelope(_) => StatusCode::BAD_REQUEST,
            RelayStoreError::Revoked => StatusCode::GONE,
            RelayStoreError::StaleSequence => StatusCode::CONFLICT,
            RelayStoreError::CapacityExceeded => StatusCode::INSUFFICIENT_STORAGE,
            RelayStoreError::NotFound => StatusCode::NOT_FOUND,
            RelayStoreError::Db(_) => StatusCode::INTERNAL_SERVER_ERROR,
        };
        (status, err.to_string())
    }

    fn map_presence_error(err: PresenceError) -> (StatusCode, String) {
        let status = match err {
            PresenceError::Unauthorized => StatusCode::UNAUTHORIZED,
            PresenceError::InvalidParams => StatusCode::BAD_REQUEST,
            PresenceError::PayloadTooLarge => StatusCode::PAYLOAD_TOO_LARGE,
            PresenceError::CapacityReached => StatusCode::TOO_MANY_REQUESTS,
        };
        (status, err.to_string())
    }

    async fn run_store<T, F>(
        store: Arc<Mutex<RelayStore>>,
        op: F,
    ) -> Result<T, (StatusCode, String)>
    where
        T: Send + 'static,
        F: FnOnce(&mut RelayStore) -> Result<T, RelayStoreError> + Send + 'static,
    {
        tokio::task::spawn_blocking(move || {
            let mut guard = store.lock().unwrap_or_else(|e| e.into_inner());
            op(&mut guard).map_err(map_store_error)
        })
        .await
        .map_err(|_| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                "relay store task failed".into(),
            )
        })?
    }

    async fn get_head(
        State(state): State<RelayState>,
        Path(channel_id): Path<String>,
        headers: HeaderMap,
    ) -> Result<Json<RelayHead>, (StatusCode, String)> {
        let secret = capability_header(&headers)
            .map_err(|s| (s, "missing capability".into()))?
            .to_owned();
        let head = run_store(state.store.clone(), move |store| {
            store.head(&channel_id, &secret)
        })
        .await?;
        Ok(Json(head))
    }

    #[derive(Deserialize)]
    struct PutQuery {
        sequence: u64,
    }

    async fn put_body(
        State(state): State<RelayState>,
        Path(channel_id): Path<String>,
        Query(query): Query<PutQuery>,
        headers: HeaderMap,
        body: Bytes,
    ) -> Result<Json<RelayHead>, (StatusCode, String)> {
        let secret = capability_header(&headers)
            .map_err(|s| (s, "missing capability".into()))?
            .to_owned();
        let channel_for_store = channel_id.clone();
        let head = run_store(state.store.clone(), move |store| {
            store.put(&channel_for_store, &secret, query.sequence, &body)
        })
        .await?;
        let _ = state.events.send(ChannelEvent {
            channel_id,
            sequence: head.sequence,
        });
        Ok(Json(head))
    }

    async fn get_body(
        State(state): State<RelayState>,
        Path(channel_id): Path<String>,
        headers: HeaderMap,
    ) -> Result<Response, (StatusCode, String)> {
        let secret = capability_header(&headers)
            .map_err(|s| (s, "missing capability".into()))?
            .to_owned();
        let (head, bytes) = run_store(state.store.clone(), move |store| {
            store.body(&channel_id, &secret)
        })
        .await?;
        Ok((
            StatusCode::OK,
            [
                (header::CONTENT_TYPE, "application/octet-stream".to_owned()),
                (
                    header::HeaderName::from_static("x-homeberry-sequence"),
                    head.sequence.to_string(),
                ),
                (
                    header::HeaderName::from_static("x-homeberry-digest"),
                    head.digest,
                ),
            ],
            bytes,
        )
            .into_response())
    }

    async fn post_ack(
        State(state): State<RelayState>,
        Path(channel_id): Path<String>,
        headers: HeaderMap,
        Json(req): Json<RelayAckRequest>,
    ) -> Result<Json<RelayHead>, (StatusCode, String)> {
        let secret = capability_header(&headers)
            .map_err(|s| (s, "missing capability".into()))?
            .to_owned();
        let head = run_store(state.store.clone(), move |store| {
            store.ack(&channel_id, &secret, req.sequence, &req.digest)
        })
        .await?;
        Ok(Json(head))
    }

    async fn post_revoke(
        State(state): State<RelayState>,
        Path(channel_id): Path<String>,
        headers: HeaderMap,
    ) -> Result<Json<RelayHead>, (StatusCode, String)> {
        let secret = capability_header(&headers)
            .map_err(|s| (s, "missing capability".into()))?
            .to_owned();
        let channel_for_store = channel_id.clone();
        let head = run_store(state.store.clone(), move |store| {
            store.revoke(&channel_for_store, &secret)
        })
        .await?;
        let _ = state.events.send(ChannelEvent {
            channel_id,
            sequence: u64::MAX,
        });
        Ok(Json(head))
    }

    #[derive(Deserialize)]
    struct WaitQuery {
        after: u64,
        #[serde(default = "default_wait_ms")]
        timeout_ms: u64,
    }

    fn default_wait_ms() -> u64 {
        15_000
    }

    async fn wait_for_update(
        State(state): State<RelayState>,
        Path(channel_id): Path<String>,
        Query(query): Query<WaitQuery>,
        headers: HeaderMap,
    ) -> Result<Json<RelayHead>, (StatusCode, String)> {
        let secret = capability_header(&headers)
            .map_err(|s| (s, "missing capability".into()))?
            .to_owned();
        let mut rx = state.events.subscribe();
        let ch_initial = channel_id.clone();
        let secret_initial = secret.clone();
        let current = run_store(state.store.clone(), move |store| {
            store.head(&ch_initial, &secret_initial)
        })
        .await?;
        if current.sequence > query.after || current.revoked {
            return Ok(Json(current));
        }

        let timeout = Duration::from_millis(query.timeout_ms.min(30_000));
        let _ = tokio::time::timeout(timeout, async {
            loop {
                match rx.recv().await {
                    Ok(evt) if evt.channel_id == channel_id && evt.sequence > query.after => break,
                    Ok(_) => continue,
                    Err(broadcast::error::RecvError::Lagged(_)) => break,
                    Err(broadcast::error::RecvError::Closed) => break,
                }
            }
        })
        .await;

        let latest = run_store(state.store.clone(), move |store| {
            store.head(&channel_id, &secret)
        })
        .await?;
        Ok(Json(latest))
    }

    async fn post_heartbeat(
        State(state): State<RelayState>,
        Path(channel_id): Path<String>,
        headers: HeaderMap,
        Json(req): Json<PresenceHeartbeatRequest>,
    ) -> Result<Json<PresenceHeartbeatResponse>, (StatusCode, String)> {
        let secret = capability_header(&headers).map_err(|s| (s, "missing capability".into()))?;
        let peers = state
            .presence
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .heartbeat(
                &channel_id,
                secret,
                &req.sender,
                req.ciphertext,
                req.leaving,
            )
            .map_err(map_presence_error)?;
        Ok(Json(PresenceHeartbeatResponse { peers }))
    }
}

#[cfg(feature = "server")]
pub use server::{RelayState, router};

#[cfg(test)]
mod tests {
    use crate::presence::PresenceHub;
    use homeberry_sync_core::RootKey;

    #[cfg(feature = "server")]
    #[test]
    fn relay_store_enforces_monotonic_sequences_ack_and_revocation() {
        use crate::store::{RelayStore, RelayStoreError};
        let mut store = RelayStore::open_in_memory().unwrap();
        let root = RootKey::generate();
        let ch = root.derive_channel("space:test");
        let wrong = root.derive_channel("space:wrong");

        // Wrong capability is rejected.
        assert!(matches!(
            store.head(&ch.mailbox_channel_id, &wrong.mailbox_secret),
            Err(RelayStoreError::Unauthorized)
        ));

        let env1 = ch.seal_mailbox(1, b"snapshot-1").unwrap();
        let h1 = store
            .put(&ch.mailbox_channel_id, &ch.mailbox_secret, 1, &env1)
            .unwrap();
        assert_eq!(h1.sequence, 1);
        assert!(h1.available);

        // Idempotent retry of identical (sequence, digest) succeeds.
        let h1_dup = store
            .put(&ch.mailbox_channel_id, &ch.mailbox_secret, 1, &env1)
            .unwrap();
        assert_eq!(h1_dup, h1);

        // Different payload at same or lower sequence is rejected.
        let env1_alt = ch.seal_mailbox(1, b"conflict").unwrap();
        assert!(matches!(
            store.put(&ch.mailbox_channel_id, &ch.mailbox_secret, 1, &env1_alt),
            Err(RelayStoreError::StaleSequence)
        ));

        // Newer snapshot supersedes older one; stale ack does NOT wipe newer body.
        let env2 = ch.seal_mailbox(2, b"snapshot-2").unwrap();
        let h2 = store
            .put(&ch.mailbox_channel_id, &ch.mailbox_secret, 2, &env2)
            .unwrap();
        assert_eq!(h2.sequence, 2);

        let after_stale_ack = store
            .ack(&ch.mailbox_channel_id, &ch.mailbox_secret, 1, &h1.digest)
            .unwrap();
        assert!(after_stale_ack.available);

        // Matching ack clears stored ciphertext while preserving monotonic sequence.
        let after_ack = store
            .ack(&ch.mailbox_channel_id, &ch.mailbox_secret, 2, &h2.digest)
            .unwrap();
        assert!(!after_ack.available);
        assert_eq!(after_ack.sequence, 2);

        // Revocation permanently disables the channel.
        let revoked = store
            .revoke(&ch.mailbox_channel_id, &ch.mailbox_secret)
            .unwrap();
        assert!(revoked.revoked);
        let env3 = ch.seal_mailbox(3, b"snapshot-3").unwrap();
        assert!(matches!(
            store.put(&ch.mailbox_channel_id, &ch.mailbox_secret, 3, &env3),
            Err(RelayStoreError::Revoked)
        ));
    }

    #[test]
    fn presence_hub_tracks_peers_and_leaving() {
        let mut hub = PresenceHub::default();
        let root = RootKey::generate();
        let ch = root.derive_channel("doc:notes");
        let ct_a = ch.seal_presence(&"alice-cursor").unwrap();
        let ct_b = ch.seal_presence(&"bob-cursor").unwrap();

        let peers_for_a = hub
            .heartbeat(
                &ch.presence_channel_id,
                &ch.presence_secret,
                "a",
                Some(ct_a),
                false,
            )
            .unwrap();
        assert!(peers_for_a.is_empty());

        let peers_for_b = hub
            .heartbeat(
                &ch.presence_channel_id,
                &ch.presence_secret,
                "b",
                Some(ct_b),
                false,
            )
            .unwrap();
        assert_eq!(peers_for_b.len(), 1);
        assert_eq!(peers_for_b[0].sender, "a");

        // Leaving removes peer immediately.
        let _ = hub
            .heartbeat(
                &ch.presence_channel_id,
                &ch.presence_secret,
                "a",
                None,
                true,
            )
            .unwrap();
        let peers_after = hub
            .heartbeat(
                &ch.presence_channel_id,
                &ch.presence_secret,
                "b",
                None,
                false,
            )
            .unwrap();
        assert!(peers_after.is_empty());
    }
}
