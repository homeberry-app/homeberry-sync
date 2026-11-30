//! Embeddable Axum zero-knowledge relay & live presence server for Homeberry Sync.

pub mod presence;
pub mod store;

use axum::{
    Json, Router,
    body::Bytes,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{get, post, put},
};
use homeberry_sync_core::{
    CAPABILITY_HEADER, PresenceHeartbeatRequest, PresenceHeartbeatResponse, RelayAckRequest,
    RelayHead,
};
use presence::{PresenceError, PresenceHub};
use serde::Deserialize;
use std::{
    sync::{Arc, Mutex},
    time::Duration,
};
use store::{RelayStore, RelayStoreError};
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

async fn get_head(
    State(state): State<RelayState>,
    Path(channel_id): Path<String>,
    headers: HeaderMap,
) -> Result<Json<RelayHead>, (StatusCode, String)> {
    let secret = capability_header(&headers).map_err(|s| (s, "missing capability".into()))?;
    let head = state
        .store
        .lock()
        .unwrap()
        .head(&channel_id, secret)
        .map_err(map_store_error)?;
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
    let secret = capability_header(&headers).map_err(|s| (s, "missing capability".into()))?;
    let head = state
        .store
        .lock()
        .unwrap()
        .put(&channel_id, secret, query.sequence, &body)
        .map_err(map_store_error)?;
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
    let secret = capability_header(&headers).map_err(|s| (s, "missing capability".into()))?;
    let (head, bytes) = state
        .store
        .lock()
        .unwrap()
        .body(&channel_id, secret)
        .map_err(map_store_error)?;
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
    let secret = capability_header(&headers).map_err(|s| (s, "missing capability".into()))?;
    let head = state
        .store
        .lock()
        .unwrap()
        .ack(&channel_id, secret, req.sequence, &req.digest)
        .map_err(map_store_error)?;
    Ok(Json(head))
}

async fn post_revoke(
    State(state): State<RelayState>,
    Path(channel_id): Path<String>,
    headers: HeaderMap,
) -> Result<Json<RelayHead>, (StatusCode, String)> {
    let secret = capability_header(&headers).map_err(|s| (s, "missing capability".into()))?;
    let head = state
        .store
        .lock()
        .unwrap()
        .revoke(&channel_id, secret)
        .map_err(map_store_error)?;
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
    let secret = capability_header(&headers).map_err(|s| (s, "missing capability".into()))?;
    let mut rx = state.events.subscribe();
    let current = state
        .store
        .lock()
        .unwrap()
        .head(&channel_id, secret)
        .map_err(map_store_error)?;
    if current.sequence > query.after || current.revoked {
        return Ok(Json(current));
    }

    let timeout = Duration::from_millis(query.timeout_ms.min(30_000));
    let _ = tokio::time::timeout(timeout, async {
        while let Ok(evt) = rx.recv().await {
            if evt.channel_id == channel_id && evt.sequence > query.after {
                break;
            }
        }
    })
    .await;

    let latest = state
        .store
        .lock()
        .unwrap()
        .head(&channel_id, secret)
        .map_err(map_store_error)?;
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
        .unwrap()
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
