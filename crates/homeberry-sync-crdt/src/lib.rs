//! Generic block-oriented CRDT document engine built on `yrs` (Yjs v1 binary format).
//!
//! Models a document as an ordered list of [`Block`]s (each with a stable UUID, arbitrary
//! `kind` tag, character-level collaborative `text`, and optional JSON `attrs`) plus a
//! document-level metadata map. Any two peers can edit concurrently offline or online and
//! converge deterministically by exchanging compact binary updates.

#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use thiserror::Error;
use uuid::Uuid;
use yrs::{
    Array, ArrayRef, Doc, GetString, Map, MapPrelim, MapRef, Options, Out, ReadTxn, StateVector,
    Text, TextPrelim, TextRef, Transact, TransactionMut, Update, WriteTxn,
    updates::{decoder::Decode, encoder::Encode},
};

/// Maximum accepted CRDT update or snapshot size (16 MiB).
pub const MAX_CRDT_BYTES: usize = 16 * 1024 * 1024;

#[derive(Debug, Error)]
pub enum CrdtError {
    #[error("invalid CRDT update or state")]
    InvalidUpdate,
    #[error("CRDT payload exceeds maximum size of {MAX_CRDT_BYTES} bytes")]
    TooLarge,
    #[error("block {0} not found in document")]
    BlockNotFound(Uuid),
    #[error("invalid block index {0}")]
    InvalidIndex(usize),
}

/// A single ordered block in a collaborative document.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Block {
    pub id: Uuid,
    pub kind: String,
    pub text: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attrs: Option<Value>,
}

impl Block {
    pub fn new(kind: impl Into<String>, text: impl Into<String>) -> Self {
        Self {
            id: Uuid::new_v4(),
            kind: kind.into(),
            text: text.into(),
            attrs: None,
        }
    }

    pub fn with_id(id: Uuid, kind: impl Into<String>, text: impl Into<String>) -> Self {
        Self {
            id,
            kind: kind.into(),
            text: text.into(),
            attrs: None,
        }
    }

    pub fn with_attrs(mut self, attrs: Value) -> Self {
        self.attrs = Some(attrs);
        self
    }
}

/// Materialized snapshot of a [`SyncDocument`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DocumentSnapshot {
    pub id: Uuid,
    pub blocks: Vec<Block>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub meta: BTreeMap<String, Value>,
}

/// Live CRDT document backed by `yrs::Doc`.
pub struct SyncDocument {
    doc_id: Uuid,
    doc: Doc,
}

impl SyncDocument {
    /// Creates an empty CRDT document for `doc_id` with the given replica `client_id`.
    pub fn new(doc_id: Uuid, client_id: u64) -> Self {
        let options = Options {
            client_id: yrs::ClientID::new(client_id & ((1u64 << 53) - 1)),
            ..Default::default()
        };
        let doc = Doc::with_options(options);
        {
            let mut txn = doc.transact_mut();
            let _ = txn.get_or_insert_array("blocks");
            let _ = txn.get_or_insert_map("meta");
        }
        Self { doc_id, doc }
    }

    /// Initializes a CRDT document from an existing [`DocumentSnapshot`].
    pub fn from_snapshot(snapshot: &DocumentSnapshot, client_id: u64) -> Self {
        let mut crdt = Self::new(snapshot.id, client_id);
        for (idx, block) in snapshot.blocks.iter().enumerate() {
            let _ = crdt.insert_block(idx, block);
        }
        for (k, v) in &snapshot.meta {
            let _ = crdt.set_meta(k, v.clone());
        }
        crdt
    }

    /// Reconstructs a [`SyncDocument`] from a persisted `yrs` v1 binary state blob.
    pub fn from_state(doc_id: Uuid, state: &[u8], client_id: u64) -> Result<Self, CrdtError> {
        let mut crdt = Self::new(doc_id, client_id);
        crdt.apply_update(state)?;
        Ok(crdt)
    }

    pub fn doc_id(&self) -> Uuid {
        self.doc_id
    }

    /// Encodes the full CRDT state in Yjs v1 binary format.
    pub fn encode_state(&self) -> Vec<u8> {
        let txn = self.doc.transact();
        txn.encode_state_as_update_v1(&StateVector::default())
    }

    /// Encodes the current state vector for incremental diff exchange.
    pub fn encode_state_vector(&self) -> Vec<u8> {
        let txn = self.doc.transact();
        txn.state_vector().encode_v1()
    }

    /// Encodes only the updates missing from `remote_state_vector`.
    pub fn encode_diff(&self, remote_state_vector: &[u8]) -> Result<Vec<u8>, CrdtError> {
        let sv =
            StateVector::decode_v1(remote_state_vector).map_err(|_| CrdtError::InvalidUpdate)?;
        let txn = self.doc.transact();
        Ok(txn.encode_state_as_update_v1(&sv))
    }

    /// Applies an incoming Yjs v1 binary update (idempotent and commutative).
    pub fn apply_update(&mut self, bytes: &[u8]) -> Result<(), CrdtError> {
        if bytes.is_empty() {
            return Ok(());
        }
        if bytes.len() > MAX_CRDT_BYTES {
            return Err(CrdtError::TooLarge);
        }
        let update = Update::decode_v1(bytes).map_err(|_| CrdtError::InvalidUpdate)?;
        let mut txn = self.doc.transact_mut();
        txn.apply_update(update)
            .map_err(|_| CrdtError::InvalidUpdate)?;
        Ok(())
    }

    /// Inserts a block at `index` (clamped to `0..=len`) and returns the incremental binary update.
    pub fn insert_block(&mut self, index: usize, block: &Block) -> Result<Vec<u8>, CrdtError> {
        let mut txn = self.doc.transact_mut();
        let blocks = txn.get_or_insert_array("blocks");
        let pos = index.min(blocks.len(&txn) as usize) as u32;
        let map = blocks.insert(&mut txn, pos, MapPrelim::default());
        write_block_fields(&mut txn, &map, block);
        Ok(txn.encode_update_v1())
    }

    /// Splices UTF-16 text inside the block with `block_id` and returns the incremental update.
    pub fn splice_text(
        &mut self,
        block_id: Uuid,
        offset: u32,
        delete_len: u32,
        insert: &str,
    ) -> Result<Vec<u8>, CrdtError> {
        let mut txn = self.doc.transact_mut();
        let blocks = txn.get_or_insert_array("blocks");
        let map =
            find_block_map(&txn, &blocks, block_id).ok_or(CrdtError::BlockNotFound(block_id))?;
        let text_ref = match map.get(&txn, "text") {
            Some(Out::YText(t)) => t,
            _ => map.insert(&mut txn, "text", TextPrelim::new("")),
        };
        let current_len = text_ref.len(&txn);
        let safe_offset = offset.min(current_len);
        let safe_delete = delete_len.min(current_len.saturating_sub(safe_offset));
        if safe_delete > 0 {
            text_ref.remove_range(&mut txn, safe_offset, safe_delete);
        }
        if !insert.is_empty() {
            text_ref.insert(&mut txn, safe_offset, insert);
        }
        Ok(txn.encode_update_v1())
    }

    /// Updates a block's `kind` tag and returns the incremental update.
    pub fn set_block_kind(
        &mut self,
        block_id: Uuid,
        kind: impl Into<String>,
    ) -> Result<Vec<u8>, CrdtError> {
        let mut txn = self.doc.transact_mut();
        let blocks = txn.get_or_insert_array("blocks");
        let map =
            find_block_map(&txn, &blocks, block_id).ok_or(CrdtError::BlockNotFound(block_id))?;
        map.insert(&mut txn, "kind", kind.into());
        Ok(txn.encode_update_v1())
    }

    /// Deletes a block by UUID and returns the incremental update.
    pub fn delete_block(&mut self, block_id: Uuid) -> Result<Vec<u8>, CrdtError> {
        let mut txn = self.doc.transact_mut();
        let blocks = txn.get_or_insert_array("blocks");
        let target = block_id.to_string();
        let mut found = None;
        for idx in 0..blocks.len(&txn) {
            if let Some(Out::YMap(map)) = blocks.get(&txn, idx)
                && read_string(&txn, &map, "id").as_deref() == Some(target.as_str())
            {
                found = Some(idx);
                break;
            }
        }
        let idx = found.ok_or(CrdtError::BlockNotFound(block_id))?;
        blocks.remove(&mut txn, idx);
        Ok(txn.encode_update_v1())
    }

    /// Sets a document-level metadata entry and returns the incremental update.
    pub fn set_meta(&mut self, key: &str, value: Value) -> Result<Vec<u8>, CrdtError> {
        let mut txn = self.doc.transact_mut();
        let meta = txn.get_or_insert_map("meta");
        meta.insert(&mut txn, key, value.to_string());
        Ok(txn.encode_update_v1())
    }

    /// Materializes the current document state into a [`DocumentSnapshot`].
    pub fn snapshot(&self) -> DocumentSnapshot {
        let txn = self.doc.transact();
        let mut blocks = Vec::new();
        if let Some(arr) = txn.get_array("blocks") {
            for item in arr.iter(&txn) {
                if let Out::YMap(map) = item
                    && let Some(block) = read_block(&txn, &map)
                {
                    blocks.push(block);
                }
            }
        }
        let mut meta = BTreeMap::new();
        if let Some(meta_map) = txn.get_map("meta") {
            for (k, v) in meta_map.iter(&txn) {
                if let Out::Any(yrs::Any::String(s)) = v
                    && let Ok(parsed) = serde_json::from_str::<Value>(&s)
                {
                    meta.insert(k.to_owned(), parsed);
                }
            }
        }
        DocumentSnapshot {
            id: self.doc_id,
            blocks,
            meta,
        }
    }
}

fn write_block_fields(txn: &mut TransactionMut<'_>, map: &MapRef, block: &Block) {
    map.insert(txn, "id", block.id.to_string());
    map.insert(txn, "kind", block.kind.clone());
    let text_ref: TextRef = map.insert(txn, "text", TextPrelim::new(""));
    if !block.text.is_empty() {
        text_ref.insert(txn, 0, &block.text);
    }
    if let Some(attrs) = &block.attrs {
        map.insert(txn, "attrs", attrs.to_string());
    }
}

fn find_block_map<T: ReadTxn>(txn: &T, blocks: &ArrayRef, block_id: Uuid) -> Option<MapRef> {
    let target = block_id.to_string();
    for item in blocks.iter(txn) {
        if let Out::YMap(map) = item
            && read_string(txn, &map, "id").as_deref() == Some(target.as_str())
        {
            return Some(map);
        }
    }
    None
}

fn read_block<T: ReadTxn>(txn: &T, map: &MapRef) -> Option<Block> {
    let id = Uuid::parse_str(&read_string(txn, map, "id")?).ok()?;
    let kind = read_string(txn, map, "kind").unwrap_or_else(|| "paragraph".to_owned());
    let text = match map.get(txn, "text") {
        Some(Out::YText(t)) => t.get_string(txn),
        Some(Out::Any(yrs::Any::String(s))) => s.to_string(),
        _ => String::new(),
    };
    let attrs = read_string(txn, map, "attrs").and_then(|raw| serde_json::from_str(&raw).ok());
    Some(Block {
        id,
        kind,
        text,
        attrs,
    })
}

fn read_string<T: ReadTxn>(txn: &T, map: &MapRef, key: &str) -> Option<String> {
    match map.get(txn, key) {
        Some(Out::Any(yrs::Any::String(s))) => Some(s.to_string()),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn concurrent_character_edits_converge_identically() {
        let doc_id = Uuid::new_v4();
        let block_id = Uuid::new_v4();
        let seed = DocumentSnapshot {
            id: doc_id,
            blocks: vec![Block::with_id(block_id, "checklist:false", "Buy milk")],
            meta: BTreeMap::from([("title".into(), Value::String("Groceries".into()))]),
        };

        let mut alice = SyncDocument::from_snapshot(&seed, 1);
        let initial = alice.encode_state();
        let mut bob = SyncDocument::from_state(doc_id, &initial, 2).unwrap();

        // Both edit the same block offline at different positions.
        let alice_update = alice.splice_text(block_id, 8, 0, " and eggs").unwrap();
        let bob_update = bob.splice_text(block_id, 0, 0, "Organic ").unwrap();

        // Exchange updates in opposite orders.
        alice.apply_update(&bob_update).unwrap();
        bob.apply_update(&alice_update).unwrap();

        assert_eq!(alice.snapshot(), bob.snapshot());
        assert_eq!(alice.snapshot().blocks[0].text, "Organic Buy milk and eggs");
    }

    #[test]
    fn state_vector_diff_transfers_only_missing_changes() {
        let doc_id = Uuid::new_v4();
        let mut alice = SyncDocument::new(doc_id, 10);
        let b1 = Block::new("heading:1", "Weekend");
        alice.insert_block(0, &b1).unwrap();

        let mut bob = SyncDocument::from_state(doc_id, &alice.encode_state(), 20).unwrap();
        let bob_sv = bob.encode_state_vector();

        let b2 = Block::new("checklist:false", "Pack swim bag");
        alice.insert_block(1, &b2).unwrap();

        let diff = alice.encode_diff(&bob_sv).unwrap();
        bob.apply_update(&diff).unwrap();
        assert_eq!(alice.snapshot(), bob.snapshot());
        assert_eq!(bob.snapshot().blocks.len(), 2);
    }
}
