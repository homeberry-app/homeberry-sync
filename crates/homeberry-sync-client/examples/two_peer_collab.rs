//! Runnable two-peer encrypted live collaboration demo.
//!
//! Run with:
//! `cargo run -p homeberry-sync-client --example two_peer_collab`

use homeberry_sync_client::RelayChannelClient;
use homeberry_sync_core::RootKey;
use homeberry_sync_crdt::{Block, SyncDocument};
use homeberry_sync_relay::{RelayState, router};
use serde::{Deserialize, Serialize};
use tokio::net::TcpListener;
use uuid::Uuid;

#[derive(Debug, Serialize, Deserialize)]
struct CursorPresence {
    name: String,
    editing: bool,
    offset: usize,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // 1. Start a local zero-knowledge relay server.
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let relay_state = RelayState::in_memory()?;
    tokio::spawn(async move {
        let _ = axum::serve(listener, router(relay_state)).await;
    });
    let base_url = format!("http://{addr}");
    println!("Zero-knowledge relay listening on {base_url}");

    // 2. Pair Alice & Bob via a shared 256-bit RootKey (e.g. QR code).
    let root_key = RootKey::generate();
    let channel = root_key.derive_channel("space:christmas-catalog");
    println!(
        "Derived mailbox channel ID (SHA-256 of capability): {}",
        channel.mailbox_channel_id
    );

    let alice = RelayChannelClient::new(&base_url, channel.clone());
    let bob = RelayChannelClient::new(&base_url, channel);

    // 3. Alice creates a shared page and pushes encrypted snapshot #1.
    let doc_id = Uuid::new_v4();
    let item_id = Uuid::new_v4();
    let mut alice_doc = SyncDocument::new(doc_id, 1);
    alice_doc.insert_block(0, &Block::new("heading:1", "Christmas Decorations"))?;
    alice_doc.insert_block(1, &Block::with_id(item_id, "checklist:false", "Red Bin #2"))?;

    let head = alice.push_document(1, &alice_doc).await?;
    println!(
        "Alice pushed encrypted envelope #1 ({} bytes ciphertext, sha256={}…)",
        head.bytes,
        &head.digest[..12]
    );

    // 4. Bob pulls #1 and both edit the same line concurrently offline.
    let mut bob_doc = SyncDocument::new(doc_id, 2);
    bob.pull_into_document(&mut bob_doc).await?;
    alice_doc.splice_text(item_id, 10, 0, " — Tree ornaments & lights")?;
    bob_doc.splice_text(item_id, 0, 0, "[Attic] ")?;

    // 5. Sync through the zero-knowledge relay.
    bob.push_document(2, &bob_doc).await?;
    alice.pull_into_document(&mut alice_doc).await?;
    alice.push_document(3, &alice_doc).await?;
    bob.pull_into_document(&mut bob_doc).await?;

    assert_eq!(alice_doc.snapshot(), bob_doc.snapshot());
    println!(
        "Converged identically on both peers: {:?}",
        alice_doc.snapshot().blocks[1].text
    );

    // 6. Exchange encrypted live presence heartbeats.
    let _ = alice
        .heartbeat_presence(
            "alice-iphone",
            Some(&CursorPresence {
                name: "Alice".into(),
                editing: true,
                offset: 18,
            }),
            false,
        )
        .await?;
    let peers = bob
        .heartbeat_presence(
            "bob-mac",
            Some(&CursorPresence {
                name: "Bob".into(),
                editing: false,
                offset: 0,
            }),
            false,
        )
        .await?;
    println!("Bob sees live encrypted presence: {peers:?}");
    Ok(())
}
