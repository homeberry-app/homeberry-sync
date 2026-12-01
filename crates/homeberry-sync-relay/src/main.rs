//! Standalone zero-knowledge Homeberry Sync relay CLI server.

#![forbid(unsafe_code)]

use homeberry_sync_relay::{RelayState, router, store::RelayStore};
use std::{env, net::SocketAddr};
use tokio::net::TcpListener;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut bind = env::var("HOMEBERRY_SYNC_BIND").unwrap_or_else(|_| "127.0.0.1:8787".to_owned());
    let mut db_path: Option<String> = env::var("HOMEBERRY_SYNC_DB").ok();

    let mut args = env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--bind" => {
                if let Some(val) = args.next() {
                    bind = val;
                }
            }
            "--db" => {
                db_path = args.next();
            }
            "--version" | "-V" => {
                println!("homeberry-sync-relay {}", env!("CARGO_PKG_VERSION"));
                return Ok(());
            }
            "--help" | "-h" => {
                println!(
                    "homeberry-sync-relay {}\n\nUSAGE:\n  homeberry-sync-relay [--bind 127.0.0.1:8787] [--db ./relay.sqlite]\n\nENV:\n  HOMEBERRY_SYNC_BIND   Socket address to bind (default: 127.0.0.1:8787)\n  HOMEBERRY_SYNC_DB     Optional SQLite path (omit for in-memory)",
                    env!("CARGO_PKG_VERSION")
                );
                return Ok(());
            }
            other => {
                eprintln!("unknown argument: {other}");
                std::process::exit(2);
            }
        }
    }

    let store = match &db_path {
        Some(path) => RelayStore::open(path)?,
        None => RelayStore::open_in_memory()?,
    };
    let app = router(RelayState::new(store));
    let addr: SocketAddr = bind.parse()?;
    let listener = TcpListener::bind(addr).await?;
    println!(
        "homeberry-sync-relay v{} listening on http://{addr} ({})",
        env!("CARGO_PKG_VERSION"),
        db_path.as_deref().unwrap_or("in-memory")
    );
    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await?;
    Ok(())
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
    println!("homeberry-sync-relay shutting down cleanly");
}
