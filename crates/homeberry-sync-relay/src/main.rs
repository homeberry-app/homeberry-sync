//! Standalone zero-knowledge Homeberry Sync relay CLI server.

use homeberry_sync_relay::{RelayState, router, store::RelayStore};
use std::{env, net::SocketAddr};
use tokio::net::TcpListener;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut bind = "127.0.0.1:8787".to_owned();
    let mut db_path: Option<String> = None;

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
            "--help" | "-h" => {
                println!("homeberry-sync-relay [--bind 127.0.0.1:8787] [--db ./relay.sqlite]");
                return Ok(());
            }
            other => {
                eprintln!("unknown argument: {other}");
                std::process::exit(2);
            }
        }
    }

    let store = match db_path {
        Some(path) => RelayStore::open(path)?,
        None => RelayStore::open_in_memory()?,
    };
    let app = router(RelayState::new(store));
    let addr: SocketAddr = bind.parse()?;
    let listener = TcpListener::bind(addr).await?;
    println!("homeberry-sync-relay listening on http://{addr}");
    axum::serve(listener, app).await?;
    Ok(())
}
