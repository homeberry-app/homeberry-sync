//! SQLite-backed opaque mailbox store for `HBSYNC01` encrypted envelopes.

use homeberry_sync_core::{
    MAX_RELAY_BYTES, RelayHead, peek_envelope_sequence, sha256_hex, verify_capability,
};
use rusqlite::{Connection, OptionalExtension, params};
use std::path::Path;
use thiserror::Error;

const DEFAULT_MAX_MAILBOXES: i64 = 1024;
const DEFAULT_MAX_STORAGE_BYTES: i64 = 512 * 1024 * 1024;

#[derive(Debug, Error)]
pub enum RelayStoreError {
    #[error("invalid relay capability")]
    Unauthorized,
    #[error("invalid relay envelope: {0}")]
    InvalidEnvelope(&'static str),
    #[error("relay channel revoked")]
    Revoked,
    #[error("stale relay envelope")]
    StaleSequence,
    #[error("relay capacity exceeded")]
    CapacityExceeded,
    #[error("no envelope available")]
    NotFound,
    #[error("database error: {0}")]
    Db(#[from] rusqlite::Error),
}

pub struct RelayStore {
    conn: Connection,
    max_mailboxes: i64,
    max_storage_bytes: i64,
}

impl RelayStore {
    /// Opens a persistent SQLite mailbox database at `path`.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, RelayStoreError> {
        let conn = Connection::open(path)?;
        Self::init(conn)
    }

    /// Opens an in-memory SQLite mailbox database (great for tests and ephemeral relays).
    pub fn open_in_memory() -> Result<Self, RelayStoreError> {
        let conn = Connection::open_in_memory()?;
        Self::init(conn)
    }

    fn init(conn: Connection) -> Result<Self, RelayStoreError> {
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA busy_timeout = 5000;
             PRAGMA synchronous = NORMAL;
             CREATE TABLE IF NOT EXISTS relay_mailboxes (
                 id TEXT PRIMARY KEY NOT NULL,
                 sequence INTEGER NOT NULL DEFAULT 0,
                 digest TEXT NOT NULL DEFAULT '',
                 body BLOB,
                 revoked INTEGER NOT NULL DEFAULT 0
             );",
        )?;
        Ok(Self {
            conn,
            max_mailboxes: DEFAULT_MAX_MAILBOXES,
            max_storage_bytes: DEFAULT_MAX_STORAGE_BYTES,
        })
    }

    pub fn head(&self, channel: &str, secret: &str) -> Result<RelayHead, RelayStoreError> {
        verify_capability(channel, secret).map_err(|_| RelayStoreError::Unauthorized)?;
        Self::read_head(&self.conn, channel)
    }

    pub fn put(
        &mut self,
        channel: &str,
        secret: &str,
        sequence: u64,
        body: &[u8],
    ) -> Result<RelayHead, RelayStoreError> {
        verify_capability(channel, secret).map_err(|_| RelayStoreError::Unauthorized)?;
        if sequence == 0 || body.len() > MAX_RELAY_BYTES {
            return Err(RelayStoreError::InvalidEnvelope("invalid size or sequence"));
        }
        let embedded = peek_envelope_sequence(body)
            .map_err(|_| RelayStoreError::InvalidEnvelope("bad HBSYNC01 header"))?;
        if embedded != sequence {
            return Err(RelayStoreError::InvalidEnvelope("header sequence mismatch"));
        }

        let digest = sha256_hex(body);
        let tx = self.conn.transaction()?;
        let current = Self::read_head(&tx, channel)?;
        if current.revoked {
            return Err(RelayStoreError::Revoked);
        }
        if sequence < current.sequence || (sequence == current.sequence && digest != current.digest)
        {
            return Err(RelayStoreError::StaleSequence);
        }
        if sequence == current.sequence {
            return Ok(current);
        }

        if current.sequence == 0 {
            let count: i64 =
                tx.query_row("SELECT COUNT(*) FROM relay_mailboxes", [], |r| r.get(0))?;
            if count >= self.max_mailboxes {
                return Err(RelayStoreError::CapacityExceeded);
            }
        }
        let used: i64 = tx.query_row(
            "SELECT COALESCE(SUM(LENGTH(body)), 0) FROM relay_mailboxes WHERE id <> ?1",
            params![channel],
            |r| r.get(0),
        )?;
        if used + body.len() as i64 > self.max_storage_bytes {
            return Err(RelayStoreError::CapacityExceeded);
        }

        tx.execute(
            "INSERT INTO relay_mailboxes (id, sequence, digest, body, revoked)
             VALUES (?1, ?2, ?3, ?4, 0)
             ON CONFLICT(id) DO UPDATE SET
               sequence = excluded.sequence,
               digest = excluded.digest,
               body = excluded.body",
            params![channel, sequence as i64, &digest, body],
        )?;
        let updated = Self::read_head(&tx, channel)?;
        tx.commit()?;
        Ok(updated)
    }

    pub fn body(
        &self,
        channel: &str,
        secret: &str,
    ) -> Result<(RelayHead, Vec<u8>), RelayStoreError> {
        verify_capability(channel, secret).map_err(|_| RelayStoreError::Unauthorized)?;
        let row: Option<(i64, String, Option<Vec<u8>>, i32)> = self
            .conn
            .query_row(
                "SELECT sequence, digest, body, revoked FROM relay_mailboxes WHERE id = ?1",
                params![channel],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()?;
        match row {
            Some((_, _, _, revoked)) if revoked != 0 => Err(RelayStoreError::Revoked),
            Some((seq, digest, Some(bytes), _)) => {
                let head = RelayHead {
                    sequence: seq.max(0) as u64,
                    digest,
                    bytes: bytes.len() as u64,
                    available: true,
                    revoked: false,
                };
                Ok((head, bytes))
            }
            _ => Err(RelayStoreError::NotFound),
        }
    }

    pub fn ack(
        &mut self,
        channel: &str,
        secret: &str,
        sequence: u64,
        digest: &str,
    ) -> Result<RelayHead, RelayStoreError> {
        verify_capability(channel, secret).map_err(|_| RelayStoreError::Unauthorized)?;
        let tx = self.conn.transaction()?;
        let current = Self::read_head(&tx, channel)?;
        if current.revoked {
            return Err(RelayStoreError::Revoked);
        }
        if current.sequence == sequence && current.digest == digest {
            tx.execute(
                "UPDATE relay_mailboxes SET body = NULL WHERE id = ?1 AND sequence = ?2 AND digest = ?3",
                params![channel, sequence as i64, digest],
            )?;
        }
        let updated = Self::read_head(&tx, channel)?;
        tx.commit()?;
        Ok(updated)
    }

    pub fn revoke(&mut self, channel: &str, secret: &str) -> Result<RelayHead, RelayStoreError> {
        verify_capability(channel, secret).map_err(|_| RelayStoreError::Unauthorized)?;
        let tx = self.conn.transaction()?;
        tx.execute(
            "INSERT INTO relay_mailboxes (id, sequence, digest, body, revoked)
             VALUES (?1, 0, '', NULL, 1)
             ON CONFLICT(id) DO UPDATE SET body = NULL, revoked = 1",
            params![channel],
        )?;
        let updated = Self::read_head(&tx, channel)?;
        tx.commit()?;
        Ok(updated)
    }

    fn read_head(conn: &Connection, channel: &str) -> Result<RelayHead, RelayStoreError> {
        let row: Option<(i64, String, Option<i64>, i32)> = conn
            .query_row(
                "SELECT sequence, digest, LENGTH(body), revoked FROM relay_mailboxes WHERE id = ?1",
                params![channel],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()?;
        Ok(match row {
            Some((seq, digest, size, revoked_int)) => {
                let revoked = revoked_int != 0;
                RelayHead {
                    sequence: seq.max(0) as u64,
                    digest,
                    bytes: size.unwrap_or(0).max(0) as u64,
                    available: size.is_some() && !revoked,
                    revoked,
                }
            }
            None => RelayHead {
                sequence: 0,
                digest: String::new(),
                bytes: 0,
                available: false,
                revoked: false,
            },
        })
    }
}
