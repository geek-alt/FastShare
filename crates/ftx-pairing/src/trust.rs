use std::path::Path;

use rusqlite::{params, Connection};

use crate::PairingError;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustedPeer {
    pub fingerprint: [u8; 32],
    pub name: String,
    pub paired_at: i64,
}

pub struct TrustStore {
    connection: Connection,
}

impl TrustStore {
    pub fn open(path: &Path) -> Result<Self, PairingError> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let connection = Connection::open(path)?;
        connection.execute_batch(
            "CREATE TABLE IF NOT EXISTS paired_peers (
                fingerprint BLOB PRIMARY KEY,
                name TEXT NOT NULL,
                paired_at INTEGER NOT NULL
             );",
        )?;
        Ok(Self { connection })
    }

    pub fn open_in_memory() -> Result<Self, PairingError> {
        let connection = Connection::open_in_memory()?;
        connection.execute_batch(
            "CREATE TABLE IF NOT EXISTS paired_peers (
                fingerprint BLOB PRIMARY KEY,
                name TEXT NOT NULL,
                paired_at INTEGER NOT NULL
             );",
        )?;
        Ok(Self { connection })
    }

    pub fn insert(&self, fingerprint: [u8; 32], name: &str) -> Result<(), PairingError> {
        self.connection.execute(
            "INSERT INTO paired_peers (fingerprint, name, paired_at)
             VALUES (?1, ?2, ?3)
             ON CONFLICT(fingerprint) DO UPDATE SET
                name = excluded.name,
                paired_at = excluded.paired_at",
            params![fingerprint.as_slice(), name, now_ms()],
        )?;
        Ok(())
    }

    pub fn get(&self, fingerprint: [u8; 32]) -> Result<Option<TrustedPeer>, PairingError> {
        Ok(self
            .connection
            .query_row(
                "SELECT fingerprint, name, paired_at FROM paired_peers WHERE fingerprint = ?1",
                params![fingerprint.as_slice()],
                row_to_peer,
            )
            .ok())
    }

    pub fn contains(&self, fingerprint: [u8; 32]) -> Result<bool, PairingError> {
        Ok(self.get(fingerprint)?.is_some())
    }

    pub fn list(&self) -> Result<Vec<TrustedPeer>, PairingError> {
        let mut statement = self
            .connection
            .prepare("SELECT fingerprint, name, paired_at FROM paired_peers ORDER BY name")?;
        let rows = statement.query_map([], row_to_peer)?;
        let mut peers = Vec::new();
        for row in rows {
            peers.push(row?);
        }
        Ok(peers)
    }

    pub fn remove(&self, fingerprint: [u8; 32]) -> Result<bool, PairingError> {
        let removed = self.connection.execute(
            "DELETE FROM paired_peers WHERE fingerprint = ?1",
            params![fingerprint.as_slice()],
        )?;
        Ok(removed > 0)
    }
}

fn row_to_peer(row: &rusqlite::Row<'_>) -> rusqlite::Result<TrustedPeer> {
    let bytes: Vec<u8> = row.get(0)?;
    let fingerprint: [u8; 32] = bytes.try_into().map_err(|_| {
        rusqlite::Error::InvalidColumnType(0, "fingerprint".into(), rusqlite::types::Type::Blob)
    })?;
    Ok(TrustedPeer {
        fingerprint,
        name: row.get(1)?,
        paired_at: row.get(2)?,
    })
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64
}
