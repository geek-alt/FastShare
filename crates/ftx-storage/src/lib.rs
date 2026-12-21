//! SQLite journal for Phase 2 durable transfer state.

use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use rusqlite::{params, Connection, OptionalExtension};

pub const SCHEMA_VERSION: i64 = 1;

#[derive(Debug, thiserror::Error)]
pub enum StorageError {
    #[error("SQLite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("schema error: {0}")]
    Schema(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransferRecord {
    pub transfer_id: Vec<u8>,
    pub direction: String,
    pub state: String,
    pub offer_digest: Vec<u8>,
    pub manifest_digest: Vec<u8>,
    pub root_mode: u8,
    pub root_name: Option<String>,
    pub collision_policy: u8,
    pub total_bytes: u64,
    pub committed_bytes: u64,
    pub destination_id: Option<String>,
    pub destination_kind: Option<u8>,
    pub max_file_attempts: u8,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChunkCheckpoint {
    pub chunk_index: u64,
    pub chunk_blake3: Vec<u8>,
    pub uncompressed_length: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileRecord {
    pub transfer_id: Vec<u8>,
    pub file_id: Vec<u8>,
    pub relative_path: String,
    pub entry_type: u8,
    pub expected_size: u64,
    pub expected_sha256: Vec<u8>,
    pub chunk_size: u32,
    pub chunk_count: u32,
    pub attempt: u16,
    pub durable_offset: u64,
    pub status: String,
    pub verified: bool,
    pub committed: bool,
    pub committed_path: Option<String>,
    pub commit_method: Option<u8>,
    pub failure_code: Option<u16>,
    pub skip_reason: Option<u16>,
    pub retry_count: u16,
    pub last_chunk_blake3: Option<Vec<u8>>,
    pub source_path: Option<String>,
    pub staging_path: Option<String>,
}

impl FileRecord {
    #[allow(clippy::too_many_arguments)]
    pub fn new_manifest(
        transfer_id: &[u8],
        file_id: &[u8],
        relative_path: &str,
        entry_type: u8,
        expected_size: u64,
        expected_sha256: &[u8],
        chunk_size: u32,
        chunk_count: u32,
        source_path: Option<String>,
        staging_path: Option<String>,
    ) -> Self {
        Self {
            transfer_id: transfer_id.to_vec(),
            file_id: file_id.to_vec(),
            relative_path: relative_path.to_string(),
            entry_type,
            expected_size,
            expected_sha256: expected_sha256.to_vec(),
            chunk_size,
            chunk_count,
            attempt: 0,
            durable_offset: 0,
            status: "queued".into(),
            verified: false,
            committed: false,
            committed_path: None,
            commit_method: None,
            failure_code: None,
            skip_reason: None,
            retry_count: 0,
            last_chunk_blake3: None,
            source_path,
            staging_path,
        }
    }
}

pub struct Journal {
    connection: Connection,
}

impl Journal {
    pub fn open(path: &Path) -> Result<Self, StorageError> {
        let connection = Connection::open(path)?;
        connection.execute_batch(
            "PRAGMA journal_mode=WAL;
             PRAGMA synchronous=FULL;
             PRAGMA foreign_keys=ON;",
        )?;
        let journal = Self { connection };
        journal.migrate()?;
        Ok(journal)
    }

    pub fn open_in_memory() -> Result<Self, StorageError> {
        let connection = Connection::open_in_memory()?;
        connection.execute_batch(
            "PRAGMA synchronous=FULL;
             PRAGMA foreign_keys=ON;",
        )?;
        let journal = Self { connection };
        journal.migrate()?;
        Ok(journal)
    }

    pub fn schema_version(&self) -> Result<i64, StorageError> {
        let value: Option<String> = self
            .connection
            .query_row(
                "SELECT value FROM schema_meta WHERE key = 'schema_version'",
                [],
                |row| row.get(0),
            )
            .optional()?;
        value
            .ok_or_else(|| StorageError::Schema("missing schema_version".into()))?
            .parse()
            .map_err(|_| StorageError::Schema("invalid schema_version".into()))
    }

    pub fn upsert_transfer(&self, record: &TransferRecord) -> Result<(), StorageError> {
        self.connection.execute(
            "INSERT INTO transfers (
                transfer_id, direction, state, offer_digest, manifest_digest,
                root_mode, root_name, collision_policy, total_bytes, committed_bytes,
                destination_id, destination_kind, max_file_attempts, created_at, updated_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)
             ON CONFLICT(transfer_id) DO UPDATE SET
                direction = excluded.direction,
                state = excluded.state,
                offer_digest = excluded.offer_digest,
                manifest_digest = excluded.manifest_digest,
                root_mode = excluded.root_mode,
                root_name = excluded.root_name,
                collision_policy = excluded.collision_policy,
                total_bytes = excluded.total_bytes,
                committed_bytes = excluded.committed_bytes,
                destination_id = excluded.destination_id,
                destination_kind = excluded.destination_kind,
                max_file_attempts = excluded.max_file_attempts,
                updated_at = excluded.updated_at",
            params![
                record.transfer_id,
                record.direction,
                record.state,
                record.offer_digest,
                record.manifest_digest,
                record.root_mode,
                record.root_name,
                record.collision_policy,
                record.total_bytes as i64,
                record.committed_bytes as i64,
                record.destination_id,
                record.destination_kind,
                record.max_file_attempts,
                record.created_at,
                record.updated_at,
            ],
        )?;
        Ok(())
    }

    pub fn get_transfer(&self, transfer_id: &[u8]) -> Result<Option<TransferRecord>, StorageError> {
        self.connection
            .query_row(
                "SELECT transfer_id, direction, state, offer_digest, manifest_digest,
                        root_mode, root_name, collision_policy, total_bytes, committed_bytes,
                        destination_id, destination_kind, max_file_attempts, created_at, updated_at
                 FROM transfers WHERE transfer_id = ?1",
                params![transfer_id],
                |row| {
                    Ok(TransferRecord {
                        transfer_id: row.get(0)?,
                        direction: row.get(1)?,
                        state: row.get(2)?,
                        offer_digest: row.get(3)?,
                        manifest_digest: row.get(4)?,
                        root_mode: row.get(5)?,
                        root_name: row.get(6)?,
                        collision_policy: row.get(7)?,
                        total_bytes: row.get::<_, i64>(8)? as u64,
                        committed_bytes: row.get::<_, i64>(9)? as u64,
                        destination_id: row.get(10)?,
                        destination_kind: row.get(11)?,
                        max_file_attempts: row.get(12)?,
                        created_at: row.get(13)?,
                        updated_at: row.get(14)?,
                    })
                },
            )
            .optional()
            .map_err(StorageError::from)
    }

    pub fn latest_transfer(&self, direction: &str) -> Result<Option<TransferRecord>, StorageError> {
        self.connection
            .query_row(
                "SELECT transfer_id, direction, state, offer_digest, manifest_digest,
                        root_mode, root_name, collision_policy, total_bytes, committed_bytes,
                        destination_id, destination_kind, max_file_attempts, created_at, updated_at
                 FROM transfers WHERE direction = ?1 ORDER BY updated_at DESC LIMIT 1",
                params![direction],
                |row| {
                    Ok(TransferRecord {
                        transfer_id: row.get(0)?,
                        direction: row.get(1)?,
                        state: row.get(2)?,
                        offer_digest: row.get(3)?,
                        manifest_digest: row.get(4)?,
                        root_mode: row.get(5)?,
                        root_name: row.get(6)?,
                        collision_policy: row.get(7)?,
                        total_bytes: row.get::<_, i64>(8)? as u64,
                        committed_bytes: row.get::<_, i64>(9)? as u64,
                        destination_id: row.get(10)?,
                        destination_kind: row.get(11)?,
                        max_file_attempts: row.get(12)?,
                        created_at: row.get(13)?,
                        updated_at: row.get(14)?,
                    })
                },
            )
            .optional()
            .map_err(StorageError::from)
    }

    pub fn upsert_file(&self, record: &FileRecord) -> Result<(), StorageError> {
        self.connection.execute(
            "INSERT INTO transfer_files (
                transfer_id, file_id, relative_path, entry_type, expected_size,
                expected_sha256, chunk_size, chunk_count, attempt, durable_offset,
                status, verified, committed, committed_path, commit_method,
                failure_code, skip_reason, retry_count, last_chunk_blake3,
                source_path, staging_path
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21)
             ON CONFLICT(transfer_id, file_id) DO UPDATE SET
                relative_path = excluded.relative_path,
                entry_type = excluded.entry_type,
                expected_size = excluded.expected_size,
                expected_sha256 = excluded.expected_sha256,
                chunk_size = excluded.chunk_size,
                chunk_count = excluded.chunk_count,
                attempt = excluded.attempt,
                durable_offset = excluded.durable_offset,
                status = excluded.status,
                verified = excluded.verified,
                committed = excluded.committed,
                committed_path = excluded.committed_path,
                commit_method = excluded.commit_method,
                failure_code = excluded.failure_code,
                skip_reason = excluded.skip_reason,
                retry_count = excluded.retry_count,
                last_chunk_blake3 = excluded.last_chunk_blake3,
                source_path = excluded.source_path,
                staging_path = excluded.staging_path",
            params![
                record.transfer_id,
                record.file_id,
                record.relative_path,
                record.entry_type,
                record.expected_size as i64,
                record.expected_sha256,
                record.chunk_size,
                record.chunk_count,
                record.attempt,
                record.durable_offset as i64,
                record.status,
                record.verified as i64,
                record.committed as i64,
                record.committed_path,
                record.commit_method,
                record.failure_code,
                record.skip_reason,
                record.retry_count,
                record.last_chunk_blake3,
                record.source_path,
                record.staging_path,
            ],
        )?;
        Ok(())
    }

    /// Upsert the transfer row and all manifest file rows in one transaction.
    /// Either every row is committed together or none of them are.
    pub fn upsert_manifest(
        &self,
        transfer: &TransferRecord,
        files: &[FileRecord],
    ) -> Result<(), StorageError> {
        self.connection.execute_batch("BEGIN IMMEDIATE")?;
        let result = (|| -> Result<(), StorageError> {
            self.upsert_transfer(transfer)?;
            for file in files {
                self.upsert_file(file)?;
            }
            Ok(())
        })();
        match result {
            Ok(()) => {
                if let Err(error) = self.connection.execute_batch("COMMIT") {
                    let _ = self.connection.execute_batch("ROLLBACK");
                    return Err(error.into());
                }
                Ok(())
            }
            Err(error) => {
                let _ = self.connection.execute_batch("ROLLBACK");
                Err(error)
            }
        }
    }

    pub fn get_file(
        &self,
        transfer_id: &[u8],
        file_id: &[u8],
    ) -> Result<Option<FileRecord>, StorageError> {
        self.connection
            .query_row(
                "SELECT transfer_id, file_id, relative_path, entry_type, expected_size,
                        expected_sha256, chunk_size, chunk_count, attempt, durable_offset,
                        status, verified, committed, committed_path, commit_method,
                        failure_code, skip_reason, retry_count, last_chunk_blake3,
                        source_path, staging_path
                 FROM transfer_files WHERE transfer_id = ?1 AND file_id = ?2",
                params![transfer_id, file_id],
                file_from_row,
            )
            .optional()
            .map_err(StorageError::from)
    }

    pub fn list_files(&self, transfer_id: &[u8]) -> Result<Vec<FileRecord>, StorageError> {
        let mut statement = self.connection.prepare(
            "SELECT transfer_id, file_id, relative_path, entry_type, expected_size,
                    expected_sha256, chunk_size, chunk_count, attempt, durable_offset,
                    status, verified, committed, committed_path, commit_method,
                    failure_code, skip_reason, retry_count, last_chunk_blake3,
                    source_path, staging_path
             FROM transfer_files WHERE transfer_id = ?1 ORDER BY relative_path",
        )?;
        let rows = statement.query_map(params![transfer_id], file_from_row)?;
        let mut files = Vec::new();
        for row in rows {
            files.push(row?);
        }
        Ok(files)
    }

    /// Staging paths still needed by an uncommitted journal record.
    pub fn staging_paths(&self) -> Result<Vec<String>, StorageError> {
        let mut statement = self.connection.prepare(
            "SELECT DISTINCT staging_path FROM transfer_files
             WHERE staging_path IS NOT NULL AND committed = 0",
        )?;
        let rows = statement.query_map([], |row| row.get::<_, String>(0))?;
        let mut paths = Vec::new();
        for row in rows {
            paths.push(row?);
        }
        Ok(paths)
    }

    pub fn update_file_progress(
        &self,
        transfer_id: &[u8],
        file_id: &[u8],
        attempt: u16,
        durable_offset: u64,
        status: &str,
        last_chunk_blake3: Option<&[u8]>,
    ) -> Result<(), StorageError> {
        self.connection.execute(
            "UPDATE transfer_files
             SET attempt = ?1, durable_offset = ?2, status = ?3, last_chunk_blake3 = ?4
             WHERE transfer_id = ?5 AND file_id = ?6",
            params![
                attempt,
                durable_offset as i64,
                status,
                last_chunk_blake3,
                transfer_id,
                file_id
            ],
        )?;
        Ok(())
    }

    pub fn mark_verified(
        &self,
        transfer_id: &[u8],
        file_id: &[u8],
        attempt: u16,
        durable_offset: u64,
    ) -> Result<(), StorageError> {
        self.connection.execute(
            "UPDATE transfer_files
             SET attempt = ?1, durable_offset = ?2, status = 'verified', verified = 1
             WHERE transfer_id = ?3 AND file_id = ?4",
            params![attempt, durable_offset as i64, transfer_id, file_id],
        )?;
        Ok(())
    }

    /// Record the chosen final path before the atomic rename. A crash after
    /// rename but before `mark_committed` can then be reconciled safely.
    pub fn mark_committing(
        &self,
        transfer_id: &[u8],
        file_id: &[u8],
        attempt: u16,
        committed_path: &str,
        commit_method: u8,
    ) -> Result<(), StorageError> {
        self.connection.execute(
            "UPDATE transfer_files
             SET attempt = ?1, status = 'committing', verified = 1,
                 committed_path = ?2, commit_method = ?3
             WHERE transfer_id = ?4 AND file_id = ?5",
            params![attempt, committed_path, commit_method, transfer_id, file_id],
        )?;
        Ok(())
    }

    /// Return a `committing` record to receiving when the final path is absent
    /// or does not match the expected digest.
    pub fn reset_commit_state(
        &self,
        transfer_id: &[u8],
        file_id: &[u8],
        attempt: u16,
        durable_offset: u64,
    ) -> Result<(), StorageError> {
        self.connection.execute(
            "UPDATE transfer_files
             SET attempt = ?1, durable_offset = ?2, status = 'receiving', verified = 0,
                 committed_path = NULL, commit_method = NULL
             WHERE transfer_id = ?3 AND file_id = ?4",
            params![attempt, durable_offset as i64, transfer_id, file_id],
        )?;
        Ok(())
    }

    pub fn mark_committed(
        &self,
        transfer_id: &[u8],
        file_id: &[u8],
        attempt: u16,
        committed_path: &str,
        commit_method: u8,
    ) -> Result<(), StorageError> {
        self.connection.execute(
            "UPDATE transfer_files
             SET attempt = ?1, status = 'committed', verified = 1, committed = 1,
                 committed_path = ?2, commit_method = ?3
             WHERE transfer_id = ?4 AND file_id = ?5",
            params![attempt, committed_path, commit_method, transfer_id, file_id],
        )?;
        Ok(())
    }

    pub fn mark_skipped(
        &self,
        transfer_id: &[u8],
        file_id: &[u8],
        reason: u16,
    ) -> Result<(), StorageError> {
        self.connection.execute(
            "UPDATE transfer_files
             SET status = 'skipped', skip_reason = ?1
             WHERE transfer_id = ?2 AND file_id = ?3",
            params![reason, transfer_id, file_id],
        )?;
        Ok(())
    }

    pub fn mark_failed(
        &self,
        transfer_id: &[u8],
        file_id: &[u8],
        failure_code: u16,
    ) -> Result<(), StorageError> {
        self.connection.execute(
            "UPDATE transfer_files
             SET status = 'failed', failure_code = ?1
             WHERE transfer_id = ?2 AND file_id = ?3",
            params![failure_code, transfer_id, file_id],
        )?;
        Ok(())
    }

    /// Persist a batch of chunks, the serializable SHA-256 state, and the new
    /// durable offset in one transaction. One WAL commit instead of one per row.
    #[allow(clippy::too_many_arguments)]
    pub fn checkpoint_chunks(
        &self,
        transfer_id: &[u8],
        file_id: &[u8],
        attempt: u16,
        chunks: &[ChunkCheckpoint],
        state_format: u16,
        sha_state: &[u8],
        offset: u64,
        last_chunk_blake3: Option<&[u8]>,
    ) -> Result<(), StorageError> {
        self.connection.execute_batch("BEGIN IMMEDIATE")?;
        let result = (|| -> Result<(), StorageError> {
            for chunk in chunks {
                self.record_chunk(
                    transfer_id,
                    file_id,
                    attempt,
                    chunk.chunk_index,
                    &chunk.chunk_blake3,
                    chunk.uncompressed_length,
                )?;
            }
            self.set_hash_state(
                transfer_id,
                file_id,
                attempt,
                state_format,
                sha_state,
                offset,
            )?;
            self.update_file_progress(
                transfer_id,
                file_id,
                attempt,
                offset,
                "receiving",
                last_chunk_blake3,
            )?;
            Ok(())
        })();
        match result {
            Ok(()) => {
                self.connection.execute_batch("COMMIT")?;
                Ok(())
            }
            Err(error) => {
                let _ = self.connection.execute_batch("ROLLBACK");
                Err(error)
            }
        }
    }

    pub fn record_chunk(
        &self,
        transfer_id: &[u8],
        file_id: &[u8],
        attempt: u16,
        chunk_index: u64,
        chunk_blake3: &[u8],
        uncompressed_length: u32,
    ) -> Result<(), StorageError> {
        self.connection.execute(
            "INSERT OR REPLACE INTO file_chunks
                (transfer_id, file_id, attempt, chunk_index, chunk_blake3, uncompressed_length, received_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                transfer_id,
                file_id,
                attempt,
                chunk_index as i64,
                chunk_blake3,
                uncompressed_length,
                now_ms()
            ],
        )?;
        Ok(())
    }

    pub fn get_chunk_hash(
        &self,
        transfer_id: &[u8],
        file_id: &[u8],
        attempt: u16,
        chunk_index: u64,
    ) -> Result<Option<Vec<u8>>, StorageError> {
        self.connection
            .query_row(
                "SELECT chunk_blake3 FROM file_chunks
                 WHERE transfer_id = ?1 AND file_id = ?2 AND attempt = ?3 AND chunk_index = ?4",
                params![transfer_id, file_id, attempt, chunk_index as i64],
                |row| row.get(0),
            )
            .optional()
            .map_err(StorageError::from)
    }

    pub fn clear_chunks(
        &self,
        transfer_id: &[u8],
        file_id: &[u8],
        attempt: u16,
    ) -> Result<(), StorageError> {
        self.connection.execute(
            "DELETE FROM file_chunks
             WHERE transfer_id = ?1 AND file_id = ?2 AND attempt = ?3",
            params![transfer_id, file_id, attempt],
        )?;
        Ok(())
    }

    pub fn set_hash_state(
        &self,
        transfer_id: &[u8],
        file_id: &[u8],
        attempt: u16,
        state_format: u16,
        state: &[u8],
        state_offset: u64,
    ) -> Result<(), StorageError> {
        self.connection.execute(
            "INSERT OR REPLACE INTO hash_state
                (transfer_id, file_id, attempt, state_format, sha256_state, state_offset, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                transfer_id,
                file_id,
                attempt,
                state_format,
                state,
                state_offset as i64,
                now_ms()
            ],
        )?;
        Ok(())
    }

    pub fn get_hash_state(
        &self,
        transfer_id: &[u8],
        file_id: &[u8],
        attempt: u16,
    ) -> Result<Option<(u16, Vec<u8>, u64)>, StorageError> {
        self.connection
            .query_row(
                "SELECT state_format, sha256_state, state_offset
                 FROM hash_state
                 WHERE transfer_id = ?1 AND file_id = ?2 AND attempt = ?3",
                params![transfer_id, file_id, attempt],
                |row| Ok((row.get(0)?, row.get(1)?, row.get::<_, i64>(2)? as u64)),
            )
            .optional()
            .map_err(StorageError::from)
    }

    pub fn delete_hash_state(
        &self,
        transfer_id: &[u8],
        file_id: &[u8],
        attempt: u16,
    ) -> Result<(), StorageError> {
        self.connection.execute(
            "DELETE FROM hash_state
             WHERE transfer_id = ?1 AND file_id = ?2 AND attempt = ?3",
            params![transfer_id, file_id, attempt],
        )?;
        Ok(())
    }

    fn migrate(&self) -> Result<(), StorageError> {
        self.connection.execute_batch(
            "CREATE TABLE IF NOT EXISTS schema_meta (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
             );
             CREATE TABLE IF NOT EXISTS transfers (
                transfer_id BLOB PRIMARY KEY,
                direction TEXT NOT NULL,
                state TEXT NOT NULL,
                offer_digest BLOB NOT NULL,
                manifest_digest BLOB NOT NULL,
                root_mode INTEGER NOT NULL,
                root_name TEXT,
                collision_policy INTEGER NOT NULL,
                total_bytes INTEGER NOT NULL,
                committed_bytes INTEGER NOT NULL,
                destination_id TEXT,
                destination_kind INTEGER,
                max_file_attempts INTEGER NOT NULL,
                created_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL
             );
             CREATE TABLE IF NOT EXISTS transfer_files (
                transfer_id BLOB NOT NULL,
                file_id BLOB NOT NULL,
                relative_path TEXT NOT NULL,
                entry_type INTEGER NOT NULL,
                expected_size INTEGER NOT NULL,
                expected_sha256 BLOB NOT NULL,
                chunk_size INTEGER NOT NULL,
                chunk_count INTEGER NOT NULL,
                attempt INTEGER NOT NULL,
                durable_offset INTEGER NOT NULL,
                status TEXT NOT NULL,
                verified INTEGER NOT NULL,
                committed INTEGER NOT NULL,
                committed_path TEXT,
                commit_method INTEGER,
                failure_code INTEGER,
                skip_reason INTEGER,
                retry_count INTEGER NOT NULL,
                last_chunk_blake3 BLOB,
                source_path TEXT,
                staging_path TEXT,
                PRIMARY KEY (transfer_id, file_id)
             );
             CREATE TABLE IF NOT EXISTS file_chunks (
                transfer_id BLOB NOT NULL,
                file_id BLOB NOT NULL,
                attempt INTEGER NOT NULL,
                chunk_index INTEGER NOT NULL,
                chunk_blake3 BLOB NOT NULL,
                uncompressed_length INTEGER NOT NULL,
                received_at INTEGER NOT NULL,
                PRIMARY KEY (transfer_id, file_id, attempt, chunk_index)
             );
             CREATE TABLE IF NOT EXISTS hash_state (
                transfer_id BLOB NOT NULL,
                file_id BLOB NOT NULL,
                attempt INTEGER NOT NULL,
                state_format INTEGER NOT NULL,
                sha256_state BLOB NOT NULL,
                state_offset INTEGER NOT NULL,
                updated_at INTEGER NOT NULL,
                PRIMARY KEY (transfer_id, file_id, attempt)
             );",
        )?;
        self.connection.execute(
            "INSERT OR IGNORE INTO schema_meta (key, value) VALUES ('schema_version', ?1)",
            params![SCHEMA_VERSION.to_string()],
        )?;
        let stored: String = self.connection.query_row(
            "SELECT value FROM schema_meta WHERE key = 'schema_version'",
            [],
            |row| row.get(0),
        )?;
        let stored: i64 = stored
            .parse()
            .map_err(|_| StorageError::Schema("invalid schema_version".into()))?;
        if stored != SCHEMA_VERSION {
            return Err(StorageError::Schema(format!(
                "unsupported schema version {stored}"
            )));
        }
        Ok(())
    }
}

fn file_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<FileRecord> {
    Ok(FileRecord {
        transfer_id: row.get(0)?,
        file_id: row.get(1)?,
        relative_path: row.get(2)?,
        entry_type: row.get(3)?,
        expected_size: row.get::<_, i64>(4)? as u64,
        expected_sha256: row.get(5)?,
        chunk_size: row.get(6)?,
        chunk_count: row.get(7)?,
        attempt: row.get(8)?,
        durable_offset: row.get::<_, i64>(9)? as u64,
        status: row.get(10)?,
        verified: row.get::<_, i64>(11)? != 0,
        committed: row.get::<_, i64>(12)? != 0,
        committed_path: row.get(13)?,
        commit_method: row.get(14)?,
        failure_code: row.get(15)?,
        skip_reason: row.get(16)?,
        retry_count: row.get(17)?,
        last_chunk_blake3: row.get(18)?,
        source_path: row.get(19)?,
        staging_path: row.get(20)?,
    })
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_transfer() -> TransferRecord {
        TransferRecord {
            transfer_id: vec![1; 16],
            direction: "receive".into(),
            state: "active".into(),
            offer_digest: vec![2; 32],
            manifest_digest: vec![3; 32],
            root_mode: 1,
            root_name: None,
            collision_policy: 3,
            total_bytes: 5,
            committed_bytes: 0,
            destination_id: Some("dest".into()),
            destination_kind: Some(2),
            max_file_attempts: 3,
            created_at: 1,
            updated_at: 1,
        }
    }

    fn sample_file() -> FileRecord {
        FileRecord::new_manifest(
            &[1; 16],
            &[4; 16],
            "hello.txt",
            0,
            5,
            &[5; 32],
            4_194_304,
            1,
            None,
            Some(".ftx-part-04".into()),
        )
    }

    #[test]
    fn schema_and_transfer_roundtrip() {
        let journal = Journal::open_in_memory().unwrap();
        assert_eq!(journal.schema_version().unwrap(), SCHEMA_VERSION);
        let transfer = sample_transfer();
        journal.upsert_transfer(&transfer).unwrap();
        assert_eq!(journal.get_transfer(&[1; 16]).unwrap(), Some(transfer));
    }

    #[test]
    fn staging_paths_ignore_committed_files() {
        let journal = Journal::open_in_memory().unwrap();
        journal.upsert_transfer(&sample_transfer()).unwrap();
        journal.upsert_file(&sample_file()).unwrap();
        assert_eq!(
            journal.staging_paths().unwrap(),
            vec![".ftx-part-04".to_string()]
        );

        let mut committed = sample_file();
        committed.file_id = vec![6; 16];
        committed.committed = true;
        journal.upsert_file(&committed).unwrap();
        assert_eq!(
            journal.staging_paths().unwrap(),
            vec![".ftx-part-04".to_string()]
        );

        let mut uncommitted = sample_file();
        uncommitted.committed = true;
        journal.upsert_file(&uncommitted).unwrap();
        assert!(journal.staging_paths().unwrap().is_empty());
    }

    #[test]
    fn file_progress_chunks_and_hash_state() {
        let journal = Journal::open_in_memory().unwrap();
        journal.upsert_transfer(&sample_transfer()).unwrap();
        let file = sample_file();
        journal.upsert_file(&file).unwrap();
        journal
            .update_file_progress(&[1; 16], &[4; 16], 0, 5, "receiving", Some(&[9; 32]))
            .unwrap();
        journal
            .record_chunk(&[1; 16], &[4; 16], 0, 0, &[9; 32], 5)
            .unwrap();
        assert_eq!(
            journal.get_chunk_hash(&[1; 16], &[4; 16], 0, 0).unwrap(),
            Some(vec![9; 32])
        );
        journal
            .set_hash_state(&[1; 16], &[4; 16], 0, 1, &[7; 105], 5)
            .unwrap();
        let (format, state, offset) = journal
            .get_hash_state(&[1; 16], &[4; 16], 0)
            .unwrap()
            .unwrap();
        assert_eq!(format, 1);
        assert_eq!(state, vec![7; 105]);
        assert_eq!(offset, 5);
        let file = journal.get_file(&[1; 16], &[4; 16]).unwrap().unwrap();
        assert_eq!(file.durable_offset, 5);
        assert_eq!(file.status, "receiving");
    }

    #[test]
    fn upsert_manifest_is_atomic_and_rolls_back_on_failure() {
        let journal = Journal::open_in_memory().unwrap();
        let original = sample_transfer();
        journal.upsert_transfer(&original).unwrap();
        let existing = sample_file();
        journal.upsert_file(&existing).unwrap();

        journal
            .connection
            .execute_batch(
                "CREATE TRIGGER reject_bad_file BEFORE INSERT ON transfer_files
                 WHEN NEW.relative_path = 'bad.txt'
                 BEGIN SELECT RAISE(ABORT, 'forced manifest failure'); END;",
            )
            .unwrap();

        let mut updated = original.clone();
        updated.state = "changed".into();
        updated.updated_at = 2;
        let mut first = sample_file();
        first.file_id = vec![7; 16];
        first.relative_path = "first.txt".into();
        first.source_path = None;
        let mut bad = sample_file();
        bad.file_id = vec![8; 16];
        bad.relative_path = "bad.txt".into();
        bad.source_path = None;

        let error = journal
            .upsert_manifest(&updated, &[first.clone(), bad.clone()])
            .unwrap_err();
        assert!(matches!(error, StorageError::Sqlite(_)));

        assert_eq!(journal.get_transfer(&[1; 16]).unwrap(), Some(original));
        assert!(journal.get_file(&[1; 16], &[7; 16]).unwrap().is_none());
        assert!(journal.get_file(&[1; 16], &[8; 16]).unwrap().is_none());
        assert_eq!(journal.list_files(&[1; 16]).unwrap(), vec![existing]);

        let mut second = first.clone();
        second.file_id = vec![9; 16];
        second.relative_path = "second.txt".into();
        journal.upsert_manifest(&updated, &[first, second]).unwrap();
        assert_eq!(journal.get_transfer(&[1; 16]).unwrap(), Some(updated));
        let files = journal.list_files(&[1; 16]).unwrap();
        assert_eq!(files.len(), 3);
        assert!(files.iter().any(|file| file.file_id == vec![7; 16]));
        assert!(files.iter().any(|file| file.file_id == vec![9; 16]));
    }

    #[test]
    fn commit_and_skip_states() {
        let journal = Journal::open_in_memory().unwrap();
        journal.upsert_transfer(&sample_transfer()).unwrap();
        journal.upsert_file(&sample_file()).unwrap();
        journal
            .mark_committed(&[1; 16], &[4; 16], 0, "hello (1).txt", 0)
            .unwrap();
        let file = journal.get_file(&[1; 16], &[4; 16]).unwrap().unwrap();
        assert!(file.committed);
        assert_eq!(file.committed_path.as_deref(), Some("hello (1).txt"));
        journal.mark_skipped(&[1; 16], &[4; 16], 15).unwrap();
        let file = journal.get_file(&[1; 16], &[4; 16]).unwrap().unwrap();
        assert_eq!(file.status, "skipped");
        assert_eq!(file.skip_reason, Some(15));
    }
}
