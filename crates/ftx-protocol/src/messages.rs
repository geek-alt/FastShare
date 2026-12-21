use serde::{Deserialize, Serialize};
use serde_bytes::ByteBuf;

/// A CBOR byte string.
pub type Bytes = ByteBuf;

pub mod file_status {
    pub const RECEIVING: u8 = 0;
    pub const PAUSED: u8 = 1;
    pub const VERIFIED: u8 = 2;
    pub const COMMITTING: u8 = 3;
    pub const COMMITTED: u8 = 4;
    pub const RETRY_PENDING: u8 = 5;
    pub const FAILED: u8 = 6;
    pub const SKIPPED: u8 = 7;
}

pub mod transfer_status {
    pub const ACTIVE: u8 = 0;
    pub const PAUSED: u8 = 1;
    pub const COMPLETED: u8 = 2;
    pub const PARTIAL: u8 = 3;
    pub const FAILED: u8 = 4;
}

pub mod commit_method {
    pub const ATOMIC_RENAME: u8 = 0;
    pub const MEDIASTORE_PUBLISH: u8 = 1;
    pub const COPY_AND_VERIFY: u8 = 2;
    pub const DIRECT: u8 = 3;
}

macro_rules! message {
    ($(#[$meta:meta])* $name:ident { $($(#[$field_meta:meta])* $field:ident : $ty:ty),* $(,)? }) => {
        $(#[$meta])*
        #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
        #[serde(deny_unknown_fields)]
        pub struct $name {
            $(
                $(#[$field_meta])*
                pub $field: $ty,
            )*
        }
    };
}

message!(
    Hello {
        protocol_min: u16,
        protocol_max: u16,
        device_id: Bytes,
        session_nonce: Bytes,
        app_build: String,
        capabilities: Vec<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        role_hint: Option<String>,
    }
);

message!(
    Capabilities {
        chunk_size: u32,
        max_parallel_files: u8,
        compression: Vec<String>,
        hashes: Vec<String>,
        resume: bool,
        max_data_payload: u32,
        max_file_attempts: u8,
        #[serde(skip_serializing_if = "Option::is_none")]
        single_stream_interleave: Option<bool>,
    }
);

message!(
    OfferBegin {
        transfer_id: Bytes,
        entry_count: u16,
        total_bytes: u64,
        manifest_version: u16,
        #[serde(skip_serializing_if = "Option::is_none")]
        sender_label: Option<String>,
        root_mode: u8,
        #[serde(skip_serializing_if = "Option::is_none")]
        root_name: Option<String>,
        collision_policy: u8,
        resume_supported: bool,
    }
);

message!(
    ManifestEntry {
        file_id: Bytes,
        entry_type: u8,
        relative_path: String,
        size: u64,
        chunk_size: u32,
        #[serde(skip_serializing_if = "Option::is_none")]
        chunk_count: Option<u32>,
        #[serde(skip_serializing_if = "Option::is_none")]
        sha256: Option<Bytes>,
        #[serde(skip_serializing_if = "Option::is_none")]
        modified_time: Option<i64>,
    }
);

message!(OfferEnd {
    transfer_id: Bytes,
    entry_count: u16,
    total_bytes: u64,
    manifest_digest: Bytes,
    offer_digest: Bytes,
});

message!(
    Accept {
        transfer_id: Bytes,
        offer_digest: Bytes,
        collision_policy: u8,
        destination_kind: u8,
        #[serde(skip_serializing_if = "Option::is_none")]
        destination_label: Option<String>,
        max_parallel_files: u8,
        #[serde(skip_serializing_if = "Option::is_none")]
        free_space_bytes: Option<u64>,
        resume: bool,
    }
);

message!(
    Reject {
        transfer_id: Bytes,
        reason: u16,
        #[serde(skip_serializing_if = "Option::is_none")]
        text: Option<String>,
    }
);

message!(FileStart {
    transfer_id: Bytes,
    file_id: Bytes,
    attempt: u16,
    start_offset: u64,
    start_chunk: u64,
    file_size: u64,
    chunk_size: u32,
    chunk_count: u32,
    expected_sha256: Bytes,
    resume: bool,
});

message!(Data {
    transfer_id: Bytes,
    file_id: Bytes,
    attempt: u16,
    chunk_index: u64,
    offset: u64,
    uncompressed_length: u32,
    codec: u8,
    chunk_blake3: Bytes,
});

message!(
    Ack {
        transfer_id: Bytes,
        file_id: Bytes,
        attempt: u16,
        durable_offset: u64,
        status: u8,
        #[serde(skip_serializing_if = "Option::is_none")]
        next_expected_chunk: Option<u64>,
    }
);

message!(SampleHash {
    file_id: Bytes,
    chunk_index: u64,
    chunk_blake3: Bytes,
});

message!(
    ResumeQuery {
        transfer_id: Bytes,
        offer_digest: Bytes,
        scope: u8,
        #[serde(skip_serializing_if = "Option::is_none")]
        file_id: Option<Bytes>,
        include_commit_state: bool,
        replay_committed: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        sample_hashes: Option<Vec<SampleHash>>,
    }
);

message!(
    FileState {
        file_id: Bytes,
        attempt: u16,
        durable_offset: u64,
        chunk_count: u32,
        status: u8,
        verified: bool,
        committed: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        commit_method: Option<u8>,
        #[serde(skip_serializing_if = "Option::is_none")]
        last_chunk_blake3: Option<Bytes>,
        #[serde(skip_serializing_if = "Option::is_none")]
        failure_reason: Option<u16>,
        #[serde(skip_serializing_if = "Option::is_none")]
        skip_reason: Option<u16>,
    }
);

message!(
    ResumeState {
        transfer_id: Bytes,
        offer_digest: Bytes,
        manifest_digest: Bytes,
        transfer_status: u8,
        collision_policy: u8,
        files: Vec<FileState>,
        file_count: u32,
        more: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        next_index: Option<u32>,
        destination_available: bool,
        sample_validation: u8,
        #[serde(skip_serializing_if = "Option::is_none")]
        free_space_bytes: Option<u64>,
    }
);

message!(FileFinish {
    transfer_id: Bytes,
    file_id: Bytes,
    attempt: u16,
    expected_sha256: Bytes,
    file_size: u64,
    chunk_count: u32,
});

message!(FileVerified {
    transfer_id: Bytes,
    file_id: Bytes,
    attempt: u16,
    sha256: Bytes,
    verified_bytes: u64,
});

message!(FileHashMismatch {
    transfer_id: Bytes,
    file_id: Bytes,
    attempt: u16,
    expected_sha256: Bytes,
    actual_sha256: Bytes,
    actual_size: u64,
    retryable: bool,
});

message!(FileCommitted {
    transfer_id: Bytes,
    file_id: Bytes,
    attempt: u16,
    committed_path: String,
    committed_size: u64,
    sha256: Bytes,
    commit_method: u8,
    committed_at: i64,
});

message!(
    FileSkipped {
        transfer_id: Bytes,
        file_id: Bytes,
        reason: u16,
        #[serde(skip_serializing_if = "Option::is_none")]
        text: Option<String>,
    }
);

message!(
    Pause {
        transfer_id: Bytes,
        #[serde(skip_serializing_if = "Option::is_none")]
        file_id: Option<Bytes>,
        reason: u16,
        #[serde(skip_serializing_if = "Option::is_none")]
        resume_after_ms: Option<u32>,
    }
);

message!(
    Cancel {
        transfer_id: Bytes,
        #[serde(skip_serializing_if = "Option::is_none")]
        file_id: Option<Bytes>,
        reason: u16,
        delete_partial: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        text: Option<String>,
    }
);

message!(
    TransferFinish {
        transfer_id: Bytes,
        offer_digest: Bytes,
        file_count: u32,
        total_bytes: u64,
        result: u8,
        failed_file_count: u32,
        #[serde(skip_serializing_if = "Option::is_none")]
        failed_file_ids: Option<Vec<Bytes>>,
        skipped_file_count: u32,
        #[serde(skip_serializing_if = "Option::is_none")]
        skipped_file_ids: Option<Vec<Bytes>>,
    }
);

message!(TransferComplete {
    transfer_id: Bytes,
    offer_digest: Bytes,
    committed_files: u32,
    committed_bytes: u64,
    manifest_digest: Bytes,
});

message!(
    TransferPartial {
        transfer_id: Bytes,
        offer_digest: Bytes,
        committed_files: u32,
        failed_file_count: u32,
        failed_file_ids: Vec<Bytes>,
        skipped_file_count: u32,
        skipped_file_ids: Vec<Bytes>,
        #[serde(skip_serializing_if = "Option::is_none")]
        text: Option<String>,
    }
);

message!(
    TransferFailed {
        transfer_id: Bytes,
        offer_digest: Bytes,
        reason: u16,
        #[serde(skip_serializing_if = "Option::is_none")]
        text: Option<String>,
    }
);

message!(
    Ping {
        nonce: u64,
        #[serde(skip_serializing_if = "Option::is_none")]
        timestamp_ms: Option<i64>,
    }
);

message!(
    Pong {
        nonce: u64,
        #[serde(skip_serializing_if = "Option::is_none")]
        timestamp_ms: Option<i64>,
    }
);

message!(
    Error {
        code: u16,
        #[serde(skip_serializing_if = "Option::is_none")]
        transfer_id: Option<Bytes>,
        #[serde(skip_serializing_if = "Option::is_none")]
        file_id: Option<Bytes>,
        #[serde(skip_serializing_if = "Option::is_none")]
        attempt: Option<u16>,
        fatal: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        retryable: Option<bool>,
        #[serde(skip_serializing_if = "Option::is_none")]
        text: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        retry_after_ms: Option<u32>,
    }
);
