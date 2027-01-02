//! Durable review journal for incoming MLS Proposal and Commit messages.
//!
//! OpenMLS consumes authenticated sender-ratchet state when process_message()
//! succeeds. The exact QueuedProposal or StagedCommit is therefore retained in
//! the same SQLCipher transaction as that ratchet update. After restart the
//! application resumes review from the serialized object and never processes
//! the original message a second time.

use rusqlite::{params, Connection, OptionalExtension};
use sha2::{Digest, Sha256};

use crate::{operations::OperationId, MlsClientError, MlsCredentialPin, Result};

const TABLE: &str = "sirm_mls_control_operations";
const MAX_SERIALIZED_CONTROL_BYTES: usize = 1024 * 1024;
const MAX_SERIALIZED_REVIEW_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ControlOperationKind {
    Proposal,
    Commit,
}

impl ControlOperationKind {
    fn as_i64(self) -> i64 {
        match self {
            Self::Proposal => 1,
            Self::Commit => 2,
        }
    }

    fn from_i64(value: i64) -> Result<Self> {
        match value {
            1 => Ok(Self::Proposal),
            2 => Ok(Self::Commit),
            _ => Err(MlsClientError::new(
                "MLS control-operation journal has an unknown kind",
            )),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ControlOperationState {
    PendingReview,
    Approved,
    Rejected,
}

impl ControlOperationState {
    fn as_i64(self) -> i64 {
        match self {
            Self::PendingReview => 0,
            Self::Approved => 1,
            Self::Rejected => 2,
        }
    }

    fn from_i64(value: i64) -> Result<Self> {
        match value {
            0 => Ok(Self::PendingReview),
            1 => Ok(Self::Approved),
            2 => Ok(Self::Rejected),
            _ => Err(MlsClientError::new(
                "MLS control-operation journal has an unknown state",
            )),
        }
    }

    pub(crate) fn is_terminal(self) -> bool {
        matches!(self, Self::Approved | Self::Rejected)
    }
}

/// The exact OpenMLS object retained for explicit authorization.
#[derive(Debug, serde::Serialize, serde::Deserialize)]
pub(crate) enum StoredControlPayload {
    Proposal(openmls::prelude::QueuedProposal),
    Commit(openmls::prelude::StagedCommit),
}

#[derive(Debug, Clone)]
pub(crate) struct StoredControlOperation {
    pub(crate) kind: ControlOperationKind,
    pub(crate) request_commitment: [u8; 32],
    pub(crate) group_id: Vec<u8>,
    pub(crate) payload: Option<Vec<u8>>,
    pub(crate) review: Option<Vec<u8>>,
    pub(crate) generation: u64,
    pub(crate) state: ControlOperationState,
}

/// Create the control-message journal and enforce operation-ID uniqueness
/// against every other persistent MLS operation ledger.
pub(crate) fn initialize(connection: &Connection) -> Result<()> {
    connection
        .execute_batch(&format!(
            "CREATE TABLE IF NOT EXISTS {TABLE} (
                operation_id BLOB PRIMARY KEY NOT NULL
                    CHECK(length(operation_id) = 16),
                operation_kind INTEGER NOT NULL
                    CHECK(operation_kind IN (1, 2)),
                request_commitment BLOB NOT NULL
                    CHECK(length(request_commitment) = 32),
                group_id BLOB NOT NULL
                    CHECK(length(group_id) BETWEEN 1 AND 256),
                payload BLOB,
                review BLOB,
                generation BLOB NOT NULL
                    CHECK(length(generation) = 8),
                operation_state INTEGER NOT NULL
                    CHECK(operation_state IN (0, 1, 2)),
                CHECK(
                    (operation_state = 0 AND payload IS NOT NULL AND review IS NOT NULL)
                    OR
                    (operation_state IN (1, 2) AND payload IS NULL AND review IS NULL)
                ),
                CHECK(operation_state != 2 OR operation_kind = 1)
            );

            CREATE UNIQUE INDEX IF NOT EXISTS sirm_mls_control_one_pending
                ON {TABLE}(group_id)
                WHERE operation_state = 0;

            CREATE TRIGGER IF NOT EXISTS sirm_mls_control_operation_id_unique
            BEFORE INSERT ON {TABLE}
            WHEN EXISTS (SELECT 1 FROM sirm_mls_operations WHERE operation_id = NEW.operation_id)
              OR EXISTS (SELECT 1 FROM sirm_mls_key_package_operations WHERE operation_id = NEW.operation_id)
              OR EXISTS (SELECT 1 FROM sirm_mls_welcome_operations WHERE operation_id = NEW.operation_id)
              OR EXISTS (SELECT 1 FROM sirm_mls_group_invitation_operations WHERE operation_id = NEW.operation_id)
            BEGIN
                SELECT RAISE(ABORT, 'MLS operation ID is already used by another operation kind');
            END;

            CREATE TRIGGER IF NOT EXISTS sirm_mls_application_control_operation_id_unique
            BEFORE INSERT ON sirm_mls_operations
            WHEN EXISTS (SELECT 1 FROM {TABLE} WHERE operation_id = NEW.operation_id)
            BEGIN
                SELECT RAISE(ABORT, 'MLS operation ID is already used by a control-message operation');
            END;

            CREATE TRIGGER IF NOT EXISTS sirm_mls_key_package_control_operation_id_unique
            BEFORE INSERT ON sirm_mls_key_package_operations
            WHEN EXISTS (SELECT 1 FROM {TABLE} WHERE operation_id = NEW.operation_id)
            BEGIN
                SELECT RAISE(ABORT, 'MLS operation ID is already used by a control-message operation');
            END;

            CREATE TRIGGER IF NOT EXISTS sirm_mls_welcome_control_operation_id_unique
            BEFORE INSERT ON sirm_mls_welcome_operations
            WHEN EXISTS (SELECT 1 FROM {TABLE} WHERE operation_id = NEW.operation_id)
            BEGIN
                SELECT RAISE(ABORT, 'MLS operation ID is already used by a control-message operation');
            END;

            CREATE TRIGGER IF NOT EXISTS sirm_mls_group_invitation_control_operation_id_unique
            BEFORE INSERT ON sirm_mls_group_invitation_operations
            WHEN EXISTS (SELECT 1 FROM {TABLE} WHERE operation_id = NEW.operation_id)
            BEGIN
                SELECT RAISE(ABORT, 'MLS operation ID is already used by a control-message operation');
            END;"
        ))
        .map_err(MlsClientError::new)
}

/// Domain-separated request commitment binds the profile, group, exact wire
/// message, and the caller's independently authenticated sender pin.
pub(crate) fn request_commitment(
    profile_identity: &[u8],
    group_id: &[u8],
    message_bytes: &[u8],
    sender_pin: &MlsCredentialPin,
) -> [u8; 32] {
    let mut digest = Sha256::new();
    digest.update(b"RFT-SIRM/Secure-Communications/MLS-control-message/v1\0");
    update_length_prefixed(&mut digest, profile_identity);
    update_length_prefixed(&mut digest, group_id);
    update_length_prefixed(&mut digest, message_bytes);
    update_length_prefixed(&mut digest, sender_pin.identity());
    update_length_prefixed(&mut digest, sender_pin.signature_public_key());
    digest.finalize().into()
}

fn update_length_prefixed(digest: &mut Sha256, bytes: &[u8]) {
    digest.update((bytes.len() as u64).to_be_bytes());
    digest.update(bytes);
}

pub(crate) fn get(
    connection: &Connection,
    operation_id: OperationId,
) -> Result<Option<StoredControlOperation>> {
    let raw = connection
        .query_row(
            &format!(
                "SELECT operation_kind, request_commitment, group_id, payload,
                        review, generation, operation_state
                 FROM {TABLE} WHERE operation_id = ?1"
            ),
            params![operation_id.as_bytes().as_slice()],
            |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, Vec<u8>>(1)?,
                    row.get::<_, Vec<u8>>(2)?,
                    row.get::<_, Option<Vec<u8>>>(3)?,
                    row.get::<_, Option<Vec<u8>>>(4)?,
                    row.get::<_, Vec<u8>>(5)?,
                    row.get::<_, i64>(6)?,
                ))
            },
        )
        .optional()
        .map_err(MlsClientError::new)?;

    let Some((kind, commitment, group_id, payload, review, generation, state)) = raw else {
        return Ok(None);
    };
    let kind = ControlOperationKind::from_i64(kind)?;
    let request_commitment: [u8; 32] = commitment
        .try_into()
        .map_err(|_| MlsClientError::new("control-operation request commitment is malformed"))?;
    if group_id.is_empty() || group_id.len() > 256 {
        return Err(MlsClientError::new(
            "control-operation group ID is malformed",
        ));
    }
    let generation: [u8; 8] = generation
        .try_into()
        .map_err(|_| MlsClientError::new("control-operation generation is malformed"))?;
    let state = ControlOperationState::from_i64(state)?;
    if state == ControlOperationState::Rejected && kind != ControlOperationKind::Proposal {
        return Err(MlsClientError::new(
            "only a standalone Proposal operation may be rejected",
        ));
    }
    let payload_and_review_present = payload.is_some() && review.is_some();
    let payload_and_review_absent = payload.is_none() && review.is_none();
    if (state == ControlOperationState::PendingReview && !payload_and_review_present)
        || (state.is_terminal() && !payload_and_review_absent)
    {
        return Err(MlsClientError::new(
            "control-operation journal state and recovery payload are inconsistent",
        ));
    }
    if payload
        .as_ref()
        .is_some_and(|bytes| bytes.len() > MAX_SERIALIZED_CONTROL_BYTES)
        || review
            .as_ref()
            .is_some_and(|bytes| bytes.len() > MAX_SERIALIZED_REVIEW_BYTES)
    {
        return Err(MlsClientError::new(
            "control-operation journal payload exceeds its size limit",
        ));
    }

    Ok(Some(StoredControlOperation {
        kind,
        request_commitment,
        group_id,
        payload,
        review,
        generation: u64::from_be_bytes(generation),
        state,
    }))
}

pub(crate) struct PendingControlOperation<'a> {
    pub(crate) operation_id: OperationId,
    pub(crate) kind: ControlOperationKind,
    pub(crate) request_commitment: [u8; 32],
    pub(crate) group_id: &'a [u8],
    pub(crate) payload: &'a [u8],
    pub(crate) review: &'a [u8],
    pub(crate) generation: u64,
}

pub(crate) fn insert_pending(
    connection: &Connection,
    operation: PendingControlOperation<'_>,
) -> Result<()> {
    if operation.group_id.is_empty() || operation.group_id.len() > 256 {
        return Err(MlsClientError::new(
            "control-operation group ID must contain 1..=256 bytes",
        ));
    }
    if operation.payload.is_empty()
        || operation.payload.len() > MAX_SERIALIZED_CONTROL_BYTES
    {
        return Err(MlsClientError::new(
            "serialized control-operation payload is empty or exceeds its size limit",
        ));
    }
    if operation.review.is_empty() || operation.review.len() > MAX_SERIALIZED_REVIEW_BYTES {
        return Err(MlsClientError::new(
            "serialized control-operation review is empty or exceeds its size limit",
        ));
    }
    connection
        .execute(
            &format!(
                "INSERT INTO {TABLE} (
                    operation_id, operation_kind, request_commitment, group_id,
                    payload, review, generation, operation_state
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 0)"
            ),
            params![
                operation.operation_id.as_bytes().as_slice(),
                operation.kind.as_i64(),
                operation.request_commitment.as_slice(),
                operation.group_id,
                operation.payload,
                operation.review,
                operation.generation.to_be_bytes().as_slice(),
            ],
        )
        .map_err(|error| {
            MlsClientError::new(format!(
                "could not persist durable MLS control-message review: {error}"
            ))
        })?;
    Ok(())
}

pub(crate) fn mark_approved(connection: &Connection, operation_id: OperationId) -> Result<()> {
    mark_terminal(connection, operation_id, ControlOperationState::Approved)
}

pub(crate) fn mark_rejected(connection: &Connection, operation_id: OperationId) -> Result<()> {
    mark_terminal(connection, operation_id, ControlOperationState::Rejected)
}

fn mark_terminal(
    connection: &Connection,
    operation_id: OperationId,
    state: ControlOperationState,
) -> Result<()> {
    if !state.is_terminal() {
        return Err(MlsClientError::new(
            "invalid terminal state for MLS control operation",
        ));
    }
    let record = get(connection, operation_id)?
        .ok_or_else(|| MlsClientError::new("MLS control operation is not in the journal"))?;
    if state == ControlOperationState::Rejected && record.kind != ControlOperationKind::Proposal {
        return Err(MlsClientError::new(
            "a staged Commit cannot be rejected after its sender ratchet has been consumed",
        ));
    }
    if record.state == state {
        return Ok(());
    }
    if record.state != ControlOperationState::PendingReview {
        return Err(MlsClientError::new(
            "MLS control operation has already reached a different terminal decision",
        ));
    }
    let changed = connection
        .execute(
            &format!(
                "UPDATE {TABLE}
                 SET operation_state = ?2, payload = NULL, review = NULL
                 WHERE operation_id = ?1 AND operation_state = 0"
            ),
            params![operation_id.as_bytes().as_slice(), state.as_i64()],
        )
        .map_err(MlsClientError::new)?;
    if changed != 1 {
        return Err(MlsClientError::new(
            "MLS control operation could not enter its terminal state",
        ));
    }
    Ok(())
}

pub(crate) fn has_pending(connection: &Connection) -> Result<bool> {
    connection
        .query_row(
            &format!("SELECT 1 FROM {TABLE} WHERE operation_state = 0 LIMIT 1"),
            [],
            |_| Ok(()),
        )
        .optional()
        .map(|value| value.is_some())
        .map_err(MlsClientError::new)
}

fn reject_operation_id_reuse(
    connection: &Connection,
    operation_id: OperationId,
    operation_kind: &str,
) -> Result<()> {
    let exists = connection
        .query_row(
            &format!("SELECT 1 FROM {TABLE} WHERE operation_id = ?1"),
            params![operation_id.as_bytes().as_slice()],
            |_| Ok(()),
        )
        .optional()
        .map_err(MlsClientError::new)?
        .is_some();
    if exists {
        return Err(MlsClientError::new(format!(
            "MLS operation ID is already used by a control-message operation, not {operation_kind}"
        )));
    }
    Ok(())
}

pub(crate) fn reject_application_operation_id_reuse(
    connection: &Connection,
    operation_id: OperationId,
) -> Result<()> {
    reject_operation_id_reuse(connection, operation_id, "application-message")
}

pub(crate) fn reject_key_package_operation_id_reuse(
    connection: &Connection,
    operation_id: OperationId,
) -> Result<()> {
    reject_operation_id_reuse(connection, operation_id, "KeyPackage")
}

pub(crate) fn reject_welcome_operation_id_reuse(
    connection: &Connection,
    operation_id: OperationId,
) -> Result<()> {
    reject_operation_id_reuse(connection, operation_id, "Welcome")
}

pub(crate) fn reject_group_invitation_operation_id_reuse(
    connection: &Connection,
    operation_id: OperationId,
) -> Result<()> {
    reject_operation_id_reuse(connection, operation_id, "group invitation")
}
