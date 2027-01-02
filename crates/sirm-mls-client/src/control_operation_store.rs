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

struct RawPeerCredentialAcknowledgement {
    control_operation_id: Vec<u8>,
    group_id: Vec<u8>,
    peer_identity: Vec<u8>,
    signing_public_key: Vec<u8>,
    generation: Vec<u8>,
    acknowledgement_operation_id: Option<Vec<u8>>,
    acknowledgement_request_commitment: Option<Vec<u8>>,
}

/// A peer signing-key change that has been approved locally and is bound to
/// the recipient's acknowledgement outbox when that ciphertext is queued.
#[derive(Debug, Clone)]
pub(crate) struct PeerCredentialAcknowledgement {
    pub(crate) control_operation_id: OperationId,
    pub(crate) group_id: Vec<u8>,
    pub(crate) peer_identity: Vec<u8>,
    pub(crate) new_signing_public_key: [u8; 32],
    pub(crate) generation: u64,
    pub(crate) acknowledgement_operation_id: Option<OperationId>,
    pub(crate) acknowledgement_request_commitment: Option<[u8; 32]>,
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

            CREATE TABLE IF NOT EXISTS sirm_mls_peer_credential_acknowledgements (
                control_operation_id BLOB PRIMARY KEY NOT NULL
                    CHECK(length(control_operation_id) = 16),
                group_id BLOB NOT NULL
                    CHECK(length(group_id) BETWEEN 1 AND 256),
                peer_identity BLOB NOT NULL
                    CHECK(length(peer_identity) BETWEEN 1 AND 512),
                new_signing_public_key BLOB NOT NULL
                    CHECK(length(new_signing_public_key) = 32),
                generation BLOB NOT NULL
                    CHECK(length(generation) = 8),
                acknowledgement_created INTEGER NOT NULL DEFAULT 0
                    CHECK(acknowledgement_created IN (0, 1)),
                acknowledgement_operation_id BLOB UNIQUE,
                acknowledgement_request_commitment BLOB,
                CHECK(
                    (acknowledgement_created = 0
                        AND acknowledgement_operation_id IS NULL
                        AND acknowledgement_request_commitment IS NULL) OR
                    (acknowledgement_created = 1
                        AND acknowledgement_operation_id IS NOT NULL
                        AND length(acknowledgement_operation_id) = 16
                        AND acknowledgement_request_commitment IS NOT NULL
                        AND length(acknowledgement_request_commitment) = 32)
                )
            );

            CREATE UNIQUE INDEX IF NOT EXISTS sirm_mls_peer_credential_ack_one_pending_group
                ON sirm_mls_peer_credential_acknowledgements(group_id)
                WHERE acknowledgement_created = 0;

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
    if operation.payload.is_empty() || operation.payload.len() > MAX_SERIALIZED_CONTROL_BYTES {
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

/// Record that merging an authenticated Commit changed the peer's
/// signing public key. The recipient must queue its acknowledgement before
/// any further group-state transition is allowed.
pub(crate) fn insert_peer_credential_acknowledgement(
    connection: &Connection,
    control_operation_id: OperationId,
    group_id: &[u8],
    peer_identity: &[u8],
    new_signing_public_key: &[u8],
    generation: u64,
) -> Result<()> {
    if group_id.is_empty() || group_id.len() > 256 {
        return Err(MlsClientError::new(
            "peer credential acknowledgement group ID must contain 1..=256 bytes",
        ));
    }
    if peer_identity.is_empty() || peer_identity.len() > 512 {
        return Err(MlsClientError::new(
            "peer credential acknowledgement identity must contain 1..=512 bytes",
        ));
    }
    if new_signing_public_key.len() != 32 {
        return Err(MlsClientError::new(
            "peer credential acknowledgement signing key must contain exactly 32 bytes",
        ));
    }
    connection
        .execute(
            "INSERT INTO sirm_mls_peer_credential_acknowledgements (
                control_operation_id, group_id, peer_identity,
                new_signing_public_key, generation, acknowledgement_created
             ) VALUES (?1, ?2, ?3, ?4, ?5, 0)",
            params![
                control_operation_id.as_bytes().as_slice(),
                group_id,
                peer_identity,
                new_signing_public_key,
                generation.to_be_bytes().as_slice(),
            ],
        )
        .map_err(|error| {
            MlsClientError::new(format!(
                "could not persist peer credential acknowledgement obligation: {error}"
            ))
        })?;
    Ok(())
}

pub(crate) fn has_pending_peer_credential_acknowledgement(connection: &Connection) -> Result<bool> {
    // The obligation remains pending until the exact acknowledgement ciphertext
    // has an accepted relay receipt in the application-message outbox. Merely
    // creating and persisting the ciphertext is not enough to unlock MLS state.
    connection
        .query_row(
            "SELECT 1
             FROM sirm_mls_peer_credential_acknowledgements AS acknowledgement
             LEFT JOIN sirm_mls_operations AS operation
               ON operation.operation_id = acknowledgement.acknowledgement_operation_id
             WHERE acknowledgement.acknowledgement_created = 0
                OR (
                    acknowledgement.acknowledgement_created = 1
                    AND (
                        operation.operation_id IS NULL
                        OR operation.operation_kind != 2
                        OR operation.completed != 1
                        OR operation.relay_receipt_sequence IS NULL
                        OR acknowledgement.acknowledgement_request_commitment IS NULL
                        OR operation.request_commitment != acknowledgement.acknowledgement_request_commitment
                    )
                )
             LIMIT 1",
            [],
            |_| Ok(()),
        )
        .optional()
        .map(|value| value.is_some())
        .map_err(MlsClientError::new)
}

/// Find the pending recipient-side acknowledgement obligation for the exact
/// group and updated peer pin.
pub(crate) fn get_pending_peer_credential_acknowledgement(
    connection: &Connection,
    group_id: &[u8],
    peer_identity: &[u8],
    new_signing_public_key: &[u8],
) -> Result<Option<PeerCredentialAcknowledgement>> {
    let raw = connection
        .query_row(
            "SELECT control_operation_id, group_id, peer_identity,
                    new_signing_public_key, generation,
                    acknowledgement_operation_id, acknowledgement_request_commitment
             FROM sirm_mls_peer_credential_acknowledgements
             WHERE acknowledgement_created = 0
               AND group_id = ?1
               AND peer_identity = ?2
               AND new_signing_public_key = ?3",
            params![group_id, peer_identity, new_signing_public_key],
            |row| {
                Ok(RawPeerCredentialAcknowledgement {
                    control_operation_id: row.get(0)?,
                    group_id: row.get(1)?,
                    peer_identity: row.get(2)?,
                    signing_public_key: row.get(3)?,
                    generation: row.get(4)?,
                    acknowledgement_operation_id: row.get(5)?,
                    acknowledgement_request_commitment: row.get(6)?,
                })
            },
        )
        .optional()
        .map_err(MlsClientError::new)?;
    raw.map(decode_peer_credential_acknowledgement).transpose()
}

/// Find an already queued acknowledgement so a restart retry returns the
/// exact ciphertext rather than creating another sender-ratchet transition.
pub(crate) fn get_peer_credential_acknowledgement_by_operation_id(
    connection: &Connection,
    acknowledgement_operation_id: OperationId,
) -> Result<Option<PeerCredentialAcknowledgement>> {
    let raw = connection
        .query_row(
            "SELECT control_operation_id, group_id, peer_identity,
                    new_signing_public_key, generation,
                    acknowledgement_operation_id, acknowledgement_request_commitment
             FROM sirm_mls_peer_credential_acknowledgements
             WHERE acknowledgement_created = 1
               AND acknowledgement_operation_id = ?1",
            params![acknowledgement_operation_id.as_bytes().as_slice()],
            |row| {
                Ok(RawPeerCredentialAcknowledgement {
                    control_operation_id: row.get(0)?,
                    group_id: row.get(1)?,
                    peer_identity: row.get(2)?,
                    signing_public_key: row.get(3)?,
                    generation: row.get(4)?,
                    acknowledgement_operation_id: row.get(5)?,
                    acknowledgement_request_commitment: row.get(6)?,
                })
            },
        )
        .optional()
        .map_err(MlsClientError::new)?;
    raw.map(decode_peer_credential_acknowledgement).transpose()
}

fn decode_peer_credential_acknowledgement(
    raw: RawPeerCredentialAcknowledgement,
) -> Result<PeerCredentialAcknowledgement> {
    let RawPeerCredentialAcknowledgement {
        control_operation_id,
        group_id,
        peer_identity,
        signing_public_key,
        generation,
        acknowledgement_operation_id,
        acknowledgement_request_commitment,
    } = raw;
    let control_operation_id: [u8; 16] = control_operation_id.try_into().map_err(|_| {
        MlsClientError::new("peer acknowledgement control operation ID is malformed")
    })?;
    if group_id.is_empty() || group_id.len() > 256 {
        return Err(MlsClientError::new(
            "peer acknowledgement group ID is malformed",
        ));
    }
    if peer_identity.is_empty() || peer_identity.len() > 512 {
        return Err(MlsClientError::new(
            "peer acknowledgement identity is malformed",
        ));
    }
    let new_signing_public_key: [u8; 32] = signing_public_key
        .try_into()
        .map_err(|_| MlsClientError::new("peer acknowledgement signing key is malformed"))?;
    let generation: [u8; 8] = generation
        .try_into()
        .map_err(|_| MlsClientError::new("peer acknowledgement generation is malformed"))?;
    let acknowledgement_operation_id = acknowledgement_operation_id
        .map(|bytes| {
            let bytes: [u8; 16] = bytes.try_into().map_err(|_| {
                MlsClientError::new("peer acknowledgement operation ID is malformed")
            })?;
            Ok(OperationId::from_bytes(bytes))
        })
        .transpose()?;
    let acknowledgement_request_commitment = acknowledgement_request_commitment
        .map(|bytes| {
            bytes.try_into().map_err(|_| {
                MlsClientError::new("peer acknowledgement request commitment is malformed")
            })
        })
        .transpose()?;
    if acknowledgement_operation_id.is_some() != acknowledgement_request_commitment.is_some() {
        return Err(MlsClientError::new(
            "peer acknowledgement operation identity and request commitment are inconsistent",
        ));
    }
    Ok(PeerCredentialAcknowledgement {
        control_operation_id: OperationId::from_bytes(control_operation_id),
        group_id,
        peer_identity,
        new_signing_public_key,
        generation: u64::from_be_bytes(generation),
        acknowledgement_operation_id,
        acknowledgement_request_commitment,
    })
}

/// Allow exactly one stateful MLS operation while the peer acknowledgement is
/// pending: create the encrypted acknowledgement itself.
pub(crate) fn is_only_pending_peer_credential_acknowledgement(
    connection: &Connection,
    control_operation_id: OperationId,
    acknowledgement_operation_id: OperationId,
    request_commitment: [u8; 32],
) -> Result<bool> {
    if has_pending(connection)? {
        return Ok(false);
    }
    let raw = connection
        .query_row(
            "SELECT acknowledgement_created, acknowledgement_operation_id,
                    acknowledgement_request_commitment
             FROM sirm_mls_peer_credential_acknowledgements
             WHERE control_operation_id = ?1",
            params![control_operation_id.as_bytes().as_slice()],
            |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, Option<Vec<u8>>>(1)?,
                    row.get::<_, Option<Vec<u8>>>(2)?,
                ))
            },
        )
        .optional()
        .map_err(MlsClientError::new)?;
    let Some((created, stored_operation_id, stored_commitment)) = raw else {
        return Ok(false);
    };
    match created {
        0 => Ok(stored_operation_id.is_none() && stored_commitment.is_none()),
        1 => {
            let Some(stored_operation_id) = stored_operation_id else {
                return Err(MlsClientError::new(
                    "created peer acknowledgement has no operation ID",
                ));
            };
            let Some(stored_commitment) = stored_commitment else {
                return Err(MlsClientError::new(
                    "created peer acknowledgement has no request commitment",
                ));
            };
            let stored_operation_id: [u8; 16] = stored_operation_id.try_into().map_err(|_| {
                MlsClientError::new("peer acknowledgement operation ID is malformed")
            })?;
            let stored_commitment: [u8; 32] = stored_commitment.try_into().map_err(|_| {
                MlsClientError::new("peer acknowledgement request commitment is malformed")
            })?;
            if stored_operation_id != *acknowledgement_operation_id.as_bytes()
                || stored_commitment != request_commitment
            {
                return Ok(false);
            }
            connection
                .query_row(
                    "SELECT 1 FROM sirm_mls_operations
                     WHERE operation_id = ?1
                       AND operation_kind = 2
                       AND request_commitment = ?2
                       AND completed = 0
                       AND result IS NOT NULL",
                    params![
                        acknowledgement_operation_id.as_bytes().as_slice(),
                        request_commitment.as_slice(),
                    ],
                    |_| Ok(()),
                )
                .optional()
                .map(|value| value.is_some())
                .map_err(MlsClientError::new)
        }
        _ => Err(MlsClientError::new(
            "peer acknowledgement created flag is malformed",
        )),
    }
}

/// Atomically bind the acknowledgement outbox result to its own operation ID.
pub(crate) fn mark_peer_credential_acknowledgement_created(
    connection: &Connection,
    control_operation_id: OperationId,
    acknowledgement_operation_id: OperationId,
    request_commitment: [u8; 32],
) -> Result<()> {
    let changed = connection
        .execute(
            "UPDATE sirm_mls_peer_credential_acknowledgements
             SET acknowledgement_created = 1,
                 acknowledgement_operation_id = ?2,
                 acknowledgement_request_commitment = ?3
             WHERE control_operation_id = ?1
               AND acknowledgement_created = 0",
            params![
                control_operation_id.as_bytes().as_slice(),
                acknowledgement_operation_id.as_bytes().as_slice(),
                request_commitment.as_slice(),
            ],
        )
        .map_err(MlsClientError::new)?;
    if changed == 1 {
        return Ok(());
    }
    match get_peer_credential_acknowledgement_by_operation_id(
        connection,
        acknowledgement_operation_id,
    )? {
        Some(record)
            if record.control_operation_id == control_operation_id
                && record.acknowledgement_request_commitment == Some(request_commitment) =>
        {
            Ok(())
        }
        Some(_) => Err(MlsClientError::new(
            "peer credential acknowledgement operation ID is already bound to another update",
        )),
        None => Err(MlsClientError::new(
            "peer credential acknowledgement obligation is no longer pending",
        )),
    }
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
