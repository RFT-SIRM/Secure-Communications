//! Durable recipient-side obligations created after a peer signing-key update.
//!
//! Once an inbound Commit changes the pinned peer's signing key, the recipient
//! must persist and queue its acknowledgement before advancing the group epoch.
//! The acknowledgement ciphertext is committed in the same SQLCipher transaction
//! that retires this obligation.

use rusqlite::{params, Connection, OptionalExtension};

use crate::{operations::OperationId, MlsClientError, Result};

const TABLE: &str = "sirm_mls_peer_credential_acknowledgements";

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

/// Create the durable recipient-side acknowledgement obligations.
pub(crate) fn initialize(connection: &Connection) -> Result<()> {
    connection
        .execute_batch(&format!(
            "CREATE TABLE IF NOT EXISTS {TABLE} (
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
                ON {TABLE}(group_id)
                WHERE acknowledgement_created = 0;"
        ))
        .map_err(MlsClientError::new)
}

/// Persist the requirement to acknowledge an authenticated peer signing-key
/// change. The caller has already merged the exact staged Commit in this
/// transaction and verified that the same peer identity now has a new key.
pub(crate) fn insert_pending(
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
            &format!(
                "INSERT INTO {TABLE} (
                    control_operation_id, group_id, peer_identity,
                    new_signing_public_key, generation, acknowledgement_created
                 ) VALUES (?1, ?2, ?3, ?4, ?5, 0)"
            ),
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

pub(crate) fn has_pending(connection: &Connection) -> Result<bool> {
    connection
        .query_row(
            &format!(
                "SELECT 1 FROM {TABLE}
                 WHERE acknowledgement_created = 0
                 LIMIT 1"
            ),
            [],
            |_| Ok(()),
        )
        .optional()
        .map(|value| value.is_some())
        .map_err(MlsClientError::new)
}

/// Find the unique pending obligation for the exact active group and new peer
/// pin. A mismatch fails closed instead of acknowledging a different update.
pub(crate) fn get_pending_for_peer(
    connection: &Connection,
    group_id: &[u8],
    peer_identity: &[u8],
    new_signing_public_key: &[u8],
) -> Result<Option<PeerCredentialAcknowledgement>> {
    let raw = connection
        .query_row(
            &format!(
                "SELECT control_operation_id, group_id, peer_identity,
                        new_signing_public_key, generation,
                        acknowledgement_operation_id,
                        acknowledgement_request_commitment
                 FROM {TABLE}
                 WHERE acknowledgement_created = 0
                   AND group_id = ?1
                   AND peer_identity = ?2
                   AND new_signing_public_key = ?3"
            ),
            params![group_id, peer_identity, new_signing_public_key],
            |row| {
                Ok((
                    row.get::<_, Vec<u8>>(0)?,
                    row.get::<_, Vec<u8>>(1)?,
                    row.get::<_, Vec<u8>>(2)?,
                    row.get::<_, Vec<u8>>(3)?,
                    row.get::<_, Vec<u8>>(4)?,
                    row.get::<_, Option<Vec<u8>>>(5)?,
                    row.get::<_, Option<Vec<u8>>>(6)?,
                ))
            },
        )
        .optional()
        .map_err(MlsClientError::new)?;
    raw.map(decode_acknowledgement).transpose()
}

/// Find a previously queued acknowledgement by its application operation ID.
/// This supports exact retries after the recipient-side group lock was retired.
pub(crate) fn get_by_acknowledgement_operation_id(
    connection: &Connection,
    acknowledgement_operation_id: OperationId,
) -> Result<Option<PeerCredentialAcknowledgement>> {
    let raw = connection
        .query_row(
            &format!(
                "SELECT control_operation_id, group_id, peer_identity,
                        new_signing_public_key, generation,
                        acknowledgement_operation_id,
                        acknowledgement_request_commitment
                 FROM {TABLE}
                 WHERE acknowledgement_operation_id = ?1
                   AND acknowledgement_created = 1"
            ),
            params![acknowledgement_operation_id.as_bytes().as_slice()],
            |row| {
                Ok((
                    row.get::<_, Vec<u8>>(0)?,
                    row.get::<_, Vec<u8>>(1)?,
                    row.get::<_, Vec<u8>>(2)?,
                    row.get::<_, Vec<u8>>(3)?,
                    row.get::<_, Vec<u8>>(4)?,
                    row.get::<_, Option<Vec<u8>>>(5)?,
                    row.get::<_, Option<Vec<u8>>>(6)?,
                ))
            },
        )
        .optional()
        .map_err(MlsClientError::new)?;
    raw.map(decode_acknowledgement).transpose()
}

fn decode_acknowledgement(
    raw: (
        Vec<u8>,
        Vec<u8>,
        Vec<u8>,
        Vec<u8>,
        Vec<u8>,
        Option<Vec<u8>>,
        Option<Vec<u8>>,
    ),
) -> Result<PeerCredentialAcknowledgement> {
    let (
        control_operation_id,
        group_id,
        peer_identity,
        signing_public_key,
        generation,
        acknowledgement_operation_id,
        acknowledgement_request_commitment,
    ) = raw;
    let control_operation_id: [u8; 16] = control_operation_id
        .try_into()
        .map_err(|_| MlsClientError::new("peer acknowledgement control operation ID is malformed"))?;
    if group_id.is_empty() || group_id.len() > 256 {
        return Err(MlsClientError::new("peer acknowledgement group ID is malformed"));
    }
    if peer_identity.is_empty() || peer_identity.len() > 512 {
        return Err(MlsClientError::new("peer acknowledgement identity is malformed"));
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
    if acknowledgement_operation_id.is_some()
        != acknowledgement_request_commitment.is_some()
    {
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

/// True only when the caller is creating the one allowed application message
/// that discharges the pending peer credential acknowledgement.
pub(crate) fn is_only_pending_obligation(
    connection: &Connection,
    control_operation_id: OperationId,
) -> Result<bool> {
    let pending = connection
        .query_row(
            &format!(
                "SELECT control_operation_id FROM {TABLE}
                 WHERE acknowledgement_created = 0"
            ),
            [],
            |row| row.get::<_, Vec<u8>>(0),
        )
        .optional()
        .map_err(MlsClientError::new)?;
    let Some(pending) = pending else {
        return Ok(false);
    };
    let pending: [u8; 16] = pending
        .try_into()
        .map_err(|_| MlsClientError::new("peer acknowledgement control operation ID is malformed"))?;
    Ok(pending == *control_operation_id.as_bytes())
}

/// Record the exact outbound acknowledgement in the same transaction as the
/// application ciphertext and MLS ratchet update. The row remains as evidence
/// so a retry can recover the same operation ID and request commitment.
pub(crate) fn mark_acknowledgement_created(
    connection: &Connection,
    control_operation_id: OperationId,
    acknowledgement_operation_id: OperationId,
    request_commitment: [u8; 32],
) -> Result<()> {
    let changed = connection
        .execute(
            &format!(
                "UPDATE {TABLE}
                 SET acknowledgement_created = 1,
                     acknowledgement_operation_id = ?2,
                     acknowledgement_request_commitment = ?3
                 WHERE control_operation_id = ?1
                   AND acknowledgement_created = 0"
            ),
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
    match get_by_acknowledgement_operation_id(connection, acknowledgement_operation_id)? {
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
