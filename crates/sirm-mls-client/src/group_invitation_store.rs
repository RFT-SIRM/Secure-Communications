//! Durable outbox for initial MLS group creation and member invitation.
//!
//! The local group transition, exact Commit/Welcome bytes, generation, and
//! operation identity are committed in the same SQLCipher transaction. The
//! composite invitation remains recoverable until the caller confirms that
//! both artifacts have been durably accepted by their delivery path.

use rusqlite::{params, Connection, OptionalExtension};
use sha2::{Digest, Sha256};

use crate::{Invitation, MlsClientError, MlsCredentialPin, OperationId, Result};

const TABLE: &str = "sirm_mls_group_invitation_operations";

#[derive(Debug, Clone)]
pub(crate) struct StoredGroupInvitation {
    pub(crate) request_commitment: [u8; 32],
    pub(crate) group_id: Vec<u8>,
    pub(crate) result: Option<Vec<u8>>,
    pub(crate) generation: u64,
    pub(crate) delivered: bool,
}

/// Create the group-invitation outbox and enforce profile-wide operation-ID
/// uniqueness against all existing MLS operation tables.
pub(crate) fn initialize(connection: &Connection) -> Result<()> {
    connection
        .execute_batch(&format!(
            "CREATE TABLE IF NOT EXISTS {TABLE} (
                operation_id BLOB PRIMARY KEY NOT NULL
                    CHECK(length(operation_id) = 16),
                request_commitment BLOB NOT NULL
                    CHECK(length(request_commitment) = 32),
                group_id BLOB NOT NULL
                    CHECK(length(group_id) BETWEEN 1 AND 256),
                result BLOB,
                generation BLOB NOT NULL
                    CHECK(length(generation) = 8),
                delivered INTEGER NOT NULL DEFAULT 0
                    CHECK(delivered IN (0, 1)),
                CHECK(
                    (delivered = 0 AND result IS NOT NULL) OR
                    (delivered = 1 AND result IS NULL)
                )
            );

            CREATE TRIGGER IF NOT EXISTS sirm_mls_group_invitation_operation_id_unique
            BEFORE INSERT ON {TABLE}
            WHEN EXISTS (
                SELECT 1 FROM sirm_mls_operations
                WHERE operation_id = NEW.operation_id
            ) OR EXISTS (
                SELECT 1 FROM sirm_mls_key_package_operations
                WHERE operation_id = NEW.operation_id
            ) OR EXISTS (
                SELECT 1 FROM sirm_mls_welcome_operations
                WHERE operation_id = NEW.operation_id
            )
            BEGIN
                SELECT RAISE(ABORT, 'MLS operation ID is already used by another operation kind');
            END;

            CREATE TRIGGER IF NOT EXISTS sirm_mls_application_group_invitation_id_unique
            BEFORE INSERT ON sirm_mls_operations
            WHEN EXISTS (
                SELECT 1 FROM {TABLE}
                WHERE operation_id = NEW.operation_id
            )
            BEGIN
                SELECT RAISE(ABORT, 'MLS operation ID is already used by a group-invitation operation');
            END;

            CREATE TRIGGER IF NOT EXISTS sirm_mls_key_package_group_invitation_id_unique
            BEFORE INSERT ON sirm_mls_key_package_operations
            WHEN EXISTS (
                SELECT 1 FROM {TABLE}
                WHERE operation_id = NEW.operation_id
            )
            BEGIN
                SELECT RAISE(ABORT, 'MLS operation ID is already used by a group-invitation operation');
            END;

            CREATE TRIGGER IF NOT EXISTS sirm_mls_welcome_group_invitation_id_unique
            BEFORE INSERT ON sirm_mls_welcome_operations
            WHEN EXISTS (
                SELECT 1 FROM {TABLE}
                WHERE operation_id = NEW.operation_id
            )
            BEGIN
                SELECT RAISE(ABORT, 'MLS operation ID is already used by a group-invitation operation');
            END;"
        ))
        .map_err(MlsClientError::new)
}

/// Commit to the profile, exact peer KeyPackage bytes, and authenticated peer pin.
pub(crate) fn request_commitment(
    profile_identity: &[u8],
    key_package_bytes: &[u8],
    expected_peer: &MlsCredentialPin,
) -> [u8; 32] {
    let mut digest = Sha256::new();
    digest.update(b"RFT-SIRM/Secure-Communications/MLS-group-invitation/v1\0");
    update_length_prefixed(&mut digest, profile_identity);
    update_length_prefixed(&mut digest, key_package_bytes);
    update_length_prefixed(&mut digest, expected_peer.identity());
    update_length_prefixed(&mut digest, expected_peer.signature_public_key());
    digest.finalize().into()
}

fn update_length_prefixed(digest: &mut Sha256, bytes: &[u8]) {
    digest.update((bytes.len() as u64).to_be_bytes());
    digest.update(bytes);
}

/// Encode the two public delivery artifacts with explicit fixed-width lengths.
pub(crate) fn encode_invitation(invitation: &Invitation) -> Result<Vec<u8>> {
    crate::validate_wire_size(&invitation.commit)?;
    crate::validate_wire_size(&invitation.welcome)?;
    let commit_len = u32::try_from(invitation.commit.len())
        .map_err(|_| MlsClientError::new("MLS Commit exceeds the invitation encoding limit"))?;
    let welcome_len = u32::try_from(invitation.welcome.len())
        .map_err(|_| MlsClientError::new("MLS Welcome exceeds the invitation encoding limit"))?;
    let total_len = 8_usize
        .checked_add(invitation.commit.len())
        .and_then(|length| length.checked_add(invitation.welcome.len()))
        .ok_or_else(|| MlsClientError::new("encoded MLS invitation length overflowed"))?;

    let mut encoded = Vec::with_capacity(total_len);
    encoded.extend_from_slice(&commit_len.to_be_bytes());
    encoded.extend_from_slice(&welcome_len.to_be_bytes());
    encoded.extend_from_slice(&invitation.commit);
    encoded.extend_from_slice(&invitation.welcome);
    Ok(encoded)
}

/// Decode and validate the exact Commit/Welcome byte pair from the durable outbox.
pub(crate) fn decode_invitation(encoded: &[u8]) -> Result<Invitation> {
    if encoded.len() < 8 {
        return Err(MlsClientError::new(
            "stored MLS invitation is shorter than its length header",
        ));
    }
    let commit_len = u32::from_be_bytes(
        encoded[0..4]
            .try_into()
            .map_err(|_| MlsClientError::new("stored MLS Commit length is malformed"))?,
    ) as usize;
    let welcome_len = u32::from_be_bytes(
        encoded[4..8]
            .try_into()
            .map_err(|_| MlsClientError::new("stored MLS Welcome length is malformed"))?,
    ) as usize;
    if commit_len == 0
        || welcome_len == 0
        || commit_len > crate::MAX_MLS_MESSAGE_BYTES
        || welcome_len > crate::MAX_MLS_MESSAGE_BYTES
    {
        return Err(MlsClientError::new(
            "stored MLS invitation contains an invalid artifact length",
        ));
    }
    let expected_len = 8_usize
        .checked_add(commit_len)
        .and_then(|length| length.checked_add(welcome_len))
        .ok_or_else(|| MlsClientError::new("stored MLS invitation length overflowed"))?;
    if encoded.len() != expected_len {
        return Err(MlsClientError::new(
            "stored MLS invitation length does not match its header",
        ));
    }
    let commit_end = 8 + commit_len;
    let invitation = Invitation {
        commit: encoded[8..commit_end].to_vec(),
        welcome: encoded[commit_end..].to_vec(),
    };
    crate::validate_wire_size(&invitation.commit)?;
    crate::validate_wire_size(&invitation.welcome)?;
    Ok(invitation)
}

pub(crate) fn get(
    connection: &Connection,
    operation_id: OperationId,
) -> Result<Option<StoredGroupInvitation>> {
    let raw = connection
        .query_row(
            &format!(
                "SELECT request_commitment, group_id, result, generation, delivered
                 FROM {TABLE} WHERE operation_id = ?1"
            ),
            params![operation_id.as_bytes().as_slice()],
            |row| {
                Ok((
                    row.get::<_, Vec<u8>>(0)?,
                    row.get::<_, Vec<u8>>(1)?,
                    row.get::<_, Option<Vec<u8>>>(2)?,
                    row.get::<_, Vec<u8>>(3)?,
                    row.get::<_, i64>(4)?,
                ))
            },
        )
        .optional()
        .map_err(MlsClientError::new)?;

    let Some((commitment, group_id, result, generation, delivered)) = raw else {
        return Ok(None);
    };
    let request_commitment: [u8; 32] = commitment
        .try_into()
        .map_err(|_| MlsClientError::new("group-invitation request commitment is malformed"))?;
    if group_id.is_empty() || group_id.len() > 256 {
        return Err(MlsClientError::new(
            "group-invitation group ID is malformed",
        ));
    }
    let generation: [u8; 8] = generation
        .try_into()
        .map_err(|_| MlsClientError::new("group-invitation generation is malformed"))?;
    let delivered = match delivered {
        0 => false,
        1 => true,
        _ => {
            return Err(MlsClientError::new(
                "group-invitation delivery flag is malformed",
            ))
        }
    };
    if delivered == result.is_some() {
        return Err(MlsClientError::new(
            "group-invitation delivery state and outbox result are inconsistent",
        ));
    }
    if let Some(result) = result.as_deref() {
        // Validate the stored framing before returning it to a caller.
        decode_invitation(result)?;
    }

    Ok(Some(StoredGroupInvitation {
        request_commitment,
        group_id,
        result,
        generation: u64::from_be_bytes(generation),
        delivered,
    }))
}

pub(crate) fn insert(
    connection: &Connection,
    operation_id: OperationId,
    request_commitment: [u8; 32],
    group_id: &[u8],
    result: &[u8],
    generation: u64,
) -> Result<()> {
    if group_id.is_empty() || group_id.len() > 256 {
        return Err(MlsClientError::new(
            "group ID must contain 1..=256 bytes for invitation persistence",
        ));
    }
    decode_invitation(result)?;
    connection
        .execute(
            &format!(
                "INSERT INTO {TABLE} (
                    operation_id, request_commitment, group_id, result,
                    generation, delivered
                 ) VALUES (?1, ?2, ?3, ?4, ?5, 0)"
            ),
            params![
                operation_id.as_bytes().as_slice(),
                request_commitment.as_slice(),
                group_id,
                result,
                generation.to_be_bytes().as_slice(),
            ],
        )
        .map_err(|error| {
            MlsClientError::new(format!(
                "could not persist durable MLS group invitation: {error}"
            ))
        })?;
    Ok(())
}

pub(crate) fn mark_delivered(connection: &Connection, operation_id: OperationId) -> Result<()> {
    let changed = connection
        .execute(
            &format!(
                "UPDATE {TABLE}
                 SET delivered = 1, result = NULL
                 WHERE operation_id = ?1 AND delivered = 0"
            ),
            params![operation_id.as_bytes().as_slice()],
        )
        .map_err(MlsClientError::new)?;
    if changed == 1 {
        return Ok(());
    }
    match get(connection, operation_id)? {
        Some(record) if record.delivered => Ok(()),
        Some(_) => Err(MlsClientError::new(
            "group invitation could not be marked as delivered",
        )),
        None => Err(MlsClientError::new(
            "group invitation operation is not in the outbox",
        )),
    }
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
            "MLS operation ID is already used by a group-invitation operation, not {operation_kind}"
        )));
    }
    Ok(())
}

pub(crate) fn has_pending(connection: &Connection) -> Result<bool> {
    connection
        .query_row(
            &format!("SELECT 1 FROM {TABLE} WHERE delivered = 0 LIMIT 1"),
            [],
            |_| Ok(()),
        )
        .optional()
        .map(|value| value.is_some())
        .map_err(MlsClientError::new)
}
