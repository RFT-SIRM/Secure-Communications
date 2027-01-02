//! SQLCipher-backed idempotency ledger for initial MLS group creation and invitation.
//!
//! The exact public Commit and Welcome are retained until the caller records
//! the relay's accepted Welcome-delivery receipt. The group state, generation,
//! and invitation outbox entry are committed in the same SQLite transaction.

use rusqlite::{params, Connection, OptionalExtension};
use sha2::{Digest, Sha256};

use crate::{operations::OperationId, Invitation, MlsClientError, MlsCredentialPin, Result};

const TABLE: &str = "sirm_mls_group_creation_operations";

#[derive(Debug, Clone)]
pub(crate) struct StoredGroupCreationOperation {
    pub(crate) request_commitment: [u8; 32],
    pub(crate) invitation: Option<Invitation>,
    pub(crate) generation: u64,
    pub(crate) completed: bool,
    pub(crate) welcome_mailbox_id: Option<String>,
    pub(crate) welcome_sequence: Option<u64>,
}

/// Create the group-creation outbox and enforce operation-ID uniqueness
/// across all state-changing operation ledgers.
pub(crate) fn initialize(connection: &Connection) -> Result<()> {
    connection
        .execute_batch(&format!(
            "CREATE TABLE IF NOT EXISTS {TABLE} (
                operation_id BLOB PRIMARY KEY NOT NULL
                    CHECK(length(operation_id) = 16),
                request_commitment BLOB NOT NULL
                    CHECK(length(request_commitment) = 32),
                commit_result BLOB,
                welcome_result BLOB,
                generation BLOB NOT NULL
                    CHECK(length(generation) = 8),
                completed INTEGER NOT NULL DEFAULT 0
                    CHECK(completed IN (0, 1)),
                welcome_mailbox_id TEXT
                    CHECK(welcome_mailbox_id IS NULL OR length(welcome_mailbox_id) = 32),
                welcome_sequence BLOB
                    CHECK(welcome_sequence IS NULL OR length(welcome_sequence) = 8),
                CHECK(
                    (completed = 0
                        AND commit_result IS NOT NULL
                        AND welcome_result IS NOT NULL
                        AND welcome_mailbox_id IS NULL
                        AND welcome_sequence IS NULL)
                    OR
                    (completed = 1
                        AND commit_result IS NULL
                        AND welcome_result IS NULL
                        AND welcome_mailbox_id IS NOT NULL
                        AND welcome_sequence IS NOT NULL)
                )
            );

            CREATE UNIQUE INDEX IF NOT EXISTS sirm_mls_group_creation_welcome_delivery
                ON {TABLE}(welcome_mailbox_id, welcome_sequence)
                WHERE welcome_mailbox_id IS NOT NULL;

            CREATE TRIGGER IF NOT EXISTS sirm_mls_group_creation_operation_id_unique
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

            CREATE TRIGGER IF NOT EXISTS sirm_mls_application_group_creation_operation_id_unique
            BEFORE INSERT ON sirm_mls_operations
            WHEN EXISTS (
                SELECT 1 FROM {TABLE}
                WHERE operation_id = NEW.operation_id
            )
            BEGIN
                SELECT RAISE(ABORT, 'MLS operation ID is already used by a group-creation operation');
            END;

            CREATE TRIGGER IF NOT EXISTS sirm_mls_key_package_group_creation_operation_id_unique
            BEFORE INSERT ON sirm_mls_key_package_operations
            WHEN EXISTS (
                SELECT 1 FROM {TABLE}
                WHERE operation_id = NEW.operation_id
            )
            BEGIN
                SELECT RAISE(ABORT, 'MLS operation ID is already used by a group-creation operation');
            END;

            CREATE TRIGGER IF NOT EXISTS sirm_mls_welcome_group_creation_operation_id_unique
            BEFORE INSERT ON sirm_mls_welcome_operations
            WHEN EXISTS (
                SELECT 1 FROM {TABLE}
                WHERE operation_id = NEW.operation_id
            )
            BEGIN
                SELECT RAISE(ABORT, 'MLS operation ID is already used by a group-creation operation');
            END;"
        ))
        .map_err(MlsClientError::new)
}

/// Bind the exact peer KeyPackage and the independently authenticated peer pin
/// to the profile and this group-creation operation.
pub(crate) fn request_commitment(
    profile_identity: &[u8],
    key_package: &[u8],
    expected_peer: &MlsCredentialPin,
) -> [u8; 32] {
    let mut digest = Sha256::new();
    digest.update(b"RFT-SIRM/Secure-Communications/MLS-group-creation-invitation/v1\0");
    update_length_prefixed(&mut digest, profile_identity);
    update_length_prefixed(&mut digest, key_package);
    update_length_prefixed(&mut digest, expected_peer.identity());
    update_length_prefixed(&mut digest, expected_peer.signature_public_key());
    digest.finalize().into()
}

fn update_length_prefixed(digest: &mut Sha256, bytes: &[u8]) {
    digest.update((bytes.len() as u64).to_be_bytes());
    digest.update(bytes);
}

pub(crate) fn get(
    connection: &Connection,
    operation_id: OperationId,
) -> Result<Option<StoredGroupCreationOperation>> {
    let raw = connection
        .query_row(
            &format!(
                "SELECT request_commitment, commit_result, welcome_result,
                        generation, completed, welcome_mailbox_id, welcome_sequence
                 FROM {TABLE} WHERE operation_id = ?1"
            ),
            params![operation_id.as_bytes().as_slice()],
            |row| {
                Ok((
                    row.get::<_, Vec<u8>>(0)?,
                    row.get::<_, Option<Vec<u8>>>(1)?,
                    row.get::<_, Option<Vec<u8>>>(2)?,
                    row.get::<_, Vec<u8>>(3)?,
                    row.get::<_, i64>(4)?,
                    row.get::<_, Option<String>>(5)?,
                    row.get::<_, Option<Vec<u8>>>(6)?,
                ))
            },
        )
        .optional()
        .map_err(MlsClientError::new)?;

    let Some((
        commitment,
        commit_result,
        welcome_result,
        generation,
        completed,
        welcome_mailbox_id,
        welcome_sequence,
    )) = raw
    else {
        return Ok(None);
    };

    let request_commitment: [u8; 32] = commitment
        .try_into()
        .map_err(|_| MlsClientError::new("group-creation request commitment is malformed"))?;
    let generation = decode_u64(&generation, "group-creation generation")?;
    let completed = match completed {
        0 => false,
        1 => true,
        _ => {
            return Err(MlsClientError::new(
                "group-creation completion flag is malformed",
            ));
        }
    };
    let invitation = match (commit_result, welcome_result) {
        (Some(commit), Some(welcome)) => Some(Invitation { commit, welcome }),
        (None, None) => None,
        _ => {
            return Err(MlsClientError::new(
                "group-creation invitation result fields are inconsistent",
            ));
        }
    };
    let welcome_sequence = welcome_sequence
        .as_deref()
        .map(|bytes| decode_u64(bytes, "Welcome relay receipt sequence"))
        .transpose()?;
    match (completed, invitation.is_some(), &welcome_mailbox_id, welcome_sequence) {
        (false, true, None, None) => {}
        (true, false, Some(mailbox_id), Some(sequence))
            if is_canonical_mailbox_id(mailbox_id) && sequence > 0 => {}
        _ => {
            return Err(MlsClientError::new(
                "group-creation completion and outbox receipt state are inconsistent",
            ));
        }
    }

    Ok(Some(StoredGroupCreationOperation {
        request_commitment,
        invitation,
        generation,
        completed,
        welcome_mailbox_id,
        welcome_sequence,
    }))
}

pub(crate) fn insert_pending(
    connection: &Connection,
    operation_id: OperationId,
    request_commitment: [u8; 32],
    invitation: &Invitation,
    generation: u64,
) -> Result<()> {
    connection
        .execute(
            &format!(
                "INSERT INTO {TABLE} (
                    operation_id, request_commitment, commit_result,
                    welcome_result, generation, completed
                 ) VALUES (?1, ?2, ?3, ?4, ?5, 0)"
            ),
            params![
                operation_id.as_bytes().as_slice(),
                request_commitment.as_slice(),
                &invitation.commit,
                &invitation.welcome,
                generation.to_be_bytes().as_slice(),
            ],
        )
        .map_err(|error| {
            MlsClientError::new(format!(
                "could not persist group-creation invitation outbox: {error}"
            ))
        })?;
    Ok(())
}

/// Retire the exact Welcome result only after the relay accepted it.
/// Repeating the same receipt is safe; a different receipt is a conflict.
pub(crate) fn mark_welcome_delivery_accepted(
    connection: &Connection,
    operation_id: OperationId,
    mailbox_id: &str,
    sequence: u64,
) -> Result<()> {
    if !is_canonical_mailbox_id(mailbox_id) {
        return Err(MlsClientError::new(
            "Welcome delivery mailbox ID must contain 32 lowercase hexadecimal characters",
        ));
    }
    if sequence == 0 {
        return Err(MlsClientError::new(
            "Welcome delivery receipt sequence must be positive",
        ));
    }

    let record = get(connection, operation_id)?
        .ok_or_else(|| MlsClientError::new("group-creation operation is not in the ledger"))?;
    if record.completed {
        return if record.welcome_mailbox_id.as_deref() == Some(mailbox_id)
            && record.welcome_sequence == Some(sequence)
        {
            Ok(())
        } else {
            Err(MlsClientError::new(
                "group-creation operation already has a different Welcome delivery receipt",
            ))
        };
    }
    if record.invitation.is_none() {
        return Err(MlsClientError::new(
            "pending group-creation operation has no recoverable invitation",
        ));
    }

    let changed = connection
        .execute(
            &format!(
                "UPDATE {TABLE}
                 SET completed = 1,
                     commit_result = NULL,
                     welcome_result = NULL,
                     welcome_mailbox_id = ?2,
                     welcome_sequence = ?3
                 WHERE operation_id = ?1 AND completed = 0"
            ),
            params![
                operation_id.as_bytes().as_slice(),
                mailbox_id,
                sequence.to_be_bytes().as_slice(),
            ],
        )
        .map_err(MlsClientError::new)?;
    if changed != 1 {
        return Err(MlsClientError::new(
            "group-creation invitation could not be completed",
        ));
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
            "MLS operation ID is already used by a group-creation operation, not {operation_kind}"
        )));
    }
    Ok(())
}

fn is_canonical_mailbox_id(mailbox_id: &str) -> bool {
    mailbox_id.len() == 32
        && mailbox_id
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn decode_u64(bytes: &[u8], label: &str) -> Result<u64> {
    let bytes: [u8; 8] = bytes
        .try_into()
        .map_err(|_| MlsClientError::new(format!("group-creation {label} is malformed")))?;
    Ok(u64::from_be_bytes(bytes))
}
