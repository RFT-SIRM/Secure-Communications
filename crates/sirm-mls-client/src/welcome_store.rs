//! Durable journals for idempotent MLS Welcome acceptance.
//!
//! A pending row retains the exact Welcome and a SQLCipher-protected backup
//! of the matching OpenMLS KeyPackageBundle. OpenMLS consumes the live bundle
//! during staging, so the backup is needed to reconstruct StagedWelcome after
//! a process restart between staging and group import.

use rusqlite::{params, Connection, OptionalExtension};
use sha2::{Digest, Sha256};

use crate::{operations::OperationId, MlsClientError, MlsCredentialPin, Result};

const TABLE: &str = "sirm_mls_welcome_operations";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum WelcomeOperationState {
    Prepared,
    Staged,
    Completed,
    Rejected,
}

impl WelcomeOperationState {
    fn as_i64(self) -> i64 {
        match self {
            Self::Prepared => 0,
            Self::Staged => 1,
            Self::Completed => 2,
            Self::Rejected => 3,
        }
    }

    fn from_i64(value: i64) -> Result<Self> {
        match value {
            0 => Ok(Self::Prepared),
            1 => Ok(Self::Staged),
            2 => Ok(Self::Completed),
            3 => Ok(Self::Rejected),
            _ => Err(MlsClientError::new(
                "Welcome operation ledger has an unknown state",
            )),
        }
    }

    fn is_terminal(self) -> bool {
        matches!(self, Self::Completed | Self::Rejected)
    }
}

#[derive(Debug, Clone)]
pub(crate) struct StoredWelcomeOperation {
    pub(crate) request_commitment: [u8; 32],
    pub(crate) key_package_ref: Vec<u8>,
    pub(crate) welcome_bytes: Option<Vec<u8>>,
    pub(crate) inviter_identity: Option<Vec<u8>>,
    pub(crate) inviter_signature_public_key: Option<[u8; 32]>,
    pub(crate) key_package_bundle: Option<Vec<u8>>,
    pub(crate) generation: u64,
    pub(crate) key_package_consumed: bool,
    pub(crate) state: WelcomeOperationState,
}

pub(crate) struct PreparedWelcomeOperation<'a> {
    pub(crate) operation_id: OperationId,
    pub(crate) request_commitment: [u8; 32],
    pub(crate) key_package_ref: &'a [u8],
    pub(crate) welcome_bytes: &'a [u8],
    pub(crate) inviter: &'a MlsCredentialPin,
    pub(crate) key_package_bundle: &'a [u8],
    pub(crate) generation: u64,
}

/// Initialize the Welcome journal and enforce operation-ID uniqueness across
/// application messages, KeyPackage creation, and Welcome acceptance.
pub(crate) fn initialize(connection: &Connection) -> Result<()> {
    connection
        .execute_batch(&format!(
            "CREATE TABLE IF NOT EXISTS {TABLE} (
                operation_id BLOB PRIMARY KEY NOT NULL
                    CHECK(length(operation_id) = 16),
                request_commitment BLOB NOT NULL
                    CHECK(length(request_commitment) = 32),
                key_package_ref BLOB NOT NULL
                    CHECK(length(key_package_ref) = 32),
                welcome_bytes BLOB,
                inviter_identity BLOB,
                inviter_signature_public_key BLOB
                    CHECK(inviter_signature_public_key IS NULL OR length(inviter_signature_public_key) = 32),
                key_package_bundle BLOB,
                generation BLOB NOT NULL
                    CHECK(length(generation) = 8),
                key_package_consumed INTEGER NOT NULL DEFAULT 0
                    CHECK(key_package_consumed IN (0, 1)),
                operation_state INTEGER NOT NULL
                    CHECK(operation_state IN (0, 1, 2, 3)),
                CHECK(
                    (operation_state IN (0, 1)
                        AND welcome_bytes IS NOT NULL
                        AND inviter_identity IS NOT NULL
                        AND inviter_signature_public_key IS NOT NULL
                        AND key_package_bundle IS NOT NULL)
                    OR
                    (operation_state IN (2, 3)
                        AND welcome_bytes IS NULL
                        AND inviter_identity IS NULL
                        AND inviter_signature_public_key IS NULL
                        AND key_package_bundle IS NULL)
                ),
                CHECK(operation_state != 0 OR key_package_consumed = 0)
            );

            CREATE UNIQUE INDEX IF NOT EXISTS sirm_mls_welcome_pending_key_package
                ON {TABLE}(key_package_ref)
                WHERE operation_state IN (0, 1);

            CREATE TRIGGER IF NOT EXISTS sirm_mls_welcome_operation_id_unique
            BEFORE INSERT ON {TABLE}
            WHEN EXISTS (
                SELECT 1 FROM sirm_mls_operations
                WHERE operation_id = NEW.operation_id
            ) OR EXISTS (
                SELECT 1 FROM sirm_mls_key_package_operations
                WHERE operation_id = NEW.operation_id
            )
            BEGIN
                SELECT RAISE(ABORT, 'MLS operation ID is already used by another operation kind');
            END;

            CREATE TRIGGER IF NOT EXISTS sirm_mls_application_welcome_operation_id_unique
            BEFORE INSERT ON sirm_mls_operations
            WHEN EXISTS (
                SELECT 1 FROM {TABLE}
                WHERE operation_id = NEW.operation_id
            )
            BEGIN
                SELECT RAISE(ABORT, 'MLS operation ID is already used by a Welcome operation');
            END;

            CREATE TRIGGER IF NOT EXISTS sirm_mls_key_package_welcome_operation_id_unique
            BEFORE INSERT ON sirm_mls_key_package_operations
            WHEN EXISTS (
                SELECT 1 FROM {TABLE}
                WHERE operation_id = NEW.operation_id
            )
            BEGIN
                SELECT RAISE(ABORT, 'MLS operation ID is already used by a Welcome operation');
            END;"
        ))
        .map_err(MlsClientError::new)
}

/// Domain-separated commitment to the profile, exact Welcome bytes, and
/// independently authenticated inviter credential/signature-key pin.
pub(crate) fn request_commitment(
    profile_identity: &[u8],
    welcome_bytes: &[u8],
    inviter: &MlsCredentialPin,
) -> [u8; 32] {
    let mut digest = Sha256::new();
    digest.update(b"RFT-SIRM/Secure-Communications/MLS-welcome-acceptance/v1\0");
    update_length_prefixed(&mut digest, profile_identity);
    update_length_prefixed(&mut digest, welcome_bytes);
    update_length_prefixed(&mut digest, inviter.identity());
    update_length_prefixed(&mut digest, inviter.signature_public_key());
    digest.finalize().into()
}

fn update_length_prefixed(digest: &mut Sha256, bytes: &[u8]) {
    digest.update((bytes.len() as u64).to_be_bytes());
    digest.update(bytes);
}

pub(crate) fn get(
    connection: &Connection,
    operation_id: OperationId,
) -> Result<Option<StoredWelcomeOperation>> {
    let raw = connection
        .query_row(
            &format!(
                "SELECT request_commitment, key_package_ref, welcome_bytes,
                        inviter_identity, inviter_signature_public_key,
                        key_package_bundle, generation, key_package_consumed,
                        operation_state
                 FROM {TABLE} WHERE operation_id = ?1"
            ),
            params![operation_id.as_bytes().as_slice()],
            |row| {
                Ok((
                    row.get::<_, Vec<u8>>(0)?,
                    row.get::<_, Vec<u8>>(1)?,
                    row.get::<_, Option<Vec<u8>>>(2)?,
                    row.get::<_, Option<Vec<u8>>>(3)?,
                    row.get::<_, Option<Vec<u8>>>(4)?,
                    row.get::<_, Option<Vec<u8>>>(5)?,
                    row.get::<_, Vec<u8>>(6)?,
                    row.get::<_, i64>(7)?,
                    row.get::<_, i64>(8)?,
                ))
            },
        )
        .optional()
        .map_err(MlsClientError::new)?;

    let Some((
        commitment,
        key_package_ref,
        welcome_bytes,
        inviter_identity,
        inviter_signature_public_key,
        key_package_bundle,
        generation,
        key_package_consumed,
        state,
    )) = raw
    else {
        return Ok(None);
    };

    let request_commitment: [u8; 32] = commitment
        .try_into()
        .map_err(|_| MlsClientError::new("Welcome operation request commitment is malformed"))?;
    if key_package_ref.len() != 32 {
        return Err(MlsClientError::new(
            "Welcome operation KeyPackage reference is malformed",
        ));
    }
    let generation: [u8; 8] = generation
        .try_into()
        .map_err(|_| MlsClientError::new("Welcome operation generation is malformed"))?;
    let key_package_consumed = decode_bool(key_package_consumed)?;
    let state = WelcomeOperationState::from_i64(state)?;
    let inviter_signature_public_key = inviter_signature_public_key
        .map(|bytes| {
            bytes.try_into().map_err(|_| {
                MlsClientError::new("Welcome operation inviter signing-key pin is malformed")
            })
        })
        .transpose()?;

    let sensitive_fields_absent = welcome_bytes.is_none()
        && inviter_identity.is_none()
        && inviter_signature_public_key.is_none()
        && key_package_bundle.is_none();
    let sensitive_fields_present = welcome_bytes.is_some()
        && inviter_identity.is_some()
        && inviter_signature_public_key.is_some()
        && key_package_bundle.is_some();
    if (state.is_terminal() && !sensitive_fields_absent)
        || (!state.is_terminal() && !sensitive_fields_present)
    {
        return Err(MlsClientError::new(
            "Welcome operation journal state and recovery material are inconsistent",
        ));
    }
    if state == WelcomeOperationState::Prepared && key_package_consumed {
        return Err(MlsClientError::new(
            "prepared Welcome operation cannot already consume its KeyPackage",
        ));
    }

    Ok(Some(StoredWelcomeOperation {
        request_commitment,
        key_package_ref,
        welcome_bytes,
        inviter_identity,
        inviter_signature_public_key,
        key_package_bundle,
        generation: u64::from_be_bytes(generation),
        key_package_consumed,
        state,
    }))
}

pub(crate) fn insert_prepared(
    connection: &Connection,
    prepared: PreparedWelcomeOperation<'_>,
) -> Result<()> {
    let PreparedWelcomeOperation {
        operation_id,
        request_commitment,
        key_package_ref,
        welcome_bytes,
        inviter,
        key_package_bundle,
        generation,
    } = prepared;
    if key_package_ref.len() != 32 {
        return Err(MlsClientError::new(
            "Welcome operation KeyPackage reference must contain exactly 32 bytes",
        ));
    }
    connection
        .execute(
            &format!(
                "INSERT INTO {TABLE} (
                    operation_id, request_commitment, key_package_ref,
                    welcome_bytes, inviter_identity, inviter_signature_public_key,
                    key_package_bundle, generation, key_package_consumed,
                    operation_state
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 0, 0)"
            ),
            params![
                operation_id.as_bytes().as_slice(),
                request_commitment.as_slice(),
                key_package_ref,
                welcome_bytes,
                inviter.identity(),
                inviter.signature_public_key(),
                key_package_bundle,
                generation.to_be_bytes().as_slice(),
            ],
        )
        .map_err(|error| {
            MlsClientError::new(format!(
                "could not persist Welcome recovery journal: {error}"
            ))
        })?;
    Ok(())
}

/// Record a successfully staged Welcome and whether OpenMLS consumed its
/// one-time KeyPackage. The caller advances profile generation in this same
/// transaction when the KeyPackage was actually removed.
pub(crate) fn mark_staged(
    connection: &Connection,
    operation_id: OperationId,
    key_package_consumed: bool,
    generation: u64,
) -> Result<()> {
    let changed = connection
        .execute(
            &format!(
                "UPDATE {TABLE}
                 SET operation_state = 1,
                     key_package_consumed = ?2,
                     generation = ?3
                 WHERE operation_id = ?1 AND operation_state IN (0, 1)"
            ),
            params![
                operation_id.as_bytes().as_slice(),
                if key_package_consumed { 1_i64 } else { 0_i64 },
                generation.to_be_bytes().as_slice(),
            ],
        )
        .map_err(MlsClientError::new)?;
    if changed != 1 {
        return Err(MlsClientError::new(
            "Welcome operation could not advance to the staged state",
        ));
    }
    Ok(())
}

pub(crate) fn mark_completed(connection: &Connection, operation_id: OperationId) -> Result<()> {
    mark_terminal(
        connection,
        operation_id,
        WelcomeOperationState::Completed,
        None,
    )
}

pub(crate) fn mark_rejected(
    connection: &Connection,
    operation_id: OperationId,
    key_package_consumed: bool,
) -> Result<()> {
    mark_terminal(
        connection,
        operation_id,
        WelcomeOperationState::Rejected,
        Some(key_package_consumed),
    )
}

fn mark_terminal(
    connection: &Connection,
    operation_id: OperationId,
    state: WelcomeOperationState,
    key_package_consumed: Option<bool>,
) -> Result<()> {
    if !state.is_terminal() {
        return Err(MlsClientError::new(
            "invalid terminal state for Welcome operation",
        ));
    }
    let changed = connection
        .execute(
            &format!(
                "UPDATE {TABLE}
                 SET operation_state = ?2,
                     key_package_consumed = COALESCE(?3, key_package_consumed),
                     welcome_bytes = NULL,
                     inviter_identity = NULL,
                     inviter_signature_public_key = NULL,
                     key_package_bundle = NULL
                 WHERE operation_id = ?1 AND operation_state IN (0, 1)"
            ),
            params![
                operation_id.as_bytes().as_slice(),
                state.as_i64(),
                key_package_consumed.map(|value| if value { 1_i64 } else { 0_i64 }),
            ],
        )
        .map_err(MlsClientError::new)?;
    if changed != 1 {
        return Err(MlsClientError::new(
            "Welcome operation could not enter its terminal state",
        ));
    }
    Ok(())
}

pub(crate) fn has_pending(connection: &Connection) -> Result<bool> {
    connection
        .query_row(
            &format!(
                "SELECT 1 FROM {TABLE}
                 WHERE operation_state IN (0, 1)
                 LIMIT 1"
            ),
            [],
            |_| Ok(()),
        )
        .optional()
        .map(|value| value.is_some())
        .map_err(MlsClientError::new)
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
            "MLS operation ID is already used by a Welcome operation, not {operation_kind}"
        )));
    }
    Ok(())
}

fn decode_bool(value: i64) -> Result<bool> {
    match value {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(MlsClientError::new(
            "Welcome operation consumed flag is malformed",
        )),
    }
}
