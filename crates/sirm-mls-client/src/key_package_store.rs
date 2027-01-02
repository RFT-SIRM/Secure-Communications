//! Durable idempotency records for locally generated, one-time MLS KeyPackages.
//!
//! The public KeyPackage bytes are retained only while the matching private
//! KeyPackage remains available in OpenMLS storage. Welcome staging consumes
//! the private material; the consumption marker is committed in the same
//! SQLite transaction as that OpenMLS storage deletion.

use rusqlite::{params, Connection, OptionalExtension};
use sha2::{Digest, Sha256};

use crate::{operations::OperationId, MlsClientError, Result};

const TABLE: &str = "sirm_mls_key_package_operations";

#[derive(Debug, Clone)]
pub(crate) struct StoredKeyPackageOperation {
    pub(crate) request_commitment: [u8; 32],
    pub(crate) result: Option<Vec<u8>>,
    pub(crate) generation: u64,
    pub(crate) consumed: bool,
}

/// Create the separate KeyPackage registry and enforce operation-ID uniqueness
/// across both operation tables. Keeping this table separate avoids rebuilding
/// the application-operation ledger on existing profiles.
pub(crate) fn initialize(connection: &Connection) -> Result<()> {
    connection
        .execute_batch(&format!(
            "CREATE TABLE IF NOT EXISTS {TABLE} (
                operation_id BLOB PRIMARY KEY NOT NULL
                    CHECK(length(operation_id) = 16),
                request_commitment BLOB NOT NULL
                    CHECK(length(request_commitment) = 32),
                key_package_ref BLOB NOT NULL UNIQUE
                    CHECK(length(key_package_ref) = 32),
                result BLOB,
                generation BLOB NOT NULL
                    CHECK(length(generation) = 8),
                consumed INTEGER NOT NULL DEFAULT 0
                    CHECK(consumed IN (0, 1)),
                CHECK(
                    (consumed = 0 AND result IS NOT NULL) OR
                    (consumed = 1 AND result IS NULL)
                )
            );

            CREATE TRIGGER IF NOT EXISTS sirm_mls_key_package_operation_id_unique
            BEFORE INSERT ON {TABLE}
            WHEN EXISTS (
                SELECT 1 FROM sirm_mls_operations
                WHERE operation_id = NEW.operation_id
            )
            BEGIN
                SELECT RAISE(ABORT, 'MLS operation ID is already used by another operation kind');
            END;

            CREATE TRIGGER IF NOT EXISTS sirm_mls_application_operation_id_unique
            BEFORE INSERT ON sirm_mls_operations
            WHEN EXISTS (
                SELECT 1 FROM {TABLE}
                WHERE operation_id = NEW.operation_id
            )
            BEGIN
                SELECT RAISE(ABORT, 'MLS operation ID is already used by a KeyPackage operation');
            END;"
        ))
        .map_err(MlsClientError::new)
}

/// Commit to the stable profile identity and the fixed KeyPackage-generation
/// contract. There are no caller-controlled parameters beyond the operation ID.
pub(crate) fn request_commitment(profile_identity: &[u8]) -> [u8; 32] {
    let mut digest = Sha256::new();
    digest.update(b"RFT-SIRM/Secure-Communications/MLS-key-package-generation/v1\0");
    digest.update((profile_identity.len() as u64).to_be_bytes());
    digest.update(profile_identity);
    digest.update(b"MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519");
    digest.finalize().into()
}

/// True while a generated one-time private KeyPackage remains unconsumed.
pub(crate) fn has_pending(connection: &Connection) -> Result<bool> {
    connection
        .query_row(
            &format!("SELECT 1 FROM {TABLE} WHERE consumed = 0 LIMIT 1"),
            [],
            |_| Ok(()),
        )
        .optional()
        .map(|value| value.is_some())
        .map_err(MlsClientError::new)
}

pub(crate) fn get(
    connection: &Connection,
    operation_id: OperationId,
) -> Result<Option<StoredKeyPackageOperation>> {
    let raw = connection
        .query_row(
            &format!(
                "SELECT request_commitment, result, generation, consumed
                 FROM {TABLE} WHERE operation_id = ?1"
            ),
            params![operation_id.as_bytes().as_slice()],
            |row| {
                Ok((
                    row.get::<_, Vec<u8>>(0)?,
                    row.get::<_, Option<Vec<u8>>>(1)?,
                    row.get::<_, Vec<u8>>(2)?,
                    row.get::<_, i64>(3)?,
                ))
            },
        )
        .optional()
        .map_err(MlsClientError::new)?;

    let Some((commitment, result, generation, consumed)) = raw else {
        return Ok(None);
    };

    let request_commitment: [u8; 32] = commitment
        .try_into()
        .map_err(|_| MlsClientError::new("KeyPackage operation request commitment is malformed"))?;
    let generation: [u8; 8] = generation
        .try_into()
        .map_err(|_| MlsClientError::new("KeyPackage operation generation is malformed"))?;
    let consumed = match consumed {
        0 => false,
        1 => true,
        _ => {
            return Err(MlsClientError::new(
                "KeyPackage operation consumed flag is malformed",
            ));
        }
    };
    if consumed == result.is_some() {
        return Err(MlsClientError::new(
            "KeyPackage operation result and consumption state are inconsistent",
        ));
    }

    Ok(Some(StoredKeyPackageOperation {
        request_commitment,
        result,
        generation: u64::from_be_bytes(generation),
        consumed,
    }))
}

pub(crate) fn insert(
    connection: &Connection,
    operation_id: OperationId,
    request_commitment: [u8; 32],
    key_package_ref: &[u8],
    result: &[u8],
    generation: u64,
) -> Result<()> {
    if key_package_ref.len() != 32 {
        return Err(MlsClientError::new(
            "KeyPackage reference must contain exactly 32 bytes for the configured ciphersuite",
        ));
    }
    connection
        .execute(
            &format!(
                "INSERT INTO {TABLE} (
                    operation_id, request_commitment, key_package_ref, result,
                    generation, consumed
                 ) VALUES (?1, ?2, ?3, ?4, ?5, 0)"
            ),
            params![
                operation_id.as_bytes().as_slice(),
                request_commitment.as_slice(),
                key_package_ref,
                result,
                generation.to_be_bytes().as_slice(),
            ],
        )
        .map_err(|error| {
            MlsClientError::new(format!("could not persist KeyPackage operation: {error}"))
        })?;
    Ok(())
}

/// Mark the matching KeyPackage consumed after OpenMLS has removed its private
/// bundle while staging a Welcome. No match is a no-op for legacy KeyPackages.
pub(crate) fn mark_consumed_by_ref(connection: &Connection, key_package_ref: &[u8]) -> Result<()> {
    connection
        .execute(
            &format!(
                "UPDATE {TABLE}
                 SET consumed = 1, result = NULL
                 WHERE key_package_ref = ?1 AND consumed = 0"
            ),
            params![key_package_ref],
        )
        .map_err(MlsClientError::new)?;
    Ok(())
}

/// Reject cross-kind operation-ID reuse before performing expensive MLS work.
pub(crate) fn reject_application_operation_id_reuse(
    connection: &Connection,
    operation_id: OperationId,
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
        return Err(MlsClientError::new(
            "MLS operation ID is already used by a KeyPackage operation",
        ));
    }
    Ok(())
}
