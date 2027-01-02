//! Durable outbox for an MLS signing-credential self-update.
//!
//! The new signing key, updated MLS group state, profile metadata, exact Commit
//! bytes, expected peer pin, and operation identity are committed in one
//! SQLCipher transaction. The old signing key is retained until the peer sends
//! an authenticated application acknowledgement after applying the Commit.

use rusqlite::{params, Connection, OptionalExtension};
use sha2::{Digest, Sha256};

use crate::{MlsClientError, OperationId, Result};

const TABLE: &str = "sirm_mls_credential_rotation_operations";

#[derive(Debug, Clone)]
pub(crate) struct StoredCredentialRotation {
    pub(crate) request_commitment: [u8; 32],
    pub(crate) group_id: Vec<u8>,
    pub(crate) old_signing_public_key: [u8; 32],
    pub(crate) new_signing_public_key: [u8; 32],
    pub(crate) peer_identity: Vec<u8>,
    pub(crate) peer_signing_public_key: [u8; 32],
    pub(crate) commit: Option<Vec<u8>>,
    pub(crate) generation: u64,
    pub(crate) peer_acknowledged: bool,
    pub(crate) acknowledgement_hash: Option<[u8; 32]>,
}

pub(crate) struct PendingCredentialRotation<'a> {
    pub(crate) operation_id: OperationId,
    pub(crate) request_commitment: [u8; 32],
    pub(crate) group_id: &'a [u8],
    pub(crate) old_signing_public_key: &'a [u8],
    pub(crate) new_signing_public_key: &'a [u8],
    pub(crate) peer_identity: &'a [u8],
    pub(crate) peer_signing_public_key: &'a [u8],
    pub(crate) commit: &'a [u8],
    pub(crate) generation: u64,
}

/// Create the signing-credential outbox and enforce profile-wide operation-ID
/// uniqueness against every operation registry already present in the profile.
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
                old_signing_public_key BLOB NOT NULL
                    CHECK(length(old_signing_public_key) = 32),
                new_signing_public_key BLOB NOT NULL
                    CHECK(length(new_signing_public_key) = 32),
                peer_identity BLOB NOT NULL
                    CHECK(length(peer_identity) BETWEEN 1 AND 512),
                peer_signing_public_key BLOB NOT NULL
                    CHECK(length(peer_signing_public_key) = 32),
                commit_message BLOB,
                generation BLOB NOT NULL
                    CHECK(length(generation) = 8),
                peer_acknowledged INTEGER NOT NULL DEFAULT 0
                    CHECK(peer_acknowledged IN (0, 1)),
                acknowledgement_hash BLOB,
                CHECK(old_signing_public_key != new_signing_public_key),
                CHECK(
                    (peer_acknowledged = 0 AND commit_message IS NOT NULL
                        AND acknowledgement_hash IS NULL) OR
                    (peer_acknowledged = 1 AND commit_message IS NULL
                        AND acknowledgement_hash IS NOT NULL
                        AND length(acknowledgement_hash) = 32)
                )
            );

            CREATE TRIGGER IF NOT EXISTS sirm_mls_credential_rotation_operation_id_unique
            BEFORE INSERT ON {TABLE}
            WHEN EXISTS (SELECT 1 FROM sirm_mls_operations WHERE operation_id = NEW.operation_id)
              OR EXISTS (SELECT 1 FROM sirm_mls_key_package_operations WHERE operation_id = NEW.operation_id)
              OR EXISTS (SELECT 1 FROM sirm_mls_welcome_operations WHERE operation_id = NEW.operation_id)
              OR EXISTS (SELECT 1 FROM sirm_mls_group_invitation_operations WHERE operation_id = NEW.operation_id)
              OR EXISTS (SELECT 1 FROM sirm_mls_control_operations WHERE operation_id = NEW.operation_id)
            BEGIN
                SELECT RAISE(ABORT, 'MLS operation ID is already used by another operation kind');
            END;

            CREATE TRIGGER IF NOT EXISTS sirm_mls_application_credential_rotation_id_unique
            BEFORE INSERT ON sirm_mls_operations
            WHEN EXISTS (SELECT 1 FROM {TABLE} WHERE operation_id = NEW.operation_id)
            BEGIN
                SELECT RAISE(ABORT, 'MLS operation ID is already used by a credential-rotation operation');
            END;

            CREATE TRIGGER IF NOT EXISTS sirm_mls_key_package_credential_rotation_id_unique
            BEFORE INSERT ON sirm_mls_key_package_operations
            WHEN EXISTS (SELECT 1 FROM {TABLE} WHERE operation_id = NEW.operation_id)
            BEGIN
                SELECT RAISE(ABORT, 'MLS operation ID is already used by a credential-rotation operation');
            END;

            CREATE TRIGGER IF NOT EXISTS sirm_mls_welcome_credential_rotation_id_unique
            BEFORE INSERT ON sirm_mls_welcome_operations
            WHEN EXISTS (SELECT 1 FROM {TABLE} WHERE operation_id = NEW.operation_id)
            BEGIN
                SELECT RAISE(ABORT, 'MLS operation ID is already used by a credential-rotation operation');
            END;

            CREATE TRIGGER IF NOT EXISTS sirm_mls_group_invitation_credential_rotation_id_unique
            BEFORE INSERT ON sirm_mls_group_invitation_operations
            WHEN EXISTS (SELECT 1 FROM {TABLE} WHERE operation_id = NEW.operation_id)
            BEGIN
                SELECT RAISE(ABORT, 'MLS operation ID is already used by a credential-rotation operation');
            END;

            CREATE TRIGGER IF NOT EXISTS sirm_mls_control_credential_rotation_id_unique
            BEFORE INSERT ON sirm_mls_control_operations
            WHEN EXISTS (SELECT 1 FROM {TABLE} WHERE operation_id = NEW.operation_id)
            BEGIN
                SELECT RAISE(ABORT, 'MLS operation ID is already used by a credential-rotation operation');
            END;"
        ))
        .map_err(MlsClientError::new)
}

/// Commit to the stable profile identity, active group, current signing key,
/// and the one authenticated peer in the supported two-member profile.
pub(crate) fn request_commitment(
    profile_identity: &[u8],
    group_id: &[u8],
    old_signing_public_key: &[u8],
    peer_identity: &[u8],
    peer_signing_public_key: &[u8],
) -> [u8; 32] {
    let mut digest = Sha256::new();
    digest.update(b"RFT-SIRM/Secure-Communications/MLS-signing-credential-rotation/v2\0");
    update_length_prefixed(&mut digest, profile_identity);
    update_length_prefixed(&mut digest, group_id);
    update_length_prefixed(&mut digest, old_signing_public_key);
    update_length_prefixed(&mut digest, peer_identity);
    update_length_prefixed(&mut digest, peer_signing_public_key);
    digest.update(b"MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519");
    digest.finalize().into()
}

fn update_length_prefixed(digest: &mut Sha256, bytes: &[u8]) {
    digest.update((bytes.len() as u64).to_be_bytes());
    digest.update(bytes);
}

pub(crate) fn get(
    connection: &Connection,
    operation_id: OperationId,
) -> Result<Option<StoredCredentialRotation>> {
    let raw = connection
        .query_row(
            &format!(
                "SELECT request_commitment, group_id, old_signing_public_key,
                        new_signing_public_key, peer_identity, peer_signing_public_key,
                        commit_message, generation, peer_acknowledged, acknowledgement_hash
                 FROM {TABLE} WHERE operation_id = ?1"
            ),
            params![operation_id.as_bytes().as_slice()],
            |row| {
                Ok((
                    row.get::<_, Vec<u8>>(0)?,
                    row.get::<_, Vec<u8>>(1)?,
                    row.get::<_, Vec<u8>>(2)?,
                    row.get::<_, Vec<u8>>(3)?,
                    row.get::<_, Vec<u8>>(4)?,
                    row.get::<_, Vec<u8>>(5)?,
                    row.get::<_, Option<Vec<u8>>>(6)?,
                    row.get::<_, Vec<u8>>(7)?,
                    row.get::<_, i64>(8)?,
                    row.get::<_, Option<Vec<u8>>>(9)?,
                ))
            },
        )
        .optional()
        .map_err(MlsClientError::new)?;

    let Some((
        commitment,
        group_id,
        old_public,
        new_public,
        peer_identity,
        peer_public,
        commit,
        generation,
        peer_acknowledged,
        acknowledgement_hash,
    )) = raw
    else {
        return Ok(None);
    };

    let request_commitment: [u8; 32] = commitment
        .try_into()
        .map_err(|_| MlsClientError::new("credential-rotation request commitment is malformed"))?;
    if group_id.is_empty() || group_id.len() > 256 {
        return Err(MlsClientError::new(
            "credential-rotation group ID is malformed",
        ));
    }
    let old_signing_public_key: [u8; 32] = old_public
        .try_into()
        .map_err(|_| MlsClientError::new("old signing public key is malformed"))?;
    let new_signing_public_key: [u8; 32] = new_public
        .try_into()
        .map_err(|_| MlsClientError::new("new signing public key is malformed"))?;
    let peer_signing_public_key: [u8; 32] = peer_public.try_into().map_err(|_| {
        MlsClientError::new("credential-rotation peer signing public key is malformed")
    })?;
    if old_signing_public_key == new_signing_public_key {
        return Err(MlsClientError::new(
            "credential-rotation old and new signing keys are identical",
        ));
    }
    if peer_identity.is_empty() || peer_identity.len() > 512 {
        return Err(MlsClientError::new(
            "credential-rotation peer identity is malformed",
        ));
    }
    let generation: [u8; 8] = generation
        .try_into()
        .map_err(|_| MlsClientError::new("credential-rotation generation is malformed"))?;
    let peer_acknowledged = match peer_acknowledged {
        0 => false,
        1 => true,
        _ => {
            return Err(MlsClientError::new(
                "credential-rotation peer acknowledgement flag is malformed",
            ));
        }
    };
    let acknowledgement_hash = acknowledgement_hash
        .map(|bytes| {
            bytes.try_into().map_err(|_| {
                MlsClientError::new("credential-rotation acknowledgement hash is malformed")
            })
        })
        .transpose()?;
    if peer_acknowledged != acknowledgement_hash.is_some() || peer_acknowledged == commit.is_some()
    {
        return Err(MlsClientError::new(
            "credential-rotation Commit and peer acknowledgement state are inconsistent",
        ));
    }
    if let Some(bytes) = commit.as_deref() {
        crate::validate_wire_size(bytes)?;
    }

    Ok(Some(StoredCredentialRotation {
        request_commitment,
        group_id,
        old_signing_public_key,
        new_signing_public_key,
        peer_identity,
        peer_signing_public_key,
        commit,
        generation: u64::from_be_bytes(generation),
        peer_acknowledged,
        acknowledgement_hash,
    }))
}

pub(crate) fn insert(
    connection: &Connection,
    operation: PendingCredentialRotation<'_>,
) -> Result<()> {
    if operation.group_id.is_empty() || operation.group_id.len() > 256 {
        return Err(MlsClientError::new(
            "credential-rotation group ID must contain 1..=256 bytes",
        ));
    }
    if operation.old_signing_public_key.len() != 32 || operation.new_signing_public_key.len() != 32
    {
        return Err(MlsClientError::new(
            "credential-rotation signing public keys must contain exactly 32 bytes",
        ));
    }
    if operation.peer_identity.is_empty() || operation.peer_identity.len() > 512 {
        return Err(MlsClientError::new(
            "credential-rotation peer identity must contain 1..=512 bytes",
        ));
    }
    if operation.peer_signing_public_key.len() != 32 {
        return Err(MlsClientError::new(
            "credential-rotation peer signing public key must contain exactly 32 bytes",
        ));
    }
    if operation.old_signing_public_key == operation.new_signing_public_key {
        return Err(MlsClientError::new(
            "credential rotation must produce a different signing key",
        ));
    }
    crate::validate_wire_size(operation.commit)?;
    connection
        .execute(
            &format!(
                "INSERT INTO {TABLE} (
                    operation_id, request_commitment, group_id,
                    old_signing_public_key, new_signing_public_key,
                    peer_identity, peer_signing_public_key,
                    commit_message, generation, peer_acknowledged
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, 0)"
            ),
            params![
                operation.operation_id.as_bytes().as_slice(),
                operation.request_commitment.as_slice(),
                operation.group_id,
                operation.old_signing_public_key,
                operation.new_signing_public_key,
                operation.peer_identity,
                operation.peer_signing_public_key,
                operation.commit,
                operation.generation.to_be_bytes().as_slice(),
            ],
        )
        .map_err(|error| {
            MlsClientError::new(format!(
                "could not persist durable MLS credential rotation: {error}"
            ))
        })?;
    Ok(())
}

pub(crate) fn mark_peer_acknowledged(
    connection: &Connection,
    operation_id: OperationId,
    acknowledgement_hash: [u8; 32],
) -> Result<()> {
    let changed = connection
        .execute(
            &format!(
                "UPDATE {TABLE}
                 SET peer_acknowledged = 1, commit_message = NULL,
                     acknowledgement_hash = ?2
                 WHERE operation_id = ?1 AND peer_acknowledged = 0"
            ),
            params![
                operation_id.as_bytes().as_slice(),
                acknowledgement_hash.as_slice()
            ],
        )
        .map_err(MlsClientError::new)?;
    if changed == 1 {
        return Ok(());
    }
    match get(connection, operation_id)? {
        Some(record)
            if record.peer_acknowledged
                && record.acknowledgement_hash == Some(acknowledgement_hash) =>
        {
            Ok(())
        }
        Some(record) if record.peer_acknowledged => Err(MlsClientError::new(
            "credential rotation already has a different peer acknowledgement",
        )),
        Some(_) => Err(MlsClientError::new(
            "credential rotation could not be acknowledged by its peer",
        )),
        None => Err(MlsClientError::new(
            "credential-rotation operation is not in the outbox",
        )),
    }
}

pub(crate) fn has_pending(connection: &Connection) -> Result<bool> {
    connection
        .query_row(
            &format!("SELECT 1 FROM {TABLE} WHERE peer_acknowledged = 0 LIMIT 1"),
            [],
            |_| Ok(()),
        )
        .optional()
        .map(|value| value.is_some())
        .map_err(MlsClientError::new)
}

pub(crate) fn reject_operation_id_reuse(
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
            "MLS operation ID is already used by a credential-rotation operation, not {operation_kind}"
        )));
    }
    Ok(())
}
