//! SQLCipher-backed durable idempotency ledger for MLS application messages.
//!
//! The ledger shares the same SQLite connection and transaction as the OpenMLS
//! ratchet update. Its presence does not provide anti-rollback protection: both
//! records are still inside the profile database.

use rusqlite::{params, Connection, OptionalExtension};
use sha2::{Digest, Sha256};

use crate::{
    operations::{OperationId, RelayDeliveryId},
    MlsClientError, Result,
};

const TABLE: &str = "sirm_mls_operations";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OperationKind {
    InboundApplicationMessage,
    OutboundApplicationMessage,
}

impl OperationKind {
    fn as_i64(self) -> i64 {
        match self {
            Self::InboundApplicationMessage => 1,
            Self::OutboundApplicationMessage => 2,
        }
    }

    fn from_i64(value: i64) -> Result<Self> {
        match value {
            1 => Ok(Self::InboundApplicationMessage),
            2 => Ok(Self::OutboundApplicationMessage),
            _ => Err(MlsClientError::new(
                "MLS operation ledger has an unknown operation kind",
            )),
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) struct StoredOperation {
    pub(crate) kind: OperationKind,
    pub(crate) request_commitment: [u8; 32],
    pub(crate) result: Option<Vec<u8>>,
    pub(crate) generation: u64,
    pub(crate) application_acknowledged: bool,
    pub(crate) relay_acknowledged: bool,
    pub(crate) relay_delivery_acknowledged: bool,
    pub(crate) completed: bool,
    pub(crate) relay_delivery: Option<RelayDeliveryId>,
    pub(crate) relay_receipt_sequence: Option<u64>,
}

/// Create the ledger idempotently for both new and existing encrypted profiles.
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
                result BLOB,
                generation BLOB NOT NULL
                    CHECK(length(generation) = 8),
                application_acknowledged INTEGER NOT NULL DEFAULT 0
                    CHECK(application_acknowledged IN (0, 1)),
                relay_acknowledged INTEGER NOT NULL DEFAULT 0
                    CHECK(relay_acknowledged IN (0, 1)),
                relay_delivery_acknowledged INTEGER NOT NULL DEFAULT 0
                    CHECK(relay_delivery_acknowledged IN (0, 1)),
                completed INTEGER NOT NULL DEFAULT 0
                    CHECK(completed IN (0, 1)),
                source_mailbox_id BLOB
                    CHECK(source_mailbox_id IS NULL OR length(source_mailbox_id) = 16),
                source_sequence BLOB
                    CHECK(source_sequence IS NULL OR length(source_sequence) = 8),
                relay_receipt_sequence BLOB
                    CHECK(relay_receipt_sequence IS NULL OR length(relay_receipt_sequence) = 8),
                CHECK(
                    (source_mailbox_id IS NULL AND source_sequence IS NULL) OR
                    (source_mailbox_id IS NOT NULL AND source_sequence IS NOT NULL)
                ),
                CHECK(operation_kind != 1 OR relay_delivery_acknowledged = 0),
                CHECK(operation_kind != 2 OR (
                    application_acknowledged = 0 AND
                    relay_acknowledged = 0 AND
                    source_mailbox_id IS NULL AND
                    source_sequence IS NULL
                )),
                CHECK(relay_acknowledged = 0 OR (
                    operation_kind = 1 AND
                    application_acknowledged = 1 AND
                    source_mailbox_id IS NOT NULL
                )),
                CHECK(relay_delivery_acknowledged = 0 OR (
                    operation_kind = 2 AND
                    relay_receipt_sequence IS NOT NULL
                )),
                CHECK(completed = 0 OR result IS NULL)
            );
            CREATE UNIQUE INDEX IF NOT EXISTS sirm_mls_operations_delivery
                ON {TABLE}(source_mailbox_id, source_sequence)
                WHERE source_mailbox_id IS NOT NULL;"
        ))
        .map_err(MlsClientError::new)
}

/// Domain-separated request commitment binding the profile, operation kind,
/// group, relay delivery identity (when present), and exact input bytes.
pub(crate) fn request_commitment(
    profile_identity: &[u8],
    group_id: &[u8],
    kind: OperationKind,
    delivery: Option<&RelayDeliveryId>,
    request: &[u8],
) -> [u8; 32] {
    let mut digest = Sha256::new();
    digest.update(b"RFT-SIRM/Secure-Communications/MLS-operation-request/v1\0");
    digest.update([kind.as_i64() as u8]);
    update_length_prefixed(&mut digest, profile_identity);
    update_length_prefixed(&mut digest, group_id);
    match delivery {
        Some(delivery) => {
            digest.update([1]);
            digest.update(delivery.mailbox_id());
            digest.update(delivery.sequence().to_be_bytes());
        }
        None => digest.update([0]),
    }
    update_length_prefixed(&mut digest, request);
    digest.finalize().into()
}

fn update_length_prefixed(digest: &mut Sha256, bytes: &[u8]) {
    digest.update((bytes.len() as u64).to_be_bytes());
    digest.update(bytes);
}

/// True while an application-message result still has an external
/// acknowledgement outstanding. Rotation is blocked until the outbox is clear.
pub(crate) fn has_pending(connection: &Connection) -> Result<bool> {
    connection
        .query_row(
            &format!("SELECT 1 FROM {TABLE} WHERE completed = 0 LIMIT 1"),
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
) -> Result<Option<StoredOperation>> {
    let raw = connection
        .query_row(
            &format!(
                "SELECT operation_kind, request_commitment, result, generation,
                        application_acknowledged, relay_acknowledged,
                        relay_delivery_acknowledged, completed,
                        source_mailbox_id, source_sequence, relay_receipt_sequence
                 FROM {TABLE} WHERE operation_id = ?1"
            ),
            params![operation_id.as_bytes().as_slice()],
            |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, Vec<u8>>(1)?,
                    row.get::<_, Option<Vec<u8>>>(2)?,
                    row.get::<_, Vec<u8>>(3)?,
                    row.get::<_, i64>(4)?,
                    row.get::<_, i64>(5)?,
                    row.get::<_, i64>(6)?,
                    row.get::<_, i64>(7)?,
                    row.get::<_, Option<Vec<u8>>>(8)?,
                    row.get::<_, Option<Vec<u8>>>(9)?,
                    row.get::<_, Option<Vec<u8>>>(10)?,
                ))
            },
        )
        .optional()
        .map_err(MlsClientError::new)?;

    let Some((
        kind,
        commitment,
        result,
        generation,
        application_acknowledged,
        relay_acknowledged,
        relay_delivery_acknowledged,
        completed,
        source_mailbox_id,
        source_sequence,
        relay_receipt_sequence,
    )) = raw
    else {
        return Ok(None);
    };

    let request_commitment: [u8; 32] = commitment
        .try_into()
        .map_err(|_| MlsClientError::new("MLS operation ledger request commitment is malformed"))?;
    let generation = decode_u64(&generation, "operation generation")?;
    let source_mailbox_id = source_mailbox_id
        .map(|bytes| {
            bytes.try_into().map_err(|_| {
                MlsClientError::new("MLS operation ledger mailbox identifier is malformed")
            })
        })
        .transpose()?;
    let source_sequence = source_sequence
        .as_deref()
        .map(|bytes| decode_u64(bytes, "relay delivery sequence"))
        .transpose()?;
    let relay_delivery = match (source_mailbox_id, source_sequence) {
        (Some(mailbox_id), Some(sequence)) => Some(
            RelayDeliveryId::from_stored_parts(mailbox_id, sequence).ok_or_else(|| {
                MlsClientError::new("MLS operation ledger relay delivery is invalid")
            })?,
        ),
        (None, None) => None,
        _ => {
            return Err(MlsClientError::new(
                "MLS operation ledger relay delivery fields are inconsistent",
            ));
        }
    };
    let relay_receipt_sequence = relay_receipt_sequence
        .as_deref()
        .map(|bytes| decode_u64(bytes, "relay receipt sequence"))
        .transpose()?;

    let record = StoredOperation {
        kind: OperationKind::from_i64(kind)?,
        request_commitment,
        result,
        generation,
        application_acknowledged: decode_bool(
            application_acknowledged,
            "application acknowledgement",
        )?,
        relay_acknowledged: decode_bool(relay_acknowledged, "relay acknowledgement")?,
        relay_delivery_acknowledged: decode_bool(
            relay_delivery_acknowledged,
            "outbound delivery acknowledgement",
        )?,
        completed: decode_bool(completed, "operation completion")?,
        relay_delivery,
        relay_receipt_sequence,
    };
    validate_record(&record)?;
    Ok(Some(record))
}

pub(crate) fn insert(
    connection: &Connection,
    operation_id: OperationId,
    kind: OperationKind,
    request_commitment: [u8; 32],
    result: &[u8],
    generation: u64,
    delivery: Option<RelayDeliveryId>,
) -> Result<()> {
    match (kind, delivery) {
        (OperationKind::InboundApplicationMessage, _) => {}
        (OperationKind::OutboundApplicationMessage, None) => {}
        (OperationKind::OutboundApplicationMessage, Some(_)) => {
            return Err(MlsClientError::new(
                "outbound MLS operations cannot carry an inbound relay identity",
            ));
        }
    }
    let generation = generation.to_be_bytes();
    let mailbox_id = delivery.map(|item| item.mailbox_id().to_vec());
    let sequence = delivery.map(|item| item.sequence().to_be_bytes().to_vec());
    connection
        .execute(
            &format!(
                "INSERT INTO {TABLE} (
                    operation_id, operation_kind, request_commitment, result,
                    generation, source_mailbox_id, source_sequence
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)"
            ),
            params![
                operation_id.as_bytes().as_slice(),
                kind.as_i64(),
                request_commitment.as_slice(),
                result,
                generation.as_slice(),
                mailbox_id,
                sequence,
            ],
        )
        .map_err(|error| {
            MlsClientError::new(format!(
                "could not persist MLS operation ledger entry: {error}"
            ))
        })?;
    Ok(())
}

pub(crate) fn mark_inbound_application_result_handled(
    connection: &Connection,
    operation_id: OperationId,
) -> Result<()> {
    let record = get(connection, operation_id)?
        .ok_or_else(|| MlsClientError::new("inbound MLS operation is not in the ledger"))?;
    if record.kind != OperationKind::InboundApplicationMessage {
        return Err(MlsClientError::new(
            "operation is not an inbound MLS message",
        ));
    }
    if record.application_acknowledged {
        return Ok(());
    }
    if record.result.is_none() {
        return Err(MlsClientError::new(
            "inbound MLS operation has no recoverable plaintext result",
        ));
    }
    let completed = if record.relay_delivery.is_none() {
        1_i64
    } else {
        0_i64
    };
    connection
        .execute(
            &format!(
                "UPDATE {TABLE}
                 SET application_acknowledged = 1, result = NULL, completed = ?2
                 WHERE operation_id = ?1 AND operation_kind = 1
                   AND application_acknowledged = 0"
            ),
            params![operation_id.as_bytes().as_slice(), completed],
        )
        .map_err(MlsClientError::new)?;
    Ok(())
}

pub(crate) fn mark_inbound_relay_delivery_acknowledged(
    connection: &Connection,
    operation_id: OperationId,
) -> Result<()> {
    let record = get(connection, operation_id)?
        .ok_or_else(|| MlsClientError::new("inbound MLS operation is not in the ledger"))?;
    if record.kind != OperationKind::InboundApplicationMessage {
        return Err(MlsClientError::new(
            "operation is not an inbound MLS message",
        ));
    }
    if record.relay_acknowledged && record.completed {
        return Ok(());
    }
    if !record.application_acknowledged || record.relay_delivery.is_none() {
        return Err(MlsClientError::new(
            "relay acknowledgement requires a durable application acknowledgement and relay identity",
        ));
    }
    connection
        .execute(
            &format!(
                "UPDATE {TABLE}
                 SET relay_acknowledged = 1, completed = 1
                 WHERE operation_id = ?1 AND operation_kind = 1
                   AND application_acknowledged = 1 AND relay_acknowledged = 0"
            ),
            params![operation_id.as_bytes().as_slice()],
        )
        .map_err(MlsClientError::new)?;
    Ok(())
}

pub(crate) fn mark_outbound_delivery_accepted(
    connection: &Connection,
    operation_id: OperationId,
    relay_sequence: u64,
) -> Result<()> {
    if relay_sequence == 0 {
        return Err(MlsClientError::new(
            "relay receipt sequence must be a positive integer",
        ));
    }
    let record = get(connection, operation_id)?
        .ok_or_else(|| MlsClientError::new("outbound MLS operation is not in the ledger"))?;
    if record.kind != OperationKind::OutboundApplicationMessage {
        return Err(MlsClientError::new(
            "operation is not an outbound MLS message",
        ));
    }
    if record.relay_delivery_acknowledged && record.completed {
        return if record.relay_receipt_sequence == Some(relay_sequence) {
            Ok(())
        } else {
            Err(MlsClientError::new(
                "outbound MLS operation already has a different relay receipt",
            ))
        };
    }
    if record.result.is_none() {
        return Err(MlsClientError::new(
            "outbound MLS operation has no pending ciphertext",
        ));
    }
    let sequence = relay_sequence.to_be_bytes();
    connection
        .execute(
            &format!(
                "UPDATE {TABLE}
                 SET relay_delivery_acknowledged = 1,
                     relay_receipt_sequence = ?2,
                     result = NULL,
                     completed = 1
                 WHERE operation_id = ?1 AND operation_kind = 2
                   AND relay_delivery_acknowledged = 0"
            ),
            params![operation_id.as_bytes().as_slice(), sequence.as_slice()],
        )
        .map_err(MlsClientError::new)?;
    Ok(())
}

fn decode_bool(value: i64, label: &str) -> Result<bool> {
    match value {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(MlsClientError::new(format!(
            "MLS operation ledger {label} flag is malformed"
        ))),
    }
}

fn decode_u64(bytes: &[u8], label: &str) -> Result<u64> {
    let bytes: [u8; 8] = bytes
        .try_into()
        .map_err(|_| MlsClientError::new(format!("MLS operation ledger {label} is malformed")))?;
    Ok(u64::from_be_bytes(bytes))
}

fn validate_record(record: &StoredOperation) -> Result<()> {
    match record.kind {
        OperationKind::InboundApplicationMessage => {
            if record.relay_delivery_acknowledged || record.relay_receipt_sequence.is_some() {
                return Err(MlsClientError::new(
                    "inbound MLS operation contains outbound relay receipt state",
                ));
            }
            if record.relay_acknowledged
                && (!record.application_acknowledged || record.relay_delivery.is_none())
            {
                return Err(MlsClientError::new(
                    "inbound MLS operation has an invalid relay acknowledgement state",
                ));
            }
            if record.completed
                != (record.application_acknowledged
                    && (record.relay_delivery.is_none() || record.relay_acknowledged))
            {
                return Err(MlsClientError::new(
                    "inbound MLS operation completion state is inconsistent",
                ));
            }
            if record.application_acknowledged == record.result.is_some() {
                return Err(MlsClientError::new(
                    "inbound MLS operation result visibility is inconsistent",
                ));
            }
        }
        OperationKind::OutboundApplicationMessage => {
            if record.application_acknowledged
                || record.relay_acknowledged
                || record.relay_delivery.is_some()
            {
                return Err(MlsClientError::new(
                    "outbound MLS operation contains inbound acknowledgement state",
                ));
            }
            if record.completed != record.relay_delivery_acknowledged
                || record.completed != record.relay_receipt_sequence.is_some()
                || record.completed == record.result.is_some()
            {
                return Err(MlsClientError::new(
                    "outbound MLS operation completion state is inconsistent",
                ));
            }
        }
    }
    Ok(())
}
