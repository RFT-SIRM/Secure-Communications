//! Stable identities and public outcomes for persistent MLS operations.
//!
//! Operation identifiers are idempotency keys scoped to one encrypted profile.
//! They are not credentials and do not replace MLS authentication or replay
//! protection.

use std::fmt;

use sha2::{Digest, Sha256};

/// A caller-supplied 128-bit identifier for one durable MLS operation.
#[derive(Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub struct OperationId([u8; 16]);

impl OperationId {
    /// Construct an identifier from 16 bytes produced by a cryptographic RNG.
    pub const fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    /// Return the identifier bytes.
    pub const fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }

    /// Return the canonical 32-character lowercase hexadecimal representation.
    ///
    /// For outbound operations, pass this exact value as the relay
    /// `Idempotency-Key` when submitting the stored ciphertext.
    pub fn to_hex(self) -> String {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut output = String::with_capacity(32);
        for byte in self.0 {
            output.push(HEX[(byte >> 4) as usize] as char);
            output.push(HEX[(byte & 0x0f) as usize] as char);
        }
        output
    }

    /// Derive the stable operation identifier for one relay delivery.
    pub fn from_relay_delivery(delivery: &RelayDeliveryId) -> Self {
        delivery.operation_id()
    }
}

impl fmt::Debug for OperationId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_tuple("OperationId")
            .field(&self.to_hex())
            .finish()
    }
}

/// Stable identity of one inbound relay delivery.
///
/// The mailbox ID is public routing metadata, not an authentication capability.
/// The operation ID is derived from the mailbox ID and sequence using the
/// domain-separated construction specified in `MLS_TRANSITION_JOURNAL.md`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RelayDeliveryId {
    mailbox_id: [u8; 16],
    sequence: u64,
}

impl RelayDeliveryId {
    /// Construct a delivery identity from the relay's 16-byte mailbox ID and
    /// positive sequence number.
    pub fn new(mailbox_id: [u8; 16], sequence: u64) -> std::result::Result<Self, String> {
        if sequence == 0 {
            return Err("relay sequence must be a positive integer".to_owned());
        }
        Ok(Self {
            mailbox_id,
            sequence,
        })
    }

    /// Parse the relay's canonical 32-character lowercase hexadecimal mailbox
    /// ID and construct its delivery identity.
    pub fn from_mailbox_id(mailbox_id: &str, sequence: u64) -> std::result::Result<Self, String> {
        if mailbox_id.len() != 32 {
            return Err(
                "relay mailbox ID must contain 32 lowercase hexadecimal characters".to_owned(),
            );
        }
        let bytes = mailbox_id.as_bytes();
        let mut decoded = [0_u8; 16];
        for index in 0..16 {
            let high = decode_hex_nibble(bytes[index * 2]).ok_or_else(|| {
                "relay mailbox ID is not canonical lowercase hexadecimal".to_owned()
            })?;
            let low = decode_hex_nibble(bytes[index * 2 + 1]).ok_or_else(|| {
                "relay mailbox ID is not canonical lowercase hexadecimal".to_owned()
            })?;
            decoded[index] = (high << 4) | low;
        }
        Self::new(decoded, sequence)
    }

    /// Return the public 16-byte mailbox identifier.
    pub const fn mailbox_id(&self) -> &[u8; 16] {
        &self.mailbox_id
    }

    /// Return the positive relay sequence number.
    pub const fn sequence(&self) -> u64 {
        self.sequence
    }

    /// Derive this delivery's stable 128-bit operation identifier.
    pub fn operation_id(&self) -> OperationId {
        let mut digest = Sha256::new();
        digest.update(b"RFT-SIRM/Secure-Communications/MLS-inbound-delivery/v1\0");
        digest.update(self.mailbox_id);
        digest.update(self.sequence.to_be_bytes());
        let hash = digest.finalize();
        let mut identifier = [0_u8; 16];
        identifier.copy_from_slice(&hash[..16]);
        OperationId::from_bytes(identifier)
    }

    pub(crate) fn from_stored_parts(mailbox_id: [u8; 16], sequence: u64) -> Option<Self> {
        Self::new(mailbox_id, sequence).ok()
    }
}

fn decode_hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}

/// Outcome of an idempotent persistent MLS operation.
///
/// `Pending` carries the exact previously committed result. Repeating the same
/// request returns the same bytes without invoking OpenMLS or advancing the
/// local generation again. `ResumeInboundRelayAcknowledgement` never contains
/// plaintext: the application has already acknowledged durable handling, and
/// only the recorded relay acknowledgement remains. `AlreadyCompleted` is a
/// tombstone hit and must not trigger another MLS transition or delivery.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OperationOutcome<T> {
    /// The operation has a durable result that is still pending external acknowledgement.
    Pending(T),
    /// The application has handled the plaintext; finish this exact relay acknowledgement.
    ResumeInboundRelayAcknowledgement { delivery: RelayDeliveryId },
    /// The operation is complete and retained as an idempotency tombstone.
    AlreadyCompleted,
}
