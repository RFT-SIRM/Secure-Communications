//! Experimental client-side MLS prototype.
//!
//! This crate demonstrates a two-member RFC 9420 conversation using the
//! classical X25519 / AES-128-GCM / Ed25519 ciphersuite. It deliberately does
//! not enable OpenMLS draft post-quantum ciphersuites. Client state is held in
//! OpenMLS's in-memory storage provider and is lost when the process exits.
//! This is an interoperability and integration prototype, not a production
//! key store or a complete messaging client.

use std::fmt;

pub mod relay;

use openmls::prelude::{tls_codec::*, *};
use openmls_basic_credential::SignatureKeyPair;
use openmls_rust_crypto::OpenMlsRustCrypto;
use openmls_traits::OpenMlsProvider;

/// The classical RFC 9420 mandatory-to-implement X25519 ciphersuite.
pub const CIPHERSUITE: Ciphersuite = Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519;

/// Matches the relay's maximum opaque-envelope size.
pub const MAX_MLS_MESSAGE_BYTES: usize = 256 * 1024;

/// Leaves room for MLS framing and authentication overhead within the relay
/// envelope limit.
pub const MAX_APPLICATION_MESSAGE_BYTES: usize = 128 * 1024;

const MAX_IDENTITY_BYTES: usize = 128;

/// Error returned by the experimental MLS client boundary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MlsClientError(String);

impl MlsClientError {
    fn new(message: impl fmt::Display) -> Self {
        Self(message.to_string())
    }
}

impl fmt::Display for MlsClientError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl std::error::Error for MlsClientError {}

pub type Result<T> = std::result::Result<T, MlsClientError>;

/// Serialized MLS artifacts needed when inviting a second member.
///
/// `commit` must be delivered to existing group members; `welcome` is delivered
/// to the new member. For an initial two-member group, the creator merges the
/// commit locally before returning this bundle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Invitation {
    pub commit: Vec<u8>,
    pub welcome: Vec<u8>,
}

/// One local MLS client backed by ephemeral in-memory storage.
///
/// The identity bytes are an MLS `BasicCredential` label. They are not a
/// verified human identity. The application must authenticate the binding
/// between this credential and a real person/device through a separately
/// designed authentication and contact-verification service.
pub struct MlsClient {
    provider: OpenMlsRustCrypto,
    signature_keys: SignatureKeyPair,
    credential: CredentialWithKey,
    group: Option<MlsGroup>,
}

impl MlsClient {
    /// Create an isolated client identity and ephemeral MLS key store.
    pub fn new(identity: &[u8]) -> Result<Self> {
        validate_identity_label(identity)?;

        let provider = OpenMlsRustCrypto::default();
        let credential = BasicCredential::new(identity.to_vec());
        let signature_keys = SignatureKeyPair::new(CIPHERSUITE.signature_algorithm())
            .map_err(MlsClientError::new)?;
        signature_keys
            .store(provider.storage())
            .map_err(MlsClientError::new)?;

        let credential = CredentialWithKey {
            credential: credential.into(),
            signature_key: signature_keys.to_public_vec().into(),
        };

        Ok(Self {
            provider,
            signature_keys,
            credential,
            group: None,
        })
    }

    /// Generate a signed public KeyPackage for an invitation by another member.
    pub fn create_key_package(&self) -> Result<Vec<u8>> {
        let bundle = KeyPackage::builder()
            .build(
                CIPHERSUITE,
                &self.provider,
                &self.signature_keys,
                self.credential.clone(),
            )
            .map_err(MlsClientError::new)?;
        let bytes = bundle
            .key_package()
            .tls_serialize_detached()
            .map_err(MlsClientError::new)?;
        validate_wire_size(&bytes)?;
        Ok(bytes)
    }

    /// Create a new two-member MLS group and invite the expected peer.
    ///
    /// The caller must supply the peer identity bytes obtained from an
    /// authenticated directory or a user-verified contact record. OpenMLS
    /// validates the KeyPackage signature and protocol constraints; this
    /// comparison binds the validated credential label to the caller's
    /// independently trusted expectation. It does not establish a civil identity.
    pub fn create_group_and_invite(
        &mut self,
        key_package: &[u8],
        expected_peer_identity: &[u8],
    ) -> Result<Invitation> {
        if self.group.is_some() {
            return Err(MlsClientError::new(
                "client already belongs to an MLS group",
            ));
        }
        validate_wire_size(key_package)?;
        validate_identity_label(expected_peer_identity)?;

        // Parse into OpenMLS's untrusted input type, then validate the signature,
        // protocol version, and ciphersuite before using the KeyPackage.
        let peer_key_package_in =
            KeyPackageIn::tls_deserialize_exact(key_package).map_err(MlsClientError::new)?;
        let peer_key_package = peer_key_package_in
            .validate(self.provider.crypto(), ProtocolVersion::Mls10)
            .map_err(MlsClientError::new)?;
        if peer_key_package.ciphersuite() != CIPHERSUITE {
            return Err(MlsClientError::new(
                "peer KeyPackage uses an unsupported ciphersuite",
            ));
        }
        if peer_key_package
            .leaf_node()
            .credential()
            .serialized_content()
            != expected_peer_identity
        {
            return Err(MlsClientError::new(
                "peer KeyPackage identity does not match the trusted expected identity",
            ));
        }
        let config = MlsGroupCreateConfig::builder()
            .ciphersuite(CIPHERSUITE)
            .use_ratchet_tree_extension(true)
            .build();
        let mut group = MlsGroup::new(
            &self.provider,
            &self.signature_keys,
            &config,
            self.credential.clone(),
        )
        .map_err(MlsClientError::new)?;

        let (commit, welcome, _) = group
            .add_members(
                &self.provider,
                &self.signature_keys,
                std::slice::from_ref(&peer_key_package),
            )
            .map_err(MlsClientError::new)?;
        group
            .merge_pending_commit(&self.provider)
            .map_err(MlsClientError::new)?;

        let commit = commit.to_bytes().map_err(MlsClientError::new)?;
        // OpenMLS exposes the Welcome as a serializable MLS message directly.
        let welcome = welcome
            .tls_serialize_detached()
            .map_err(MlsClientError::new)?;
        validate_wire_size(&commit)?;
        validate_wire_size(&welcome)?;

        self.group = Some(group);
        Ok(Invitation { commit, welcome })
    }

    /// Join a conversation from an MLS Welcome whose inviter matches a trusted label.
    ///
    /// `expected_inviter_identity` must come from an authenticated directory or
    /// a user-verified contact record. OpenMLS validates the Welcome and its
    /// sender leaf; this comparison binds that verified credential label to the
    /// caller's independent expectation. This prototype does not implement the
    /// Authentication Service or the contact-verification ceremony itself.
    ///
    /// OpenMLS consumes the one-time KeyPackage private material while staging
    /// a Welcome. If the expected identity does not match, this client rejects
    /// the Welcome and the corresponding KeyPackage must not be reused.
    pub fn join_group(
        &mut self,
        welcome_bytes: &[u8],
        expected_inviter_identity: &[u8],
    ) -> Result<()> {
        if self.group.is_some() {
            return Err(MlsClientError::new(
                "client already belongs to an MLS group",
            ));
        }
        validate_wire_size(welcome_bytes)?;
        validate_identity_label(expected_inviter_identity)?;

        let welcome_message =
            MlsMessageIn::tls_deserialize_exact(welcome_bytes).map_err(MlsClientError::new)?;
        let welcome = match welcome_message.extract() {
            MlsMessageBodyIn::Welcome(welcome) => welcome,
            _ => return Err(MlsClientError::new("expected an MLS Welcome message")),
        };
        if welcome.ciphersuite() != CIPHERSUITE {
            return Err(MlsClientError::new(
                "Welcome uses an unsupported ciphersuite",
            ));
        }
        let config = MlsGroupJoinConfig::builder()
            .use_ratchet_tree_extension(true)
            .build();
        let staged = StagedWelcome::new_from_welcome(&self.provider, &config, welcome, None)
            .map_err(MlsClientError::new)?;
        let inviter_identity = staged
            .welcome_sender()
            .map_err(MlsClientError::new)?
            .credential()
            .serialized_content();
        if inviter_identity != expected_inviter_identity {
            return Err(MlsClientError::new(
                "Welcome sender identity does not match the trusted expected inviter",
            ));
        }
        let group = staged
            .into_group(&self.provider)
            .map_err(MlsClientError::new)?;
        self.group = Some(group);
        Ok(())
    }

    /// Encrypt an application payload for the current MLS group.
    pub fn create_application_message(&mut self, plaintext: &[u8]) -> Result<Vec<u8>> {
        if plaintext.len() > MAX_APPLICATION_MESSAGE_BYTES {
            return Err(MlsClientError::new(format!(
                "application message exceeds {MAX_APPLICATION_MESSAGE_BYTES} bytes"
            )));
        }
        let group = self
            .group
            .as_mut()
            .ok_or_else(|| MlsClientError::new("client has not joined an MLS group"))?;
        let message = group
            .create_message(&self.provider, &self.signature_keys, plaintext)
            .map_err(MlsClientError::new)?;
        let bytes = message.to_bytes().map_err(MlsClientError::new)?;
        validate_wire_size(&bytes)?;
        Ok(bytes)
    }

    /// Authenticate and decrypt one incoming application message.
    ///
    /// This method intentionally exposes only application payloads. Control
    /// messages (proposals/commits) require a separate authorization and group
    /// state-transition API and are not silently merged by this prototype.
    pub fn process_application_message(&mut self, bytes: &[u8]) -> Result<Vec<u8>> {
        validate_wire_size(bytes)?;
        let group = self
            .group
            .as_mut()
            .ok_or_else(|| MlsClientError::new("client has not joined an MLS group"))?;
        let message = MlsMessageIn::tls_deserialize_exact(bytes).map_err(MlsClientError::new)?;
        let protocol_message = message
            .try_into_protocol_message()
            .map_err(MlsClientError::new)?;
        if !matches!(&protocol_message, ProtocolMessage::PrivateMessage(_))
            || protocol_message.content_type() != ContentType::Application
        {
            return Err(MlsClientError::new(
                "only private MLS application messages are accepted",
            ));
        }
        let processed = group
            .process_message(&self.provider, protocol_message)
            .map_err(MlsClientError::new)?;

        match processed.into_content() {
            ProcessedMessageContent::ApplicationMessage(message) => {
                let plaintext = message.into_bytes();
                if plaintext.len() > MAX_APPLICATION_MESSAGE_BYTES {
                    return Err(MlsClientError::new(format!(
                        "incoming application message exceeds {MAX_APPLICATION_MESSAGE_BYTES} bytes"
                    )));
                }
                Ok(plaintext)
            }
            _ => Err(MlsClientError::new(
                "received MLS control content; private application messages only",
            )),
        }
    }

    /// Number of members in the active group, for diagnostics and tests.
    pub fn member_count(&self) -> Result<usize> {
        self.group
            .as_ref()
            .map(|group| group.members().count())
            .ok_or_else(|| MlsClientError::new("client has not joined an MLS group"))
    }
}

fn validate_identity_label(identity: &[u8]) -> Result<()> {
    if identity.is_empty() || identity.len() > MAX_IDENTITY_BYTES {
        return Err(MlsClientError::new(format!(
            "identity label must contain 1..={MAX_IDENTITY_BYTES} bytes"
        )));
    }
    Ok(())
}

fn validate_wire_size(bytes: &[u8]) -> Result<()> {
    if bytes.is_empty() {
        return Err(MlsClientError::new("MLS wire message must not be empty"));
    }
    if bytes.len() > MAX_MLS_MESSAGE_BYTES {
        return Err(MlsClientError::new(format!(
            "MLS wire message exceeds {MAX_MLS_MESSAGE_BYTES} bytes"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_authenticated_application_payloads_over_the_inbound_limit() {
        let mut alice = MlsClient::new(b"alice-device-1").expect("create Alice");
        let mut bob = MlsClient::new(b"bob-device-1").expect("create Bob");
        let key_package = bob.create_key_package().expect("create Bob KeyPackage");
        let invitation = alice
            .create_group_and_invite(&key_package, b"bob-device-1")
            .expect("create group and invite Bob");
        bob.join_group(&invitation.welcome, b"alice-device-1")
            .expect("join Bob");

        // Bypass the client's outbound payload cap to model an authenticated
        // peer that sends a larger, otherwise-valid MLS application message.
        let oversized = vec![0_u8; MAX_APPLICATION_MESSAGE_BYTES + 1];
        let wire_message = alice
            .group
            .as_mut()
            .expect("Alice group")
            .create_message(&alice.provider, &alice.signature_keys, &oversized)
            .expect("create oversized test message")
            .to_bytes()
            .expect("serialize oversized test message");

        assert!(bob.process_application_message(&wire_message).is_err());
    }
}
