//! Experimental client-side MLS implementation.
//!
//! MlsClient provides an in-memory test profile; PersistentMlsClient provides
//! encrypted SQLite profile storage and transactional MLS state transitions.
//! The sibling relay module transports opaque envelopes only.

use std::{fmt, path::Path, rc::Rc};

use openmls::prelude::{tls_codec::*, *};
use openmls_basic_credential::SignatureKeyPair;
use openmls_rust_crypto::OpenMlsRustCrypto;
use openmls_traits::storage::StorageProvider as StorageProviderTrait;
use openmls_traits::OpenMlsProvider as OpenMlsProviderTrait;
use rusqlite::Connection;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

pub mod anchor;
mod control_operation_store;
mod credential_rotation_store;
mod group_invitation_store;
mod key_package_store;
mod operation_store;
pub mod operations;
pub mod relay;
pub mod storage;
mod welcome_store;
pub use operations::{OperationId, OperationOutcome, RelayDeliveryId};
pub use storage::{SqliteJsonCodec, SqliteMlsProvider};

use crate::operation_store::OperationKind;
use crate::storage::{
    advance_profile_generation, load_client_metadata, store_client_metadata, ClientMetadata,
    PROFILE_METADATA_SCHEMA,
};

/// The classical RFC 9420 mandatory-to-implement X25519 ciphersuite.
pub const CIPHERSUITE: Ciphersuite = Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519;

/// Matches the relay's maximum opaque-envelope size.
pub const MAX_MLS_MESSAGE_BYTES: usize = 256 * 1024;

/// Leaves room for MLS framing and authentication overhead within the relay
/// envelope limit.
pub const MAX_APPLICATION_MESSAGE_BYTES: usize = 128 * 1024;

const MAX_IDENTITY_BYTES: usize = 128;
const MAX_STAGED_KEY_PACKAGE_BUNDLE_BYTES: usize = 64 * 1024;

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
/// Commit must be delivered to existing group members; Welcome is delivered to
/// the new member. For an initial two-member group, the creator merges the
/// commit locally before returning this bundle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Invitation {
    pub commit: Vec<u8>,
    pub welcome: Vec<u8>,
}

/// Durable MLS signing-credential rotation artifact.
///
/// Deliver `commit` to the active group. The peer must explicitly process and
/// approve it, then return an authenticated MLS application acknowledgement.
/// Publish `credential_pin` through the authenticated contact-verification
/// channel; relay queue acceptance alone does not complete the rotation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MlsSigningCredentialRotation {
    /// Stable caller-supplied ID that must accompany the Commit to the peer.
    pub operation_id: OperationId,
    /// Exact MLS self-update Commit bytes.
    pub commit: Vec<u8>,
    /// New public signing pin installed by the Commit.
    pub credential_pin: MlsCredentialPin,
}

/// A caller-supplied pin for a remote MLS credential.
///
/// The pin binds the opaque BasicCredential identity bytes to the Ed25519
/// signature public key used by this prototype's fixed ciphersuite. The
/// caller must authenticate this pair through a trusted directory or an
/// out-of-band contact-verification ceremony. Constructing or exchanging a
/// pin does not itself authenticate a person or device.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct MlsCredentialPin {
    identity: Vec<u8>,
    signature_public_key: [u8; 32],
}

impl MlsCredentialPin {
    /// Construct a credential pin from identity bytes and an Ed25519 public key.
    pub fn new(identity: &[u8], signature_public_key: &[u8]) -> Result<Self> {
        validate_identity_label(identity)?;
        let signature_public_key: [u8; 32] = signature_public_key.try_into().map_err(|_| {
            MlsClientError::new("Ed25519 signature public key must contain exactly 32 bytes")
        })?;
        Ok(Self {
            identity: identity.to_vec(),
            signature_public_key,
        })
    }

    /// Opaque BasicCredential identity bytes.
    pub fn identity(&self) -> &[u8] {
        &self.identity
    }

    /// Ed25519 signature public key bytes.
    pub fn signature_public_key(&self) -> &[u8] {
        &self.signature_public_key
    }
}

/// Kind of authenticated inbound MLS control message awaiting application review.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum MlsControlMessageKind {
    Proposal,
    Commit,
}

/// Public summary of a proposal covered by a standalone Proposal or staged Commit.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct MlsControlProposalSummary {
    /// Human-readable OpenMLS proposal variant, such as `Remove` or `Add`.
    pub proposal_type: String,
    /// Authenticated MLS proposal reference.
    pub proposal_reference: Vec<u8>,
    /// Target leaf index for a Remove proposal, when applicable.
    pub removed_member_leaf_index: Option<String>,
    /// BasicCredential identity in an Add proposal's KeyPackage, when applicable.
    pub added_member_identity: Option<Vec<u8>>,
}

/// Authenticated, durable review information for an inbound Proposal or Commit.
///
/// A pending review means the sender ratchet update and this review record are
/// already committed. The application must explicitly approve or reject a
/// standalone Proposal; a staged Commit may only be approved, because its
/// sender ratchet has already been consumed and it advances the group epoch.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct MlsControlMessageReview {
    pub operation_id: OperationId,
    pub kind: MlsControlMessageKind,
    pub group_id: Vec<u8>,
    pub source_epoch: u64,
    pub target_epoch: Option<u64>,
    pub sender_pin: MlsCredentialPin,
    pub sender_leaf_index: String,
    pub proposals: Vec<MlsControlProposalSummary>,
    pub self_removed: bool,
}

fn summarize_control_proposal(queued: &QueuedProposal) -> MlsControlProposalSummary {
    let (removed_member_leaf_index, added_member_identity) = match queued.proposal() {
        Proposal::Remove(proposal) => (Some(proposal.removed().to_string()), None),
        Proposal::Add(proposal) => (
            None,
            Some(
                proposal
                    .key_package()
                    .leaf_node()
                    .credential()
                    .serialized_content()
                    .to_vec(),
            ),
        ),
        _ => (None, None),
    };
    MlsControlProposalSummary {
        proposal_type: format!("{:?}", queued.proposal().proposal_type()),
        proposal_reference: queued.proposal_reference_ref().as_slice().to_vec(),
        removed_member_leaf_index,
        added_member_identity,
    }
}

fn control_review_from_content(
    operation_id: OperationId,
    group_id: Vec<u8>,
    source_epoch: u64,
    sender: &Sender,
    sender_pin: MlsCredentialPin,
    content: ProcessedMessageContent,
) -> Result<(
    MlsControlMessageReview,
    control_operation_store::StoredControlPayload,
)> {
    let sender_index = match sender {
        Sender::Member(index) => *index,
        _ => {
            return Err(MlsClientError::new(
                "only authenticated MLS messages from current group members are accepted for control review",
            ));
        }
    };
    let (kind, target_epoch, proposals, self_removed, payload) = match content {
        ProcessedMessageContent::ProposalMessage(proposal) => (
            MlsControlMessageKind::Proposal,
            None,
            vec![summarize_control_proposal(&proposal)],
            false,
            control_operation_store::StoredControlPayload::Proposal(*proposal),
        ),
        ProcessedMessageContent::StagedCommitMessage(staged_commit) => (
            MlsControlMessageKind::Commit,
            Some(staged_commit.epoch().as_u64()),
            staged_commit
                .queued_proposals()
                .map(summarize_control_proposal)
                .collect(),
            staged_commit.self_removed(),
            control_operation_store::StoredControlPayload::Commit(*staged_commit),
        ),
        _ => {
            return Err(MlsClientError::new(
                "only standalone MLS Proposal and staged Commit content can enter control review",
            ));
        }
    };
    let review = MlsControlMessageReview {
        operation_id,
        kind,
        group_id,
        source_epoch,
        target_epoch,
        sender_pin,
        sender_leaf_index: sender_index.to_string(),
        proposals,
        self_removed,
    };
    Ok((review, payload))
}

/// One local MLS client, parameterized by its OpenMLS provider.
///
/// The default provider is ephemeral and intended for tests. Use
/// PersistentMlsClient for encrypted, durable local state.
pub struct MlsClient<P = OpenMlsRustCrypto>
where
    P: openmls::storage::OpenMlsProvider,
{
    provider: P,
    signature_keys: SignatureKeyPair,
    credential: CredentialWithKey,
    identity: Vec<u8>,
    group: Option<MlsGroup>,
    transaction_connection: Option<Rc<Connection>>,
}

/// Persistent local MLS client backed by an encrypted SQLite profile.
pub type PersistentMlsClient = MlsClient<SqliteMlsProvider>;

impl MlsClient<OpenMlsRustCrypto> {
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
            identity: identity.to_vec(),
            group: None,
            transaction_connection: None,
        })
    }
}

impl PersistentMlsClient {
    /// Open or create an encrypted local MLS profile using the operating-system credential store.
    ///
    /// A random 256-bit SQLCipher key is provisioned in the native credential store
    /// for a new profile. Existing profiles fail closed if their matching key is
    /// missing or malformed. On POSIX, the profile directory must be mode 0700
    /// and database and lock files must be mode 0600. On Windows, use a per-user
    /// directory protected by a restrictive ACL.
    pub fn open(data_directory: impl AsRef<Path>, identity: &[u8]) -> Result<Self> {
        Self::open_with_system_keyring(data_directory, identity)
    }

    /// Open or create a profile with an environment-supplied key for development only.
    ///
    /// This method reads SIRM_MLS_STORAGE_KEY_HEX. It is not a protected key store
    /// and must not be used as the default application profile-opening path.
    pub fn open_with_development_key(
        data_directory: impl AsRef<Path>,
        identity: &[u8],
    ) -> Result<Self> {
        let storage_key = storage::load_development_storage_key().map_err(MlsClientError::new)?;
        Self::open_with_key(data_directory, identity, &storage_key)
    }

    /// Open or create a persistent profile using the operating-system credential store.
    ///
    /// A random 256-bit SQLCipher key is created in the OS credential store only
    /// when the database does not yet exist. If an existing database has no
    /// matching credential, opening fails closed rather than replacing its key.
    /// The keyring account is derived from the canonical profile directory and
    /// identity label; moving the directory requires an explicit key migration
    /// or the open_with_key API.
    pub fn open_with_system_keyring(
        data_directory: impl AsRef<Path>,
        identity: &[u8],
    ) -> Result<Self> {
        validate_identity_label(identity)?;
        let provider =
            SqliteMlsProvider::open_with_system_keyring(data_directory.as_ref(), identity)?;
        Self::open_from_provider(provider, identity)
    }

    /// Open a persistent profile using a key supplied by the calling application.
    ///
    /// SQLCipher encrypts and authenticates database pages. The caller should
    /// keep key material in a zeroizing container for its entire lifetime and
    /// must not persist it beside the database.
    pub fn open_with_key(
        data_directory: impl AsRef<Path>,
        identity: &[u8],
        storage_key: &[u8; 32],
    ) -> Result<Self> {
        validate_identity_label(identity)?;
        let provider = SqliteMlsProvider::open(data_directory.as_ref(), storage_key)?;
        Self::open_from_provider(provider, identity)
    }

    /// Return the SQLCipher-protected local MLS state counter.
    ///
    /// This is a diagnostic/local ordering value only. It is stored inside the
    /// profile database and rolls back with an older valid snapshot; it is not
    /// an anti-rollback guarantee or a substitute for an independent anchor.
    pub fn local_state_generation(&self) -> Result<u64> {
        self.provider.state_generation()
    }

    fn open_from_provider(provider: SqliteMlsProvider, identity: &[u8]) -> Result<Self> {
        let metadata = provider.load_metadata()?;
        let connection = provider.connection();

        if provider.is_new_database() {
            if metadata.is_some() {
                return Err(MlsClientError::new(
                    "new MLS database unexpectedly contains profile metadata",
                ));
            }

            let signature_keys = SignatureKeyPair::new(CIPHERSUITE.signature_algorithm())
                .map_err(MlsClientError::new)?;
            let credential = CredentialWithKey {
                credential: BasicCredential::new(identity.to_vec()).into(),
                signature_key: signature_keys.to_public_vec().into(),
            };

            let transaction = connection
                .unchecked_transaction()
                .map_err(MlsClientError::new)?;
            signature_keys
                .store(provider.storage())
                .map_err(MlsClientError::new)?;

            let client = Self {
                provider,
                signature_keys,
                credential,
                identity: identity.to_vec(),
                group: None,
                transaction_connection: Some(Rc::clone(&connection)),
            };
            client.persist_metadata(None)?;
            transaction.commit().map_err(MlsClientError::new)?;
            return Ok(client);
        }

        let metadata = metadata.ok_or_else(|| {
            MlsClientError::new(
                "existing MLS database has no authenticated client metadata; refusing to reinitialize",
            )
        })?;
        if metadata.identity != identity {
            return Err(MlsClientError::new(
                "MLS profile identity does not match the requested identity",
            ));
        }

        let signature_keys = SignatureKeyPair::read(
            provider.storage(),
            &metadata.signing_public_key,
            CIPHERSUITE.signature_algorithm(),
        )
        .ok_or_else(|| {
            MlsClientError::new("MLS signing key is missing from encrypted profile storage")
        })?;

        let credential = CredentialWithKey {
            credential: BasicCredential::new(identity.to_vec()).into(),
            signature_key: signature_keys.to_public_vec().into(),
        };

        let group = match metadata.group_id {
            Some(encoded_group_id) => {
                let group_id = GroupId::tls_deserialize_exact(encoded_group_id.as_slice())
                    .map_err(MlsClientError::new)?;
                Some(
                    MlsGroup::load(provider.storage(), &group_id)
                        .map_err(MlsClientError::new)?
                        .ok_or_else(|| {
                            MlsClientError::new(
                                "profile metadata references an MLS group absent from storage",
                            )
                        })?,
                )
            }
            None => None,
        };

        Ok(Self {
            provider,
            signature_keys,
            credential,
            identity: identity.to_vec(),
            group,
            transaction_connection: Some(connection),
        })
    }
}

impl<P> MlsClient<P>
where
    P: openmls::storage::OpenMlsProvider,
{
    /// Export this client's public BasicCredential identity and signing-key pin.
    ///
    /// The returned values are public, but the caller must authenticate their
    /// association with the intended contact before trusting them.
    pub fn credential_pin(&self) -> Result<MlsCredentialPin> {
        MlsCredentialPin::new(&self.identity, &self.signature_keys.to_public_vec())
    }

    /// Generate a signed public KeyPackage for an invitation by another member.
    pub fn create_key_package(&self) -> Result<Vec<u8>> {
        self.with_storage_transaction(|| {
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
        })
    }

    /// Create a new two-member MLS group and invite the expected peer.
    ///
    /// OpenMLS validates the KeyPackage signature, protocol version, and
    /// ciphersuite. This method additionally requires both the BasicCredential
    /// identity bytes and Ed25519 signature public key to match the caller's
    /// independently authenticated pin. The pin itself is not a civil-identity
    /// proof; the caller must obtain it from a trusted directory or
    /// user-verified contact ceremony.
    pub fn create_group_and_invite(
        &mut self,
        key_package: &[u8],
        expected_peer: &MlsCredentialPin,
    ) -> Result<Invitation> {
        if let Some(connection) = self.transaction_connection.as_ref() {
            if credential_rotation_store::has_pending(connection.as_ref())? {
                return Err(MlsClientError::new(
                    "an MLS signing-credential rotation is pending; acknowledge it before creating another group",
                ));
            }
            if group_invitation_store::has_pending(connection.as_ref())? {
                return Err(MlsClientError::new(
                    "a durable group invitation is pending; recover or acknowledge it before using the legacy group-creation API",
                ));
            }
            if has_pending_control_activity(connection.as_ref())? {
                return Err(MlsClientError::new(
                    "an MLS control message is awaiting review; resolve it before creating another group",
                ));
            }
            if welcome_store::has_pending(connection.as_ref())? {
                return Err(MlsClientError::new(
                    "a durable Welcome acceptance is pending; recover it before starting a new group",
                ));
            }
            if has_pending_control_activity(connection.as_ref())? {
                return Err(MlsClientError::new(
                    "an MLS control message is awaiting review; resolve it before creating another group",
                ));
            }
        }
        if self.group.is_some() {
            return Err(MlsClientError::new(
                "client already belongs to an MLS group",
            ));
        }
        validate_wire_size(key_package)?;

        let (invitation, group) = self.with_storage_transaction(|| {
            // Parse into OpenMLS's untrusted input type, then validate the
            // signature, protocol version, and ciphersuite before use.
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
            let peer_leaf = peer_key_package.leaf_node();
            if peer_leaf.credential().serialized_content() != expected_peer.identity()
                || peer_leaf.signature_key().as_slice() != expected_peer.signature_public_key()
            {
                return Err(MlsClientError::new(
                    "peer KeyPackage credential does not match the trusted identity and signing-key pin",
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
            let welcome = welcome
                .tls_serialize_detached()
                .map_err(MlsClientError::new)?;
            validate_wire_size(&commit)?;
            validate_wire_size(&welcome)?;

            self.persist_metadata(Some(&group))?;
            Ok((Invitation { commit, welcome }, group))
        })?;

        self.group = Some(group);
        Ok(invitation)
    }

    /// Join a conversation from an MLS Welcome whose inviter matches a trusted pin.
    ///
    /// OpenMLS validates the Welcome. Before importing the group, this method
    /// checks that the verified sender leaf's BasicCredential identity bytes
    /// and Ed25519 signature public key both match the caller's expected pin.
    /// The caller must authenticate that pin independently; this prototype
    /// does not implement the Authentication Service or contact-verification
    /// ceremony itself.
    ///
    /// Persistent clients preserve one-time KeyPackage consumption when a
    /// staged Welcome is rejected. The in-memory test client should be
    /// discarded after a failed staged Welcome.
    pub fn join_group(
        &mut self,
        welcome_bytes: &[u8],
        expected_inviter: &MlsCredentialPin,
    ) -> Result<()> {
        if self.group.is_some() {
            return Err(MlsClientError::new(
                "client already belongs to an MLS group",
            ));
        }
        if let Some(connection) = self.transaction_connection.as_ref() {
            if welcome_store::has_pending(connection.as_ref())? {
                return Err(MlsClientError::new(
                    "a durable Welcome acceptance is pending; recover it before using the legacy join API",
                ));
            }
            if group_invitation_store::has_pending(connection.as_ref())? {
                return Err(MlsClientError::new(
                    "a durable group invitation is pending; recover or acknowledge it before accepting a Welcome",
                ));
            }
            if has_pending_control_activity(connection.as_ref())? {
                return Err(MlsClientError::new(
                    "an MLS control message is awaiting review; resolve it before accepting a Welcome",
                ));
            }
        }
        validate_wire_size(welcome_bytes)?;

        // OpenMLS consumes the one-time KeyPackage private material while
        // staging a Welcome, even if the application later rejects the sender
        // identity or declines to join. Commit that consumption independently
        // so an identity mismatch cannot roll it back and make the KeyPackage
        // reusable.
        let staged = self.with_storage_transaction(|| {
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
            // Snapshot every KeyPackage reference carried by this Welcome.
            // OpenMLS may delete the matching private bundle during staging,
            // before later Welcome or inviter-pin validation completes.
            let key_package_refs = welcome
                .secrets()
                .iter()
                .map(|secret| secret.new_member().clone())
                .collect::<Vec<_>>();

            // Keep the staging result nested so one-time KeyPackage consumption
            // and its durable operation tombstone commit even when a later
            // Welcome check rejects the staged result.
            let staged_result =
                StagedWelcome::new_from_welcome(&self.provider, &config, welcome, None)
                    .map_err(MlsClientError::new);

            if let Some(connection) = self.transaction_connection.as_ref() {
                for key_package_ref in &key_package_refs {
                    let package_remains = self
                        .provider
                        .storage()
                        .key_package::<_, openmls::key_packages::KeyPackageBundle>(key_package_ref)
                        .map_err(MlsClientError::new)?
                        .is_some();
                    if !package_remains {
                        key_package_store::mark_consumed_by_ref(
                            connection.as_ref(),
                            key_package_ref.as_slice(),
                        )?;
                    }
                }
            }

            Ok(staged_result)
        })?;
        let staged = staged?;

        let inviter_leaf = staged.welcome_sender().map_err(MlsClientError::new)?;
        if inviter_leaf.credential().serialized_content() != expected_inviter.identity()
            || inviter_leaf.signature_key().as_slice() != expected_inviter.signature_public_key()
        {
            return Err(MlsClientError::new(
                "Welcome sender credential does not match the trusted identity and signing-key pin",
            ));
        }

        // Importing the group is a separate transaction. If it fails, the
        // already-consumed one-time KeyPackage remains consumed.
        let group = self.with_storage_transaction(|| {
            let group = staged
                .into_group(&self.provider)
                .map_err(MlsClientError::new)?;
            self.persist_metadata(Some(&group))?;
            Ok(group)
        })?;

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

        self.with_group_transaction(|group, provider, signer| {
            let message = group
                .create_message(provider, signer, plaintext)
                .map_err(MlsClientError::new)?;
            let bytes = message.to_bytes().map_err(MlsClientError::new)?;
            validate_wire_size(&bytes)?;
            Ok(bytes)
        })
    }

    /// Authenticate and decrypt one incoming application message.
    ///
    /// This method intentionally exposes only application payloads. Control
    /// messages (proposals/commits) require a separate authorization and group
    /// state-transition API and are not silently merged by this prototype.
    pub fn process_application_message(&mut self, bytes: &[u8]) -> Result<Vec<u8>> {
        validate_wire_size(bytes)?;

        self.with_group_transaction(|group, provider, _signer| {
            let message =
                MlsMessageIn::tls_deserialize_exact(bytes).map_err(MlsClientError::new)?;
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
                .process_message(provider, protocol_message)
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
        })
    }

    /// Number of members in the active group, for diagnostics and tests.
    pub fn member_count(&self) -> Result<usize> {
        self.group
            .as_ref()
            .map(|group| group.members().count())
            .ok_or_else(|| MlsClientError::new("client has not joined an MLS group"))
    }

    fn with_storage_transaction<T>(&self, operation: impl FnOnce() -> Result<T>) -> Result<T> {
        let Some(connection) = self.transaction_connection.clone() else {
            return operation();
        };
        if credential_rotation_store::has_pending(connection.as_ref())? {
            return Err(MlsClientError::new(
                "an MLS signing-credential rotation is pending; recover or acknowledge its Commit before changing profile state",
            ));
        }
        let transaction = connection
            .unchecked_transaction()
            .map_err(MlsClientError::new)?;

        let operation_result = operation().and_then(|value| {
            advance_profile_generation(connection.as_ref())?;
            Ok(value)
        });

        match operation_result {
            Ok(value) => {
                transaction.commit().map_err(MlsClientError::new)?;
                Ok(value)
            }
            Err(error) => match transaction.rollback() {
                Ok(()) => Err(error),
                Err(rollback_error) => Err(MlsClientError::new(format!(
                    "{error}; MLS storage rollback failed: {rollback_error}"
                ))),
            },
        }
    }

    fn with_group_transaction<T>(
        &mut self,
        operation: impl FnOnce(&mut MlsGroup, &P, &SignatureKeyPair) -> Result<T>,
    ) -> Result<T> {
        let Some(group_id) = self.group.as_ref().map(|group| group.group_id().clone()) else {
            return Err(MlsClientError::new("client has not joined an MLS group"));
        };

        let Some(connection) = self.transaction_connection.clone() else {
            let group = self
                .group
                .as_mut()
                .ok_or_else(|| MlsClientError::new("client has not joined an MLS group"))?;
            return operation(group, &self.provider, &self.signature_keys);
        };
        if credential_rotation_store::has_pending(connection.as_ref())? {
            return Err(MlsClientError::new(
                "an MLS signing-credential rotation is pending; recover or acknowledge its Commit before advancing group state",
            ));
        }
        if group_invitation_store::has_pending(connection.as_ref())? {
            return Err(MlsClientError::new(
                "a group invitation is pending; recover or acknowledge it before advancing MLS group state",
            ));
        }
        if has_pending_control_activity(connection.as_ref())? {
            return Err(MlsClientError::new(
                "an MLS control message is awaiting review; approve or reject it before advancing group state",
            ));
        }

        let transaction = connection
            .unchecked_transaction()
            .map_err(MlsClientError::new)?;
        let mut group = self
            .group
            .take()
            .ok_or_else(|| MlsClientError::new("client has not joined an MLS group"))?;

        let operation_result = operation(&mut group, &self.provider, &self.signature_keys)
            .and_then(|value| {
                advance_profile_generation(connection.as_ref())?;
                Ok(value)
            });

        match operation_result {
            Ok(value) => match transaction.commit() {
                Ok(()) => {
                    self.group = Some(group);
                    Ok(value)
                }
                Err(commit_error) => {
                    let commit_error = MlsClientError::new(commit_error);
                    self.restore_group(&group_id).map_err(|restore_error| {
                        MlsClientError::new(format!(
                            "{commit_error}; persisted MLS group could not be reloaded: {restore_error}"
                        ))
                    })?;
                    Err(commit_error)
                }
            },
            Err(operation_error) => {
                let rollback_result = transaction.rollback();
                let restore_result = self.restore_group(&group_id);
                match (rollback_result, restore_result) {
                    (Ok(()), Ok(())) => Err(operation_error),
                    (Err(rollback_error), Ok(())) => Err(MlsClientError::new(format!(
                        "{operation_error}; MLS group-state rollback failed: {rollback_error}"
                    ))),
                    (Ok(()), Err(restore_error)) => Err(MlsClientError::new(format!(
                        "{operation_error}; persisted MLS group could not be reloaded: {restore_error}"
                    ))),
                    (Err(rollback_error), Err(restore_error)) => Err(MlsClientError::new(format!(
                        "{operation_error}; MLS group-state rollback failed: {rollback_error}; persisted group reload failed: {restore_error}"
                    ))),
                }
            }
        }
    }

    fn restore_group(&mut self, group_id: &GroupId) -> Result<()> {
        let group = MlsGroup::load(self.provider.storage(), group_id)
            .map_err(MlsClientError::new)?
            .ok_or_else(|| MlsClientError::new("persisted MLS group is missing"))?;
        self.group = Some(group);
        Ok(())
    }

    fn persist_metadata(&self, group: Option<&MlsGroup>) -> Result<()> {
        let Some(connection) = self.transaction_connection.as_ref() else {
            return Ok(());
        };
        let group_id = group
            .map(|group| group.group_id().tls_serialize_detached())
            .transpose()
            .map_err(MlsClientError::new)?;
        let state_generation = load_client_metadata(connection)?
            .map(|metadata| metadata.state_generation)
            .unwrap_or(0);
        let metadata = ClientMetadata {
            schema_version: PROFILE_METADATA_SCHEMA,
            identity: self.identity.clone(),
            signing_public_key: self.signature_keys.to_public_vec(),
            group_id,
            state_generation,
        };
        store_client_metadata(connection, &metadata)
    }
}

/// Durable idempotent application-message operations for SQLCipher profiles.
///
/// MLS state, the operation request commitment, and the exact result are
/// committed in one SQLite transaction. These APIs are intentionally limited
/// to the persistent client; the in-memory test client has no durable ledger.
impl MlsClient<SqliteMlsProvider> {
    /// Rotate the local MLS signature key through an authenticated self-update.
    ///
    /// This runtime increment is restricted to exactly two-member groups. The
    /// new private key, updated group state, profile metadata, exact Commit, and
    /// expected peer pin are committed atomically. Retrying the same ID returns
    /// the exact same Commit and new public pin. Group-state changes stay blocked
    /// until the peer has processed and explicitly approved that Commit, then
    /// returned a private MLS application acknowledgement bound to the operation
    /// ID, group ID, and new signing key. A relay queue receipt alone is not
    /// sufficient to retire the previous signing key.
    ///
    /// The public BasicCredential identity label remains unchanged. This API
    /// rotates the MLS signing key, not the SQLCipher profile-encryption key.
    pub fn rotate_signing_credential_idempotent(
        &mut self,
        operation_id: OperationId,
    ) -> Result<OperationOutcome<MlsSigningCredentialRotation>> {
        // Copy the active group ID and sole peer pin in a bounded borrow
        // scope. No iterator or member reference may survive into the write
        // transaction below, which replaces the in-memory group state.
        let (
            group_id_object,
            group_id,
            peer_identity,
            peer_signing_public_key,
            has_pending_proposals,
        ) = {
            let group = self.group.as_ref().ok_or_else(|| {
                MlsClientError::new("signing-credential rotation requires an active MLS group")
            })?;
            if group.members().count() != 2 {
                return Err(MlsClientError::new(
                    "signing-credential rotation currently requires a two-member MLS group",
                ));
            }
            let own_leaf_index = group.own_leaf_index();
            let mut peers = group
                .members()
                .filter(|member| member.index != own_leaf_index);
            let peer = peers
                .next()
                .ok_or_else(|| MlsClientError::new("two-member MLS group has no remote peer"))?;
            let peer_identity = peer.credential.serialized_content().to_vec();
            let peer_signing_public_key = peer.signature_key.clone();
            if peers.next().is_some() {
                return Err(MlsClientError::new(
                    "signing-credential rotation currently supports exactly one remote peer",
                ));
            }
            MlsCredentialPin::new(&peer_identity, &peer_signing_public_key)?;
            let group_id_object = group.group_id().clone();
            let group_id = group_id_object
                .tls_serialize_detached()
                .map_err(MlsClientError::new)?;
            (
                group_id_object,
                group_id,
                peer_identity,
                peer_signing_public_key,
                group.has_pending_proposals(),
            )
        };
        let current_signing_public_key = self.signature_keys.to_public_vec();
        let connection = self.transaction_connection.clone().ok_or_else(|| {
            MlsClientError::new("persistent credential-rotation journal is unavailable")
        })?;
        let transaction = connection
            .unchecked_transaction()
            .map_err(MlsClientError::new)?;

        if let Some(record) = credential_rotation_store::get(connection.as_ref(), operation_id)? {
            let retry_commitment = credential_rotation_store::request_commitment(
                &self.identity,
                &group_id,
                &record.old_signing_public_key,
                &record.peer_identity,
                &record.peer_signing_public_key,
            );
            if record.request_commitment != retry_commitment {
                return Err(MlsClientError::new(
                    "credential-rotation operation ID was reused for a different profile or group",
                ));
            }
            self.validate_credential_rotation_record(&record)?;
            let outcome = if record.peer_acknowledged {
                OperationOutcome::AlreadyCompleted
            } else {
                OperationOutcome::Pending(self.credential_rotation_artifact(operation_id, &record)?)
            };
            transaction.commit().map_err(MlsClientError::new)?;
            return Ok(outcome);
        }

        if has_pending_proposals {
            return Err(MlsClientError::new(
                "pending MLS proposals must be committed or rejected before signing-credential rotation",
            ));
        }
        if credential_rotation_store::has_pending(connection.as_ref())? {
            return Err(MlsClientError::new(
                "another signing-credential rotation is pending; recover or acknowledge it before starting a new rotation",
            ));
        }
        if key_package_store::has_pending(connection.as_ref())? {
            return Err(MlsClientError::new(
                "an unconsumed one-time KeyPackage is pending; consume or retire it before rotating the signing credential",
            ));
        }
        if operation_store::has_pending(connection.as_ref())? {
            return Err(MlsClientError::new(
                "an application-message outbox operation is pending; acknowledge it before rotating the signing credential",
            ));
        }
        if group_invitation_store::has_pending(connection.as_ref())?
            || welcome_store::has_pending(connection.as_ref())?
            || has_pending_control_activity(connection.as_ref())?
        {
            return Err(MlsClientError::new(
                "another MLS outbox, Welcome, or control review is pending; resolve it before rotating the signing credential",
            ));
        }

        let old_signing_public_key = current_signing_public_key;
        let request_commitment = credential_rotation_store::request_commitment(
            &self.identity,
            &group_id,
            &old_signing_public_key,
            &peer_identity,
            &peer_signing_public_key,
        );

        // Every operation registry enforces profile-wide ID uniqueness. The
        // SQL triggers in credential_rotation_store provide the inverse guard.
        if operation_store::get(connection.as_ref(), operation_id)?.is_some()
            || key_package_store::get(connection.as_ref(), operation_id)?.is_some()
            || welcome_store::get(connection.as_ref(), operation_id)?.is_some()
            || group_invitation_store::get(connection.as_ref(), operation_id)?.is_some()
            || control_operation_store::get(connection.as_ref(), operation_id)?.is_some()
        {
            return Err(MlsClientError::new(
                "MLS operation ID is already used by another operation kind",
            ));
        }

        let new_signature_keys = SignatureKeyPair::new(CIPHERSUITE.signature_algorithm())
            .map_err(MlsClientError::new)?;
        let new_signing_public_key = new_signature_keys.to_public_vec();
        if new_signing_public_key == old_signing_public_key {
            return Err(MlsClientError::new(
                "generated signing key unexpectedly matches the active signing key",
            ));
        }
        let new_credential = CredentialWithKey {
            credential: BasicCredential::new(self.identity.clone()).into(),
            signature_key: new_signing_public_key.clone().into(),
        };
        let new_credential_pin = MlsCredentialPin::new(&self.identity, &new_signing_public_key)?;

        // OpenMLS stores signature keys separately from the group object. This
        // insert is part of the same transaction as the self-update and journal.
        new_signature_keys
            .store(self.provider.storage())
            .map_err(MlsClientError::new)?;

        let mut group = self
            .group
            .take()
            .ok_or_else(|| MlsClientError::new("client has not joined an MLS group"))?;

        let operation_result = (|| {
            let new_signer = NewSignerBundle {
                signer: &new_signature_keys,
                credential_with_key: new_credential.clone(),
            };
            let commit_bundle = group
                .self_update_with_new_signer(
                    &self.provider,
                    &self.signature_keys,
                    new_signer,
                    LeafNodeParameters::default(),
                )
                .map_err(MlsClientError::new)?;
            let commit = commit_bundle
                .commit()
                .to_bytes()
                .map_err(MlsClientError::new)?;
            validate_wire_size(&commit)?;

            // Commit the locally staged MLS transition before publishing its
            // exact bytes in the durable outbox. Both remain in this transaction.
            group
                .merge_pending_commit(&self.provider)
                .map_err(MlsClientError::new)?;

            let generation = advance_profile_generation(connection.as_ref())?;
            let mut metadata = load_client_metadata(connection.as_ref())?
                .ok_or_else(|| MlsClientError::new("MLS profile metadata is missing"))?;
            if metadata.identity != self.identity
                || metadata.signing_public_key != old_signing_public_key
            {
                return Err(MlsClientError::new(
                    "profile signing metadata changed during credential rotation",
                ));
            }
            metadata.signing_public_key = new_signing_public_key.clone();
            metadata.group_id = Some(
                group
                    .group_id()
                    .tls_serialize_detached()
                    .map_err(MlsClientError::new)?,
            );
            store_client_metadata(connection.as_ref(), &metadata)?;
            credential_rotation_store::insert(
                connection.as_ref(),
                credential_rotation_store::PendingCredentialRotation {
                    operation_id,
                    request_commitment,
                    group_id: &group_id,
                    old_signing_public_key: &old_signing_public_key,
                    new_signing_public_key: &new_signing_public_key,
                    peer_identity: &peer_identity,
                    peer_signing_public_key: &peer_signing_public_key,
                    commit: &commit,
                    generation,
                },
            )?;
            Ok(commit)
        })();

        match operation_result {
            Ok(commit) => match transaction.commit() {
                Ok(()) => {
                    self.group = Some(group);
                    self.signature_keys = new_signature_keys;
                    self.credential = new_credential;
                    Ok(OperationOutcome::Pending(MlsSigningCredentialRotation {
                        operation_id,
                        commit,
                        credential_pin: new_credential_pin,
                    }))
                }
                Err(commit_error) => {
                    let commit_error = MlsClientError::new(commit_error);
                    let restore_group = self.restore_group(&group_id_object);
                    let restore_signer = self.restore_profile_signer();
                    match (restore_group, restore_signer) {
                        (Ok(()), Ok(())) => Err(commit_error),
                        (Err(group_error), Ok(())) => Err(MlsClientError::new(format!(
                            "{commit_error}; persisted MLS group could not be reloaded: {group_error}"
                        ))),
                        (Ok(()), Err(signer_error)) => Err(MlsClientError::new(format!(
                            "{commit_error}; persisted signing credential could not be reloaded: {signer_error}"
                        ))),
                        (Err(group_error), Err(signer_error)) => Err(MlsClientError::new(format!(
                            "{commit_error}; persisted MLS group reload failed: {group_error}; signing credential reload failed: {signer_error}"
                        ))),
                    }
                }
            },
            Err(operation_error) => {
                let rollback_result = transaction.rollback();
                let restore_group = self.restore_group(&group_id_object);
                let restore_signer = self.restore_profile_signer();
                match (rollback_result, restore_group, restore_signer) {
                    (Ok(()), Ok(()), Ok(())) => Err(operation_error),
                    (Err(rollback_error), Ok(()), Ok(())) => Err(MlsClientError::new(format!(
                        "{operation_error}; signing-credential transaction rollback failed: {rollback_error}"
                    ))),
                    (Ok(()), Err(group_error), Ok(())) => Err(MlsClientError::new(format!(
                        "{operation_error}; persisted MLS group reload failed: {group_error}"
                    ))),
                    (Ok(()), Ok(()), Err(signer_error)) => Err(MlsClientError::new(format!(
                        "{operation_error}; persisted signing credential reload failed: {signer_error}"
                    ))),
                    (Err(rollback_error), Err(group_error), Err(signer_error)) => Err(
                        MlsClientError::new(format!(
                            "{operation_error}; rollback failed: {rollback_error}; group reload failed: {group_error}; signing credential reload failed: {signer_error}"
                        )),
                    ),
                    (Err(rollback_error), Err(group_error), Ok(())) => Err(MlsClientError::new(
                        format!(
                            "{operation_error}; rollback failed: {rollback_error}; group reload failed: {group_error}"
                        ),
                    )),
                    (Err(rollback_error), Ok(()), Err(signer_error)) => Err(MlsClientError::new(
                        format!(
                            "{operation_error}; rollback failed: {rollback_error}; signing credential reload failed: {signer_error}"
                        ),
                    )),
                    (Ok(()), Err(group_error), Err(signer_error)) => Err(MlsClientError::new(
                        format!(
                            "{operation_error}; group reload failed: {group_error}; signing credential reload failed: {signer_error}"
                        ),
                    )),
                }
            }
        }
    }

    /// Recover the exact pending self-update Commit and the new public pin.
    pub fn recover_signing_credential_rotation(
        &self,
        operation_id: OperationId,
    ) -> Result<OperationOutcome<MlsSigningCredentialRotation>> {
        self.with_operation_ledger_transaction(|connection| {
            let record =
                credential_rotation_store::get(connection, operation_id)?.ok_or_else(|| {
                    MlsClientError::new("signing-credential rotation is not in the outbox")
                })?;
            self.validate_credential_rotation_record(&record)?;
            if record.peer_acknowledged {
                return Ok(OperationOutcome::AlreadyCompleted);
            }
            Ok(OperationOutcome::Pending(
                self.credential_rotation_artifact(operation_id, &record)?,
            ))
        })
    }

    /// Create an encrypted peer acknowledgement after the remote member has
    /// processed and explicitly approved the self-update Commit.
    ///
    /// The caller supplies a separate durable operation ID for this outbound
    /// application message. The acknowledgement plaintext binds the original
    /// rotation ID, group ID, and new signing public key. It is emitted only
    /// after the expected pin is installed in the current group epoch.
    pub fn create_signing_credential_rotation_ack_idempotent(
        &mut self,
        rotation_operation_id: OperationId,
        acknowledgement_operation_id: OperationId,
        expected_rotated_peer: &MlsCredentialPin,
    ) -> Result<OperationOutcome<Vec<u8>>> {
        let group = self
            .group
            .as_ref()
            .ok_or_else(|| MlsClientError::new("client has not joined an MLS group"))?;
        if group.members().count() != 2 {
            return Err(MlsClientError::new(
                "signing-credential acknowledgement currently requires a two-member MLS group",
            ));
        }
        let own_leaf_index = group.own_leaf_index();
        let peer = group
            .members()
            .find(|member| member.index != own_leaf_index)
            .ok_or_else(|| MlsClientError::new("MLS group has no remote peer"))?;
        if peer.credential.serialized_content() != expected_rotated_peer.identity()
            || peer.signature_key.as_slice() != expected_rotated_peer.signature_public_key()
        {
            return Err(MlsClientError::new(
                "rotated peer pin is not installed in the current MLS group epoch",
            ));
        }
        let group_id = group
            .group_id()
            .tls_serialize_detached()
            .map_err(MlsClientError::new)?;
        let payload = encode_signing_credential_rotation_ack(
            rotation_operation_id,
            &group_id,
            expected_rotated_peer.signature_public_key(),
        )?;
        let request_commitment = operation_store::request_commitment(
            &self.identity,
            &group_id,
            OperationKind::OutboundApplicationMessage,
            None,
            &payload,
        );
        let connection = self.transaction_connection.as_ref().ok_or_else(|| {
            MlsClientError::new("persistent MLS peer-acknowledgement journal is unavailable")
        })?;

        if let Some(record) =
            control_operation_store::get_peer_credential_acknowledgement_by_operation_id(
                connection,
                acknowledgement_operation_id,
            )?
        {
            if record.acknowledgement_operation_id != Some(acknowledgement_operation_id)
                || record.group_id != group_id
                || record.peer_identity != expected_rotated_peer.identity()
                || record.new_signing_public_key.as_slice()
                    != expected_rotated_peer.signature_public_key()
                || record.acknowledgement_request_commitment != Some(request_commitment)
            {
                return Err(MlsClientError::new(
                    "peer acknowledgement operation ID was reused for a different rotation, group, or peer pin",
                ));
            }
            let operation = self.with_operation_ledger_transaction(|connection| {
                operation_store::get(connection, acknowledgement_operation_id)?.ok_or_else(|| {
                    MlsClientError::new(
                        "durable peer acknowledgement has no application-message outbox record",
                    )
                })
            })?;
            if operation.kind != OperationKind::OutboundApplicationMessage
                || operation.request_commitment != request_commitment
                || operation.relay_delivery.is_some()
            {
                return Err(MlsClientError::new(
                    "peer acknowledgement outbox record does not match its stored obligation",
                ));
            }
            return if operation.completed {
                Ok(OperationOutcome::AlreadyCompleted)
            } else {
                Ok(OperationOutcome::Pending(operation.result.ok_or_else(
                    || {
                        MlsClientError::new(
                            "pending peer acknowledgement has no recoverable ciphertext",
                        )
                    },
                )?))
            };
        }

        let obligation =
            control_operation_store::get_pending_peer_credential_acknowledgement(
                connection,
                &group_id,
                expected_rotated_peer.identity(),
                expected_rotated_peer.signature_public_key(),
            )?
            .ok_or_else(|| {
                MlsClientError::new(
                    "the peer's signing-key update has not been approved or its acknowledgement is already queued",
                )
            })?;
        if obligation.generation > self.provider.state_generation()? {
            return Err(MlsClientError::new(
                "peer credential acknowledgement generation is ahead of the profile generation",
            ));
        }
        self.create_application_message_idempotent_inner(
            acknowledgement_operation_id,
            &payload,
            Some(obligation.control_operation_id),
        )
    }

    /// Process the peer's encrypted application acknowledgement.
    ///
    /// The acknowledgement is accepted only from the pinned peer, in the
    /// current MLS epoch, and when its plaintext binds this operation, group,
    /// and new signing key. The ratchet update, peer-acknowledgement tombstone,
    /// and old-key deletion commit in one SQLCipher transaction. A relay queue
    /// receipt alone never completes signing-credential rotation.
    ///
    /// An exact retry is idempotent; a different message for the same rotation
    /// ID is a conflict.
    pub fn process_signing_credential_rotation_ack_idempotent(
        &mut self,
        operation_id: OperationId,
        message_bytes: &[u8],
    ) -> Result<()> {
        validate_wire_size(message_bytes)?;
        let acknowledgement_hash: [u8; 32] = Sha256::digest(message_bytes).into();
        let connection = self.transaction_connection.clone().ok_or_else(|| {
            MlsClientError::new("persistent credential-rotation journal is unavailable")
        })?;
        let transaction = connection
            .unchecked_transaction()
            .map_err(MlsClientError::new)?;
        let record = credential_rotation_store::get(connection.as_ref(), operation_id)?
            .ok_or_else(|| {
                MlsClientError::new("signing-credential rotation is not in the outbox")
            })?;

        if record.peer_acknowledged {
            return if record.acknowledgement_hash == Some(acknowledgement_hash) {
                transaction.commit().map_err(MlsClientError::new)?;
                Ok(())
            } else {
                Err(MlsClientError::new(
                    "credential rotation already has a different peer acknowledgement",
                ))
            };
        }
        self.validate_credential_rotation_record(&record)?;
        if SignatureKeyPair::read(
            self.provider.storage(),
            &record.old_signing_public_key,
            CIPHERSUITE.signature_algorithm(),
        )
        .is_none()
        {
            return Err(MlsClientError::new(
                "old MLS signing key is missing before peer acknowledgement",
            ));
        }

        let group_id_object = self
            .group
            .as_ref()
            .ok_or_else(|| MlsClientError::new("client has not joined an MLS group"))?
            .group_id()
            .clone();
        let expected_group_epoch = self
            .group
            .as_ref()
            .ok_or_else(|| MlsClientError::new("client has not joined an MLS group"))?
            .epoch()
            .as_u64();
        let mut group = self
            .group
            .take()
            .ok_or_else(|| MlsClientError::new("client has not joined an MLS group"))?;

        let operation_result = (|| {
            let incoming =
                MlsMessageIn::tls_deserialize_exact(message_bytes).map_err(MlsClientError::new)?;
            let protocol_message = incoming
                .try_into_protocol_message()
                .map_err(MlsClientError::new)?;
            if !matches!(&protocol_message, ProtocolMessage::PrivateMessage(_))
                || protocol_message.content_type() != ContentType::Application
            {
                return Err(MlsClientError::new(
                    "credential-rotation acknowledgement must be a private MLS application message",
                ));
            }
            let processed = group
                .process_message(&self.provider, protocol_message)
                .map_err(MlsClientError::new)?;
            let message_group_id = processed
                .group_id()
                .tls_serialize_detached()
                .map_err(MlsClientError::new)?;
            if message_group_id != record.group_id
                || processed.epoch().as_u64() != expected_group_epoch
                || group.epoch().as_u64() != expected_group_epoch
            {
                return Err(MlsClientError::new(
                    "credential-rotation acknowledgement belongs to a different group or epoch",
                ));
            }
            let sender_index = match processed.sender() {
                Sender::Member(index) => *index,
                _ => {
                    return Err(MlsClientError::new(
                        "credential-rotation acknowledgement must come from a current group member",
                    ));
                }
            };
            if sender_index == group.own_leaf_index() {
                return Err(MlsClientError::new(
                    "credential-rotation acknowledgement must come from the remote peer",
                ));
            }
            let member = group.member_at(sender_index).ok_or_else(|| {
                MlsClientError::new(
                    "credential-rotation acknowledgement sender is not a current group member",
                )
            })?;
            if processed.credential().serialized_content() != record.peer_identity.as_slice()
                || member.credential.serialized_content() != record.peer_identity.as_slice()
                || member.signature_key.as_slice() != record.peer_signing_public_key.as_slice()
            {
                return Err(MlsClientError::new(
                    "credential-rotation acknowledgement sender does not match the pinned peer",
                ));
            }
            let plaintext = match processed.into_content() {
                ProcessedMessageContent::ApplicationMessage(message) => message.into_bytes(),
                _ => {
                    return Err(MlsClientError::new(
                        "credential-rotation acknowledgement is not an application message",
                    ));
                }
            };
            let expected_payload = encode_signing_credential_rotation_ack(
                operation_id,
                &record.group_id,
                &record.new_signing_public_key,
            )?;
            if plaintext != expected_payload {
                return Err(MlsClientError::new(
                    "credential-rotation acknowledgement does not bind the operation, group, and new signing key",
                ));
            }

            credential_rotation_store::mark_peer_acknowledged(
                connection.as_ref(),
                operation_id,
                acknowledgement_hash,
            )?;
            SignatureKeyPair::delete(
                self.provider.storage(),
                &record.old_signing_public_key,
                CIPHERSUITE.signature_algorithm(),
            )
            .map_err(MlsClientError::new)?;
            advance_profile_generation(connection.as_ref())?;
            Ok(())
        })();

        match operation_result {
            Ok(()) => match transaction.commit() {
                Ok(()) => {
                    self.group = Some(group);
                    Ok(())
                }
                Err(commit_error) => {
                    let commit_error = MlsClientError::new(commit_error);
                    self.restore_group(&group_id_object).map_err(|restore_error| {
                        MlsClientError::new(format!(
                            "{commit_error}; persisted MLS group could not be reloaded: {restore_error}"
                        ))
                    })?;
                    Err(commit_error)
                }
            },
            Err(operation_error) => {
                let rollback_result = transaction.rollback();
                let restore_result = self.restore_group(&group_id_object);
                match (rollback_result, restore_result) {
                    (Ok(()), Ok(())) => Err(operation_error),
                    (Err(rollback_error), Ok(())) => Err(MlsClientError::new(format!(
                        "{operation_error}; credential-rotation acknowledgement rollback failed: {rollback_error}"
                    ))),
                    (Ok(()), Err(restore_error)) => Err(MlsClientError::new(format!(
                        "{operation_error}; MLS group reload after acknowledgement rollback failed: {restore_error}"
                    ))),
                    (Err(rollback_error), Err(restore_error)) => Err(MlsClientError::new(format!(
                        "{operation_error}; credential-rotation acknowledgement rollback failed: {rollback_error}; group reload failed: {restore_error}"
                    ))),
                }
            }
        }
    }

    fn validate_credential_rotation_record(
        &self,
        record: &credential_rotation_store::StoredCredentialRotation,
    ) -> Result<()> {
        if record.generation > self.provider.state_generation()? {
            return Err(MlsClientError::new(
                "credential-rotation generation is ahead of the profile generation",
            ));
        }
        let group_id = self.current_group_id_bytes()?;
        if group_id != record.group_id {
            return Err(MlsClientError::new(
                "credential-rotation outbox refers to a different active MLS group",
            ));
        }
        if !record.peer_acknowledged
            && self.signature_keys.to_public_vec() != record.new_signing_public_key
        {
            return Err(MlsClientError::new(
                "pending credential-rotation outbox new key does not match the active profile signer",
            ));
        }
        if !record.peer_acknowledged {
            let group = self
                .group
                .as_ref()
                .ok_or_else(|| MlsClientError::new("client has not joined an MLS group"))?;
            if group.members().count() != 2 {
                return Err(MlsClientError::new(
                    "pending credential rotation no longer has exactly one remote peer",
                ));
            }
            let own_leaf_index = group.own_leaf_index();
            let peer = group
                .members()
                .find(|member| member.index != own_leaf_index)
                .ok_or_else(|| MlsClientError::new("MLS group has no remote peer"))?;
            if peer.credential.serialized_content() != record.peer_identity.as_slice()
                || peer.signature_key.as_slice() != record.peer_signing_public_key.as_slice()
            {
                return Err(MlsClientError::new(
                    "credential-rotation peer pin no longer matches the active group roster",
                ));
            }
        }
        if record.old_signing_public_key == record.new_signing_public_key {
            return Err(MlsClientError::new(
                "credential-rotation outbox contains identical old and new signing keys",
            ));
        }
        Ok(())
    }

    fn credential_rotation_artifact(
        &self,
        operation_id: OperationId,
        record: &credential_rotation_store::StoredCredentialRotation,
    ) -> Result<MlsSigningCredentialRotation> {
        let commit = record.commit.clone().ok_or_else(|| {
            MlsClientError::new("pending credential rotation has no recoverable Commit")
        })?;
        let credential_pin = MlsCredentialPin::new(&self.identity, &record.new_signing_public_key)?;
        Ok(MlsSigningCredentialRotation {
            operation_id,
            commit,
            credential_pin,
        })
    }

    fn restore_profile_signer(&mut self) -> Result<()> {
        let metadata = self
            .provider
            .load_metadata()?
            .ok_or_else(|| MlsClientError::new("MLS profile metadata is missing"))?;
        if metadata.identity != self.identity {
            return Err(MlsClientError::new(
                "restored profile identity does not match this client",
            ));
        }
        let signature_keys = SignatureKeyPair::read(
            self.provider.storage(),
            &metadata.signing_public_key,
            CIPHERSUITE.signature_algorithm(),
        )
        .ok_or_else(|| {
            MlsClientError::new("restored MLS signing key is missing from profile storage")
        })?;
        self.credential = CredentialWithKey {
            credential: BasicCredential::new(self.identity.clone()).into(),
            signature_key: signature_keys.to_public_vec().into(),
        };
        self.signature_keys = signature_keys;
        Ok(())
    }

    /// Create a new MLS group and persist its exact Commit/Welcome pair as one
    /// retryable outbound invitation operation.
    ///
    /// The caller-supplied operation ID must be cryptographically random and
    /// retained until both artifacts have been durably accepted by their
    /// delivery path. An identical retry returns the exact stored pair without
    /// creating another group or advancing profile generation.
    pub fn create_group_and_invite_idempotent(
        &mut self,
        operation_id: OperationId,
        key_package: &[u8],
        expected_peer: &MlsCredentialPin,
    ) -> Result<OperationOutcome<Invitation>> {
        validate_wire_size(key_package)?;
        let request_commitment =
            group_invitation_store::request_commitment(&self.identity, key_package, expected_peer);
        let connection = self.transaction_connection.clone().ok_or_else(|| {
            MlsClientError::new("persistent group-invitation outbox is unavailable")
        })?;
        let transaction = connection
            .unchecked_transaction()
            .map_err(MlsClientError::new)?;

        if let Some(record) = group_invitation_store::get(connection.as_ref(), operation_id)? {
            if record.request_commitment != request_commitment {
                return Err(MlsClientError::new(
                    "group-invitation operation ID was reused with a different KeyPackage or peer pin",
                ));
            }
            self.validate_group_invitation_record(&record)?;
            let outcome = if record.delivered {
                OperationOutcome::AlreadyCompleted
            } else {
                OperationOutcome::Pending(group_invitation_store::decode_invitation(
                    record.result.as_deref().ok_or_else(|| {
                        MlsClientError::new(
                            "pending group invitation has no recoverable Commit/Welcome pair",
                        )
                    })?,
                )?)
            };
            transaction.commit().map_err(MlsClientError::new)?;
            return Ok(outcome);
        }

        if credential_rotation_store::has_pending(connection.as_ref())? {
            return Err(MlsClientError::new(
                "an MLS signing-credential rotation is pending; acknowledge it before starting another group",
            ));
        }
        if welcome_store::has_pending(connection.as_ref())? {
            return Err(MlsClientError::new(
                "a durable Welcome acceptance is pending; recover it before starting a new group",
            ));
        }
        if self.group.is_some() {
            return Err(MlsClientError::new(
                "client already belongs to an MLS group",
            ));
        }
        if group_invitation_store::has_pending(connection.as_ref())? {
            return Err(MlsClientError::new(
                "another group invitation is already pending for this profile",
            ));
        }
        if has_pending_control_activity(connection.as_ref())? {
            return Err(MlsClientError::new(
                "an MLS control message is awaiting review; resolve it before creating another group",
            ));
        }
        control_operation_store::reject_group_invitation_operation_id_reuse(
            connection.as_ref(),
            operation_id,
        )?;
        if operation_store::get(connection.as_ref(), operation_id)?.is_some()
            || key_package_store::get(connection.as_ref(), operation_id)?.is_some()
            || welcome_store::get(connection.as_ref(), operation_id)?.is_some()
        {
            return Err(MlsClientError::new(
                "MLS operation ID is already used by another operation kind",
            ));
        }

        // Parse into OpenMLS's untrusted input type, then validate the signature,
        // protocol version, and ciphersuite before any group state is created.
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
        let peer_leaf = peer_key_package.leaf_node();
        if peer_leaf.credential().serialized_content() != expected_peer.identity()
            || peer_leaf.signature_key().as_slice() != expected_peer.signature_public_key()
        {
            return Err(MlsClientError::new(
                "peer KeyPackage credential does not match the trusted identity and signing-key pin",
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

        let invitation = Invitation {
            commit: commit.to_bytes().map_err(MlsClientError::new)?,
            welcome: welcome
                .tls_serialize_detached()
                .map_err(MlsClientError::new)?,
        };
        let result = group_invitation_store::encode_invitation(&invitation)?;
        let group_id_object = group.group_id().clone();
        let group_id = group_id_object
            .tls_serialize_detached()
            .map_err(MlsClientError::new)?;

        // The metadata generation, group state, exact outbound result, and
        // operation tombstone are published in one SQLCipher transaction.
        let generation = advance_profile_generation(connection.as_ref())?;
        self.persist_metadata(Some(&group))?;
        group_invitation_store::insert(
            connection.as_ref(),
            operation_id,
            request_commitment,
            &group_id,
            &result,
            generation,
        )?;

        match transaction.commit() {
            Ok(()) => {
                self.group = Some(group);
                Ok(OperationOutcome::Pending(invitation))
            }
            Err(commit_error) => {
                let commit_error = MlsClientError::new(commit_error);
                self.restore_group(&group_id_object)
                    .map_err(|restore_error| {
                        MlsClientError::new(format!(
                            "{commit_error}; persisted MLS group could not be reloaded: {restore_error}"
                        ))
                    })?;
                Err(commit_error)
            }
        }
    }

    /// Recover the exact pending Commit/Welcome pair after a restart.
    pub fn recover_group_invitation(
        &self,
        operation_id: OperationId,
    ) -> Result<OperationOutcome<Invitation>> {
        self.with_operation_ledger_transaction(|connection| {
            let record = group_invitation_store::get(connection, operation_id)?
                .ok_or_else(|| MlsClientError::new("group invitation is not in the outbox"))?;
            self.validate_group_invitation_record(&record)?;
            if record.delivered {
                return Ok(OperationOutcome::AlreadyCompleted);
            }
            let encoded = record.result.ok_or_else(|| {
                MlsClientError::new("pending group invitation has no recoverable result")
            })?;
            Ok(OperationOutcome::Pending(
                group_invitation_store::decode_invitation(&encoded)?,
            ))
        })
    }

    /// Retire the exact invitation payload after both its Commit and Welcome
    /// have been durably accepted by their delivery paths. The operation
    /// tombstone remains, and repeating this acknowledgement is idempotent.
    pub fn mark_group_invitation_delivered(&self, operation_id: OperationId) -> Result<()> {
        self.with_operation_ledger_transaction(|connection| {
            let record = group_invitation_store::get(connection, operation_id)?
                .ok_or_else(|| MlsClientError::new("group invitation is not in the outbox"))?;
            self.validate_group_invitation_record(&record)?;
            group_invitation_store::mark_delivered(connection, operation_id)
        })
    }

    fn validate_group_invitation_record(
        &self,
        record: &group_invitation_store::StoredGroupInvitation,
    ) -> Result<()> {
        if record.generation > self.provider.state_generation()? {
            return Err(MlsClientError::new(
                "group-invitation generation is ahead of the profile generation",
            ));
        }
        let group_id = self
            .group
            .as_ref()
            .ok_or_else(|| {
                MlsClientError::new(
                    "group-invitation outbox exists but its MLS group is not restored",
                )
            })?
            .group_id()
            .tls_serialize_detached()
            .map_err(MlsClientError::new)?;
        if group_id != record.group_id {
            return Err(MlsClientError::new(
                "group-invitation outbox refers to a different restored MLS group",
            ));
        }
        Ok(())
    }

    /// Authenticate and persist an inbound member Proposal or Commit for explicit
    /// application review. The sender ratchet update and serialized OpenMLS review
    /// object are committed atomically. Repeated calls return the same review and
    /// never process the original wire message a second time.
    pub fn process_inbound_control_message_idempotent(
        &mut self,
        operation_id: OperationId,
        message_bytes: &[u8],
        expected_sender: &MlsCredentialPin,
    ) -> Result<OperationOutcome<MlsControlMessageReview>> {
        validate_wire_size(message_bytes)?;
        let group_id = self.current_group_id_bytes()?;
        let request_commitment = control_operation_store::request_commitment(
            &self.identity,
            &group_id,
            message_bytes,
            expected_sender,
        );
        let connection = self
            .transaction_connection
            .clone()
            .ok_or_else(|| MlsClientError::new("persistent MLS control journal is unavailable"))?;
        let transaction = connection
            .unchecked_transaction()
            .map_err(MlsClientError::new)?;

        if let Some(record) = control_operation_store::get(connection.as_ref(), operation_id)? {
            if record.request_commitment != request_commitment || record.group_id != group_id {
                return Err(MlsClientError::new(
                    "MLS control operation ID was reused with a different message, group, or sender pin",
                ));
            }
            self.validate_control_operation_generation(&record)?;
            let outcome = if record.state.is_terminal() {
                OperationOutcome::AlreadyCompleted
            } else {
                let review: MlsControlMessageReview =
                    serde_json::from_slice(record.review.as_deref().ok_or_else(|| {
                        MlsClientError::new("pending control operation has no review summary")
                    })?)
                    .map_err(MlsClientError::new)?;
                OperationOutcome::Pending(review)
            };
            transaction.commit().map_err(MlsClientError::new)?;
            return Ok(outcome);
        }

        if credential_rotation_store::has_pending(connection.as_ref())? {
            return Err(MlsClientError::new(
                "an MLS signing-credential rotation is pending; recover or acknowledge its Commit before processing control messages",
            ));
        }
        if has_pending_control_activity(connection.as_ref())? {
            return Err(MlsClientError::new(
                "another MLS control message is awaiting review for this group",
            ));
        }
        if welcome_store::has_pending(connection.as_ref())?
            || group_invitation_store::has_pending(connection.as_ref())?
        {
            return Err(MlsClientError::new(
                "a Welcome or group invitation operation is pending; recover or complete it before processing control messages",
            ));
        }
        credential_rotation_store::reject_operation_id_reuse(
            connection.as_ref(),
            operation_id,
            "control-message",
        )?;
        if operation_store::get(connection.as_ref(), operation_id)?.is_some()
            || key_package_store::get(connection.as_ref(), operation_id)?.is_some()
            || welcome_store::get(connection.as_ref(), operation_id)?.is_some()
            || group_invitation_store::get(connection.as_ref(), operation_id)?.is_some()
        {
            return Err(MlsClientError::new(
                "MLS operation ID is already used by another operation kind",
            ));
        }

        let group_id_object = self
            .group
            .as_ref()
            .ok_or_else(|| MlsClientError::new("client has not joined an MLS group"))?
            .group_id()
            .clone();
        let mut group = self
            .group
            .take()
            .ok_or_else(|| MlsClientError::new("client has not joined an MLS group"))?;

        let operation_result = (|| {
            let incoming =
                MlsMessageIn::tls_deserialize_exact(message_bytes).map_err(MlsClientError::new)?;
            let protocol_message = incoming
                .try_into_protocol_message()
                .map_err(MlsClientError::new)?;
            if !matches!(
                protocol_message.content_type(),
                ContentType::Proposal | ContentType::Commit
            ) {
                return Err(MlsClientError::new(
                    "only MLS Proposal and Commit handshake messages enter control review",
                ));
            }

            let processed = group
                .process_message(&self.provider, protocol_message)
                .map_err(MlsClientError::new)?;
            let message_group_id = processed
                .group_id()
                .tls_serialize_detached()
                .map_err(MlsClientError::new)?;
            if message_group_id != group_id {
                return Err(MlsClientError::new(
                    "processed MLS control message belongs to a different group",
                ));
            }
            let sender = processed.sender().clone();
            let sender_index = match &sender {
                Sender::Member(index) => *index,
                _ => {
                    return Err(MlsClientError::new(
                        "MLS control messages from non-member senders are not accepted",
                    ));
                }
            };
            let member = group.member_at(sender_index).ok_or_else(|| {
                MlsClientError::new("authenticated MLS sender is not a current group member")
            })?;
            let authenticated_identity = processed.credential().serialized_content();
            if authenticated_identity != expected_sender.identity()
                || member.credential.serialized_content() != expected_sender.identity()
                || member.signature_key.as_slice() != expected_sender.signature_public_key()
            {
                return Err(MlsClientError::new(
                    "MLS control-message sender does not match the trusted member credential and signing-key pin",
                ));
            }

            let source_epoch = processed.epoch().as_u64();
            let content = processed.into_content();
            let (review, payload) = control_review_from_content(
                operation_id,
                group_id.clone(),
                source_epoch,
                &sender,
                expected_sender.clone(),
                content,
            )?;
            let encoded_payload = serde_json::to_vec(&payload).map_err(MlsClientError::new)?;
            let encoded_review = serde_json::to_vec(&review).map_err(MlsClientError::new)?;

            let generation = advance_profile_generation(connection.as_ref())?;
            self.persist_metadata(Some(&group))?;
            control_operation_store::insert_pending(
                connection.as_ref(),
                control_operation_store::PendingControlOperation {
                    operation_id,
                    kind: match review.kind {
                        MlsControlMessageKind::Proposal => {
                            control_operation_store::ControlOperationKind::Proposal
                        }
                        MlsControlMessageKind::Commit => {
                            control_operation_store::ControlOperationKind::Commit
                        }
                    },
                    request_commitment,
                    group_id: &group_id,
                    payload: &encoded_payload,
                    review: &encoded_review,
                    generation,
                },
            )?;
            Ok(review)
        })();

        match operation_result {
            Ok(review) => match transaction.commit() {
                Ok(()) => {
                    self.group = Some(group);
                    Ok(OperationOutcome::Pending(review))
                }
                Err(commit_error) => {
                    let commit_error = MlsClientError::new(commit_error);
                    self.restore_group(&group_id_object).map_err(|restore_error| {
                        MlsClientError::new(format!(
                            "{commit_error}; persisted MLS group could not be reloaded: {restore_error}"
                        ))
                    })?;
                    Err(commit_error)
                }
            },
            Err(operation_error) => {
                let rollback_result = transaction.rollback();
                let restore_result = self.restore_group(&group_id_object);
                match (rollback_result, restore_result) {
                    (Ok(()), Ok(())) => Err(operation_error),
                    (Err(rollback_error), Ok(())) => Err(MlsClientError::new(format!(
                        "{operation_error}; MLS control transaction rollback failed: {rollback_error}"
                    ))),
                    (Ok(()), Err(restore_error)) => Err(MlsClientError::new(format!(
                        "{operation_error}; MLS group reload after control rollback failed: {restore_error}"
                    ))),
                    (Err(rollback_error), Err(restore_error)) => {
                        Err(MlsClientError::new(format!(
                            "{operation_error}; MLS control rollback failed: {rollback_error}; group reload failed: {restore_error}"
                        )))
                    }
                }
            }
        }
    }

    /// Recover the same authenticated control-message review after process restart.
    pub fn recover_inbound_control_message(
        &self,
        operation_id: OperationId,
    ) -> Result<OperationOutcome<MlsControlMessageReview>> {
        self.with_operation_ledger_transaction(|connection| {
            let record =
                control_operation_store::get(connection, operation_id)?.ok_or_else(|| {
                    MlsClientError::new("MLS control operation is not in the journal")
                })?;
            self.validate_control_operation_generation(&record)?;
            if record.state.is_terminal() {
                return Ok(OperationOutcome::AlreadyCompleted);
            }
            let review: MlsControlMessageReview =
                serde_json::from_slice(record.review.as_deref().ok_or_else(|| {
                    MlsClientError::new("pending control operation has no review summary")
                })?)
                .map_err(MlsClientError::new)?;
            Ok(OperationOutcome::Pending(review))
        })
    }

    /// Approve a pending Proposal or Commit. Proposal approval persists it in
    /// OpenMLS's proposal queue; Commit approval merges the retained StagedCommit
    /// and advances the group epoch. Both decisions and MLS state changes are
    /// committed in one SQLCipher transaction.
    pub fn approve_inbound_control_message(&mut self, operation_id: OperationId) -> Result<()> {
        let connection = self
            .transaction_connection
            .clone()
            .ok_or_else(|| MlsClientError::new("persistent MLS control journal is unavailable"))?;
        let transaction = connection
            .unchecked_transaction()
            .map_err(MlsClientError::new)?;
        let record = control_operation_store::get(connection.as_ref(), operation_id)?
            .ok_or_else(|| MlsClientError::new("MLS control operation is not in the journal"))?;
        self.validate_control_operation_generation(&record)?;
        match record.state {
            control_operation_store::ControlOperationState::Approved => {
                transaction.commit().map_err(MlsClientError::new)?;
                return Ok(());
            }
            control_operation_store::ControlOperationState::Rejected => {
                return Err(MlsClientError::new(
                    "this MLS Proposal was already rejected",
                ));
            }
            control_operation_store::ControlOperationState::PendingReview => {}
        }

        let group_id = self
            .group
            .as_ref()
            .ok_or_else(|| MlsClientError::new("client has not joined an MLS group"))?
            .group_id()
            .clone();
        let encoded_group_id = group_id
            .tls_serialize_detached()
            .map_err(MlsClientError::new)?;
        if encoded_group_id != record.group_id {
            return Err(MlsClientError::new(
                "pending MLS control operation belongs to a different group",
            ));
        }
        let encoded_payload = record.payload.as_deref().ok_or_else(|| {
            MlsClientError::new("pending MLS control operation has no serialized payload")
        })?;
        let payload: control_operation_store::StoredControlPayload =
            serde_json::from_slice(encoded_payload).map_err(MlsClientError::new)?;
        let review: MlsControlMessageReview = serde_json::from_slice(
            record
                .review
                .as_deref()
                .ok_or_else(|| MlsClientError::new("pending MLS control review is missing"))?,
        )
        .map_err(MlsClientError::new)?;
        let mut group = self
            .group
            .take()
            .ok_or_else(|| MlsClientError::new("client has not joined an MLS group"))?;

        let operation_result = (|| {
            match (record.kind, payload) {
                (
                    control_operation_store::ControlOperationKind::Proposal,
                    control_operation_store::StoredControlPayload::Proposal(proposal),
                ) => group
                    .store_pending_proposal(self.provider.storage(), proposal)
                    .map_err(MlsClientError::new)?,
                (
                    control_operation_store::ControlOperationKind::Commit,
                    control_operation_store::StoredControlPayload::Commit(staged_commit),
                ) => group
                    .merge_staged_commit(&self.provider, staged_commit)
                    .map_err(MlsClientError::new)?,
                _ => {
                    return Err(MlsClientError::new(
                        "control-operation journal kind does not match its serialized OpenMLS payload",
                    ));
                }
            }
            let updated_peer_signing_public_key = if record.kind
                == control_operation_store::ControlOperationKind::Commit
                && group.members().count() == 2
            {
                group
                    .members()
                    .find(|member| {
                        member.credential.serialized_content() == review.sender_pin.identity()
                    })
                    .and_then(|member| {
                        (member.signature_key.as_slice()
                            != review.sender_pin.signature_public_key())
                        .then(|| member.signature_key.clone())
                    })
            } else {
                None
            };
            let generation = advance_profile_generation(connection.as_ref())?;
            self.persist_metadata(Some(&group))?;
            control_operation_store::mark_approved(connection.as_ref(), operation_id)?;
            if let Some(new_signing_public_key) = updated_peer_signing_public_key {
                control_operation_store::insert_peer_credential_acknowledgement(
                    connection.as_ref(),
                    operation_id,
                    &encoded_group_id,
                    review.sender_pin.identity(),
                    &new_signing_public_key,
                    generation,
                )?;
            }
            Ok(())
        })();

        match operation_result {
            Ok(()) => match transaction.commit() {
                Ok(()) => {
                    self.group = Some(group);
                    Ok(())
                }
                Err(commit_error) => {
                    let commit_error = MlsClientError::new(commit_error);
                    self.restore_group(&group_id).map_err(|restore_error| {
                        MlsClientError::new(format!(
                            "{commit_error}; persisted MLS group could not be reloaded: {restore_error}"
                        ))
                    })?;
                    Err(commit_error)
                }
            },
            Err(operation_error) => {
                let rollback_result = transaction.rollback();
                let restore_result = self.restore_group(&group_id);
                match (rollback_result, restore_result) {
                    (Ok(()), Ok(())) => Err(operation_error),
                    (Err(rollback_error), Ok(())) => Err(MlsClientError::new(format!(
                        "{operation_error}; MLS control approval rollback failed: {rollback_error}"
                    ))),
                    (Ok(()), Err(restore_error)) => Err(MlsClientError::new(format!(
                        "{operation_error}; MLS group reload after approval rollback failed: {restore_error}"
                    ))),
                    (Err(rollback_error), Err(restore_error)) => Err(MlsClientError::new(format!(
                        "{operation_error}; MLS control approval rollback failed: {rollback_error}; group reload failed: {restore_error}"
                    ))),
                }
            }
        }
    }

    /// Reject a pending standalone Proposal. Rejection retains the already
    /// consumed sender-ratchet update and a tombstone; a Commit cannot be
    /// rejected because the sender's ratchet has already advanced to it.
    pub fn reject_inbound_proposal(&self, operation_id: OperationId) -> Result<()> {
        let connection = self
            .transaction_connection
            .as_ref()
            .ok_or_else(|| MlsClientError::new("persistent MLS control journal is unavailable"))?;
        let transaction = connection
            .unchecked_transaction()
            .map_err(MlsClientError::new)?;
        let record = control_operation_store::get(connection.as_ref(), operation_id)?
            .ok_or_else(|| MlsClientError::new("MLS control operation is not in the journal"))?;
        self.validate_control_operation_generation(&record)?;
        match record.state {
            control_operation_store::ControlOperationState::Rejected => {
                transaction.commit().map_err(MlsClientError::new)?;
                Ok(())
            }
            control_operation_store::ControlOperationState::Approved => Err(MlsClientError::new(
                "approved MLS control operations cannot be rejected",
            )),
            control_operation_store::ControlOperationState::PendingReview => {
                if record.kind != control_operation_store::ControlOperationKind::Proposal {
                    return Err(MlsClientError::new(
                        "a staged Commit cannot be rejected after its sender ratchet has been consumed",
                    ));
                }
                control_operation_store::mark_rejected(connection.as_ref(), operation_id)?;
                advance_profile_generation(connection.as_ref())?;
                transaction.commit().map_err(MlsClientError::new)?;
                Ok(())
            }
        }
    }

    fn validate_control_operation_generation(
        &self,
        record: &control_operation_store::StoredControlOperation,
    ) -> Result<()> {
        if record.generation > self.provider.state_generation()? {
            return Err(MlsClientError::new(
                "MLS control-operation generation is ahead of the profile generation",
            ));
        }
        let group_id = self.current_group_id_bytes()?;
        if group_id != record.group_id {
            return Err(MlsClientError::new(
                "MLS control operation refers to a different active group",
            ));
        }
        Ok(())
    }

    /// Generate one KeyPackage under a caller-supplied cryptographically random
    /// operation ID and retain its exact public bytes until OpenMLS consumes the
    /// matching private KeyPackage while staging a Welcome.
    ///
    /// An identical retry returns the exact same public bytes without generating
    /// another one-time private key or advancing profile generation. After the
    /// matching Welcome consumes the private bundle, retries return
    /// `AlreadyCompleted` and never recreate that KeyPackage.
    pub fn create_key_package_idempotent(
        &mut self,
        operation_id: OperationId,
    ) -> Result<OperationOutcome<Vec<u8>>> {
        let request_commitment = key_package_store::request_commitment(&self.identity);
        self.with_key_package_creation_transaction(operation_id, request_commitment)
    }

    /// Accept an MLS Welcome as one durable, idempotent operation.
    ///
    /// The operation ID must be a cryptographically random 128-bit value and
    /// must be retained until this call succeeds. The exact Welcome bytes and
    /// inviter pin are bound to that ID. A retry returns success for a
    /// completed operation, resumes a prepared/staged operation after restart,
    /// and rejects reuse of the ID with different bytes or a different pin.
    ///
    /// The matching private KeyPackageBundle is retained inside the encrypted
    /// profile until the group import and completion tombstone commit together.
    pub fn join_group_idempotent(
        &mut self,
        operation_id: OperationId,
        welcome_bytes: &[u8],
        expected_inviter: &MlsCredentialPin,
    ) -> Result<()> {
        validate_wire_size(welcome_bytes)?;
        let commitment =
            welcome_store::request_commitment(&self.identity, welcome_bytes, expected_inviter);
        match self.prepare_welcome_join(
            operation_id,
            commitment,
            welcome_bytes,
            expected_inviter,
        )? {
            welcome_store::WelcomeOperationState::Completed => {
                if self.group.is_some() {
                    Ok(())
                } else {
                    Err(MlsClientError::new(
                        "completed Welcome operation has no restored MLS group",
                    ))
                }
            }
            welcome_store::WelcomeOperationState::Rejected => Err(MlsClientError::new(
                "this Welcome acceptance operation was already rejected",
            )),
            welcome_store::WelcomeOperationState::Prepared
            | welcome_store::WelcomeOperationState::Staged => {
                self.execute_welcome_join(operation_id, false)
            }
        }
    }

    /// Resume a prepared or staged Welcome acceptance after process restart.
    ///
    /// The original Welcome bytes, inviter pin, and protected KeyPackageBundle
    /// are recovered from the SQLCipher journal; the caller does not need to
    /// keep those values in memory or fetch the Welcome again.
    pub fn recover_join_group(&mut self, operation_id: OperationId) -> Result<()> {
        let record = self.with_operation_ledger_transaction(|connection| {
            welcome_store::get(connection, operation_id)?
                .ok_or_else(|| MlsClientError::new("Welcome operation is not in the journal"))
        })?;
        if record.generation > self.provider.state_generation()? {
            return Err(MlsClientError::new(
                "Welcome operation generation is ahead of the profile generation",
            ));
        }
        match record.state {
            welcome_store::WelcomeOperationState::Completed => {
                if self.group.is_some() {
                    Ok(())
                } else {
                    Err(MlsClientError::new(
                        "completed Welcome operation has no restored MLS group",
                    ))
                }
            }
            welcome_store::WelcomeOperationState::Rejected => Err(MlsClientError::new(
                "this Welcome acceptance operation was already rejected",
            )),
            welcome_store::WelcomeOperationState::Prepared
            | welcome_store::WelcomeOperationState::Staged => {
                self.execute_welcome_join(operation_id, false)
            }
        }
    }

    fn prepare_welcome_join(
        &self,
        operation_id: OperationId,
        request_commitment: [u8; 32],
        welcome_bytes: &[u8],
        expected_inviter: &MlsCredentialPin,
    ) -> Result<welcome_store::WelcomeOperationState> {
        let connection = self
            .transaction_connection
            .as_ref()
            .ok_or_else(|| MlsClientError::new("persistent Welcome journal is unavailable"))?;
        let transaction = connection
            .unchecked_transaction()
            .map_err(MlsClientError::new)?;

        if let Some(record) = welcome_store::get(connection.as_ref(), operation_id)? {
            if record.request_commitment != request_commitment {
                return Err(MlsClientError::new(
                    "Welcome operation ID was reused with different Welcome bytes or inviter pin",
                ));
            }
            if record.generation > self.provider.state_generation()? {
                return Err(MlsClientError::new(
                    "Welcome operation generation is ahead of the profile generation",
                ));
            }
            transaction.commit().map_err(MlsClientError::new)?;
            return Ok(record.state);
        }

        if self.group.is_some() {
            return Err(MlsClientError::new(
                "client already belongs to an MLS group",
            ));
        }
        if welcome_store::has_pending(connection.as_ref())? {
            return Err(MlsClientError::new(
                "another Welcome acceptance is already pending for this profile",
            ));
        }
        if group_invitation_store::has_pending(connection.as_ref())? {
            return Err(MlsClientError::new(
                "a durable group invitation is pending; recover or acknowledge it before accepting a Welcome",
            ));
        }
        if has_pending_control_activity(connection.as_ref())? {
            return Err(MlsClientError::new(
                "an MLS control message is awaiting review; resolve it before accepting a Welcome",
            ));
        }
        control_operation_store::reject_welcome_operation_id_reuse(
            connection.as_ref(),
            operation_id,
        )?;
        group_invitation_store::reject_welcome_operation_id_reuse(
            connection.as_ref(),
            operation_id,
        )?;
        if operation_store::get(connection.as_ref(), operation_id)?.is_some()
            || key_package_store::get(connection.as_ref(), operation_id)?.is_some()
        {
            return Err(MlsClientError::new(
                "MLS operation ID is already used by another operation kind",
            ));
        }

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

        let mut matching_bundle = None;
        for secret in welcome.secrets() {
            let key_package_ref = secret.new_member();
            let bundle = self
                .provider
                .storage()
                .key_package::<_, openmls::key_packages::KeyPackageBundle>(&key_package_ref)
                .map_err(MlsClientError::new)?;
            if let Some(bundle) = bundle {
                if matching_bundle.is_some() {
                    return Err(MlsClientError::new(
                        "Welcome matches more than one locally stored KeyPackage",
                    ));
                }
                let actual_ref = bundle
                    .key_package()
                    .hash_ref(self.provider.crypto())
                    .map_err(MlsClientError::new)?;
                if actual_ref.as_slice() != key_package_ref.as_slice() {
                    return Err(MlsClientError::new(
                        "stored KeyPackage does not match the Welcome reference",
                    ));
                }
                matching_bundle = Some((key_package_ref.clone(), bundle));
            }
        }
        let (key_package_ref, bundle) = matching_bundle.ok_or_else(|| {
            MlsClientError::new("Welcome has no matching locally stored private KeyPackage")
        })?;

        let serialized_bundle =
            Zeroizing::new(serde_json::to_vec(&bundle).map_err(MlsClientError::new)?);
        if serialized_bundle.len() > MAX_STAGED_KEY_PACKAGE_BUNDLE_BYTES {
            return Err(MlsClientError::new(
                "serialized KeyPackageBundle exceeds the protected Welcome journal limit",
            ));
        }
        let generation = self.provider.state_generation()?;
        welcome_store::insert_prepared(
            connection.as_ref(),
            welcome_store::PreparedWelcomeOperation {
                operation_id,
                request_commitment,
                key_package_ref: key_package_ref.as_slice(),
                welcome_bytes,
                inviter: expected_inviter,
                key_package_bundle: serialized_bundle.as_slice(),
                generation,
            },
        )?;
        transaction.commit().map_err(MlsClientError::new)?;
        Ok(welcome_store::WelcomeOperationState::Prepared)
    }

    fn execute_welcome_join(
        &mut self,
        operation_id: OperationId,
        interrupt_after_staging: bool,
    ) -> Result<()> {
        let mut record = self.with_operation_ledger_transaction(|connection| {
            welcome_store::get(connection, operation_id)?
                .ok_or_else(|| MlsClientError::new("Welcome operation is not in the journal"))
        })?;
        if record.generation > self.provider.state_generation()? {
            return Err(MlsClientError::new(
                "Welcome operation generation is ahead of the profile generation",
            ));
        }
        match record.state {
            welcome_store::WelcomeOperationState::Completed => {
                return if self.group.is_some() {
                    Ok(())
                } else {
                    Err(MlsClientError::new(
                        "completed Welcome operation has no restored MLS group",
                    ))
                };
            }
            welcome_store::WelcomeOperationState::Rejected => {
                return Err(MlsClientError::new(
                    "this Welcome acceptance operation was already rejected",
                ));
            }
            welcome_store::WelcomeOperationState::Prepared
            | welcome_store::WelcomeOperationState::Staged => {}
        }
        if self.group.is_some() {
            return Err(MlsClientError::new(
                "profile contains a group while a Welcome operation is still pending",
            ));
        }

        let welcome_bytes = record
            .welcome_bytes
            .as_deref()
            .ok_or_else(|| MlsClientError::new("pending Welcome bytes are missing"))?;
        let inviter_identity = record
            .inviter_identity
            .as_deref()
            .ok_or_else(|| MlsClientError::new("pending inviter identity is missing"))?;
        let inviter_signature_public_key = record
            .inviter_signature_public_key
            .as_ref()
            .ok_or_else(|| MlsClientError::new("pending inviter signing-key pin is missing"))?;
        let bundle_bytes = Zeroizing::new(record.key_package_bundle.take().ok_or_else(|| {
            MlsClientError::new("pending KeyPackage recovery material is missing")
        })?);

        let welcome_message =
            MlsMessageIn::tls_deserialize_exact(welcome_bytes).map_err(MlsClientError::new)?;
        let welcome = match welcome_message.extract() {
            MlsMessageBodyIn::Welcome(welcome) => welcome,
            _ => {
                return Err(MlsClientError::new(
                    "journaled message is not an MLS Welcome",
                ))
            }
        };
        if welcome.ciphersuite() != CIPHERSUITE {
            return Err(MlsClientError::new(
                "journaled Welcome uses an unsupported ciphersuite",
            ));
        }
        let key_package_ref = welcome
            .secrets()
            .iter()
            .find(|secret| secret.new_member().as_slice() == record.key_package_ref.as_slice())
            .map(|secret| secret.new_member().clone())
            .ok_or_else(|| {
                MlsClientError::new("journaled Welcome does not contain its KeyPackage reference")
            })?;

        let recovery_bundle: openmls::key_packages::KeyPackageBundle =
            serde_json::from_slice(bundle_bytes.as_slice()).map_err(MlsClientError::new)?;
        let recovered_ref = recovery_bundle
            .key_package()
            .hash_ref(self.provider.crypto())
            .map_err(MlsClientError::new)?;
        if recovered_ref.as_slice() != record.key_package_ref.as_slice() {
            return Err(MlsClientError::new(
                "protected KeyPackageBundle does not match the journaled reference",
            ));
        }

        let connection = self
            .transaction_connection
            .clone()
            .ok_or_else(|| MlsClientError::new("persistent Welcome journal is unavailable"))?;
        let transaction = connection
            .unchecked_transaction()
            .map_err(MlsClientError::new)?;

        let existing_bundle = self
            .provider
            .storage()
            .key_package::<_, openmls::key_packages::KeyPackageBundle>(&key_package_ref)
            .map_err(MlsClientError::new)?;
        match record.state {
            welcome_store::WelcomeOperationState::Prepared => {
                let existing_bundle = existing_bundle.ok_or_else(|| {
                    MlsClientError::new(
                        "prepared Welcome lost its live KeyPackage before staging; refusing recovery",
                    )
                })?;
                let existing_bytes = Zeroizing::new(
                    serde_json::to_vec(&existing_bundle).map_err(MlsClientError::new)?,
                );
                if existing_bytes.as_slice() != bundle_bytes.as_slice() {
                    return Err(MlsClientError::new(
                        "live KeyPackageBundle differs from the prepared Welcome recovery copy",
                    ));
                }
            }
            welcome_store::WelcomeOperationState::Staged => {
                if record.key_package_consumed {
                    if existing_bundle.is_some() {
                        return Err(MlsClientError::new(
                            "staged Welcome says its KeyPackage was consumed but the live bundle exists",
                        ));
                    }
                    self.provider
                        .storage()
                        .write_key_package(&key_package_ref, &recovery_bundle)
                        .map_err(MlsClientError::new)?;
                } else {
                    let existing_bundle = existing_bundle.ok_or_else(|| {
                        MlsClientError::new(
                            "staged Welcome lost a reusable KeyPackage that OpenMLS did not consume",
                        )
                    })?;
                    let existing_bytes = Zeroizing::new(
                        serde_json::to_vec(&existing_bundle).map_err(MlsClientError::new)?,
                    );
                    if existing_bytes.as_slice() != bundle_bytes.as_slice() {
                        return Err(MlsClientError::new(
                            "live reusable KeyPackage differs from the staged Welcome recovery copy",
                        ));
                    }
                }
            }
            welcome_store::WelcomeOperationState::Completed
            | welcome_store::WelcomeOperationState::Rejected => {
                return Err(MlsClientError::new(
                    "terminal Welcome operation unexpectedly entered staging",
                ));
            }
        }

        let config = MlsGroupJoinConfig::builder()
            .use_ratchet_tree_extension(true)
            .build();
        let staged_result = StagedWelcome::new_from_welcome(&self.provider, &config, welcome, None)
            .map_err(MlsClientError::new);

        let package_remains = self
            .provider
            .storage()
            .key_package::<_, openmls::key_packages::KeyPackageBundle>(&key_package_ref)
            .map_err(MlsClientError::new)?
            .is_some();
        let key_package_consumed = !package_remains;

        match record.state {
            welcome_store::WelcomeOperationState::Prepared => {
                let generation = if key_package_consumed {
                    key_package_store::mark_consumed_by_ref(
                        connection.as_ref(),
                        &record.key_package_ref,
                    )?;
                    advance_profile_generation(connection.as_ref())?
                } else {
                    self.provider.state_generation()?
                };
                match &staged_result {
                    Ok(_) => welcome_store::mark_staged(
                        connection.as_ref(),
                        operation_id,
                        key_package_consumed,
                        generation,
                    )?,
                    Err(_) => {
                        welcome_store::mark_rejected(
                            connection.as_ref(),
                            operation_id,
                            key_package_consumed,
                        )?;
                    }
                }
            }
            welcome_store::WelcomeOperationState::Staged => {
                if key_package_consumed != record.key_package_consumed {
                    return Err(MlsClientError::new(
                        "replayed Welcome staging changed its recorded KeyPackage consumption state",
                    ));
                }
            }
            welcome_store::WelcomeOperationState::Completed
            | welcome_store::WelcomeOperationState::Rejected => unreachable!(),
        }

        if staged_result.is_err()
            && record.state == welcome_store::WelcomeOperationState::Staged
            && !record.key_package_consumed
        {
            transaction.rollback().map_err(MlsClientError::new)?;
            return staged_result.map(|_| ());
        }

        transaction.commit().map_err(MlsClientError::new)?;
        let staged = staged_result?;

        if interrupt_after_staging {
            return Err(MlsClientError::new(
                "injected interruption after durable Welcome staging",
            ));
        }

        let inviter_matches = match staged.welcome_sender() {
            Ok(inviter_leaf) => {
                inviter_leaf.credential().serialized_content() == inviter_identity
                    && inviter_leaf.signature_key().as_slice()
                        == inviter_signature_public_key.as_slice()
            }
            Err(_) => false,
        };
        if !inviter_matches {
            self.with_operation_ledger_transaction(|connection| {
                welcome_store::mark_rejected(connection, operation_id, key_package_consumed)
            })?;
            return Err(MlsClientError::new(
                "Welcome sender credential does not match the trusted identity and signing-key pin",
            ));
        }

        let group = self.with_storage_transaction(|| {
            let group = staged
                .into_group(&self.provider)
                .map_err(MlsClientError::new)?;
            self.persist_metadata(Some(&group))?;
            let connection = self
                .transaction_connection
                .as_ref()
                .ok_or_else(|| MlsClientError::new("persistent Welcome journal is unavailable"))?;
            welcome_store::mark_completed(connection.as_ref(), operation_id)?;
            Ok(group)
        })?;
        self.group = Some(group);
        Ok(())
    }

    /// Recover the status of a previously created one-time KeyPackage by its
    /// operation ID, including after the profile has been reopened.
    pub fn recover_key_package_operation(
        &self,
        operation_id: OperationId,
    ) -> Result<OperationOutcome<Vec<u8>>> {
        self.with_operation_ledger_transaction(|connection| {
            let record = key_package_store::get(connection, operation_id)?
                .ok_or_else(|| MlsClientError::new("KeyPackage operation is not in the ledger"))?;
            let current_generation = self.provider.state_generation()?;
            if record.generation > current_generation {
                return Err(MlsClientError::new(
                    "KeyPackage operation generation is ahead of the profile generation",
                ));
            }
            if record.consumed {
                Ok(OperationOutcome::AlreadyCompleted)
            } else {
                Ok(OperationOutcome::Pending(record.result.ok_or_else(
                    || {
                        MlsClientError::new(
                            "pending KeyPackage operation has no recoverable result",
                        )
                    },
                )?))
            }
        })
    }

    fn with_key_package_creation_transaction(
        &mut self,
        operation_id: OperationId,
        request_commitment: [u8; 32],
    ) -> Result<OperationOutcome<Vec<u8>>> {
        let connection = self
            .transaction_connection
            .clone()
            .ok_or_else(|| MlsClientError::new("persistent KeyPackage ledger is unavailable"))?;
        let transaction = connection
            .unchecked_transaction()
            .map_err(MlsClientError::new)?;

        if credential_rotation_store::has_pending(connection.as_ref())? {
            return Err(MlsClientError::new(
                "an MLS signing-credential rotation is pending; acknowledge it before creating another KeyPackage",
            ));
        }
        if let Some(record) = key_package_store::get(connection.as_ref(), operation_id)? {
            if record.request_commitment != request_commitment {
                return Err(MlsClientError::new(
                    "KeyPackage operation ID was reused with a different request",
                ));
            }
            let current_generation = self.provider.state_generation()?;
            if record.generation > current_generation {
                return Err(MlsClientError::new(
                    "KeyPackage operation generation is ahead of the profile generation",
                ));
            }
            let outcome = if record.consumed {
                OperationOutcome::AlreadyCompleted
            } else {
                OperationOutcome::Pending(record.result.ok_or_else(|| {
                    MlsClientError::new("pending KeyPackage operation has no recoverable result")
                })?)
            };
            transaction.commit().map_err(MlsClientError::new)?;
            return Ok(outcome);
        }

        welcome_store::reject_key_package_operation_id_reuse(connection.as_ref(), operation_id)?;
        control_operation_store::reject_key_package_operation_id_reuse(
            connection.as_ref(),
            operation_id,
        )?;
        group_invitation_store::reject_key_package_operation_id_reuse(
            connection.as_ref(),
            operation_id,
        )?;
        credential_rotation_store::reject_operation_id_reuse(
            connection.as_ref(),
            operation_id,
            "KeyPackage",
        )?;
        if operation_store::get(connection.as_ref(), operation_id)?.is_some() {
            return Err(MlsClientError::new(
                "MLS operation ID is already used by an application-message operation",
            ));
        }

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
        let key_package_ref = bundle
            .key_package()
            .hash_ref(self.provider.crypto())
            .map_err(MlsClientError::new)?;
        let generation = advance_profile_generation(connection.as_ref())?;
        key_package_store::insert(
            connection.as_ref(),
            operation_id,
            request_commitment,
            key_package_ref.as_slice(),
            &bytes,
            generation,
        )?;

        transaction.commit().map_err(MlsClientError::new)?;
        Ok(OperationOutcome::Pending(bytes))
    }

    /// Encrypt and persist one outbound application message under a caller-supplied
    /// cryptographically random operation ID.
    ///
    /// Repeating the same ID with the same plaintext returns the exact stored
    /// ciphertext and does not invoke OpenMLS or advance local state generation.
    /// Reusing the ID for another request is an error. Submit the returned
    /// ciphertext using `operation_id.to_hex()` as the relay idempotency key.
    pub fn create_application_message_idempotent(
        &mut self,
        operation_id: OperationId,
        plaintext: &[u8],
    ) -> Result<OperationOutcome<Vec<u8>>> {
        self.create_application_message_idempotent_inner(operation_id, plaintext, None)
    }

    fn create_application_message_idempotent_inner(
        &mut self,
        operation_id: OperationId,
        plaintext: &[u8],
        peer_credential_acknowledgement: Option<OperationId>,
    ) -> Result<OperationOutcome<Vec<u8>>> {
        if plaintext.len() > MAX_APPLICATION_MESSAGE_BYTES {
            return Err(MlsClientError::new(format!(
                "application message exceeds {MAX_APPLICATION_MESSAGE_BYTES} bytes"
            )));
        }
        let group_id = self.current_group_id_bytes()?;
        let commitment = operation_store::request_commitment(
            &self.identity,
            &group_id,
            OperationKind::OutboundApplicationMessage,
            None,
            plaintext,
        );

        self.with_idempotent_group_operation(
            operation_id,
            OperationKind::OutboundApplicationMessage,
            commitment,
            None,
            peer_credential_acknowledgement,
            |group, provider, signer| {
                let message = group
                    .create_message(provider, signer, plaintext)
                    .map_err(MlsClientError::new)?;
                let bytes = message.to_bytes().map_err(MlsClientError::new)?;
                validate_wire_size(&bytes)?;
                Ok(bytes)
            },
        )
    }

    /// Authenticate and durably retain one inbound application result under a
    /// caller-supplied stable 128-bit operation ID.
    ///
    /// This form is for non-relay callers. Relay-driven callers should use
    /// `process_relay_delivery_idempotent` so mailbox ID and sequence are
    /// recorded and can be recovered for acknowledgement after restart.
    pub fn process_application_message_idempotent(
        &mut self,
        operation_id: OperationId,
        bytes: &[u8],
    ) -> Result<OperationOutcome<Vec<u8>>> {
        self.process_inbound_operation(operation_id, None, bytes)
    }

    /// Process one inbound relay envelope using its stable mailbox/sequence pair.
    ///
    /// The operation ID is derived from the domain-separated hash of that pair.
    /// If the same delivery is retried, the stored plaintext is returned without
    /// consuming the MLS ratchet again. After application acknowledgement, the
    /// result is never redelivered; the outcome instead supplies the persisted
    /// delivery identity needed to resume relay acknowledgement.
    pub fn process_relay_delivery_idempotent(
        &mut self,
        delivery: RelayDeliveryId,
        bytes: &[u8],
    ) -> Result<OperationOutcome<Vec<u8>>> {
        let operation_id = delivery.operation_id();
        self.process_inbound_operation(operation_id, Some(delivery), bytes)
    }

    /// Record that the consuming application has durably handled an inbound
    /// plaintext result. This clears the stored plaintext from the ledger.
    ///
    /// For relay deliveries, the relay acknowledgement remains a separate step.
    /// For direct inbound operations without a relay identity, this completes
    /// the operation tombstone immediately.
    pub fn mark_inbound_application_result_handled(&self, operation_id: OperationId) -> Result<()> {
        self.with_operation_ledger_transaction(|connection| {
            operation_store::mark_inbound_application_result_handled(connection, operation_id)
        })
    }

    /// Record successful relay acknowledgement after the relay accepted the
    /// stored mailbox/sequence pair. The call is idempotent.
    pub fn mark_inbound_relay_delivery_acknowledged(
        &self,
        operation_id: OperationId,
    ) -> Result<()> {
        self.with_operation_ledger_transaction(|connection| {
            operation_store::mark_inbound_relay_delivery_acknowledged(connection, operation_id)
        })
    }

    /// Record the relay's accepted receipt for a previously persisted outbound
    /// ciphertext. Pass the sequence returned by `RelayClient::send_envelope`
    /// when using this operation's `to_hex()` value as the idempotency key.
    /// Repeating the same receipt is safe; a different receipt is a conflict.
    pub fn mark_outbound_relay_delivery_accepted(
        &self,
        operation_id: OperationId,
        relay_sequence: u64,
    ) -> Result<()> {
        self.with_operation_ledger_transaction(|connection| {
            operation_store::mark_outbound_delivery_accepted(
                connection,
                operation_id,
                relay_sequence,
            )
        })
    }

    /// Recover a pending outbound ciphertext by operation ID without retaining
    /// or resupplying the original plaintext.
    ///
    /// The caller must submit the returned exact bytes using the operation
    /// identifier's lowercase hexadecimal form as the relay idempotency key.
    pub fn recover_outbound_application_message(
        &self,
        operation_id: OperationId,
    ) -> Result<OperationOutcome<Vec<u8>>> {
        self.with_operation_ledger_transaction(|connection| {
            let record = operation_store::get(connection, operation_id)?.ok_or_else(|| {
                MlsClientError::new("outbound MLS operation is not in the ledger")
            })?;
            self.validate_operation_generation(&record)?;
            if record.kind != OperationKind::OutboundApplicationMessage {
                return Err(MlsClientError::new(
                    "operation is not an outbound MLS message",
                ));
            }
            if record.completed {
                return Ok(OperationOutcome::AlreadyCompleted);
            }
            let ciphertext = record.result.ok_or_else(|| {
                MlsClientError::new("pending outbound operation has no recoverable ciphertext")
            })?;
            Ok(OperationOutcome::Pending(ciphertext))
        })
    }

    /// Recover an inbound operation by ID without needing the relay item to
    /// remain in the mailbox. Once the application has acknowledged plaintext,
    /// this returns only the persisted relay acknowledgement identity.
    pub fn recover_inbound_application_operation(
        &self,
        operation_id: OperationId,
    ) -> Result<OperationOutcome<Vec<u8>>> {
        self.with_operation_ledger_transaction(|connection| {
            let record = operation_store::get(connection, operation_id)?
                .ok_or_else(|| MlsClientError::new("inbound MLS operation is not in the ledger"))?;
            self.validate_operation_generation(&record)?;
            if record.kind != OperationKind::InboundApplicationMessage {
                return Err(MlsClientError::new(
                    "operation is not an inbound MLS message",
                ));
            }
            if record.completed {
                return Ok(OperationOutcome::AlreadyCompleted);
            }
            if record.application_acknowledged {
                let delivery = record.relay_delivery.ok_or_else(|| {
                    MlsClientError::new("incomplete inbound acknowledgement has no relay identity")
                })?;
                return Ok(OperationOutcome::ResumeInboundRelayAcknowledgement { delivery });
            }
            let plaintext = record.result.ok_or_else(|| {
                MlsClientError::new("pending inbound operation has no recoverable plaintext")
            })?;
            Ok(OperationOutcome::Pending(plaintext))
        })
    }

    fn process_inbound_operation(
        &mut self,
        operation_id: OperationId,
        delivery: Option<RelayDeliveryId>,
        bytes: &[u8],
    ) -> Result<OperationOutcome<Vec<u8>>> {
        validate_wire_size(bytes)?;
        let group_id = self.current_group_id_bytes()?;
        let commitment = operation_store::request_commitment(
            &self.identity,
            &group_id,
            OperationKind::InboundApplicationMessage,
            delivery.as_ref(),
            bytes,
        );

        self.with_idempotent_group_operation(
            operation_id,
            OperationKind::InboundApplicationMessage,
            commitment,
            delivery,
            None,
            |group, provider, _signer| {
                let message =
                    MlsMessageIn::tls_deserialize_exact(bytes).map_err(MlsClientError::new)?;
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
                    .process_message(provider, protocol_message)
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
            },
        )
    }

    fn current_group_id_bytes(&self) -> Result<Vec<u8>> {
        self.group
            .as_ref()
            .ok_or_else(|| MlsClientError::new("client has not joined an MLS group"))?
            .group_id()
            .tls_serialize_detached()
            .map_err(MlsClientError::new)
    }

    fn validate_operation_generation(
        &self,
        record: &operation_store::StoredOperation,
    ) -> Result<()> {
        let current_generation = self.provider.state_generation()?;
        if record.generation > current_generation {
            return Err(MlsClientError::new(
                "MLS operation ledger generation is ahead of the profile generation",
            ));
        }
        Ok(())
    }

    fn with_operation_ledger_transaction<T>(
        &self,
        operation: impl FnOnce(&Connection) -> Result<T>,
    ) -> Result<T> {
        let connection = self
            .transaction_connection
            .as_ref()
            .ok_or_else(|| MlsClientError::new("persistent MLS operation ledger is unavailable"))?;
        let transaction = connection
            .unchecked_transaction()
            .map_err(MlsClientError::new)?;
        let result = operation(connection.as_ref())?;
        transaction.commit().map_err(MlsClientError::new)?;
        Ok(result)
    }

    fn with_idempotent_group_operation(
        &mut self,
        operation_id: OperationId,
        kind: OperationKind,
        request_commitment: [u8; 32],
        delivery: Option<RelayDeliveryId>,
        peer_credential_acknowledgement: Option<OperationId>,
        operation: impl FnOnce(&mut MlsGroup, &SqliteMlsProvider, &SignatureKeyPair) -> Result<Vec<u8>>,
    ) -> Result<OperationOutcome<Vec<u8>>> {
        let group_id = self
            .group
            .as_ref()
            .map(|group| group.group_id().clone())
            .ok_or_else(|| MlsClientError::new("client has not joined an MLS group"))?;
        let connection = self
            .transaction_connection
            .clone()
            .ok_or_else(|| MlsClientError::new("persistent MLS operation ledger is unavailable"))?;
        let transaction = connection
            .unchecked_transaction()
            .map_err(MlsClientError::new)?;
        if credential_rotation_store::has_pending(connection.as_ref())? {
            return Err(MlsClientError::new(
                "an MLS signing-credential rotation is pending; recover or acknowledge its Commit before creating another group transition",
            ));
        }
        if group_invitation_store::has_pending(connection.as_ref())? {
            return Err(MlsClientError::new(
                "a group invitation is pending; recover or acknowledge it before advancing MLS group state",
            ));
        }
        if control_operation_store::has_pending(connection.as_ref())? {
            return Err(MlsClientError::new(
                "an MLS control message is awaiting review; approve or reject it before advancing group state",
            ));
        }
        if control_operation_store::has_pending_peer_credential_acknowledgement(
            connection.as_ref(),
        )? {
            let allowed = peer_credential_acknowledgement
                .map(|control_id| {
                    control_operation_store::is_only_pending_peer_credential_acknowledgement(
                        connection.as_ref(),
                        control_id,
                        operation_id,
                        request_commitment,
                    )
                })
                .transpose()?
                .unwrap_or(false);
            if !allowed || kind != OperationKind::OutboundApplicationMessage || delivery.is_some() {
                return Err(MlsClientError::new(
                    "a peer signing-key update is awaiting its acknowledgement; queue that exact acknowledgement before advancing MLS state",
                ));
            }
        } else if peer_credential_acknowledgement.is_some() {
            return Err(MlsClientError::new(
                "peer credential acknowledgement obligation is no longer pending",
            ));
        }

        control_operation_store::reject_application_operation_id_reuse(
            connection.as_ref(),
            operation_id,
        )?;
        key_package_store::reject_application_operation_id_reuse(
            connection.as_ref(),
            operation_id,
        )?;
        welcome_store::reject_application_operation_id_reuse(connection.as_ref(), operation_id)?;
        credential_rotation_store::reject_operation_id_reuse(
            connection.as_ref(),
            operation_id,
            "application-message",
        )?;
        group_invitation_store::reject_application_operation_id_reuse(
            connection.as_ref(),
            operation_id,
        )?;
        if let Some(record) = operation_store::get(connection.as_ref(), operation_id)? {
            self.validate_operation_generation(&record)?;
            if record.kind != kind || record.request_commitment != request_commitment {
                return Err(MlsClientError::new(
                    "MLS operation ID was reused with a different kind or request",
                ));
            }
            if record.relay_delivery != delivery {
                return Err(MlsClientError::new(
                    "MLS operation ID was reused with a different relay delivery identity",
                ));
            }

            let outcome = if record.completed {
                OperationOutcome::AlreadyCompleted
            } else if kind == OperationKind::InboundApplicationMessage
                && record.application_acknowledged
            {
                let delivery = record.relay_delivery.ok_or_else(|| {
                    MlsClientError::new(
                        "direct inbound operation has an invalid incomplete acknowledgement state",
                    )
                })?;
                OperationOutcome::ResumeInboundRelayAcknowledgement { delivery }
            } else {
                OperationOutcome::Pending(record.result.ok_or_else(|| {
                    MlsClientError::new("pending MLS operation has no recoverable result")
                })?)
            };
            if let Some(control_operation_id) = peer_credential_acknowledgement {
                control_operation_store::mark_peer_credential_acknowledgement_created(
                    connection.as_ref(),
                    control_operation_id,
                    operation_id,
                    request_commitment,
                )?;
            }
            transaction.commit().map_err(MlsClientError::new)?;
            return Ok(outcome);
        }

        let mut group = self
            .group
            .take()
            .ok_or_else(|| MlsClientError::new("client has not joined an MLS group"))?;
        let operation_result = operation(&mut group, &self.provider, &self.signature_keys)
            .and_then(|result| {
                let generation = advance_profile_generation(connection.as_ref())?;
                operation_store::insert(
                    connection.as_ref(),
                    operation_id,
                    kind,
                    request_commitment,
                    &result,
                    generation,
                    delivery,
                )?;
                if let Some(control_operation_id) = peer_credential_acknowledgement {
                    control_operation_store::mark_peer_credential_acknowledgement_created(
                        connection.as_ref(),
                        control_operation_id,
                        operation_id,
                        request_commitment,
                    )?;
                }
                Ok(result)
            });

        match operation_result {
            Ok(result) => match transaction.commit() {
                Ok(()) => {
                    self.group = Some(group);
                    Ok(OperationOutcome::Pending(result))
                }
                Err(commit_error) => {
                    let commit_error = MlsClientError::new(commit_error);
                    self.restore_group(&group_id).map_err(|restore_error| {
                        MlsClientError::new(format!(
                            "{commit_error}; persisted MLS group could not be reloaded: {restore_error}"
                        ))
                    })?;
                    Err(commit_error)
                }
            },
            Err(operation_error) => {
                let rollback_result = transaction.rollback();
                let restore_result = self.restore_group(&group_id);
                match (rollback_result, restore_result) {
                    (Ok(()), Ok(())) => Err(operation_error),
                    (Err(rollback_error), Ok(())) => Err(MlsClientError::new(format!(
                        "{operation_error}; MLS operation rollback failed: {rollback_error}"
                    ))),
                    (Ok(()), Err(restore_error)) => Err(MlsClientError::new(format!(
                        "{operation_error}; persisted MLS group could not be reloaded: {restore_error}"
                    ))),
                    (Err(rollback_error), Err(restore_error)) => Err(MlsClientError::new(format!(
                        "{operation_error}; MLS operation rollback failed: {rollback_error}; persisted group reload failed: {restore_error}"
                    ))),
                }
            }
        }
    }
}

fn has_pending_control_activity(connection: &Connection) -> Result<bool> {
    Ok(control_operation_store::has_pending(connection)?
        || control_operation_store::has_pending_peer_credential_acknowledgement(connection)?)
}

fn validate_identity_label(identity: &[u8]) -> Result<()> {
    if identity.is_empty() || identity.len() > MAX_IDENTITY_BYTES {
        return Err(MlsClientError::new(format!(
            "identity label must contain 1..={MAX_IDENTITY_BYTES} bytes"
        )));
    }
    Ok(())
}

fn encode_signing_credential_rotation_ack(
    operation_id: OperationId,
    group_id: &[u8],
    new_signing_public_key: &[u8],
) -> Result<Vec<u8>> {
    const DOMAIN: &[u8] =
        b"RFT-SIRM/Secure-Communications/MLS-signing-credential-rotation-ack/v1\0";
    if group_id.is_empty() || group_id.len() > 256 {
        return Err(MlsClientError::new(
            "credential-rotation acknowledgement group ID must contain 1..=256 bytes",
        ));
    }
    if new_signing_public_key.len() != 32 {
        return Err(MlsClientError::new(
            "credential-rotation acknowledgement signing key must contain exactly 32 bytes",
        ));
    }
    let group_id_len = u16::try_from(group_id.len()).map_err(|_| {
        MlsClientError::new("credential-rotation acknowledgement group ID is too long")
    })?;
    let mut payload = Vec::with_capacity(DOMAIN.len() + 16 + 2 + group_id.len() + 32);
    payload.extend_from_slice(DOMAIN);
    payload.extend_from_slice(operation_id.as_bytes());
    payload.extend_from_slice(&group_id_len.to_be_bytes());
    payload.extend_from_slice(group_id);
    payload.extend_from_slice(new_signing_public_key);
    Ok(payload)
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
    use std::{
        fs,
        path::PathBuf,
        sync::atomic::{AtomicU64, Ordering},
    };

    static NEXT_TEST_PROFILE_ID: AtomicU64 = AtomicU64::new(0);

    struct TestProfileDirectory(PathBuf);

    impl TestProfileDirectory {
        fn new() -> Self {
            let id = NEXT_TEST_PROFILE_ID.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "sirm-mls-welcome-recovery-{}-{id}",
                std::process::id()
            ));
            fs::create_dir(&path).expect("create temporary MLS profile directory");
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&path, fs::Permissions::from_mode(0o700))
                    .expect("restrict temporary MLS profile directory");
            }
            Self(path)
        }

        fn path(&self) -> &std::path::Path {
            &self.0
        }
    }

    impl Drop for TestProfileDirectory {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    const TEST_PROFILE_KEY: [u8; 32] = [0x73; 32];

    #[test]
    fn rejects_authenticated_application_payloads_over_the_inbound_limit() {
        let mut alice = MlsClient::new(b"alice-device-1").expect("create Alice");
        let mut bob = MlsClient::new(b"bob-device-1").expect("create Bob");
        let bob_pin = bob.credential_pin().expect("export Bob credential pin");
        let alice_pin = alice.credential_pin().expect("export Alice credential pin");
        let key_package = bob.create_key_package().expect("create Bob KeyPackage");
        let invitation = alice
            .create_group_and_invite(&key_package, &bob_pin)
            .expect("create group and invite Bob");
        bob.join_group(&invitation.welcome, &alice_pin)
            .expect("join Bob");

        // Bypass the outbound cap to model an authenticated peer sending a
        // larger, otherwise-valid application message.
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

        let following = alice
            .create_application_message(b"following authenticated message")
            .expect("create following message");
        assert_eq!(
            bob.process_application_message(&following)
                .expect("process following generation"),
            b"following authenticated message"
        );
    }

    fn create_persistent_two_member_group(
        alice_identity: &'static [u8],
        bob_identity: &'static [u8],
    ) -> (
        TestProfileDirectory,
        TestProfileDirectory,
        PersistentMlsClient,
        PersistentMlsClient,
        MlsCredentialPin,
        MlsCredentialPin,
    ) {
        let alice_directory = TestProfileDirectory::new();
        let bob_directory = TestProfileDirectory::new();
        let mut alice = PersistentMlsClient::open_with_key(
            alice_directory.path(),
            alice_identity,
            &TEST_PROFILE_KEY,
        )
        .expect("create persistent Alice");
        let mut bob = PersistentMlsClient::open_with_key(
            bob_directory.path(),
            bob_identity,
            &TEST_PROFILE_KEY,
        )
        .expect("create persistent Bob");

        let alice_pin = alice.credential_pin().expect("Alice credential pin");
        let bob_pin = bob.credential_pin().expect("Bob credential pin");
        let key_package = match bob
            .create_key_package_idempotent(OperationId::from_bytes([0xb1; 16]))
            .expect("create Bob KeyPackage")
        {
            OperationOutcome::Pending(bytes) => bytes,
            other => panic!("new KeyPackage must be pending, got {other:?}"),
        };
        let invitation = match alice
            .create_group_and_invite_idempotent(
                OperationId::from_bytes([0xb2; 16]),
                &key_package,
                &bob_pin,
            )
            .expect("create Alice invitation")
        {
            OperationOutcome::Pending(invitation) => invitation,
            other => panic!("new group invitation must be pending, got {other:?}"),
        };
        bob.join_group_idempotent(
            OperationId::from_bytes([0xb3; 16]),
            &invitation.welcome,
            &alice_pin,
        )
        .expect("Bob joins Alice group");
        alice
            .mark_group_invitation_delivered(OperationId::from_bytes([0xb2; 16]))
            .expect("acknowledge invitation delivery");
        (
            alice_directory,
            bob_directory,
            alice,
            bob,
            alice_pin,
            bob_pin,
        )
    }

    #[test]
    fn signing_credential_rotation_waits_for_authenticated_peer_ack_after_restart() {
        let (alice_directory, bob_directory, mut alice, mut bob, old_alice_pin, _bob_pin) =
            create_persistent_two_member_group(
                b"alice-signing-credential-rotation",
                b"bob-signing-credential-rotation",
            );

        let rotation_id = OperationId::from_bytes([0xc1; 16]);
        let acknowledgement_operation_id = OperationId::from_bytes([0xc5; 16]);
        let generation_before = alice
            .local_state_generation()
            .expect("Alice generation before credential rotation");
        let old_public = old_alice_pin.signature_public_key().to_vec();
        assert!(
            SignatureKeyPair::read(
                alice.provider.storage(),
                &old_public,
                CIPHERSUITE.signature_algorithm(),
            )
            .is_some(),
            "old signing private key must exist before rotation"
        );

        let rotation = match alice
            .rotate_signing_credential_idempotent(rotation_id)
            .expect("rotate Alice MLS signing credential")
        {
            OperationOutcome::Pending(rotation) => rotation,
            other => panic!("new credential rotation must be pending, got {other:?}"),
        };
        assert_eq!(
            rotation.operation_id, rotation_id,
            "the durable Commit must retain its caller-supplied operation ID"
        );
        assert_eq!(
            rotation.credential_pin.identity(),
            old_alice_pin.identity(),
            "this operation rotates the signing key but preserves the BasicCredential identity label"
        );
        assert_ne!(
            rotation.credential_pin.signature_public_key(),
            old_alice_pin.signature_public_key(),
            "rotation must publish a new Ed25519 signing public key"
        );
        assert_eq!(
            alice
                .local_state_generation()
                .expect("Alice generation after rotation"),
            generation_before + 1
        );
        assert!(
            SignatureKeyPair::read(
                alice.provider.storage(),
                &old_public,
                CIPHERSUITE.signature_algorithm(),
            )
            .is_some(),
            "old signing private key must remain while peer application acknowledgement is pending"
        );

        assert_eq!(
            alice
                .rotate_signing_credential_idempotent(rotation_id)
                .expect("retry credential rotation"),
            OperationOutcome::Pending(rotation.clone()),
            "same operation ID must return the exact same Commit and new public pin"
        );
        assert_eq!(
            alice
                .local_state_generation()
                .expect("Alice generation after retry"),
            generation_before + 1,
            "an exact retry must not create another self-update or advance the MLS epoch"
        );
        assert!(
            alice
                .create_application_message_idempotent(
                    OperationId::from_bytes([0xc2; 16]),
                    b"blocked until peer confirms the self-update",
                )
                .is_err(),
            "group transitions must be blocked while the peer acknowledgement is pending"
        );
        assert!(
            alice
                .create_key_package_idempotent(OperationId::from_bytes([0xc3; 16]))
                .is_err(),
            "new one-time KeyPackages must not be signed by a credential whose update is pending"
        );

        // The receiving member authenticates the Commit under Alice's old
        // group credential, then explicitly approves the staged self-update.
        let commit_review_id = OperationId::from_bytes([0xc4; 16]);
        let review = match bob
            .process_inbound_control_message_idempotent(
                commit_review_id,
                &rotation.commit,
                &old_alice_pin,
            )
            .expect("authenticate Alice signing-key update Commit")
        {
            OperationOutcome::Pending(review) => review,
            other => panic!("self-update Commit must enter pending review, got {other:?}"),
        };
        assert_eq!(review.kind, MlsControlMessageKind::Commit);
        assert!(
            bob.create_signing_credential_rotation_ack_idempotent(
                rotation_id,
                acknowledgement_operation_id,
                &rotation.credential_pin,
            )
            .is_err(),
            "a peer must not acknowledge the rotation before approving the self-update Commit"
        );
        bob.approve_inbound_control_message(commit_review_id)
            .expect("approve Alice signing-key update Commit");

        let bob_view_of_alice = bob
            .group
            .as_ref()
            .expect("Bob group after approving self-update")
            .members()
            .find(|member| {
                member.credential.serialized_content() == b"alice-signing-credential-rotation"
            })
            .expect("Alice remains a group member after self-update");
        assert_eq!(
            bob_view_of_alice.signature_key.as_slice(),
            rotation.credential_pin.signature_public_key(),
            "approved MLS Commit must install the new signing public key at the recipient"
        );

        // Bob can only create the acknowledgement after the new pin is present
        // in his active group roster. The acknowledgement is a separately
        // journaled application message with its own operation ID.
        let acknowledgement = match bob
            .create_signing_credential_rotation_ack_idempotent(
                rotation_id,
                acknowledgement_operation_id,
                &rotation.credential_pin,
            )
            .expect("create authenticated peer acknowledgement")
        {
            OperationOutcome::Pending(ciphertext) => ciphertext,
            other => panic!("new peer acknowledgement must be pending, got {other:?}"),
        };
        assert_eq!(
            bob.create_signing_credential_rotation_ack_idempotent(
                rotation_id,
                acknowledgement_operation_id,
                &rotation.credential_pin,
            )
            .expect("retry peer acknowledgement"),
            OperationOutcome::Pending(acknowledgement.clone()),
            "peer acknowledgement retries must return the exact same ciphertext"
        );

        drop(bob);
        let mut bob = PersistentMlsClient::open_with_key(
            bob_directory.path(),
            b"bob-signing-credential-rotation",
            &TEST_PROFILE_KEY,
        )
        .expect("reopen Bob while peer acknowledgement delivery is pending");
        assert_eq!(
            bob.create_signing_credential_rotation_ack_idempotent(
                rotation_id,
                acknowledgement_operation_id,
                &rotation.credential_pin,
            )
            .expect("recover peer acknowledgement after restart"),
            OperationOutcome::Pending(acknowledgement.clone()),
            "restart must preserve the exact pending peer acknowledgement ciphertext"
        );

        assert!(
            bob.create_application_message_idempotent(
                OperationId::from_bytes([0xe8; 16]),
                b"must wait for peer acknowledgement delivery receipt",
            )
            .is_err(),
            "recipient group-state changes must remain blocked until the ack relay receipt"
        );
        assert!(
            bob.with_group_transaction(|_, _, _| Ok(())).is_err(),
            "legacy group transitions must remain blocked until the ack relay receipt"
        );

        drop(alice);
        let mut alice = PersistentMlsClient::open_with_key(
            alice_directory.path(),
            b"alice-signing-credential-rotation",
            &TEST_PROFILE_KEY,
        )
        .expect("reopen Alice after self-update Commit");
        assert_eq!(
            alice
                .credential_pin()
                .expect("restored Alice credential pin"),
            rotation.credential_pin,
            "restart must load the new credential from profile metadata"
        );
        assert_eq!(
            alice
                .recover_signing_credential_rotation(rotation_id)
                .expect("recover pending Commit after restart"),
            OperationOutcome::Pending(rotation.clone())
        );
        assert!(
            SignatureKeyPair::read(
                alice.provider.storage(),
                &old_public,
                CIPHERSUITE.signature_algorithm(),
            )
            .is_some(),
            "relay acceptance and restart alone must not retire the old signing key"
        );

        let mut corrupted_acknowledgement = acknowledgement.clone();
        let last = corrupted_acknowledgement
            .last_mut()
            .expect("serialized MLS acknowledgement is non-empty");
        *last ^= 0x01;
        assert!(
            alice
                .process_signing_credential_rotation_ack_idempotent(
                    rotation_id,
                    &corrupted_acknowledgement,
                )
                .is_err(),
            "an unauthenticated or modified peer acknowledgement must be rejected"
        );
        assert!(
            SignatureKeyPair::read(
                alice.provider.storage(),
                &old_public,
                CIPHERSUITE.signature_algorithm(),
            )
            .is_some(),
            "a rejected acknowledgement must not delete the old signing key"
        );

        alice
            .process_signing_credential_rotation_ack_idempotent(rotation_id, &acknowledgement)
            .expect("authenticate peer acknowledgement and retire old signer");
        bob.mark_outbound_relay_delivery_accepted(acknowledgement_operation_id, 17)
            .expect("record relay acceptance for Bob's acknowledgement outbox");
        let post_ack_ciphertext = match bob
            .create_application_message_idempotent(
                OperationId::from_bytes([0xe9; 16]),
                b"recipient unlocked after acknowledgement relay receipt",
            )
            .expect("create message after acknowledgement delivery receipt")
        {
            OperationOutcome::Pending(ciphertext) => ciphertext,
            other => panic!("new application message must be pending, got {other:?}"),
        };
        assert_eq!(
            alice
                .process_application_message_idempotent(
                    OperationId::from_bytes([0xea; 16]),
                    &post_ack_ciphertext,
                )
                .expect("process recipient message after acknowledgement delivery"),
            OperationOutcome::Pending(
                b"recipient unlocked after acknowledgement relay receipt".to_vec()
            )
        );
        assert!(
            SignatureKeyPair::read(
                alice.provider.storage(),
                &old_public,
                CIPHERSUITE.signature_algorithm(),
            )
            .is_none(),
            "old signing private key is removed only after authenticated peer acknowledgement"
        );
        assert!(
            SignatureKeyPair::read(
                alice.provider.storage(),
                rotation.credential_pin.signature_public_key(),
                CIPHERSUITE.signature_algorithm(),
            )
            .is_some(),
            "new active signing private key must remain in profile storage"
        );
        alice
            .process_signing_credential_rotation_ack_idempotent(rotation_id, &acknowledgement)
            .expect("repeat the exact peer acknowledgement");
        assert!(
            alice
                .process_signing_credential_rotation_ack_idempotent(
                    rotation_id,
                    &corrupted_acknowledgement,
                )
                .is_err(),
            "a different acknowledgement must conflict with the completed tombstone"
        );
        assert_eq!(
            alice
                .recover_signing_credential_rotation(rotation_id)
                .expect("recover completed rotation tombstone"),
            OperationOutcome::AlreadyCompleted
        );
        assert!(
            alice
                .create_application_message_idempotent(
                    rotation_id,
                    b"rotation IDs cannot be reused for application messages",
                )
                .is_err(),
            "credential-rotation operation IDs cannot be reused for another operation kind"
        );

        let delivery = RelayDeliveryId::new([0xc6; 16], 1)
            .expect("construct application delivery after credential rotation");
        let ciphertext = match alice
            .create_application_message_idempotent(
                OperationId::from_bytes([0xc7; 16]),
                b"message signed under the rotated MLS credential",
            )
            .expect("create application message after peer acknowledgement")
        {
            OperationOutcome::Pending(ciphertext) => ciphertext,
            other => panic!("new application message must be pending, got {other:?}"),
        };
        assert_eq!(
            bob.process_relay_delivery_idempotent(delivery, &ciphertext)
                .expect("process application message after accepting new credential"),
            OperationOutcome::Pending(b"message signed under the rotated MLS credential".to_vec())
        );
    }

    #[test]
    fn signing_credential_rotation_rejects_pending_proposals_without_consuming_them() {
        let (_alice_directory, _bob_directory, mut alice, _bob, _alice_pin, bob_pin) =
            create_persistent_two_member_group(
                b"alice-rotation-pending-proposal",
                b"bob-rotation-pending-proposal",
            );
        let bob_leaf_index = alice
            .group
            .as_ref()
            .expect("Alice group")
            .members()
            .find(|member| {
                member.credential.serialized_content() == b"bob-rotation-pending-proposal"
            })
            .map(|member| member.index)
            .expect("find Bob group leaf");
        alice
            .with_group_transaction(|group, provider, signer| {
                group
                    .propose_remove_member(provider, signer, bob_leaf_index)
                    .map_err(MlsClientError::new)?;
                Ok(())
            })
            .expect("store pending Remove proposal");
        assert!(
            alice
                .group
                .as_ref()
                .expect("Alice group")
                .has_pending_proposals(),
            "fixture must contain a queued proposal before rotation"
        );

        let generation_before = alice
            .local_state_generation()
            .expect("profile generation before rejected rotation");
        let active_pin_before = alice.credential_pin().expect("active signing pin");
        assert!(
            alice
                .rotate_signing_credential_idempotent(OperationId::from_bytes([0xd1; 16]))
                .is_err(),
            "rotation must not implicitly commit queued proposals"
        );
        assert!(
            alice
                .group
                .as_ref()
                .expect("Alice group after rejected rotation")
                .has_pending_proposals(),
            "a rejected rotation must leave the approved proposal queue intact"
        );
        assert_eq!(
            alice
                .local_state_generation()
                .expect("profile generation after rejected rotation"),
            generation_before,
            "a rejected rotation must not advance the profile generation"
        );
        assert_eq!(
            alice
                .credential_pin()
                .expect("active signing pin after rejection"),
            active_pin_before,
            "a rejected rotation must preserve the active signing credential"
        );
        assert_ne!(
            active_pin_before.signature_public_key(),
            bob_pin.signature_public_key(),
            "test setup must use distinct Alice and Bob signing keys"
        );
    }

    #[test]
    fn inbound_control_proposal_and_commit_survive_restart_and_require_approval() {
        let (_alice_directory, bob_directory, mut alice, mut bob, alice_pin, _bob_pin) =
            create_persistent_two_member_group(b"alice-control-commit", b"bob-control-commit");

        let bob_leaf_index = alice
            .group
            .as_ref()
            .expect("Alice group")
            .members()
            .find(|member| member.credential.serialized_content() == b"bob-control-commit")
            .map(|member| member.index)
            .expect("find Bob's authenticated group leaf");
        let proposal_bytes = alice
            .with_group_transaction(|group, provider, signer| {
                let (proposal, _) = group
                    .propose_remove_member(provider, signer, bob_leaf_index)
                    .map_err(MlsClientError::new)?;
                proposal.to_bytes().map_err(MlsClientError::new)
            })
            .expect("create signed Remove proposal");

        let proposal_operation_id = OperationId::from_bytes([0xb4; 16]);
        let generation_before_proposal = bob
            .local_state_generation()
            .expect("Bob generation before Proposal");
        let proposal_review = match bob
            .process_inbound_control_message_idempotent(
                proposal_operation_id,
                &proposal_bytes,
                &alice_pin,
            )
            .expect("authenticate and journal Remove proposal")
        {
            OperationOutcome::Pending(review) => review,
            other => panic!("new control Proposal must be pending, got {other:?}"),
        };
        assert_eq!(proposal_review.kind, MlsControlMessageKind::Proposal);
        assert_eq!(proposal_review.source_epoch, 1);
        assert_eq!(proposal_review.proposals.len(), 1);
        assert_eq!(proposal_review.proposals[0].proposal_type, "Remove");
        assert!(proposal_review.proposals[0]
            .removed_member_leaf_index
            .is_some());
        assert_eq!(
            bob.local_state_generation()
                .expect("Bob generation after Proposal processing"),
            generation_before_proposal + 1
        );
        assert!(
            !bob.group
                .as_ref()
                .expect("Bob group")
                .has_pending_proposals(),
            "a Proposal awaiting review must not enter OpenMLS's proposal queue"
        );
        assert_eq!(
            bob.process_inbound_control_message_idempotent(
                proposal_operation_id,
                &proposal_bytes,
                &alice_pin,
            )
            .expect("retry Proposal processing"),
            OperationOutcome::Pending(proposal_review.clone()),
            "a retry must return the exact persisted review without processing the message again"
        );
        assert!(
            bob.create_application_message(b"must wait for Proposal review")
                .is_err(),
            "group transitions must be blocked while a control review is pending"
        );

        drop(bob);
        let mut bob = PersistentMlsClient::open_with_key(
            bob_directory.path(),
            b"bob-control-commit",
            &TEST_PROFILE_KEY,
        )
        .expect("reopen Bob with pending Proposal review");
        assert_eq!(
            bob.recover_inbound_control_message(proposal_operation_id)
                .expect("recover Proposal review after restart"),
            OperationOutcome::Pending(proposal_review.clone())
        );
        bob.approve_inbound_control_message(proposal_operation_id)
            .expect("approve Remove proposal");
        assert!(
            bob.group
                .as_ref()
                .expect("Bob group")
                .has_pending_proposals(),
            "approved Proposal must be stored in OpenMLS's pending proposal queue"
        );
        assert_eq!(
            bob.recover_inbound_control_message(proposal_operation_id)
                .expect("recover approved Proposal tombstone"),
            OperationOutcome::AlreadyCompleted
        );
        assert!(
            bob.reject_inbound_proposal(proposal_operation_id).is_err(),
            "an approved Proposal cannot subsequently be rejected"
        );
        assert!(
            bob.create_application_message_idempotent(
                proposal_operation_id,
                b"operation ID cross-kind conflict",
            )
            .is_err(),
            "control operation IDs cannot be reused for application messages"
        );

        // Alice commits the approved Remove proposal. The Bob-side staged
        // Commit is durable before user approval and is not merged yet.
        let commit_bytes = alice
            .with_group_transaction(|group, provider, signer| {
                let (commit, _, _) = group
                    .commit_to_pending_proposals(provider, signer)
                    .map_err(MlsClientError::new)?;
                group
                    .merge_pending_commit(provider)
                    .map_err(MlsClientError::new)?;
                commit.to_bytes().map_err(MlsClientError::new)
            })
            .expect("commit approved Remove proposal");
        let commit_operation_id = OperationId::from_bytes([0xb5; 16]);
        let generation_before_commit = bob
            .local_state_generation()
            .expect("Bob generation before Commit");
        let commit_review = match bob
            .process_inbound_control_message_idempotent(
                commit_operation_id,
                &commit_bytes,
                &alice_pin,
            )
            .expect("authenticate and stage Remove Commit")
        {
            OperationOutcome::Pending(review) => review,
            other => panic!("new control Commit must be pending, got {other:?}"),
        };
        assert_eq!(commit_review.kind, MlsControlMessageKind::Commit);
        assert!(commit_review.self_removed);
        let target_epoch = commit_review
            .target_epoch
            .expect("staged Commit has a target epoch");
        assert_eq!(
            bob.local_state_generation()
                .expect("Bob generation after Commit staging"),
            generation_before_commit + 1
        );
        assert!(
            bob.reject_inbound_proposal(commit_operation_id).is_err(),
            "a staged Commit cannot be rejected after its sender ratchet is consumed"
        );

        drop(bob);
        let mut bob = PersistentMlsClient::open_with_key(
            bob_directory.path(),
            b"bob-control-commit",
            &TEST_PROFILE_KEY,
        )
        .expect("reopen Bob with pending Commit review");
        assert_eq!(
            bob.recover_inbound_control_message(commit_operation_id)
                .expect("recover staged Commit review after restart"),
            OperationOutcome::Pending(commit_review.clone())
        );
        bob.approve_inbound_control_message(commit_operation_id)
            .expect("approve staged Remove Commit");
        assert_eq!(
            bob.group
                .as_ref()
                .expect("Bob's inactive group")
                .epoch()
                .as_u64(),
            target_epoch,
            "approval must merge the exact staged Commit into the advertised epoch"
        );
        assert_eq!(
            bob.recover_inbound_control_message(commit_operation_id)
                .expect("recover approved Commit tombstone"),
            OperationOutcome::AlreadyCompleted
        );
        assert!(
            bob.approve_inbound_control_message(commit_operation_id)
                .is_ok(),
            "repeating an approved Commit operation must be idempotent"
        );
    }

    #[test]
    fn inbound_control_proposal_can_be_rejected_after_restart() {
        let (_alice_directory, bob_directory, mut alice, mut bob, alice_pin, _bob_pin) =
            create_persistent_two_member_group(b"alice-control-reject", b"bob-control-reject");

        let bob_leaf_index = alice
            .group
            .as_ref()
            .expect("Alice group")
            .members()
            .find(|member| member.credential.serialized_content() == b"bob-control-reject")
            .map(|member| member.index)
            .expect("find Bob's authenticated group leaf");
        let proposal_bytes = alice
            .with_group_transaction(|group, provider, signer| {
                let (proposal, _) = group
                    .propose_remove_member(provider, signer, bob_leaf_index)
                    .map_err(MlsClientError::new)?;
                proposal.to_bytes().map_err(MlsClientError::new)
            })
            .expect("create signed Remove proposal");

        let operation_id = OperationId::from_bytes([0xb6; 16]);
        let review = match bob
            .process_inbound_control_message_idempotent(operation_id, &proposal_bytes, &alice_pin)
            .expect("process authenticated Proposal")
        {
            OperationOutcome::Pending(review) => review,
            other => panic!("new Proposal must be pending, got {other:?}"),
        };
        let generation_after_processing = bob
            .local_state_generation()
            .expect("generation after Proposal processing");
        assert_eq!(review.kind, MlsControlMessageKind::Proposal);
        drop(bob);

        let mut bob = PersistentMlsClient::open_with_key(
            bob_directory.path(),
            b"bob-control-reject",
            &TEST_PROFILE_KEY,
        )
        .expect("reopen Bob with pending Proposal");
        assert_eq!(
            bob.recover_inbound_control_message(operation_id)
                .expect("recover pending Proposal"),
            OperationOutcome::Pending(review)
        );
        bob.reject_inbound_proposal(operation_id)
            .expect("reject standalone Proposal");
        assert_eq!(
            bob.local_state_generation()
                .expect("generation after Proposal rejection"),
            generation_after_processing + 1,
            "the durable rejection tombstone advances the profile generation"
        );
        assert_eq!(
            bob.recover_inbound_control_message(operation_id)
                .expect("recover rejected Proposal tombstone"),
            OperationOutcome::AlreadyCompleted
        );
        assert!(
            bob.approve_inbound_control_message(operation_id).is_err(),
            "a rejected Proposal cannot subsequently be approved"
        );
        assert!(
            bob.reject_inbound_proposal(operation_id).is_ok(),
            "repeating a Proposal rejection is idempotent"
        );
    }

    #[test]
    fn staged_welcome_recovers_from_process_interruption_before_group_import() {
        let alice_directory = TestProfileDirectory::new();
        let bob_directory = TestProfileDirectory::new();
        let mut alice = PersistentMlsClient::open_with_key(
            alice_directory.path(),
            b"alice-crash-recovery",
            &TEST_PROFILE_KEY,
        )
        .expect("create persistent Alice");
        let mut bob = PersistentMlsClient::open_with_key(
            bob_directory.path(),
            b"bob-crash-recovery",
            &TEST_PROFILE_KEY,
        )
        .expect("create persistent Bob");

        let alice_pin = alice.credential_pin().expect("Alice credential pin");
        let bob_pin = bob.credential_pin().expect("Bob credential pin");
        let key_package_operation_id = OperationId::from_bytes([0x61; 16]);
        let join_operation_id = OperationId::from_bytes([0x62; 16]);
        let key_package = match bob
            .create_key_package_idempotent(key_package_operation_id)
            .expect("create idempotent Bob KeyPackage")
        {
            OperationOutcome::Pending(bytes) => bytes,
            other => panic!("new KeyPackage must be pending, got {other:?}"),
        };
        let invitation = alice
            .create_group_and_invite(&key_package, &bob_pin)
            .expect("create Welcome for Bob");

        let generation_before_staging = bob
            .local_state_generation()
            .expect("Bob generation before staging");
        let commitment =
            welcome_store::request_commitment(&bob.identity, &invitation.welcome, &alice_pin);
        bob.prepare_welcome_join(
            join_operation_id,
            commitment,
            &invitation.welcome,
            &alice_pin,
        )
        .expect("durably prepare Welcome acceptance");

        // Simulate process death after OpenMLS has consumed the live
        // KeyPackageBundle and the Staged phase has committed, but before
        // StagedWelcome::into_group is called.
        assert!(
            bob.execute_welcome_join(join_operation_id, true).is_err(),
            "the injected interruption must stop before group import"
        );
        let generation_after_staging = bob
            .local_state_generation()
            .expect("Bob generation after staging");
        assert_eq!(
            generation_after_staging,
            generation_before_staging + 1,
            "the one-time KeyPackage consumption is committed exactly once"
        );
        assert!(
            bob.group.is_none(),
            "the staged but not imported profile must still have no active group"
        );

        // A pending Welcome journal owns the profile's unresolved membership
        // transition. Neither the new idempotent API nor the legacy API may
        // create a second group and overwrite that recovery state.
        let alternate_key_package = alice
            .create_key_package()
            .expect("create alternate peer KeyPackage");
        assert!(
            bob.create_group_and_invite_idempotent(
                OperationId::from_bytes([0x64; 16]),
                &alternate_key_package,
                &alice_pin,
            )
            .is_err(),
            "a pending Welcome must block a second group-invitation transaction"
        );
        assert!(
            bob.create_group_and_invite(&alternate_key_package, &alice_pin)
                .is_err(),
            "the legacy group-creation API must not bypass a pending Welcome"
        );
        assert_eq!(
            bob.local_state_generation()
                .expect("generation after blocked overlapping operations"),
            generation_after_staging,
            "blocked operations must leave the pending Welcome recovery state unchanged"
        );
        drop(bob);

        // A new process restores the protected KeyPackageBundle from the
        // pending journal, stages the exact same Welcome again, imports the
        // group, and commits the terminal operation tombstone.
        let mut bob = PersistentMlsClient::open_with_key(
            bob_directory.path(),
            b"bob-crash-recovery",
            &TEST_PROFILE_KEY,
        )
        .expect("reopen Bob after interruption");
        assert!(
            bob.group.is_none(),
            "profile metadata must not claim a group before import commits"
        );
        bob.recover_join_group(join_operation_id)
            .expect("recover staged Welcome after restart");
        assert_eq!(bob.member_count().expect("recovered group members"), 2);
        let generation_after_import = bob
            .local_state_generation()
            .expect("Bob generation after group import");
        assert_eq!(
            generation_after_import,
            generation_after_staging + 1,
            "replaying a staged Welcome must not advance the consumption generation twice"
        );

        bob.recover_join_group(join_operation_id)
            .expect("repeat completed Welcome recovery");
        assert_eq!(
            bob.local_state_generation()
                .expect("generation after completed retry"),
            generation_after_import
        );
    }
}
