//! Linux TPM 2.0 NV-counter transport using TSS-ESAPI.
//!
//! This adapter attaches only to an existing, already-initialized NV counter.
//! It never defines, undefines, initializes, or repairs an NV index. Callers
//! must independently authenticate the TPM endpoint and the profile-to-index
//! binding, and must serialize all writers for that index.
//!
//! The transport checks the full TPM Name and the NV public attributes before
//! allowing reads or increments. Strict counters require synchronous NV
//! persistence (TPMA_NV_ORDERLY clear), an initialized counter, SHA-256 Name
//! computation, eight-byte size, and index-auth read/write authorization.

use std::fmt;

use tss_esapi::{
    constants::NvIndexType,
    handles::{NvIndexHandle, NvIndexTpmHandle, TpmHandle},
    interface_types::{
        algorithm::HashingAlgorithm, resource_handles::NvAuth, session_handles::AuthSession,
    },
    structures::Auth,
    tcti_ldr::TctiNameConf,
    Context,
};
use zeroize::Zeroizing;

use super::NvCounterTransport;

const COUNTER_BYTES: usize = 8;
const SHA256_NAME_BYTES: usize = 2 + 32;

/// Error returned while attaching to or validating a TPM NV counter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tpm2TransportError(String);

impl Tpm2TransportError {
    fn new(message: impl fmt::Display) -> Self {
        Self(message.to_string())
    }
}

impl fmt::Display for Tpm2TransportError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl std::error::Error for Tpm2TransportError {}

/// One attached, pre-provisioned TPM 2.0 NV counter.
///
/// The expected_name must be obtained through an independently trusted
/// provisioning record. An NV Name identifies the NV public area, not the
/// physical TPM. The caller must separately authenticate the TPM endpoint
/// and bind that TPM identity to the profile before constructing this type.
/// index_auth is the index authorization value; it should be independently
/// generated and protected.
///
/// This adapter is experimental. It does not verify an EK certificate, quote,
/// TPM manufacturer identity, or remote attestation. Do not treat successful
/// TCTI connection and NV Name matching as proof of physical TPM identity.
pub struct LinuxTpm2NvCounter {
    context: Context,
    index_handle: NvIndexHandle,
    nv_index: u32,
}

impl LinuxTpm2NvCounter {
    /// Attach to a pre-provisioned NV index using an explicit TCTI.
    ///
    /// The caller must pass the exact TPM Name returned by NV_ReadPublic for
    /// the index. The function refuses an uninitialized or non-strict index.
    /// No provisioning or automatic counter initialization is performed.
    pub fn connect(
        tcti: TctiNameConf,
        nv_index: u32,
        expected_name: &[u8],
        index_auth: &[u8],
    ) -> Result<Self, Tpm2TransportError> {
        if expected_name.len() != SHA256_NAME_BYTES {
            return Err(Tpm2TransportError::new(format!(
                "expected SHA-256 TPM Name must contain {SHA256_NAME_BYTES} bytes"
            )));
        }
        if index_auth.is_empty() || index_auth.len() > Auth::MAX_SIZE {
            return Err(Tpm2TransportError::new(format!(
                "TPM NV index authorization must contain 1..={} bytes",
                Auth::MAX_SIZE
            )));
        }

        let mut context = Context::new(tcti)
            .map_err(|error| Tpm2TransportError::new(format!("initialize TSS-ESAPI: {error}")))?;

        let tpm_index = NvIndexTpmHandle::new(nv_index)
            .map_err(|error| Tpm2TransportError::new(format!("invalid TPM NV index: {error}")))?;
        let object_handle = context
            .tr_from_tpm_public(TpmHandle::NvIndex(tpm_index))
            .map_err(|error| {
                Tpm2TransportError::new(format!(
                    "load existing TPM NV index 0x{nv_index:08x}: {error}"
                ))
            })?;
        let index_handle = NvIndexHandle::from(object_handle);

        let (public, actual_name) = context.nv_read_public(index_handle).map_err(|error| {
            Tpm2TransportError::new(format!("read TPM NV public area: {error}"))
        })?;

        if public.nv_index() != tpm_index {
            return Err(Tpm2TransportError::new(
                "TPM returned a different NV index handle than requested",
            ));
        }
        if actual_name.value() != expected_name {
            return Err(Tpm2TransportError::new(
                "TPM NV Name does not match the independently pinned profile binding",
            ));
        }
        if public.name_algorithm() != HashingAlgorithm::Sha256 {
            return Err(Tpm2TransportError::new(
                "strict TPM NV counter must use SHA-256 Name computation",
            ));
        }
        if public.data_size() != COUNTER_BYTES {
            return Err(Tpm2TransportError::new(format!(
                "TPM NV counter must have an {COUNTER_BYTES}-byte data area"
            )));
        }

        let attributes = public.attributes();
        let index_type = attributes
            .index_type()
            .map_err(|error| Tpm2TransportError::new(format!("read TPM NV index type: {error}")))?;
        if index_type != NvIndexType::Counter {
            return Err(Tpm2TransportError::new(
                "TPM NV index is not a monotonic counter",
            ));
        }
        if attributes.orderly() {
            return Err(Tpm2TransportError::new(
                "TPM NV counter has TPMA_NV_ORDERLY set; strict checkpoints require synchronous NV persistence",
            ));
        }
        if !attributes.written() {
            return Err(Tpm2TransportError::new(
                "TPM NV counter is not initialized; automatic first-increment initialization is prohibited",
            ));
        }
        if !attributes.auth_read() || !attributes.auth_write() {
            return Err(Tpm2TransportError::new(
                "TPM NV counter must require index authorization for both reads and increments",
            ));
        }
        if attributes.owner_write() || attributes.pp_write() || attributes.policy_write() {
            return Err(Tpm2TransportError::new(
                "TPM NV counter permits a non-index write authorization path",
            ));
        }
        if attributes.read_locked() || attributes.write_locked() {
            return Err(Tpm2TransportError::new(
                "TPM NV counter is read-locked or write-locked",
            ));
        }
        if attributes.clear_stclear() {
            return Err(Tpm2TransportError::new(
                "TPM NV counter has TPMA_NV_CLEAR_STCLEAR set",
            ));
        }

        let protected_auth = Zeroizing::new(index_auth.to_vec());
        let auth = Auth::try_from(protected_auth.as_slice()).map_err(|error| {
            Tpm2TransportError::new(format!("construct TPM NV authorization value: {error}"))
        })?;
        context
            .tr_set_auth(index_handle.into(), auth)
            .map_err(|error| {
                Tpm2TransportError::new(format!("set TPM NV index authorization: {error}"))
            })?;

        Ok(Self {
            context,
            index_handle,
            nv_index,
        })
    }

    /// Attach using TCTI configuration from TPM2TOOLS_TCTI, TCTI, or TEST_TCTI.
    ///
    /// This helper is intended for controlled test/development setups. A
    /// production caller must explicitly establish the endpoint's TPM identity.
    pub fn connect_from_environment(
        nv_index: u32,
        expected_name: &[u8],
        index_auth: &[u8],
    ) -> Result<Self, Tpm2TransportError> {
        let tcti = TctiNameConf::from_environment_variable().map_err(|error| {
            Tpm2TransportError::new(format!("resolve TPM TCTI configuration: {error}"))
        })?;
        Self::connect(tcti, nv_index, expected_name, index_auth)
    }

    /// Raw TPM NV handle associated with this transport.
    pub fn nv_index(&self) -> u32 {
        self.nv_index
    }

    fn set_password_session(&mut self) {
        self.context
            .set_sessions((Some(AuthSession::Password), None, None));
    }
}

impl NvCounterTransport for LinuxTpm2NvCounter {
    fn read_counter(&mut self) -> Result<u64, String> {
        self.set_password_session();
        let buffer = self
            .context
            .nv_read(
                NvAuth::NvIndex(self.index_handle),
                self.index_handle,
                COUNTER_BYTES as u16,
                0,
            )
            .map_err(|error| format!("TPM2_NV_Read for index 0x{:08x}: {error}", self.nv_index))?;

        let bytes: [u8; COUNTER_BYTES] = buffer
            .as_bytes()
            .try_into()
            .map_err(|_| "TPM NV counter read did not return exactly eight bytes".to_owned())?;

        Ok(u64::from_be_bytes(bytes))
    }

    fn increment_counter(&mut self) -> Result<(), String> {
        self.set_password_session();
        self.context
            .nv_increment(NvAuth::NvIndex(self.index_handle), self.index_handle)
            .map_err(|error| {
                format!(
                    "TPM2_NV_Increment for index 0x{:08x}: {error}",
                    self.nv_index
                )
            })
    }
}
