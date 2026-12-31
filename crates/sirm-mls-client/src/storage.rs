//! Encrypted, transactional SQLite storage for the experimental MLS client.
//!
//! OpenMLS owns the MLS data model and storage operations. This module supplies
//! its SQLite StorageProvider and encrypts each serialized value before it is
//! written to SQLite.

use std::{
    borrow::Borrow,
    env,
    fs::{self, File, OpenOptions},
    io,
    path::Path,
    sync::Arc,
    time::Duration,
};

use aes_gcm::{
    aead::{Aead, Generate, KeyInit, Payload},
    Aes256Gcm, Nonce,
};
use fs2::FileExt;
use openmls_rust_crypto::OpenMlsRustCrypto;
use openmls_sqlite_storage::{Codec, SqliteStorageProvider};
use openmls_traits::OpenMlsProvider as OpenMlsProviderTrait;
use rusqlite::Connection;
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::{MlsClientError, Result};

const STORAGE_MAGIC: &[u8; 8] = b"SIRMSQL1";
const METADATA_MAGIC: &[u8; 8] = b"SIRMMET1";
const STORAGE_AAD: &[u8] = b"RFT-SIRM/Secure-Communications/OpenMLS/SQLite-value/v1";
const METADATA_AAD: &[u8] = b"RFT-SIRM/Secure-Communications/OpenMLS/client-metadata/v1";
const KEY_ENVIRONMENT_VARIABLE: &str = "SIRM_MLS_STORAGE_KEY_HEX";
const METADATA_TABLE: &str = "sirm_mls_client_metadata";
const NONCE_BYTES: usize = 12;
const GCM_TAG_BYTES: usize = 16;

/// Maximum plaintext metadata size; the metadata contains identifiers only.
const MAX_METADATA_BYTES: usize = 4096;

/// OpenMLS storage codec that encrypts every serialized value with AES-256-GCM.
///
/// The encryption key is read from SIRM_MLS_STORAGE_KEY_HEX. It must contain
/// exactly 64 hexadecimal characters representing 32 random bytes. The key is
/// never stored in the database. Production applications should inject it from
/// an OS-backed secret store rather than a plaintext configuration file.
#[derive(Debug, Default)]
pub struct EncryptedJsonCodec;

impl Codec for EncryptedJsonCodec {
    type Error = io::Error;

    fn to_vec<T: Serialize>(value: &T) -> std::result::Result<Vec<u8>, Self::Error> {
        let plaintext = Zeroizing::new(serde_json::to_vec(value).map_err(io::Error::other)?);
        encrypt_blob(&plaintext, STORAGE_MAGIC, STORAGE_AAD)
    }

    fn from_slice<T: DeserializeOwned>(encoded: &[u8]) -> std::result::Result<T, Self::Error> {
        let plaintext = Zeroizing::new(decrypt_blob(encoded, STORAGE_MAGIC, STORAGE_AAD)?);
        serde_json::from_slice(&plaintext).map_err(io::Error::other)
    }
}

/// Non-secret client metadata is also encrypted and authenticated before storage.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ClientMetadata {
    pub(crate) schema_version: u32,
    pub(crate) identity: Vec<u8>,
    pub(crate) signing_public_key: Vec<u8>,
    pub(crate) group_id: Option<Vec<u8>>,
}

/// SQLite-backed provider that shares one connection with OpenMLS operations.
///
/// The shared connection allows the client to wrap each MLS state transition
/// and its metadata update in one SQLite transaction.
/// Cloneable handle that lets OpenMLS storage and the client transaction boundary
/// borrow the same SQLite connection.
#[derive(Clone)]
pub struct SharedConnection(Arc<Connection>);

impl Borrow<Connection> for SharedConnection {
    fn borrow(&self) -> &Connection {
        &self.0
    }
}

pub struct SqliteMlsProvider {
    crypto: OpenMlsRustCrypto,
    connection: Arc<Connection>,
    storage: SqliteStorageProvider<EncryptedJsonCodec, SharedConnection>,
    _lock_file: File,
    new_database: bool,
}

impl SqliteMlsProvider {
    /// Open or initialize a private profile directory.
    ///
    /// On POSIX, the directory must be mode 0700 and the database file mode
    /// 0600. Existing paths with broader permissions are rejected, not silently
    /// weakened. On Windows, use a per-user directory with a restrictive ACL.
    pub(crate) fn open(data_directory: &Path) -> Result<Self> {
        validate_storage_key().map_err(MlsClientError::new)?;
        prepare_private_directory(data_directory).map_err(MlsClientError::new)?;

        let lock_path = data_directory.join("mls-profile.lock");
        prepare_private_file(&lock_path).map_err(MlsClientError::new)?;
        let lock_file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&lock_path)
            .map_err(MlsClientError::new)?;
        lock_file.try_lock_exclusive().map_err(|error| {
            MlsClientError::new(format!(
                "MLS profile is already open in another process or cannot be locked: {error}"
            ))
        })?;

        let database_path = data_directory.join("mls-state.sqlite3");
        let new_database = prepare_private_file(&database_path).map_err(MlsClientError::new)?;

        let mut connection = Connection::open(&database_path).map_err(MlsClientError::new)?;
        connection
            .busy_timeout(Duration::from_secs(5))
            .map_err(MlsClientError::new)?;
        connection
            .pragma_update(None, "journal_mode", "WAL")
            .map_err(MlsClientError::new)?;
        connection
            .pragma_update(None, "synchronous", "FULL")
            .map_err(MlsClientError::new)?;
        connection
            .pragma_update(None, "foreign_keys", "ON")
            .map_err(MlsClientError::new)?;
        connection
            .pragma_update(None, "secure_delete", "ON")
            .map_err(MlsClientError::new)?;

        // Run upstream schema migrations before moving the same connection into
        // the shared provider used by OpenMLS and the transaction boundary.
        {
            let mut migrations =
                SqliteStorageProvider::<EncryptedJsonCodec, &mut Connection>::new(&mut connection);
            migrations.run_migrations().map_err(MlsClientError::new)?;
        }

        connection
            .execute_batch(&format!(
                "CREATE TABLE IF NOT EXISTS {METADATA_TABLE} (
                    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
                    payload BLOB NOT NULL
                );"
            ))
            .map_err(MlsClientError::new)?;

        let connection = Arc::new(connection);
        let storage = SqliteStorageProvider::<EncryptedJsonCodec, SharedConnection>::new(
            SharedConnection(Arc::clone(&connection)),
        );

        Ok(Self {
            crypto: OpenMlsRustCrypto::default(),
            connection,
            storage,
            _lock_file: lock_file,
            new_database,
        })
    }

    pub(crate) fn connection(&self) -> Arc<Connection> {
        Arc::clone(&self.connection)
    }

    pub(crate) fn is_new_database(&self) -> bool {
        self.new_database
    }

    pub(crate) fn load_metadata(&self) -> Result<Option<ClientMetadata>> {
        let payload = match self.connection.query_row(
            &format!("SELECT payload FROM {METADATA_TABLE} WHERE singleton = 1"),
            [],
            |row| row.get::<_, Vec<u8>>(0),
        ) {
            Ok(payload) => payload,
            Err(rusqlite::Error::QueryReturnedNoRows) => return Ok(None),
            Err(error) => return Err(MlsClientError::new(error)),
        };

        if payload.len() > MAX_METADATA_BYTES + 64 {
            return Err(MlsClientError::new(
                "encrypted MLS profile metadata exceeds its size limit",
            ));
        }
        let plaintext = Zeroizing::new(
            decrypt_blob(&payload, METADATA_MAGIC, METADATA_AAD).map_err(MlsClientError::new)?,
        );
        let metadata: ClientMetadata =
            serde_json::from_slice(&plaintext).map_err(MlsClientError::new)?;
        if metadata.schema_version != 1 {
            return Err(MlsClientError::new(
                "unsupported MLS client metadata schema version",
            ));
        }
        if metadata.identity.is_empty()
            || metadata.identity.len() > 128
            || metadata.signing_public_key.len() != 32
        {
            return Err(MlsClientError::new("invalid MLS client profile metadata"));
        }
        Ok(Some(metadata))
    }
}

impl OpenMlsProviderTrait for SqliteMlsProvider {
    type CryptoProvider = <OpenMlsRustCrypto as OpenMlsProviderTrait>::CryptoProvider;
    type RandProvider = <OpenMlsRustCrypto as OpenMlsProviderTrait>::RandProvider;
    type StorageProvider = SqliteStorageProvider<EncryptedJsonCodec, SharedConnection>;

    fn storage(&self) -> &Self::StorageProvider {
        &self.storage
    }

    fn crypto(&self) -> &Self::CryptoProvider {
        self.crypto.crypto()
    }

    fn rand(&self) -> &Self::RandProvider {
        self.crypto.rand()
    }
}

pub(crate) fn store_client_metadata(
    connection: &Connection,
    metadata: &ClientMetadata,
) -> Result<()> {
    if metadata.schema_version != 1
        || metadata.identity.is_empty()
        || metadata.identity.len() > 128
        || metadata.signing_public_key.len() != 32
    {
        return Err(MlsClientError::new("invalid MLS client profile metadata"));
    }

    let plaintext = Zeroizing::new(serde_json::to_vec(metadata).map_err(MlsClientError::new)?);
    if plaintext.len() > MAX_METADATA_BYTES {
        return Err(MlsClientError::new(
            "MLS client metadata exceeds its size limit",
        ));
    }
    let payload =
        encrypt_blob(&plaintext, METADATA_MAGIC, METADATA_AAD).map_err(MlsClientError::new)?;
    connection
        .execute(
            &format!(
                "INSERT INTO {METADATA_TABLE} (singleton, payload)
                 VALUES (1, ?1)
                 ON CONFLICT(singleton) DO UPDATE SET payload = excluded.payload"
            ),
            [&payload],
        )
        .map_err(MlsClientError::new)?;
    Ok(())
}

fn prepare_private_directory(path: &Path) -> io::Result<()> {
    let existed = match fs::symlink_metadata(path) {
        Ok(metadata) => {
            if metadata.file_type().is_symlink() || !metadata.is_dir() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "MLS profile path must be a real directory, not a symlink",
                ));
            }
            true
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => false,
        Err(error) => return Err(error),
    };

    if !existed {
        fs::create_dir_all(path)?;
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if !existed {
            fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
        }
        let metadata = fs::symlink_metadata(path)?;
        if metadata.permissions().mode() & 0o777 != 0o700 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "MLS profile directory must have POSIX mode 0700",
            ));
        }
    }

    Ok(())
}

fn prepare_private_file(path: &Path) -> io::Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => {
            validate_private_file_metadata(&metadata)?;
            Ok(false)
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            let mut options = OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            let file = options.open(path)?;
            file.sync_all()?;
            Ok(true)
        }
        Err(error) => Err(error),
    }
}

fn validate_private_file_metadata(metadata: &fs::Metadata) -> io::Result<()> {
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "MLS profile file path must be a regular file, not a symlink",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o777 != 0o600 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "MLS profile file must have POSIX mode 0600",
            ));
        }
    }
    Ok(())
}

fn validate_storage_key() -> io::Result<()> {
    let _ = load_storage_key()?;
    Ok(())
}

fn load_storage_key() -> io::Result<Zeroizing<[u8; 32]>> {
    let encoded = Zeroizing::new(env::var(KEY_ENVIRONMENT_VARIABLE).map_err(|_| {
        io::Error::new(
            io::ErrorKind::NotFound,
            format!("{KEY_ENVIRONMENT_VARIABLE} must contain a 256-bit storage key"),
        )
    })?);
    let bytes = encoded.as_bytes();
    if bytes.len() != 64 || !bytes.is_ascii() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{KEY_ENVIRONMENT_VARIABLE} must be exactly 64 hexadecimal characters"),
        ));
    }

    let mut key = [0_u8; 32];
    for index in 0..32 {
        let high = decode_hex_nibble(bytes[index * 2]).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "storage key is not valid hexadecimal",
            )
        })?;
        let low = decode_hex_nibble(bytes[index * 2 + 1]).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "storage key is not valid hexadecimal",
            )
        })?;
        key[index] = (high << 4) | low;
    }
    Ok(Zeroizing::new(key))
}

fn decode_hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn encrypt_blob(plaintext: &[u8], magic: &[u8; 8], aad: &[u8]) -> io::Result<Vec<u8>> {
    let key = load_storage_key()?;
    let cipher = Aes256Gcm::new_from_slice(&key[..]).map_err(io::Error::other)?;

    let nonce = Nonce::generate();
    let ciphertext = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| io::Error::other("AES-256-GCM encryption failed"))?;

    let mut output = Vec::with_capacity(magic.len() + NONCE_BYTES + ciphertext.len());
    output.extend_from_slice(magic);
    output.extend_from_slice(nonce.as_slice());
    output.extend_from_slice(&ciphertext);
    Ok(output)
}

fn decrypt_blob(encoded: &[u8], magic: &[u8; 8], aad: &[u8]) -> io::Result<Vec<u8>> {
    let minimum_length = magic.len() + NONCE_BYTES + GCM_TAG_BYTES;
    if encoded.len() < minimum_length || &encoded[..magic.len()] != magic {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "encrypted MLS storage record has an invalid header",
        ));
    }

    let key = load_storage_key()?;
    let cipher = Aes256Gcm::new_from_slice(&key[..]).map_err(io::Error::other)?;
    let nonce_start = magic.len();
    let nonce_end = nonce_start + NONCE_BYTES;
    let nonce_bytes: [u8; NONCE_BYTES] = encoded[nonce_start..nonce_end]
        .try_into()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid MLS storage nonce"))?;
    let nonce = Nonce::from(nonce_bytes);
    cipher
        .decrypt(
            &nonce,
            Payload {
                msg: &encoded[nonce_end..],
                aad,
            },
        )
        .map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "MLS storage authentication failed (wrong key or modified data)",
            )
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aes_key_schedule_supports_zeroizing_drop() {
        fn assert_zeroize_on_drop<T: zeroize::ZeroizeOnDrop>() {}
        assert_zeroize_on_drop::<Aes256Gcm>();
    }

    #[test]
    fn encrypted_codec_roundtrips_and_rejects_modified_ciphertext() {
        let value = "sensitive MLS storage marker";
        let encoded = EncryptedJsonCodec::to_vec(&value).expect("encrypt value");
        assert!(
            !encoded
                .windows(value.len())
                .any(|window| window == value.as_bytes()),
            "plaintext must not appear in the encoded record"
        );
        let decoded: String = EncryptedJsonCodec::from_slice(&encoded).expect("decrypt value");
        assert_eq!(decoded, value);

        let mut modified = encoded;
        let last = modified.len() - 1;
        modified[last] ^= 0x01;
        assert!(EncryptedJsonCodec::from_slice::<String>(&modified).is_err());
    }
}
