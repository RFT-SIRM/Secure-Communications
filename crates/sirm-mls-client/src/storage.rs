//! SQLCipher-backed, transactional SQLite storage for the MLS client.
//!
//! OpenMLS owns the MLS data model and storage operations. This module supplies
//! its SQLite provider and enables SQLCipher before the database is accessed.
//! The OpenMLS codec uses deterministic JSON because the upstream provider uses
//! it for both stored entities and indexed lookup keys.

use std::{
    borrow::Borrow,
    env,
    fs::{self, File, OpenOptions},
    io,
    path::Path,
    rc::Rc,
    time::Duration,
};

use fs2::FileExt;
use keyring::{Entry, Error as KeyringError};
use openmls_rust_crypto::OpenMlsRustCrypto;
use openmls_sqlite_storage::{Codec, SqliteStorageProvider};
use openmls_traits::OpenMlsProvider as OpenMlsProviderTrait;
use rusqlite::Connection;
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::{MlsClientError, Result};

const KEY_ENVIRONMENT_VARIABLE: &str = "SIRM_MLS_STORAGE_KEY_HEX";
const KEYRING_SERVICE: &str = "com.rft-sirm.secure-communications.mls-profile";
const METADATA_TABLE: &str = "sirm_mls_client_metadata";
const MAX_METADATA_BYTES: usize = 4096;

/// Deterministic codec for the upstream OpenMLS SQLite provider.
///
/// The provider serializes both entity values and their indexed lookup keys
/// through this codec. Randomized encryption here would make the same lookup
/// key serialize differently on each use, making persisted records unfindable.
/// SQLCipher encrypts and authenticates the complete SQLite database instead.
#[derive(Debug, Default)]
pub struct SqliteJsonCodec;

impl Codec for SqliteJsonCodec {
    type Error = io::Error;

    fn to_vec<T: Serialize>(value: &T) -> std::result::Result<Vec<u8>, Self::Error> {
        serde_json::to_vec(value).map_err(io::Error::other)
    }

    fn from_slice<T: DeserializeOwned>(encoded: &[u8]) -> std::result::Result<T, Self::Error> {
        serde_json::from_slice(encoded).map_err(io::Error::other)
    }
}

/// Client metadata stored inside the SQLCipher-encrypted database.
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
#[derive(Clone)]
pub struct SharedConnection(Rc<Connection>);

impl Borrow<Connection> for SharedConnection {
    fn borrow(&self) -> &Connection {
        &self.0
    }
}

pub struct SqliteMlsProvider {
    crypto: OpenMlsRustCrypto,
    connection: Rc<Connection>,
    storage: SqliteStorageProvider<SqliteJsonCodec, SharedConnection>,
    _lock_file: File,
    new_database: bool,
}

impl SqliteMlsProvider {
    /// Open a SQLCipher-encrypted profile using an externally supplied key.
    ///
    /// The caller must obtain this 256-bit key from a protected key provider.
    /// On POSIX, the directory must be mode 0700 and the database file mode
    /// 0600. On Windows, use a per-user directory with a restrictive ACL.
    pub(crate) fn open(data_directory: &Path, storage_key: &[u8; 32]) -> Result<Self> {
        let lock_file = lock_profile(data_directory)?;
        Self::open_locked(data_directory, storage_key, lock_file)
    }

    /// Open a profile using a random key held in the operating-system credential store.
    ///
    /// The caller must provide a stable profile directory and identity label. The
    /// directory and identity are hashed into an opaque credential account name;
    /// neither value is stored as keyring metadata. The per-profile lock is acquired
    /// before the credential is read or created, preventing concurrent first-open
    /// operations from racing to replace one another's key.
    pub(crate) fn open_with_system_keyring(
        data_directory: &Path,
        identity: &[u8],
    ) -> Result<Self> {
        let lock_file = lock_profile(data_directory)?;
        let database_exists = profile_database_exists(data_directory)?;
        let account = profile_keyring_account(data_directory, identity)?;
        let storage_key =
            load_or_create_profile_key(&NativeSystemKeyring, &account, database_exists)?;
        Self::open_locked(data_directory, &storage_key, lock_file)
    }

    fn open_locked(data_directory: &Path, storage_key: &[u8; 32], lock_file: File) -> Result<Self> {
        let database_path = data_directory.join("mls-state.sqlite3");
        let new_database = prepare_private_file(&database_path).map_err(MlsClientError::new)?;

        let mut connection = Connection::open(&database_path).map_err(MlsClientError::new)?;

        // SQLCipher keying must be the first database operation. The key is
        // encoded only as hexadecimal SQL syntax and both temporary strings
        // are zeroized when this function returns.
        let key_hex = encode_key_hex(storage_key);
        let key_pragma = Zeroizing::new(format!("PRAGMA key = \"x'{}'\";", key_hex.as_str()));
        connection
            .execute_batch(key_pragma.as_str())
            .map_err(|error| {
                MlsClientError::new(format!("could not initialize SQLCipher key: {error}"))
            })?;

        let cipher_version = connection
            .query_row("PRAGMA cipher_version", [], |row| row.get::<_, String>(0))
            .map_err(|error| {
                MlsClientError::new(format!(
                    "SQLCipher support is required for persistent MLS profiles: {error}"
                ))
            })?;
        if cipher_version.trim().is_empty() {
            return Err(MlsClientError::new(
                "SQLCipher did not report a cipher version",
            ));
        }

        // Force an authenticated page read now. A wrong key, a plaintext
        // SQLite file, or damaged encrypted pages must fail before migrations.
        connection
            .query_row("SELECT count(*) FROM sqlite_master", [], |row| {
                row.get::<_, i64>(0)
            })
            .map_err(|error| {
                MlsClientError::new(format!(
                    "MLS profile key is incorrect or the SQLCipher database is damaged: {error}"
                ))
            })?;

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
                SqliteStorageProvider::<SqliteJsonCodec, &mut Connection>::new(&mut connection);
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

        let connection = Rc::new(connection);
        let storage = SqliteStorageProvider::<SqliteJsonCodec, SharedConnection>::new(
            SharedConnection(Rc::clone(&connection)),
        );

        Ok(Self {
            crypto: OpenMlsRustCrypto::default(),
            connection,
            storage,
            _lock_file: lock_file,
            new_database,
        })
    }

    pub(crate) fn connection(&self) -> Rc<Connection> {
        Rc::clone(&self.connection)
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

        if payload.len() > MAX_METADATA_BYTES {
            return Err(MlsClientError::new(
                "MLS profile metadata exceeds its size limit",
            ));
        }
        let metadata: ClientMetadata =
            serde_json::from_slice(&payload).map_err(MlsClientError::new)?;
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
    type StorageProvider = SqliteStorageProvider<SqliteJsonCodec, SharedConnection>;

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

trait ProfileKeyStore {
    fn get_secret(&self, account: &str) -> Result<Option<Zeroizing<Vec<u8>>>>;
    fn set_secret(&self, account: &str, secret: &[u8]) -> Result<()>;
}

struct NativeSystemKeyring;

impl ProfileKeyStore for NativeSystemKeyring {
    fn get_secret(&self, account: &str) -> Result<Option<Zeroizing<Vec<u8>>>> {
        let entry = Entry::new(KEYRING_SERVICE, account)
            .map_err(|_| MlsClientError::new("operating-system credential store is unavailable"))?;
        match entry.get_secret() {
            Ok(secret) => Ok(Some(Zeroizing::new(secret))),
            Err(KeyringError::NoEntry) => Ok(None),
            Err(_) => Err(MlsClientError::new(
                "could not read the MLS profile key from the operating-system credential store",
            )),
        }
    }

    fn set_secret(&self, account: &str, secret: &[u8]) -> Result<()> {
        let entry = Entry::new(KEYRING_SERVICE, account)
            .map_err(|_| MlsClientError::new("operating-system credential store is unavailable"))?;
        entry.set_secret(secret).map_err(|_| {
            MlsClientError::new(
                "could not save the MLS profile key in the operating-system credential store",
            )
        })
    }
}

fn lock_profile(data_directory: &Path) -> Result<File> {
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
    Ok(lock_file)
}

fn profile_database_exists(data_directory: &Path) -> Result<bool> {
    let database_path = data_directory.join("mls-state.sqlite3");
    match fs::symlink_metadata(database_path) {
        Ok(metadata) => {
            validate_private_file_metadata(&metadata).map_err(MlsClientError::new)?;
            Ok(true)
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(MlsClientError::new(error)),
    }
}

fn profile_keyring_account(data_directory: &Path, identity: &[u8]) -> Result<String> {
    let path_bytes = canonical_profile_path_bytes(data_directory)?;

    let mut digest = Sha256::new();
    digest.update(b"RFT-SIRM/Secure-Communications/MLS-profile-key/v1\0");
    digest.update((path_bytes.len() as u64).to_be_bytes());
    digest.update(&path_bytes);
    digest.update((identity.len() as u64).to_be_bytes());
    digest.update(identity);

    Ok(format!("profile-v1-{:x}", digest.finalize()))
}

#[cfg(unix)]
fn canonical_profile_path_bytes(data_directory: &Path) -> Result<Vec<u8>> {
    use std::os::unix::ffi::OsStrExt;

    let canonical_directory = fs::canonicalize(data_directory).map_err(MlsClientError::new)?;
    Ok(canonical_directory.as_os_str().as_bytes().to_vec())
}

#[cfg(windows)]
fn canonical_profile_path_bytes(data_directory: &Path) -> Result<Vec<u8>> {
    use std::os::windows::ffi::OsStrExt;

    let canonical_directory = fs::canonicalize(data_directory).map_err(MlsClientError::new)?;
    Ok(canonical_directory
        .as_os_str()
        .encode_wide()
        .flat_map(u16::to_le_bytes)
        .collect())
}

#[cfg(not(any(unix, windows)))]
fn canonical_profile_path_bytes(_data_directory: &Path) -> Result<Vec<u8>> {
    Err(MlsClientError::new(
        "the system keyring profile path encoding is unsupported on this platform",
    ))
}

fn load_or_create_profile_key(
    store: &impl ProfileKeyStore,
    account: &str,
    database_exists: bool,
) -> Result<Zeroizing<[u8; 32]>> {
    match store.get_secret(account)? {
        Some(secret) => {
            if secret.len() != 32 {
                return Err(MlsClientError::new(
                    "the stored MLS profile key has an invalid length; refusing to replace it",
                ));
            }
            let mut key = Zeroizing::new([0_u8; 32]);
            key[..].copy_from_slice(secret.as_slice());
            Ok(key)
        }
        None if database_exists => Err(MlsClientError::new(
            "the MLS profile key is missing from the operating-system credential store; refusing to reinitialize the existing database",
        )),
        None => {
            let mut key = Zeroizing::new([0_u8; 32]);
            getrandom::fill(&mut key[..]).map_err(|_| {
                MlsClientError::new("the operating-system cryptographic random generator failed")
            })?;
            store.set_secret(account, &key[..])?;
            Ok(key)
        }
    }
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

    let payload = serde_json::to_vec(metadata).map_err(MlsClientError::new)?;
    if payload.len() > MAX_METADATA_BYTES {
        return Err(MlsClientError::new(
            "MLS client metadata exceeds its size limit",
        ));
    }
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

pub(crate) fn load_development_storage_key() -> io::Result<Zeroizing<[u8; 32]>> {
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

fn encode_key_hex(key: &[u8; 32]) -> Zeroizing<String> {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut encoded = String::with_capacity(64);
    for byte in key {
        let byte = *byte;
        encoded.push(HEX[(byte >> 4) as usize] as char);
        encoded.push(HEX[(byte & 0x0f) as usize] as char);
    }
    Zeroizing::new(encoded)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sqlite_codec_is_deterministic_for_storage_keys_and_values() {
        let value = ("openmls-storage-key".to_owned(), vec![1_u8, 2, 3, 5, 8, 13]);
        let first = SqliteJsonCodec::to_vec(&value).expect("serialize value");
        let second = SqliteJsonCodec::to_vec(&value).expect("serialize same value again");
        assert_eq!(first, second);

        let decoded: (String, Vec<u8>) =
            SqliteJsonCodec::from_slice(&first).expect("deserialize value");
        assert_eq!(decoded, value);
    }

    #[derive(Default)]
    struct FakeProfileKeyStore(std::cell::RefCell<std::collections::HashMap<String, Vec<u8>>>);

    impl ProfileKeyStore for FakeProfileKeyStore {
        fn get_secret(&self, account: &str) -> Result<Option<Zeroizing<Vec<u8>>>> {
            Ok(self.0.borrow().get(account).cloned().map(Zeroizing::new))
        }

        fn set_secret(&self, account: &str, secret: &[u8]) -> Result<()> {
            self.0
                .borrow_mut()
                .insert(account.to_owned(), secret.to_vec());
            Ok(())
        }
    }

    #[test]
    fn system_key_store_creates_once_and_reuses_the_same_profile_key() {
        let store = FakeProfileKeyStore::default();
        let first = load_or_create_profile_key(&store, "profile-account", false)
            .expect("create a new profile key");
        assert_eq!(first.len(), 32);

        let second = load_or_create_profile_key(&store, "profile-account", false)
            .expect("reuse the stored profile key");
        assert_eq!(&first[..], &second[..]);
        assert_eq!(store.0.borrow().len(), 1);
    }

    #[test]
    fn missing_key_for_existing_database_fails_without_creating_a_replacement() {
        let store = FakeProfileKeyStore::default();
        assert!(load_or_create_profile_key(&store, "existing-profile", true).is_err());
        assert!(store.0.borrow().is_empty());
    }

    #[test]
    fn malformed_saved_key_is_rejected_without_overwriting_it() {
        let store = FakeProfileKeyStore::default();
        store
            .0
            .borrow_mut()
            .insert("bad-profile".to_owned(), vec![7; 31]);

        assert!(load_or_create_profile_key(&store, "bad-profile", false).is_err());
        assert_eq!(store.0.borrow().get("bad-profile").unwrap(), &vec![7; 31]);
    }

    #[test]
    fn keyring_account_is_stable_and_does_not_embed_the_identity_label() {
        let directory = std::env::temp_dir();
        let identity = b"private-identity-label";
        let first = profile_keyring_account(&directory, identity).expect("derive account");
        let second = profile_keyring_account(&directory, identity).expect("derive account again");

        assert_eq!(first, second);
        assert!(first.starts_with("profile-v1-"));
        assert!(!first.contains("private-identity-label"));
    }
}
