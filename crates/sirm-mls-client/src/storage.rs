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
use openmls_rust_crypto::OpenMlsRustCrypto;
use openmls_sqlite_storage::{Codec, SqliteStorageProvider};
use openmls_traits::OpenMlsProvider as OpenMlsProviderTrait;
use rusqlite::{Connection, OpenFlags};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::{MlsClientError, Result};

const KEY_ENVIRONMENT_VARIABLE: &str = "SIRM_MLS_STORAGE_KEY_HEX";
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

        let mut connection =
            open_sqlcipher_database(&database_path).map_err(MlsClientError::new)?;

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

/// Open the profile database without following a symbolic link in its final path component.
///
/// The separate metadata checks below provide clearer diagnostics and permission checks;
/// SQLITE_OPEN_NOFOLLOW closes the check-to-open gap for the database file itself.
fn open_sqlcipher_database(path: &Path) -> rusqlite::Result<Connection> {
    Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_WRITE
            | OpenFlags::SQLITE_OPEN_CREATE
            | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )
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

    #[cfg(unix)]
    #[test]
    fn sqlcipher_database_open_refuses_a_symbolic_link() {
        use std::{
            os::unix::fs::symlink,
            sync::atomic::{AtomicU64, Ordering},
        };

        static NEXT_DIRECTORY_ID: AtomicU64 = AtomicU64::new(0);
        let directory = std::env::temp_dir().join(format!(
            "sirm-sqlcipher-nofollow-{}-{}",
            std::process::id(),
            NEXT_DIRECTORY_ID.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&directory).expect("create isolated test directory");

        let target = directory.join("target.sqlite3");
        let link = directory.join("profile.sqlite3");
        fs::write(&target, b"must not be opened through a symlink").expect("write sentinel target");
        symlink(&target, &link).expect("create database symlink");

        let result = open_sqlcipher_database(&link);
        assert!(
            result.is_err(),
            "SQLite must reject a symlink database path"
        );
        assert_eq!(
            fs::read(&target).expect("read sentinel target"),
            b"must not be opened through a symlink",
            "the symlink target must remain untouched"
        );

        fs::remove_dir_all(&directory).expect("remove isolated test directory");
    }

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
}
