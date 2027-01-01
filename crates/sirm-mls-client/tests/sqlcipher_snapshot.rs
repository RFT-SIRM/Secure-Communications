use std::{
    error::Error,
    fs::{self, OpenOptions},
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
    time::Duration,
};

use rusqlite::{backup::Backup, params, Connection, OpenFlags};

const SOURCE_KEY: [u8; 32] = [0x31; 32];
const BACKUP_KEY: [u8; 32] = [0x72; 32];
const WRONG_KEY: [u8; 32] = [0xa4; 32];
const EXPORTED_PAGE_SIZE: u32 = 8192;

static NEXT_DIRECTORY_ID: AtomicU64 = AtomicU64::new(0);

struct TestDirectory(PathBuf);

impl TestDirectory {
    fn new() -> Self {
        loop {
            let id = NEXT_DIRECTORY_ID.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "sirm-sqlcipher-snapshot-{}-{id}",
                std::process::id()
            ));
            match fs::create_dir(&path) {
                Ok(()) => {
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::PermissionsExt;
                        fs::set_permissions(&path, fs::Permissions::from_mode(0o700))
                            .expect("restrict temporary snapshot directory");
                    }
                    let canonical_path =
                        fs::canonicalize(&path).expect("canonicalize snapshot test directory");
                    return Self(canonical_path);
                }
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(error) => panic!("create temporary snapshot directory: {error}"),
            }
        }
    }

    fn database(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for TestDirectory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn create_private_file(path: &Path) -> std::io::Result<()> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);

    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }

    let file = options.open(path)?;
    file.sync_all()
}

fn raw_key_hex(key: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut encoded = String::with_capacity(64);
    for byte in key {
        encoded.push(HEX[(byte >> 4) as usize] as char);
        encoded.push(HEX[(byte & 0x0f) as usize] as char);
    }
    encoded
}

fn open_keyed(
    path: &Path,
    key: &[u8; 32],
    cipher_page_size: Option<u32>,
) -> Result<Connection, Box<dyn Error>> {
    if !path.exists() {
        create_private_file(path)?;
    }

    let connection = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_WRITE
            | OpenFlags::SQLITE_OPEN_CREATE
            | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )?;

    let key_hex = raw_key_hex(key);
    let key_pragma = format!("PRAGMA key = \"x'{key_hex}'\";");
    connection.execute_batch(&key_pragma)?;

    let cipher_version: String =
        connection.query_row("PRAGMA cipher_version", [], |row| row.get(0))?;
    if cipher_version.trim().is_empty() {
        return Err(std::io::Error::other("SQLCipher did not report a cipher version").into());
    }

    if let Some(page_size) = cipher_page_size {
        connection.execute_batch(&format!("PRAGMA cipher_page_size = {page_size};"))?;
    }

    // Force an authenticated page read so a wrong key is rejected here.
    connection.query_row("SELECT count(*) FROM sqlite_master", [], |row| {
        row.get::<_, i64>(0)
    })?;

    Ok(connection)
}

fn escape_sql_string(value: &str) -> String {
    value.replace('\'', "''")
}

#[test]
fn sqlcipher_online_backup_copies_wal_state_to_a_database_with_a_distinct_key() {
    let directory = TestDirectory::new();
    let source_path = directory.database("source.sqlite3");
    let backup_path = directory.database("backup.sqlite3");

    let source = open_keyed(&source_path, &SOURCE_KEY, None).expect("open SQLCipher source");
    source
        .pragma_update(None, "journal_mode", "WAL")
        .expect("enable source WAL mode");
    source
        .pragma_update(None, "wal_autocheckpoint", 0)
        .expect("disable automatic WAL checkpoint for this test");
    source
        .execute_batch(
            "CREATE TABLE snapshot_payloads (
                id INTEGER PRIMARY KEY,
                payload BLOB NOT NULL
            );",
        )
        .expect("create snapshot payload table");

    let payload = vec![0x5a; 512 * 1024];
    source
        .execute(
            "INSERT INTO snapshot_payloads (payload) VALUES (?1)",
            params![payload.as_slice()],
        )
        .expect("insert data that remains visible through the WAL");

    let mut destination =
        open_keyed(&backup_path, &BACKUP_KEY, None).expect("open separately keyed destination");

    {
        let backup = Backup::new(&source, &mut destination)
            .expect("initialize low-level backup between keyed SQLCipher connections");
        backup
            .run_to_completion(32, Duration::from_millis(10), None)
            .expect("copy WAL-visible database state");
    }

    drop(destination);
    drop(source);

    let restored = open_keyed(&backup_path, &BACKUP_KEY, None)
        .expect("reopen the snapshot with its distinct SQLCipher key");
    let copied_payload: Vec<u8> = restored
        .query_row(
            "SELECT payload FROM snapshot_payloads WHERE id = 1",
            [],
            |row| row.get(0),
        )
        .expect("read copied payload");
    assert_eq!(copied_payload, payload);

    drop(restored);
    assert!(
        open_keyed(&backup_path, &WRONG_KEY, None).is_err(),
        "the destination must reject a key other than its own"
    );
}

#[test]
fn sqlcipher_export_rekeys_and_changes_page_size_while_preserving_metadata_explicitly() {
    let directory = TestDirectory::new();
    let source_path = directory.database("export-source.sqlite3");
    let export_path = directory.database("export-target.sqlite3");

    let source = open_keyed(&source_path, &SOURCE_KEY, None).expect("open SQLCipher source");
    source
        .execute_batch(
            "CREATE TABLE export_payloads (
                id INTEGER PRIMARY KEY,
                payload BLOB NOT NULL
            );
            PRAGMA user_version = 23;",
        )
        .expect("create source schema and set database user_version");

    let payload = vec![0xc3; 96 * 1024];
    source
        .execute(
            "INSERT INTO export_payloads (payload) VALUES (?1)",
            params![payload.as_slice()],
        )
        .expect("insert source payload");

    create_private_file(&export_path).expect("create private export destination");
    let target_key = raw_key_hex(&BACKUP_KEY);
    let target_path = escape_sql_string(
        export_path
            .to_str()
            .expect("temporary path must be valid UTF-8"),
    );
    source
        .execute_batch(&format!(
            "ATTACH DATABASE '{target_path}' AS snapshot KEY \"x'{target_key}'\";"
        ))
        .expect("attach a separately keyed SQLCipher database");

    source
        .execute_batch(&format!(
            "PRAGMA snapshot.cipher_page_size = {EXPORTED_PAGE_SIZE};"
        ))
        .expect("select a different page size for the attached database");
    source
        .execute_batch("SELECT sqlcipher_export('snapshot');")
        .expect("export schema and data under the new key and page size");

    // SQLCipher documents that sqlcipher_export does not copy user_version.
    // Preserve this database-level setting explicitly before detaching.
    source
        .pragma_update(Some("snapshot"), "user_version", 23)
        .expect("copy user_version explicitly");
    source
        .execute_batch("DETACH DATABASE snapshot;")
        .expect("detach the completed export");

    drop(source);

    let exported = open_keyed(&export_path, &BACKUP_KEY, Some(EXPORTED_PAGE_SIZE))
        .expect("reopen export using its new key and page size");
    let copied_payload: Vec<u8> = exported
        .query_row(
            "SELECT payload FROM export_payloads WHERE id = 1",
            [],
            |row| row.get(0),
        )
        .expect("read exported payload");
    let user_version: i64 = exported
        .query_row("PRAGMA user_version", [], |row| row.get(0))
        .expect("read explicitly restored user_version");

    assert_eq!(copied_payload, payload);
    assert_eq!(user_version, 23);

    drop(exported);
    assert!(
        open_keyed(&export_path, &WRONG_KEY, Some(EXPORTED_PAGE_SIZE)).is_err(),
        "the exported database must reject a key other than its own"
    );
}
