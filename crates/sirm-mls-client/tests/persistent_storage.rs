use std::{
    fs,
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
};

use sirm_mls_client::PersistentMlsClient;

const TEST_STORAGE_KEY: [u8; 32] = [0x42; 32];

fn open_profile(
    directory: &TestDirectory,
    identity: &[u8],
) -> std::result::Result<PersistentMlsClient, sirm_mls_client::MlsClientError> {
    PersistentMlsClient::open_with_key(directory.path(), identity, &TEST_STORAGE_KEY)
}

static NEXT_DIRECTORY_ID: AtomicU64 = AtomicU64::new(0);

struct TestDirectory(PathBuf);

impl TestDirectory {
    fn new() -> Self {
        loop {
            let id = NEXT_DIRECTORY_ID.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "sirm-secure-communications-mls-{}-{id}",
                std::process::id()
            ));
            match fs::create_dir(&path) {
                Ok(()) => {
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::PermissionsExt;
                        fs::set_permissions(&path, fs::Permissions::from_mode(0o700))
                            .expect("restrict temporary profile directory");
                    }
                    return Self(path);
                }
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(error) => panic!("create temporary profile directory: {error}"),
            }
        }
    }

    fn path(&self) -> &std::path::Path {
        &self.0
    }
}

impl Drop for TestDirectory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn persistent_profiles_resume_group_state_and_ratchets_after_restart() {
    let alice_directory = TestDirectory::new();
    let bob_directory = TestDirectory::new();

    let mut alice = open_profile(&alice_directory, b"alice-device-1")
        .expect("create persistent Alice profile");
    let mut bob = open_profile(&bob_directory, b"bob-device-1")
        .expect("create persistent Bob profile");

    let bob_key_package = bob.create_key_package().expect("create Bob KeyPackage");
    let invitation = alice
        .create_group_and_invite(&bob_key_package, b"bob-device-1")
        .expect("create group and invite Bob");
    bob.join_group(&invitation.welcome, b"alice-device-1")
        .expect("join Bob");

    assert_eq!(alice.member_count().expect("Alice group"), 2);
    assert_eq!(bob.member_count().expect("Bob group"), 2);

    let first_from_alice = alice
        .create_application_message(b"message before restart")
        .expect("encrypt initial Alice message");
    assert_eq!(
        bob.process_application_message(&first_from_alice)
            .expect("decrypt initial Alice message"),
        b"message before restart"
    );

    let first_from_bob = bob
        .create_application_message(b"reply before restart")
        .expect("encrypt initial Bob reply");
    assert_eq!(
        alice
            .process_application_message(&first_from_bob)
            .expect("decrypt initial Bob reply"),
        b"reply before restart"
    );

    drop(alice);
    drop(bob);

    let mut alice = open_profile(&alice_directory, b"alice-device-1")
        .expect("reopen Alice profile");
    let mut bob = open_profile(&bob_directory, b"bob-device-1")
        .expect("reopen Bob profile");

    assert_eq!(alice.member_count().expect("restored Alice group"), 2);
    assert_eq!(bob.member_count().expect("restored Bob group"), 2);

    assert!(
        bob.process_application_message(&first_from_alice).is_err(),
        "a previously consumed MLS generation must remain a replay after restart"
    );

    let after_restart = alice
        .create_application_message(b"message after restart")
        .expect("encrypt message after restart");
    assert_eq!(
        bob.process_application_message(&after_restart)
            .expect("decrypt message after restart"),
        b"message after restart"
    );

    let reply_after_restart = bob
        .create_application_message(b"reply after restart")
        .expect("encrypt reply after restart");
    assert_eq!(
        alice
            .process_application_message(&reply_after_restart)
            .expect("decrypt reply after restart"),
        b"reply after restart"
    );
}

#[test]
fn rejected_welcome_consumes_one_time_key_package() {
    let alice_directory = TestDirectory::new();
    let bob_directory = TestDirectory::new();

    let mut alice = open_profile(&alice_directory, b"alice-device-1")
        .expect("create Alice profile");
    let mut bob = open_profile(&bob_directory, b"bob-device-1")
        .expect("create Bob profile");

    let bob_key_package = bob.create_key_package().expect("create Bob KeyPackage");
    let invitation = alice
        .create_group_and_invite(&bob_key_package, b"bob-device-1")
        .expect("create group and invite Bob");

    assert!(
        bob.join_group(&invitation.welcome, b"unexpected-inviter")
            .is_err(),
        "the wrong expected inviter must be rejected"
    );
    assert!(
        bob.join_group(&invitation.welcome, b"alice-device-1")
            .is_err(),
        "the KeyPackage consumed while staging a rejected Welcome must not be reusable"
    );
}

#[test]
fn persistent_profile_rejects_identity_substitution() {
    let directory = TestDirectory::new();
    let client = open_profile(&directory, b"alice-device-1")
        .expect("create Alice profile");
    drop(client);

    assert!(
        PersistentMlsClient::open_with_key(directory.path(), b"other-device", &TEST_STORAGE_KEY).is_err(),
        "an existing encrypted profile must remain bound to its original credential label"
    );
}

#[test]
fn profile_lock_prevents_concurrent_open() {
    let directory = TestDirectory::new();
    let first =
        open_profile(&directory, b"locked-device").expect("open first client");

    assert!(
        open_profile(&directory, b"locked-device").is_err(),
        "a profile already open by another client instance must be locked"
    );

    drop(first);
    let reopened = open_profile(&directory, b"locked-device")
        .expect("profile lock must be released when the client closes");
    drop(reopened);
}


#[test]
fn persistent_database_is_encrypted_at_rest_and_requires_the_correct_key() {
    let directory = TestDirectory::new();
    let identity = b"sqlcipher-at-rest-test-device";

    {
        let client = open_profile(&directory, identity)
            .expect("create SQLCipher test profile");
        drop(client);
    }

    let database = fs::read(directory.path().join("mls-state.sqlite3"))
        .expect("read encrypted SQLCipher database");
    assert!(
        !database.starts_with(b"SQLite format 3\0"),
        "persistent MLS database must not be a plaintext SQLite file"
    );
    assert!(
        !database
            .windows(identity.len())
            .any(|window| window == identity),
        "profile identity must not appear in plaintext database pages"
    );

    let wrong_key = [0x24; 32];
    assert!(
        PersistentMlsClient::open_with_key(directory.path(), identity, &wrong_key).is_err(),
        "opening an existing profile with the wrong SQLCipher key must fail closed"
    );
}

#[cfg(unix)]
#[test]
fn persistent_profile_uses_private_posix_permissions() {
    use std::os::unix::fs::PermissionsExt;

    let directory = TestDirectory::new();
    let client = open_profile(&directory, b"permissions-test-device")
        .expect("create persistent profile");
    drop(client);

    let directory_mode = fs::metadata(directory.path())
        .expect("profile directory metadata")
        .permissions()
        .mode()
        & 0o777;
    let database_mode = fs::metadata(directory.path().join("mls-state.sqlite3"))
        .expect("database metadata")
        .permissions()
        .mode()
        & 0o777;
    let lock_mode = fs::metadata(directory.path().join("mls-profile.lock"))
        .expect("profile lock metadata")
        .permissions()
        .mode()
        & 0o777;

    assert_eq!(directory_mode, 0o700);
    assert_eq!(database_mode, 0o600);
    assert_eq!(lock_mode, 0o600);
}
