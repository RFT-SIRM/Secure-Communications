use std::{
    fs,
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
};

use rusqlite::{Connection, OpenFlags, OptionalExtension};
use sirm_mls_client::{
    MlsCredentialPin, OperationId, OperationOutcome, PersistentMlsClient, RelayDeliveryId,
};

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

fn rewrite_profile_generation(directory: &TestDirectory, generation: u64) {
    let canonical_directory =
        fs::canonicalize(directory.path()).expect("canonicalize profile directory");
    let database = canonical_directory.join("mls-state.sqlite3");
    let connection = Connection::open_with_flags(
        database,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )
    .expect("open SQLCipher profile for generation-overflow fixture");

    let key_hex = TEST_STORAGE_KEY
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    connection
        .execute_batch(&format!("PRAGMA key = \"x'{key_hex}'\";"))
        .expect("key SQLCipher generation-overflow fixture");

    let payload: Vec<u8> = connection
        .query_row(
            "SELECT payload FROM sirm_mls_client_metadata WHERE singleton = 1",
            [],
            |row| row.get(0),
        )
        .expect("read profile metadata");
    let mut value: serde_json::Value =
        serde_json::from_slice(&payload).expect("parse profile metadata");
    let object = value
        .as_object_mut()
        .expect("profile metadata must be a JSON object");
    assert_eq!(
        object
            .get("schema_version")
            .and_then(serde_json::Value::as_u64),
        Some(2),
        "generation fixture requires schema-v2 metadata"
    );
    object.insert(
        "state_generation".to_owned(),
        serde_json::Value::from(generation),
    );
    let updated_payload = serde_json::to_vec(&value).expect("serialize profile metadata");
    connection
        .execute(
            "UPDATE sirm_mls_client_metadata SET payload = ?1 WHERE singleton = 1",
            [updated_payload],
        )
        .expect("write generation-overflow fixture");
}

fn rewrite_profile_metadata_as_schema_v1(directory: &TestDirectory) {
    // Match the production profile opener: macOS may expose the temporary
    // directory through an alias such as /var/folders. Reopen the physical
    // canonical path so SQLITE_OPEN_NOFOLLOW does not reject the alias.
    let canonical_directory =
        fs::canonicalize(directory.path()).expect("canonicalize legacy profile directory");
    let database = canonical_directory.join("mls-state.sqlite3");
    let connection = Connection::open_with_flags(
        database,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )
    .expect("open SQLCipher profile for legacy-metadata fixture");

    let key_hex = TEST_STORAGE_KEY
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    connection
        .execute_batch(&format!("PRAGMA key = \"x'{key_hex}'\";"))
        .expect("key SQLCipher legacy-metadata fixture");

    let payload: Vec<u8> = connection
        .query_row(
            "SELECT payload FROM sirm_mls_client_metadata WHERE singleton = 1",
            [],
            |row| row.get(0),
        )
        .expect("read profile metadata");
    let mut value: serde_json::Value =
        serde_json::from_slice(&payload).expect("parse current metadata");
    let object = value
        .as_object_mut()
        .expect("profile metadata must be a JSON object");
    object.insert("schema_version".to_owned(), serde_json::Value::from(1));
    object.remove("state_generation");
    let legacy_payload = serde_json::to_vec(&value).expect("serialize legacy metadata");
    connection
        .execute(
            "UPDATE sirm_mls_client_metadata SET payload = ?1 WHERE singleton = 1",
            [legacy_payload],
        )
        .expect("write schema-v1 metadata fixture");
}

#[test]
fn persistent_profiles_resume_group_state_and_ratchets_after_restart() {
    let alice_directory = TestDirectory::new();
    let bob_directory = TestDirectory::new();

    let mut alice =
        open_profile(&alice_directory, b"alice-device-1").expect("create persistent Alice profile");
    let mut bob =
        open_profile(&bob_directory, b"bob-device-1").expect("create persistent Bob profile");

    let alice_pin = alice.credential_pin().expect("export Alice credential pin");
    let bob_pin = bob.credential_pin().expect("export Bob credential pin");
    let bob_key_package = bob.create_key_package().expect("create Bob KeyPackage");
    let invitation = alice
        .create_group_and_invite(&bob_key_package, &bob_pin)
        .expect("create group and invite Bob");
    bob.join_group(&invitation.welcome, &alice_pin)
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

    let mut alice =
        open_profile(&alice_directory, b"alice-device-1").expect("reopen Alice profile");
    let mut bob = open_profile(&bob_directory, b"bob-device-1").expect("reopen Bob profile");

    assert_eq!(alice.member_count().expect("restored Alice group"), 2);
    assert_eq!(bob.member_count().expect("restored Bob group"), 2);
    assert_eq!(
        alice.credential_pin().expect("restored Alice pin"),
        alice_pin
    );
    assert_eq!(bob.credential_pin().expect("restored Bob pin"), bob_pin);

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
fn persistent_profile_local_generation_tracks_committed_operations_and_survives_restart() {
    let alice_directory = TestDirectory::new();
    let bob_directory = TestDirectory::new();

    let mut alice =
        open_profile(&alice_directory, b"alice-generation").expect("create Alice profile");
    let mut bob = open_profile(&bob_directory, b"bob-generation").expect("create Bob profile");

    assert_eq!(alice.local_state_generation().expect("Alice generation"), 0);
    assert_eq!(bob.local_state_generation().expect("Bob generation"), 0);

    let alice_pin = alice.credential_pin().expect("Alice pin");
    let bob_pin = bob.credential_pin().expect("Bob pin");
    let key_package = bob.create_key_package().expect("Bob KeyPackage");
    assert_eq!(bob.local_state_generation().expect("Bob generation"), 1);

    let invitation = alice
        .create_group_and_invite(&key_package, &bob_pin)
        .expect("create group and invite");
    assert_eq!(alice.local_state_generation().expect("Alice generation"), 1);

    bob.join_group(&invitation.welcome, &alice_pin)
        .expect("join Bob");
    // Welcome staging consumes the one-time KeyPackage in one transaction;
    // importing the staged group is a separate transaction.
    assert_eq!(bob.local_state_generation().expect("Bob generation"), 3);

    let outbound = alice
        .create_application_message(b"generation-tracked message")
        .expect("create application message");
    assert_eq!(alice.local_state_generation().expect("Alice generation"), 2);

    let bob_before_invalid = bob.local_state_generation().expect("Bob generation");
    assert!(
        bob.process_application_message(&[0x01]).is_err(),
        "malformed MLS input must fail"
    );
    assert_eq!(
        bob.local_state_generation().expect("Bob generation"),
        bob_before_invalid,
        "a rolled-back MLS transaction must not advance the local counter"
    );

    assert_eq!(
        bob.process_application_message(&outbound)
            .expect("process application message"),
        b"generation-tracked message"
    );
    assert_eq!(bob.local_state_generation().expect("Bob generation"), 4);

    drop(alice);
    drop(bob);

    let alice = open_profile(&alice_directory, b"alice-generation").expect("reopen Alice profile");
    let bob = open_profile(&bob_directory, b"bob-generation").expect("reopen Bob profile");
    assert_eq!(alice.local_state_generation().expect("Alice generation"), 2);
    assert_eq!(bob.local_state_generation().expect("Bob generation"), 4);
}

#[test]
fn generation_exhaustion_rolls_back_inbound_ratchet_before_plaintext_release() {
    let alice_directory = TestDirectory::new();
    let bob_directory = TestDirectory::new();

    let mut alice = open_profile(&alice_directory, b"alice-overflow").expect("open Alice");
    let mut bob = open_profile(&bob_directory, b"bob-overflow").expect("open Bob");
    let alice_pin = alice.credential_pin().expect("Alice credential pin");
    let bob_pin = bob.credential_pin().expect("Bob credential pin");
    let key_package = bob.create_key_package().expect("create Bob KeyPackage");
    let invitation = alice
        .create_group_and_invite(&key_package, &bob_pin)
        .expect("create group and invite Bob");
    bob.join_group(&invitation.welcome, &alice_pin)
        .expect("join Bob");

    let inbound = bob
        .create_application_message(b"deliver only after a committed receive")
        .expect("create Bob application message");
    drop(alice);

    rewrite_profile_generation(&alice_directory, u64::MAX);

    let mut alice =
        open_profile(&alice_directory, b"alice-overflow").expect("reopen Alice at max generation");
    assert_eq!(
        alice.local_state_generation().expect("Alice generation"),
        u64::MAX
    );
    assert!(
        alice.process_application_message(&inbound).is_err(),
        "a generation-overflow failure must not release plaintext"
    );
    assert_eq!(
        alice
            .local_state_generation()
            .expect("generation after failed receive"),
        u64::MAX,
        "an uncommitted receive must not change the durable generation"
    );
    drop(alice);

    // Restore one local generation slot so the same authenticated MLS message
    // can prove that the failed receive rolled back the ratchet/replay state.
    rewrite_profile_generation(&alice_directory, u64::MAX - 1);

    let mut alice = open_profile(&alice_directory, b"alice-overflow")
        .expect("reopen Alice after restoring one generation slot");
    assert_eq!(
        alice
            .process_application_message(&inbound)
            .expect("retry the same message after the failed transaction"),
        b"deliver only after a committed receive",
        "the failed receive must not consume the MLS message generation"
    );
    assert_eq!(
        alice
            .local_state_generation()
            .expect("committed generation"),
        u64::MAX
    );
}

#[test]
fn schema_v1_profile_migrates_without_losing_group_state() {
    let alice_directory = TestDirectory::new();
    let bob_directory = TestDirectory::new();

    let mut alice =
        open_profile(&alice_directory, b"alice-migration").expect("create Alice profile");
    let mut bob = open_profile(&bob_directory, b"bob-migration").expect("create Bob profile");
    let alice_pin = alice.credential_pin().expect("Alice pin");
    let bob_pin = bob.credential_pin().expect("Bob pin");
    let key_package = bob.create_key_package().expect("Bob KeyPackage");
    let invitation = alice
        .create_group_and_invite(&key_package, &bob_pin)
        .expect("create group and invite");
    bob.join_group(&invitation.welcome, &alice_pin)
        .expect("join Bob");
    assert_eq!(alice.member_count().expect("Alice group"), 2);
    let original_alice_pin = alice
        .credential_pin()
        .expect("Alice credential pin before migration");
    drop(alice);
    drop(bob);

    rewrite_profile_metadata_as_schema_v1(&alice_directory);

    let mut migrated = open_profile(&alice_directory, b"alice-migration")
        .expect("open and migrate schema-v1 profile");
    assert_eq!(migrated.member_count().expect("migrated MLS group"), 2);
    assert_eq!(
        migrated
            .credential_pin()
            .expect("migrated Alice credential pin"),
        original_alice_pin,
        "schema migration must preserve the identity and signing-key binding"
    );
    assert_eq!(
        migrated
            .local_state_generation()
            .expect("migration baseline"),
        0,
        "legacy profiles start with a local baseline; this is not trusted anchor evidence"
    );

    let message = migrated
        .create_application_message(b"post-migration state")
        .expect("create message after migration");
    assert_eq!(migrated.local_state_generation().expect("generation"), 1);

    let mut bob = open_profile(&bob_directory, b"bob-migration").expect("reopen Bob profile");
    assert_eq!(
        bob.process_application_message(&message)
            .expect("Bob decrypts a message from the migrated Alice profile"),
        b"post-migration state",
        "migration must preserve the original MLS group and epoch state"
    );
    drop(bob);
    drop(migrated);

    let reopened =
        open_profile(&alice_directory, b"alice-migration").expect("reopen migrated profile");
    assert_eq!(reopened.member_count().expect("restored MLS group"), 2);
    assert_eq!(
        reopened.credential_pin().expect("reopened Alice pin"),
        original_alice_pin
    );
    assert_eq!(reopened.local_state_generation().expect("generation"), 1);
}

#[test]
fn rejected_welcome_consumes_one_time_key_package() {
    let alice_directory = TestDirectory::new();
    let bob_directory = TestDirectory::new();

    let mut alice =
        open_profile(&alice_directory, b"alice-device-1").expect("create Alice profile");
    let mut bob = open_profile(&bob_directory, b"bob-device-1").expect("create Bob profile");

    let alice_pin = alice.credential_pin().expect("export Alice pin");
    let bob_pin = bob.credential_pin().expect("export Bob pin");
    let bob_key_package = bob.create_key_package().expect("create Bob KeyPackage");
    let invitation = alice
        .create_group_and_invite(&bob_key_package, &bob_pin)
        .expect("create group and invite Bob");
    let wrong_label_pin =
        MlsCredentialPin::new(b"unexpected-inviter", alice_pin.signature_public_key())
            .expect("construct wrong inviter pin");

    assert!(
        bob.join_group(&invitation.welcome, &wrong_label_pin)
            .is_err(),
        "the wrong expected inviter identity must be rejected"
    );
    assert!(
        bob.join_group(&invitation.welcome, &alice_pin).is_err(),
        "the KeyPackage consumed while staging a rejected Welcome must not be reusable"
    );
}

#[test]
fn persistent_profiles_reject_credential_label_reuse_with_different_keys() {
    let alice_directory = TestDirectory::new();
    let bob_directory = TestDirectory::new();
    let impostor_bob_directory = TestDirectory::new();
    let impostor_alice_directory = TestDirectory::new();
    let expected_alice_directory = TestDirectory::new();
    let bob_receiver_directory = TestDirectory::new();

    let mut alice = open_profile(&alice_directory, b"alice-device-1").expect("open Alice");
    let bob = open_profile(&bob_directory, b"bob-device-1").expect("open Bob");
    let impostor_bob = open_profile(&impostor_bob_directory, b"bob-device-1")
        .expect("open same-label Bob impostor");
    let bob_pin = bob.credential_pin().expect("export real Bob pin");
    let impostor_key_package = impostor_bob
        .create_key_package()
        .expect("create impostor KeyPackage");
    assert!(alice
        .create_group_and_invite(&impostor_key_package, &bob_pin)
        .is_err());

    let expected_alice =
        open_profile(&expected_alice_directory, b"alice-device-1").expect("create expected Alice");
    let expected_alice_pin = expected_alice
        .credential_pin()
        .expect("export expected Alice pin");
    let mut impostor_alice = open_profile(&impostor_alice_directory, b"alice-device-1")
        .expect("open same-label Alice impostor");
    let mut bob_receiver = open_profile(&bob_receiver_directory, b"bob-device-1")
        .expect("create Bob receiver profile");
    let bob_receiver_pin = bob_receiver
        .credential_pin()
        .expect("export Bob receiver pin");
    let key_package = bob_receiver
        .create_key_package()
        .expect("create receiver KeyPackage");
    let forged_welcome = impostor_alice
        .create_group_and_invite(&key_package, &bob_receiver_pin)
        .expect("create cryptographically valid Welcome from impostor");
    assert!(bob_receiver
        .join_group(&forged_welcome.welcome, &expected_alice_pin)
        .is_err());
}

#[test]
fn persistent_profile_rejects_identity_substitution() {
    let directory = TestDirectory::new();
    let client = open_profile(&directory, b"alice-device-1").expect("create Alice profile");
    drop(client);

    assert!(
        PersistentMlsClient::open_with_key(directory.path(), b"other-device", &TEST_STORAGE_KEY)
            .is_err(),
        "an existing encrypted profile must remain bound to its original credential label"
    );
}

#[test]
fn profile_lock_prevents_concurrent_open() {
    let directory = TestDirectory::new();
    let first = open_profile(&directory, b"locked-device").expect("open first client");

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
        let client = open_profile(&directory, identity).expect("create SQLCipher test profile");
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
    let client =
        open_profile(&directory, b"permissions-test-device").expect("create persistent profile");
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
#[test]
fn idempotent_mls_operations_persist_results_and_acknowledgement_order() {
    let alice_directory = TestDirectory::new();
    let bob_directory = TestDirectory::new();
    let mut alice =
        open_profile(&alice_directory, b"alice-idempotent").expect("create Alice profile");
    let mut bob = open_profile(&bob_directory, b"bob-idempotent").expect("create Bob profile");

    let alice_pin = alice.credential_pin().expect("Alice credential pin");
    let bob_pin = bob.credential_pin().expect("Bob credential pin");
    let key_package = bob.create_key_package().expect("create Bob KeyPackage");
    let invitation = alice
        .create_group_and_invite(&key_package, &bob_pin)
        .expect("create group and invite");
    bob.join_group(&invitation.welcome, &alice_pin)
        .expect("join Bob");

    // Outbound MLS state, ciphertext, request commitment, and generation commit
    // together. A duplicate request returns the exact same ciphertext.
    let outbound_id = OperationId::from_bytes([0xa5; 16]);
    let alice_generation = alice.local_state_generation().expect("Alice generation");
    let outbound = alice
        .create_application_message_idempotent(outbound_id, b"durable outbox payload")
        .expect("create idempotent outbound message");
    let ciphertext = match outbound {
        OperationOutcome::Pending(bytes) => bytes,
        other => panic!("new outbound operation must be pending, got {other:?}"),
    };
    assert_eq!(
        alice.local_state_generation().expect("Alice generation"),
        alice_generation + 1
    );

    assert_eq!(
        alice
            .create_application_message_idempotent(outbound_id, b"durable outbox payload")
            .expect("retry outbound operation"),
        OperationOutcome::Pending(ciphertext.clone())
    );
    assert_eq!(
        alice.local_state_generation().expect("Alice generation"),
        alice_generation + 1,
        "an idempotent retry must not advance the MLS generation"
    );
    assert!(
        alice
            .create_application_message_idempotent(outbound_id, b"different payload")
            .is_err(),
        "reusing an operation ID for different plaintext must be rejected"
    );
    assert_eq!(
        alice.local_state_generation().expect("Alice generation"),
        alice_generation + 1
    );

    // An inbound relay ID is derived from mailbox + sequence and both the
    // ratchet update and recoverable plaintext are committed atomically.
    let delivery = RelayDeliveryId::new([0x3c; 16], 77).expect("construct relay delivery ID");
    let bob_generation = bob.local_state_generation().expect("Bob generation");
    assert_eq!(
        bob.process_relay_delivery_idempotent(delivery, &ciphertext)
            .expect("process inbound relay delivery"),
        OperationOutcome::Pending(b"durable outbox payload".to_vec())
    );
    assert_eq!(
        bob.local_state_generation().expect("Bob generation"),
        bob_generation + 1
    );
    assert_eq!(
        bob.process_relay_delivery_idempotent(delivery, &ciphertext)
            .expect("retry inbound relay delivery"),
        OperationOutcome::Pending(b"durable outbox payload".to_vec())
    );
    assert_eq!(
        bob.local_state_generation().expect("Bob generation"),
        bob_generation + 1,
        "an inbound retry must not process the MLS ratchet twice"
    );
    let mut conflicting_ciphertext = ciphertext.clone();
    *conflicting_ciphertext
        .last_mut()
        .expect("non-empty ciphertext") ^= 1;
    assert!(
        bob.process_relay_delivery_idempotent(delivery, &conflicting_ciphertext)
            .is_err(),
        "the same relay delivery ID with different bytes must conflict"
    );

    drop(alice);
    drop(bob);

    // Reopening the encrypted profiles must recover the exact pending outbox
    // and inbound result without another MLS transition.
    let mut alice = open_profile(&alice_directory, b"alice-idempotent").expect("reopen Alice");
    let mut bob = open_profile(&bob_directory, b"bob-idempotent").expect("reopen Bob");
    assert_eq!(
        alice
            .local_state_generation()
            .expect("Alice generation after restart"),
        alice_generation + 1
    );
    assert_eq!(
        alice
            .recover_outbound_application_message(outbound_id)
            .expect("recover outbound outbox by operation ID"),
        OperationOutcome::Pending(ciphertext.clone())
    );
    assert_eq!(
        bob.local_state_generation()
            .expect("Bob generation after restart"),
        bob_generation + 1
    );
    assert_eq!(
        bob.recover_inbound_application_operation(delivery.operation_id())
            .expect("recover inbound plaintext by operation ID"),
        OperationOutcome::Pending(b"durable outbox payload".to_vec())
    );

    // The local application acknowledgement clears plaintext. A retry can only
    // resume the recorded relay acknowledgement and cannot redeliver the result.
    let inbound_id = delivery.operation_id();
    assert!(
        bob.mark_inbound_relay_delivery_acknowledged(inbound_id)
            .is_err(),
        "relay acknowledgement must not precede durable application acknowledgement"
    );
    bob.mark_inbound_application_result_handled(inbound_id)
        .expect("persist application acknowledgement");
    assert_eq!(
        bob.process_relay_delivery_idempotent(delivery, &ciphertext)
            .expect("resume relay acknowledgement"),
        OperationOutcome::ResumeInboundRelayAcknowledgement { delivery }
    );
    bob.mark_inbound_relay_delivery_acknowledged(inbound_id)
        .expect("persist relay acknowledgement");
    bob.mark_inbound_relay_delivery_acknowledged(inbound_id)
        .expect("repeat relay acknowledgement locally");
    assert_eq!(
        bob.process_relay_delivery_idempotent(delivery, &ciphertext)
            .expect("completed inbound tombstone"),
        OperationOutcome::AlreadyCompleted
    );

    // Outbound completion is recorded only after the caller has received a
    // positive relay receipt. The exact receipt is itself idempotent.
    alice
        .mark_outbound_relay_delivery_accepted(outbound_id, 91)
        .expect("record accepted outbound relay receipt");
    alice
        .mark_outbound_relay_delivery_accepted(outbound_id, 91)
        .expect("repeat outbound relay receipt");
    assert!(
        alice
            .mark_outbound_relay_delivery_accepted(outbound_id, 92)
            .is_err(),
        "a completed outbound operation cannot be bound to another receipt"
    );
    assert_eq!(
        alice
            .create_application_message_idempotent(outbound_id, b"durable outbox payload")
            .expect("completed outbound tombstone"),
        OperationOutcome::AlreadyCompleted
    );
    assert!(
        alice.create_key_package_idempotent(outbound_id).is_err(),
        "one operation ID cannot be reused across application and KeyPackage operation kinds"
    );
}

#[test]
fn idempotent_key_package_is_recovered_and_tombstoned_when_welcome_consumes_it() {
    let alice_directory = TestDirectory::new();
    let bob_directory = TestDirectory::new();
    let mut alice =
        open_profile(&alice_directory, b"alice-kp-idempotency").expect("create Alice profile");
    let mut bob = open_profile(&bob_directory, b"bob-kp-idempotency").expect("create Bob profile");

    let alice_pin = alice.credential_pin().expect("Alice credential pin");
    let bob_pin = bob.credential_pin().expect("Bob credential pin");
    let operation_id = OperationId::from_bytes([0x6d; 16]);
    let initial_generation = bob
        .local_state_generation()
        .expect("initial Bob generation");

    let key_package = match bob
        .create_key_package_idempotent(operation_id)
        .expect("create idempotent KeyPackage")
    {
        OperationOutcome::Pending(bytes) => bytes,
        other => panic!("new KeyPackage operation must be pending, got {other:?}"),
    };
    assert_eq!(
        bob.local_state_generation()
            .expect("Bob generation after creation"),
        initial_generation + 1
    );
    assert_eq!(
        bob.create_key_package_idempotent(operation_id)
            .expect("retry KeyPackage creation"),
        OperationOutcome::Pending(key_package.clone())
    );
    assert_eq!(
        bob.local_state_generation()
            .expect("Bob generation after retry"),
        initial_generation + 1,
        "an idempotent KeyPackage retry must not generate another one-time key"
    );

    drop(bob);
    let mut bob = open_profile(&bob_directory, b"bob-kp-idempotency").expect("reopen Bob profile");
    assert_eq!(
        bob.recover_key_package_operation(operation_id)
            .expect("recover pending KeyPackage after restart"),
        OperationOutcome::Pending(key_package.clone())
    );

    let invitation = alice
        .create_group_and_invite(&key_package, &bob_pin)
        .expect("create Welcome for Bob's KeyPackage");

    // OpenMLS consumes the ordinary KeyPackage during Welcome staging, before
    // this local inviter-pin check. The consumption tombstone must commit with
    // the same transaction, even though the application rejects the inviter.
    let mismatched_inviter = MlsCredentialPin::new(b"not-alice", alice_pin.signature_public_key())
        .expect("construct mismatched inviter pin");
    assert!(
        bob.join_group(&invitation.welcome, &mismatched_inviter)
            .is_err(),
        "the mismatched inviter pin must reject group import"
    );
    assert_eq!(
        bob.recover_key_package_operation(operation_id)
            .expect("read consumed KeyPackage status"),
        OperationOutcome::AlreadyCompleted
    );
    let consumed_generation = bob
        .local_state_generation()
        .expect("generation after Welcome staging");
    assert_eq!(
        bob.create_key_package_idempotent(operation_id)
            .expect("retry consumed KeyPackage operation"),
        OperationOutcome::AlreadyCompleted,
        "a consumed one-time KeyPackage must not be regenerated"
    );
    assert_eq!(
        bob.local_state_generation()
            .expect("generation after consumed retry"),
        consumed_generation
    );

    drop(bob);
    let bob = open_profile(&bob_directory, b"bob-kp-idempotency")
        .expect("reopen profile after rejected Welcome");
    assert_eq!(
        bob.recover_key_package_operation(operation_id)
            .expect("recover consumed tombstone after restart"),
        OperationOutcome::AlreadyCompleted
    );
}

#[test]
fn existing_profile_initializes_all_operation_registries_without_rebuilding_ledger() {
    let directory = TestDirectory::new();
    let identity = b"legacy-key-package-registry-profile";
    let generation = {
        let client = open_profile(&directory, identity).expect("create profile");
        client
            .local_state_generation()
            .expect("initial profile generation")
    };

    // Model a profile written by the previous runtime version: its application
    // operation ledger exists, but it has no KeyPackage operation table/triggers.
    {
        let canonical_directory =
            fs::canonicalize(directory.path()).expect("canonicalize profile directory");
        let database = canonical_directory.join("mls-state.sqlite3");
        let connection = Connection::open_with_flags(
            database,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )
        .expect("open existing SQLCipher profile");
        let key_hex = TEST_STORAGE_KEY
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        connection
            .execute_batch(&format!("PRAGMA key = \"x'{key_hex}'\";"))
            .expect("key existing SQLCipher profile");
        connection
            .execute_batch(
                "DROP TRIGGER IF EXISTS sirm_mls_key_package_operation_id_unique;
                 DROP TRIGGER IF EXISTS sirm_mls_application_operation_id_unique;
                 DROP TRIGGER IF EXISTS sirm_mls_welcome_operation_id_unique;
                 DROP TRIGGER IF EXISTS sirm_mls_application_welcome_operation_id_unique;
                 DROP TRIGGER IF EXISTS sirm_mls_key_package_welcome_operation_id_unique;
                 DROP TRIGGER IF EXISTS sirm_mls_group_invitation_operation_id_unique;
                 DROP TRIGGER IF EXISTS sirm_mls_application_group_invitation_id_unique;
                 DROP TRIGGER IF EXISTS sirm_mls_key_package_group_invitation_id_unique;
                 DROP TRIGGER IF EXISTS sirm_mls_welcome_group_invitation_id_unique;
                 DROP TRIGGER IF EXISTS sirm_mls_control_operation_id_unique;
                 DROP TRIGGER IF EXISTS sirm_mls_application_control_operation_id_unique;
                 DROP TRIGGER IF EXISTS sirm_mls_key_package_control_operation_id_unique;
                 DROP TRIGGER IF EXISTS sirm_mls_welcome_control_operation_id_unique;
                 DROP TRIGGER IF EXISTS sirm_mls_group_invitation_control_operation_id_unique;
                 DROP TRIGGER IF EXISTS sirm_mls_credential_rotation_operation_id_unique;
                 DROP TRIGGER IF EXISTS sirm_mls_application_credential_rotation_id_unique;
                 DROP TRIGGER IF EXISTS sirm_mls_key_package_credential_rotation_id_unique;
                 DROP TRIGGER IF EXISTS sirm_mls_welcome_credential_rotation_id_unique;
                 DROP TRIGGER IF EXISTS sirm_mls_group_invitation_credential_rotation_id_unique;
                 DROP TRIGGER IF EXISTS sirm_mls_control_credential_rotation_id_unique;
                 DROP INDEX IF EXISTS sirm_mls_control_one_pending;
                 DROP INDEX IF EXISTS sirm_mls_peer_credential_ack_one_pending_group;
                 DROP TABLE IF EXISTS sirm_mls_peer_credential_acknowledgements;
                 DROP TABLE IF EXISTS sirm_mls_credential_rotation_operations;
                 DROP TABLE IF EXISTS sirm_mls_control_operations;
                 DROP INDEX IF EXISTS sirm_mls_welcome_pending_key_package;
                 DROP TABLE IF EXISTS sirm_mls_group_invitation_operations;
                 DROP TABLE IF EXISTS sirm_mls_welcome_operations;
                 DROP TABLE IF EXISTS sirm_mls_key_package_operations;",
            )
            .expect("remove only the newly introduced KeyPackage registry");
    }

    // Opening the old profile recreates the new table and cross-kind guards;
    // the original operation ledger and committed generation remain intact.
    let reopened = open_profile(&directory, identity).expect("reopen and migrate old profile");
    assert_eq!(
        reopened
            .local_state_generation()
            .expect("profile generation after migration"),
        generation
    );
    drop(reopened);

    let canonical_directory =
        fs::canonicalize(directory.path()).expect("canonicalize migrated profile directory");
    let connection = Connection::open_with_flags(
        canonical_directory.join("mls-state.sqlite3"),
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )
    .expect("open migrated SQLCipher profile for schema assertions");
    let key_hex = TEST_STORAGE_KEY
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    connection
        .execute_batch(&format!("PRAGMA key = \"x'{key_hex}'\";"))
        .expect("key migrated SQLCipher profile");
    for name in [
        "sirm_mls_operations",
        "sirm_mls_key_package_operations",
        "sirm_mls_key_package_operation_id_unique",
        "sirm_mls_application_operation_id_unique",
        "sirm_mls_welcome_operations",
        "sirm_mls_welcome_pending_key_package",
        "sirm_mls_welcome_operation_id_unique",
        "sirm_mls_application_welcome_operation_id_unique",
        "sirm_mls_key_package_welcome_operation_id_unique",
        "sirm_mls_group_invitation_operations",
        "sirm_mls_group_invitation_operation_id_unique",
        "sirm_mls_application_group_invitation_id_unique",
        "sirm_mls_key_package_group_invitation_id_unique",
        "sirm_mls_welcome_group_invitation_id_unique",
        "sirm_mls_control_operations",
        "sirm_mls_control_one_pending",
        "sirm_mls_peer_credential_acknowledgements",
        "sirm_mls_peer_credential_ack_one_pending_group",
        "sirm_mls_control_operation_id_unique",
        "sirm_mls_application_control_operation_id_unique",
        "sirm_mls_key_package_control_operation_id_unique",
        "sirm_mls_welcome_control_operation_id_unique",
        "sirm_mls_group_invitation_control_operation_id_unique",
        "sirm_mls_credential_rotation_operations",
        "sirm_mls_credential_rotation_operation_id_unique",
        "sirm_mls_application_credential_rotation_id_unique",
        "sirm_mls_key_package_credential_rotation_id_unique",
        "sirm_mls_welcome_credential_rotation_id_unique",
        "sirm_mls_group_invitation_credential_rotation_id_unique",
        "sirm_mls_control_credential_rotation_id_unique",
    ] {
        let exists = connection
            .query_row(
                "SELECT 1 FROM sqlite_master WHERE name = ?1",
                [name],
                |_| Ok(()),
            )
            .optional()
            .expect("query migrated schema")
            .is_some();
        assert!(exists, "migrated profile is missing {name}");
    }
}

#[test]
fn idempotent_welcome_acceptance_recovers_completed_group_after_restart() {
    let alice_directory = TestDirectory::new();
    let bob_directory = TestDirectory::new();
    let mut alice =
        open_profile(&alice_directory, b"alice-welcome-recovery").expect("create Alice profile");
    let mut bob =
        open_profile(&bob_directory, b"bob-welcome-recovery").expect("create Bob profile");

    let alice_pin = alice.credential_pin().expect("Alice credential pin");
    let bob_pin = bob.credential_pin().expect("Bob credential pin");
    let key_package_operation_id = OperationId::from_bytes([0x41; 16]);
    let join_operation_id = OperationId::from_bytes([0x42; 16]);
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

    let generation_before_join = bob.local_state_generation().expect("Bob generation");
    bob.join_group_idempotent(join_operation_id, &invitation.welcome, &alice_pin)
        .expect("idempotently accept Welcome");
    assert_eq!(bob.member_count().expect("joined group member count"), 2);
    let generation_after_join = bob
        .local_state_generation()
        .expect("Bob generation after Welcome import");
    assert_eq!(
        generation_after_join,
        generation_before_join + 2,
        "ordinary one-time KeyPackage consumption and group import each advance local generation"
    );
    assert_eq!(
        bob.recover_key_package_operation(key_package_operation_id)
            .expect("recover consumed KeyPackage operation"),
        OperationOutcome::AlreadyCompleted
    );
    assert!(
        bob.create_key_package_idempotent(join_operation_id)
            .is_err(),
        "a Welcome operation ID cannot be reused for KeyPackage creation"
    );
    assert!(
        bob.create_application_message_idempotent(join_operation_id, b"wrong operation kind")
            .is_err(),
        "a Welcome operation ID cannot be reused for an application message"
    );

    bob.join_group_idempotent(join_operation_id, &invitation.welcome, &alice_pin)
        .expect("retry completed Welcome acceptance");
    assert_eq!(
        bob.local_state_generation()
            .expect("generation after retry"),
        generation_after_join
    );

    drop(bob);
    let mut bob =
        open_profile(&bob_directory, b"bob-welcome-recovery").expect("reopen Bob profile");
    assert_eq!(bob.member_count().expect("restored group member count"), 2);
    bob.recover_join_group(join_operation_id)
        .expect("recover completed Welcome tombstone after restart");
    assert_eq!(
        bob.local_state_generation()
            .expect("generation after tombstone recovery"),
        generation_after_join
    );
}

#[test]
fn idempotent_welcome_rejection_consumes_key_package_and_persists_rejected_tombstone() {
    let alice_directory = TestDirectory::new();
    let bob_directory = TestDirectory::new();
    let mut alice =
        open_profile(&alice_directory, b"alice-welcome-reject").expect("create Alice profile");
    let mut bob = open_profile(&bob_directory, b"bob-welcome-reject").expect("create Bob profile");

    let alice_pin = alice.credential_pin().expect("Alice credential pin");
    let bob_pin = bob.credential_pin().expect("Bob credential pin");
    let key_package_operation_id = OperationId::from_bytes([0x51; 16]);
    let join_operation_id = OperationId::from_bytes([0x52; 16]);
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
    let wrong_pin = MlsCredentialPin::new(b"not-alice", alice_pin.signature_public_key())
        .expect("construct wrong inviter pin");

    assert!(
        bob.join_group_idempotent(join_operation_id, &invitation.welcome, &wrong_pin)
            .is_err(),
        "a mismatched inviter pin must reject group import"
    );
    assert_eq!(
        bob.recover_key_package_operation(key_package_operation_id)
            .expect("recover consumed KeyPackage"),
        OperationOutcome::AlreadyCompleted
    );
    let generation_after_rejection = bob
        .local_state_generation()
        .expect("generation after rejected Welcome staging");
    assert!(
        bob.join_group_idempotent(join_operation_id, &invitation.welcome, &wrong_pin)
            .is_err(),
        "a rejected Welcome operation must remain terminal"
    );
    assert_eq!(
        bob.local_state_generation()
            .expect("generation after rejected retry"),
        generation_after_rejection
    );
    assert!(
        bob.member_count().is_err(),
        "rejected Welcome must not import a group"
    );

    drop(bob);
    let mut bob = open_profile(&bob_directory, b"bob-welcome-reject")
        .expect("reopen profile after rejected Welcome");
    assert!(
        bob.recover_join_group(join_operation_id).is_err(),
        "a rejected Welcome tombstone must survive restart"
    );
    assert_eq!(
        bob.local_state_generation().expect("reopened generation"),
        generation_after_rejection
    );
}

#[test]
fn idempotent_group_invitation_persists_exact_pair_until_delivery_acknowledgement() {
    let alice_directory = TestDirectory::new();
    let bob_directory = TestDirectory::new();
    let mut alice =
        open_profile(&alice_directory, b"alice-group-invitation").expect("create Alice profile");
    let mut bob =
        open_profile(&bob_directory, b"bob-group-invitation").expect("create Bob profile");

    let alice_pin = alice.credential_pin().expect("Alice credential pin");
    let bob_pin = bob.credential_pin().expect("Bob credential pin");
    let key_package_operation_id = OperationId::from_bytes([0x71; 16]);
    let invitation_operation_id = OperationId::from_bytes([0x72; 16]);
    let key_package = match bob
        .create_key_package_idempotent(key_package_operation_id)
        .expect("create idempotent Bob KeyPackage")
    {
        OperationOutcome::Pending(bytes) => bytes,
        other => panic!("new KeyPackage operation must be pending, got {other:?}"),
    };

    let generation_before_creation = alice
        .local_state_generation()
        .expect("Alice generation before group creation");
    let invitation = match alice
        .create_group_and_invite_idempotent(invitation_operation_id, &key_package, &bob_pin)
        .expect("create idempotent group invitation")
    {
        OperationOutcome::Pending(invitation) => invitation,
        other => panic!("new group invitation must be pending, got {other:?}"),
    };
    assert_eq!(alice.member_count().expect("Alice group membership"), 2);
    let generation_after_creation = alice
        .local_state_generation()
        .expect("Alice generation after group creation");
    assert!(
        alice
            .create_application_message(b"must wait for invitation delivery")
            .is_err(),
        "legacy group-state transitions must wait for the pending invitation"
    );
    assert!(
        alice
            .create_application_message_idempotent(
                OperationId::from_bytes([0x75; 16]),
                b"must also wait for invitation delivery",
            )
            .is_err(),
        "idempotent group-state transitions must wait for the pending invitation"
    );
    assert_eq!(
        alice
            .local_state_generation()
            .expect("generation while invitation is pending"),
        generation_after_creation
    );
    assert_eq!(generation_after_creation, generation_before_creation + 1);

    assert_eq!(
        alice
            .create_group_and_invite_idempotent(invitation_operation_id, &key_package, &bob_pin,)
            .expect("retry group invitation"),
        OperationOutcome::Pending(invitation.clone()),
        "same operation ID and request must return the exact committed Commit/Welcome pair"
    );
    assert_eq!(
        alice
            .local_state_generation()
            .expect("generation after invitation retry"),
        generation_after_creation,
        "an invitation retry must not create another group or advance generation"
    );

    let wrong_pin = MlsCredentialPin::new(b"wrong-peer-label", bob_pin.signature_public_key())
        .expect("construct mismatched peer pin");
    assert!(
        alice
            .create_group_and_invite_idempotent(invitation_operation_id, &key_package, &wrong_pin,)
            .is_err(),
        "the same operation ID cannot be rebound to a different peer pin"
    );
    let mut changed_key_package = key_package.clone();
    *changed_key_package
        .last_mut()
        .expect("serialized KeyPackage is not empty") ^= 1;
    assert!(
        alice
            .create_group_and_invite_idempotent(
                invitation_operation_id,
                &changed_key_package,
                &bob_pin,
            )
            .is_err(),
        "the same operation ID cannot be rebound to different KeyPackage bytes"
    );
    assert!(
        alice
            .create_group_and_invite(&key_package, &bob_pin)
            .is_err(),
        "legacy group creation must not bypass a pending durable invitation"
    );

    drop(alice);
    let mut alice =
        open_profile(&alice_directory, b"alice-group-invitation").expect("reopen Alice profile");
    assert_eq!(alice.member_count().expect("restored Alice membership"), 2);
    assert_eq!(
        alice
            .recover_group_invitation(invitation_operation_id)
            .expect("recover the exact invitation after restart"),
        OperationOutcome::Pending(invitation.clone())
    );
    assert_eq!(
        alice
            .local_state_generation()
            .expect("generation after invitation recovery"),
        generation_after_creation
    );

    // A successful peer Welcome import models the Welcome delivery path; the
    // invitation is retired only after the caller confirms both artifacts
    // (Commit and Welcome) have been accepted by their delivery paths.
    bob.join_group_idempotent(
        OperationId::from_bytes([0x73; 16]),
        &invitation.welcome,
        &alice_pin,
    )
    .expect("Bob accepts the delivered Welcome");
    assert_eq!(bob.member_count().expect("Bob group membership"), 2);

    alice
        .mark_group_invitation_delivered(invitation_operation_id)
        .expect("mark Commit and Welcome delivery accepted");
    alice
        .mark_group_invitation_delivered(invitation_operation_id)
        .expect("repeat invitation delivery acknowledgement");
    assert_eq!(
        alice
            .recover_group_invitation(invitation_operation_id)
            .expect("read completed invitation tombstone"),
        OperationOutcome::AlreadyCompleted
    );
    assert_eq!(
        alice
            .create_group_and_invite_idempotent(invitation_operation_id, &key_package, &bob_pin,)
            .expect("retry completed invitation"),
        OperationOutcome::AlreadyCompleted
    );
    assert!(
        alice
            .create_key_package_idempotent(invitation_operation_id)
            .is_err(),
        "a group-invitation operation ID cannot be reused for KeyPackage creation"
    );
    assert!(
        alice
            .create_application_message_idempotent(
                invitation_operation_id,
                b"wrong operation kind",
            )
            .is_err(),
        "a group-invitation operation ID cannot be reused for an application message"
    );
    assert_eq!(
        alice
            .local_state_generation()
            .expect("generation after invitation delivery acknowledgement"),
        generation_after_creation,
        "outbox acknowledgement does not mutate MLS group state"
    );

    let application_message = alice
        .create_application_message(b"application traffic after invitation delivery")
        .expect("resume group state transitions after delivery acknowledgement");
    assert_eq!(
        bob.process_application_message(&application_message)
            .expect("Bob receives message after invitation delivery"),
        b"application traffic after invitation delivery"
    );
    assert_eq!(
        alice
            .local_state_generation()
            .expect("Alice generation after application message"),
        generation_after_creation + 1
    );

    drop(alice);
    let alice =
        open_profile(&alice_directory, b"alice-group-invitation").expect("reopen Alice tombstone");
    assert_eq!(alice.member_count().expect("restored Alice group"), 2);
    assert_eq!(
        alice
            .recover_group_invitation(invitation_operation_id)
            .expect("recover delivered invitation tombstone"),
        OperationOutcome::AlreadyCompleted
    );
}

#[test]
fn relay_delivery_operation_id_is_domain_separated_and_canonical() {
    let first = RelayDeliveryId::from_mailbox_id("00112233445566778899aabbccddeeff", 5)
        .expect("construct delivery from canonical mailbox ID");
    let same = RelayDeliveryId::from_mailbox_id("00112233445566778899aabbccddeeff", 5)
        .expect("reconstruct identical delivery");
    let another_sequence = RelayDeliveryId::from_mailbox_id("00112233445566778899aabbccddeeff", 6)
        .expect("construct another sequence");
    let another_mailbox = RelayDeliveryId::from_mailbox_id("10112233445566778899aabbccddeeff", 5)
        .expect("construct another mailbox");

    assert_eq!(first.operation_id(), same.operation_id());
    assert_ne!(first.operation_id(), another_sequence.operation_id());
    assert_ne!(first.operation_id(), another_mailbox.operation_id());
    assert_eq!(first.operation_id().to_hex().len(), 32);
    assert!(RelayDeliveryId::from_mailbox_id("00112233445566778899AABBCCDDEEFF", 5).is_err());
    assert!(RelayDeliveryId::from_mailbox_id("00112233445566778899aabbccddeeff", 0).is_err());
}
