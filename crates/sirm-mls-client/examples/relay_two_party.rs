use std::{
    error::Error,
    fs::{self, DirBuilder},
    path::{Path, PathBuf},
};

use sirm_mls_client::{
    relay::{MailboxReader, ReceivedEnvelope, RelayClient},
    PersistentMlsClient,
};
use zeroize::Zeroizing;

fn receive_one(
    relay: &RelayClient,
    mailbox: &MailboxReader,
    after: u64,
) -> Result<ReceivedEnvelope, Box<dyn Error>> {
    relay
        .poll(mailbox, after, 1)?
        .into_iter()
        .next()
        .ok_or_else(|| std::io::Error::other("expected one relay envelope").into())
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut encoded = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let byte = *byte;
        encoded.push(HEX[(byte >> 4) as usize] as char);
        encoded.push(HEX[(byte & 0x0f) as usize] as char);
    }
    encoded
}

struct TemporaryProfile(PathBuf);

impl TemporaryProfile {
    fn new() -> Result<Self, Box<dyn Error>> {
        let mut suffix = [0_u8; 16];
        getrandom::fill(&mut suffix)?;
        let path = std::env::temp_dir().join(format!(
            "sirm-mls-relay-{}-{}",
            std::process::id(),
            encode_hex(&suffix)
        ));

        #[cfg(unix)]
        let mut builder = {
            use std::os::unix::fs::DirBuilderExt;
            let mut builder = DirBuilder::new();
            builder.mode(0o700);
            builder
        };
        #[cfg(not(unix))]
        let builder = DirBuilder::new();

        builder.create(&path)?;
        Ok(Self(path))
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TemporaryProfile {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn new_profile_key() -> Result<Zeroizing<[u8; 32]>, Box<dyn Error>> {
    let mut key = Zeroizing::new([0_u8; 32]);
    getrandom::fill(&mut key[..])?;
    Ok(key)
}

fn main() -> Result<(), Box<dyn Error>> {
    let relay_url = std::env::var("SIRM_RELAY_URL")?;
    let admin_token = Zeroizing::new(std::env::var("SIRM_RELAY_ADMIN_TOKEN")?);
    let relay = RelayClient::new(&relay_url)?;

    // The local integration harness provisions mailboxes. A real device must
    // receive only its required capability through a separately trusted flow.
    let alice_credentials = relay.create_mailbox(admin_token.as_str())?;
    let (alice_writer, alice_reader) = alice_credentials.into_capabilities();
    let bob_credentials = relay.create_mailbox(admin_token.as_str())?;
    let (bob_writer, bob_reader) = bob_credentials.into_capabilities();

    // CI uses application-supplied ephemeral keys and does not access a
    // developer's native keychain. Deployed applications should use open().
    let alice_profile = TemporaryProfile::new()?;
    let bob_profile = TemporaryProfile::new()?;
    let alice_key = new_profile_key()?;
    let bob_key = new_profile_key()?;

    let mut alice =
        PersistentMlsClient::open_with_key(alice_profile.path(), b"alice-device-1", &alice_key)?;
    let mut bob =
        PersistentMlsClient::open_with_key(bob_profile.path(), b"bob-device-1", &bob_key)?;
    let alice_pin = alice.credential_pin()?;
    let bob_pin = bob.credential_pin()?;

    // This local example exchanges public pins directly. A deployed client
    // must authenticate them through its independent contact-verification flow.

    // Bob's signed public KeyPackage is carried as an opaque relay envelope.
    let bob_key_package = bob.create_key_package()?;
    relay.send_envelope(
        &alice_writer,
        &bob_key_package,
        "00000000000000000000000000000001",
    )?;
    let received_key_package = receive_one(&relay, &alice_reader, 0)?;
    let invitation = alice.create_group_and_invite(&received_key_package.envelope, &bob_pin)?;
    relay.acknowledge(&alice_reader, received_key_package.sequence)?;

    // Welcome establishes Bob's initial group state. The creator has already
    // merged the initial Commit locally; there are no older members to update.
    relay.send_envelope(
        &bob_writer,
        &invitation.welcome,
        "00000000000000000000000000000002",
    )?;
    let received_welcome = receive_one(&relay, &bob_reader, 0)?;
    bob.join_group(&received_welcome.envelope, &alice_pin)?;
    relay.acknowledge(&bob_reader, received_welcome.sequence)?;

    // Close both profile handles. Reopening must recover the group, signing
    // identity, and MLS epoch/ratchet state from SQLCipher.
    drop(alice);
    drop(bob);
    let mut alice =
        PersistentMlsClient::open_with_key(alice_profile.path(), b"alice-device-1", &alice_key)?;
    let mut bob =
        PersistentMlsClient::open_with_key(bob_profile.path(), b"bob-device-1", &bob_key)?;

    // Application messages are MLS-encrypted before they reach the relay.
    let alice_ciphertext = alice.create_application_message(b"Hello from Alice")?;
    relay.send_envelope(
        &bob_writer,
        &alice_ciphertext,
        "00000000000000000000000000000003",
    )?;
    let received_alice_message = receive_one(&relay, &bob_reader, received_welcome.sequence)?;
    let bob_plaintext = bob.process_application_message(&received_alice_message.envelope)?;
    if bob_plaintext != b"Hello from Alice" {
        return Err(std::io::Error::other("Alice-to-Bob plaintext mismatch").into());
    }
    relay.acknowledge(&bob_reader, received_alice_message.sequence)?;

    let bob_ciphertext = bob.create_application_message(b"Hello from Bob")?;
    relay.send_envelope(
        &alice_writer,
        &bob_ciphertext,
        "00000000000000000000000000000004",
    )?;
    let received_bob_message = receive_one(&relay, &alice_reader, received_key_package.sequence)?;
    let alice_plaintext = alice.process_application_message(&received_bob_message.envelope)?;
    if alice_plaintext != b"Hello from Bob" {
        return Err(std::io::Error::other("Bob-to-Alice plaintext mismatch").into());
    }
    relay.acknowledge(&alice_reader, received_bob_message.sequence)?;

    println!("Persistent relay-backed MLS exchange succeeded in both directions after restart.");
    Ok(())
}
