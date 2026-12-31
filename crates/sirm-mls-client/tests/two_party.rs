use sirm_mls_client::{MlsClient, MAX_APPLICATION_MESSAGE_BYTES, MAX_MLS_MESSAGE_BYTES};

fn established_pair() -> (MlsClient, MlsClient) {
    let mut alice = MlsClient::new(b"alice-device-1").expect("create Alice");
    let mut bob = MlsClient::new(b"bob-device-1").expect("create Bob");

    let bob_key_package = bob.create_key_package().expect("create Bob KeyPackage");
    let invitation = alice
        .create_group_and_invite(&bob_key_package, b"bob-device-1")
        .expect("create group and invite Bob");
    assert!(!invitation.commit.is_empty());
    bob.join_group(&invitation.welcome, b"alice-device-1")
        .expect("join from Welcome");

    assert_eq!(alice.member_count().unwrap(), 2);
    assert_eq!(bob.member_count().unwrap(), 2);
    (alice, bob)
}

#[test]
fn two_members_exchange_authenticated_application_messages() {
    let (mut alice, mut bob) = established_pair();

    let from_alice = alice
        .create_application_message(b"hello from Alice")
        .expect("encrypt Alice message");
    let plaintext = bob
        .process_application_message(&from_alice)
        .expect("authenticate and decrypt Alice message");
    assert_eq!(plaintext, b"hello from Alice");

    let from_bob = bob
        .create_application_message(b"hello from Bob")
        .expect("encrypt Bob message");
    let plaintext = alice
        .process_application_message(&from_bob)
        .expect("authenticate and decrypt Bob message");
    assert_eq!(plaintext, b"hello from Bob");
}

#[test]
fn rejected_tampered_message_does_not_consume_the_valid_message_generation() {
    let (mut alice, mut bob) = established_pair();

    let message = alice
        .create_application_message(b"integrity regression")
        .expect("encrypt test message");
    let mut tampered = message.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 0x01;

    assert!(bob.process_application_message(&tampered).is_err());
    assert_eq!(
        bob.process_application_message(&message)
            .expect("valid message must still be processable"),
        b"integrity regression"
    );
}

#[test]
fn replayed_application_message_is_rejected() {
    let (mut alice, mut bob) = established_pair();
    let message = alice
        .create_application_message(b"one-time generation")
        .expect("encrypt message");

    assert_eq!(
        bob.process_application_message(&message).unwrap(),
        b"one-time generation"
    );
    assert!(bob.process_application_message(&message).is_err());

    let later = alice
        .create_application_message(b"next generation")
        .expect("encrypt following message");
    assert_eq!(
        bob.process_application_message(&later).unwrap(),
        b"next generation"
    );
}

#[test]
fn public_control_messages_are_not_accepted_as_application_payloads() {
    let mut alice = MlsClient::new(b"alice-device-1").unwrap();
    let mut bob = MlsClient::new(b"bob-device-1").unwrap();
    let key_package = bob.create_key_package().unwrap();
    let invitation = alice
        .create_group_and_invite(&key_package, b"bob-device-1")
        .unwrap();
    bob.join_group(&invitation.welcome, b"alice-device-1")
        .unwrap();

    // The Add commit is a public MLS control message, not an application payload.
    assert!(bob.process_application_message(&invitation.commit).is_err());
}

#[test]
fn message_and_identity_bounds_are_enforced_before_protocol_processing() {
    assert!(MlsClient::new(b"").is_err());
    assert!(MlsClient::new(&[b'a'; 129]).is_err());

    let mut alice = MlsClient::new(b"alice").unwrap();
    assert!(alice
        .process_application_message(b"not-an-mls-message")
        .is_err());
    assert!(alice
        .create_application_message(&[0; MAX_APPLICATION_MESSAGE_BYTES + 1])
        .is_err());
    assert!(alice
        .join_group(&[0; MAX_MLS_MESSAGE_BYTES + 1], b"inviter")
        .is_err());
}

#[test]
fn client_requires_a_group_before_sending() {
    let mut client = MlsClient::new(b"unjoined-client").unwrap();
    assert!(client.create_application_message(b"not joined").is_err());
    assert!(client.member_count().is_err());
}

#[test]
fn key_package_and_welcome_must_match_trusted_identity_labels() {
    let mut alice = MlsClient::new(b"alice-device-1").unwrap();
    let mut bob = MlsClient::new(b"bob-device-1").unwrap();
    let bob_key_package = bob.create_key_package().unwrap();

    // A forged/corrupted KeyPackage must be rejected during OpenMLS validation.
    let mut tampered_key_package = bob_key_package.clone();
    let last = tampered_key_package.len() - 1;
    tampered_key_package[last] ^= 0x01;
    assert!(alice
        .create_group_and_invite(&tampered_key_package, b"bob-device-1")
        .is_err());

    // A correctly signed KeyPackage with an unexpected identity label is also rejected.
    assert!(alice
        .create_group_and_invite(&bob_key_package, b"unexpected-device")
        .is_err());

    let invitation = alice
        .create_group_and_invite(&bob_key_package, b"bob-device-1")
        .unwrap();

    // Staging a Welcome consumes the invitee's one-time KeyPackage private
    // material. An unexpected inviter label rejects the Welcome; this is a
    // terminal attempt for that KeyPackage, as required by the OpenMLS API.
    assert!(bob
        .join_group(&invitation.welcome, b"unexpected-inviter")
        .is_err());

    // A fresh invitation and KeyPackage are used for the successful path.
    let mut alice_retry = MlsClient::new(b"alice-device-1").unwrap();
    let mut bob_retry = MlsClient::new(b"bob-device-1").unwrap();
    let retry_key_package = bob_retry.create_key_package().unwrap();
    let retry_invitation = alice_retry
        .create_group_and_invite(&retry_key_package, b"bob-device-1")
        .expect("create a fresh invitation");
    bob_retry
        .join_group(&retry_invitation.welcome, b"alice-device-1")
        .expect("join with the expected inviter identity");
}
