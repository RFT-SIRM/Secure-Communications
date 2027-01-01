use sirm_mls_client::{MlsClient, MlsCredentialPin, MAX_APPLICATION_MESSAGE_BYTES, MAX_MLS_MESSAGE_BYTES};

fn established_pair() -> (MlsClient, MlsClient) {
    let mut alice = MlsClient::new(b"alice-device-1").expect("create Alice");
    let mut bob = MlsClient::new(b"bob-device-1").expect("create Bob");

    let alice_pin = alice.credential_pin().expect("export Alice credential pin");
    let bob_pin = bob.credential_pin().expect("export Bob credential pin");
    let bob_key_package = bob.create_key_package().expect("create Bob KeyPackage");
    let invitation = alice
        .create_group_and_invite(&bob_key_package, &bob_pin)
        .expect("create group and invite Bob");
    assert!(!invitation.commit.is_empty());
    bob.join_group(&invitation.welcome, &alice_pin)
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
    let alice_pin = alice.credential_pin().unwrap();
    let bob_pin = bob.credential_pin().unwrap();
    let invitation = alice
        .create_group_and_invite(&key_package, &bob_pin)
        .unwrap();
    bob.join_group(&invitation.welcome, &alice_pin)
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
    let inviter_pin = MlsCredentialPin::new(b"inviter", &[0; 32]).unwrap();
    assert!(alice
        .join_group(&[0; MAX_MLS_MESSAGE_BYTES + 1], &inviter_pin)
        .is_err());
}

#[test]
fn client_requires_a_group_before_sending() {
    let mut client = MlsClient::new(b"unjoined-client").unwrap();
    assert!(client.create_application_message(b"not joined").is_err());
    assert!(client.member_count().is_err());
}

#[test]
fn key_package_requires_matching_identity_and_signature_key() {
    let mut alice = MlsClient::new(b"alice-device-1").expect("create Alice");
    let bob = MlsClient::new(b"bob-device-1").expect("create Bob");
    let bob_pin = bob.credential_pin().expect("export trusted Bob pin");

    // A different device can claim the same BasicCredential label, but its
    // valid signature is made by a different Ed25519 key and must be rejected.
    let attacker = MlsClient::new(b"bob-device-1").expect("create label-collision attacker");
    let attacker_key_package = attacker
        .create_key_package()
        .expect("create attacker's signed KeyPackage");
    assert!(alice
        .create_group_and_invite(&attacker_key_package, &bob_pin)
        .is_err());

    // A valid KeyPackage must also fail when the expected identity label differs.
    let bob_key_package = bob.create_key_package().expect("create Bob KeyPackage");
    let wrong_label = MlsCredentialPin::new(
        b"unexpected-device",
        bob_pin.signature_public_key(),
    )
    .expect("construct wrong-label pin");
    assert!(alice
        .create_group_and_invite(&bob_key_package, &wrong_label)
        .is_err());

    // A tampered KeyPackage is rejected by OpenMLS before it can be pinned.
    let mut tampered_key_package = bob_key_package.clone();
    let last = tampered_key_package.len() - 1;
    tampered_key_package[last] ^= 0x01;
    assert!(alice
        .create_group_and_invite(&tampered_key_package, &bob_pin)
        .is_err());
}

#[test]
fn welcome_requires_matching_identity_and_signature_key() {
    let expected_alice = MlsClient::new(b"alice-device-1").expect("create expected Alice");
    let expected_alice_pin = expected_alice
        .credential_pin()
        .expect("export expected Alice pin");
    let mut impostor_alice =
        MlsClient::new(b"alice-device-1").expect("create same-label impostor");
    let mut bob = MlsClient::new(b"bob-device-1").expect("create Bob");
    let bob_pin = bob.credential_pin().expect("export Bob pin");

    // The Welcome sender's BasicCredential label is identical, but its
    // signature key is not the one pinned for Alice.
    let bob_key_package = bob.create_key_package().expect("create Bob KeyPackage");
    let forged_invitation = impostor_alice
        .create_group_and_invite(&bob_key_package, &bob_pin)
        .expect("impostor can create a cryptographically valid MLS Welcome");
    assert!(bob
        .join_group(&forged_invitation.welcome, &expected_alice_pin)
        .is_err());

    // A different, correctly pinned pair must still complete the normal flow.
    let mut alice = MlsClient::new(b"alice-device-1").expect("create fresh Alice");
    let mut bob_retry = MlsClient::new(b"bob-device-1").expect("create fresh Bob");
    let alice_pin = alice.credential_pin().expect("export fresh Alice pin");
    let bob_retry_pin = bob_retry.credential_pin().expect("export fresh Bob pin");
    let key_package = bob_retry
        .create_key_package()
        .expect("create fresh Bob KeyPackage");
    let invitation = alice
        .create_group_and_invite(&key_package, &bob_retry_pin)
        .expect("create invitation from pinned Alice and Bob");
    bob_retry
        .join_group(&invitation.welcome, &alice_pin)
        .expect("join using the expected inviter pin");
}
