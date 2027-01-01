use sirm_mls_client::MlsClient;
use std::error::Error;

fn main() -> Result<(), Box<dyn Error>> {
    let mut alice = MlsClient::new(b"alice-device-1")?;
    let mut bob = MlsClient::new(b"bob-device-1")?;

    // In a deployed client, Bob's signed KeyPackage is obtained from an
    // authenticated directory. The trusted expected label must come from
    // a separate contact-verification or identity service.
    let alice_pin = alice.credential_pin()?;
    let bob_pin = bob.credential_pin()?;
    let bob_key_package = bob.create_key_package()?;
    let invitation = alice.create_group_and_invite(&bob_key_package, &bob_pin)?;

    // This initial group has no pre-existing remote members, so Alice has
    // already merged the Commit locally. For an existing group, the Commit
    // would also have to be delivered to every current member.
    let _commit_for_existing_members = invitation.commit;
    bob.join_group(&invitation.welcome, &alice_pin)?;

    let alice_ciphertext = alice.create_application_message(b"Hello from Alice")?;
    let bob_plaintext = bob.process_application_message(&alice_ciphertext)?;
    println!("Bob received: {}", String::from_utf8(bob_plaintext)?);

    let bob_ciphertext = bob.create_application_message(b"Hello from Bob")?;
    let alice_plaintext = alice.process_application_message(&bob_ciphertext)?;
    println!("Alice received: {}", String::from_utf8(alice_plaintext)?);

    Ok(())
}
