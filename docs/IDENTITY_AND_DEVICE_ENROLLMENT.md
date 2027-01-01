# Identity and Device Enrollment Design Record

## Status and decision boundary

**Status: design proposal; not approved for implementation.**

This record turns the existing identity and device requirements into a reviewable system design. It does not select a signature algorithm, key hierarchy implementation, authenticated key-exchange protocol, transparency service, recovery construction, wire format, or serialization library. Those choices remain gated by [Protocol Selection](PROTOCOL_SELECTION.md) and [Cryptographic Profile](CRYPTOGRAPHIC_PROFILE.md).

The design must use reviewed standards and interoperable implementations. It must not introduce a project-specific signature scheme, key agreement, ratchet, or recovery construction. Implementation work must not begin until the decisions in Section 12 are resolved.

The current `MlsCredentialPin` is a caller-supplied pair of BasicCredential identity bytes and an Ed25519 public key. It is an input to peer validation, not an Authentication Service, proof of account ownership, proof of civil identity, or device-enrollment credential.

An initial abstract state model for enrollment, revocation, request freshness, replay prevention, and trust-state transitions is machine-checked in [Identity Lifecycle Formal Model](IDENTITY_LIFECYCLE_FORMAL_MODEL.md). The model deliberately leaves the authorization policy abstract and does not approve cryptographic or runtime implementation.

## 1. Security objectives

The identity and device layer must provide:

1. **Key continuity:** a contact can detect whether a previously verified cryptographic identity has changed.
2. **Device attribution:** each approved device has a distinct cryptographic identity and lifecycle.
3. **Explicit authorization:** adding, replacing, or revoking a device requires an authenticated authorization event.
4. **No silent substitution:** a relay, directory, mailbox capability, account handle, or display name cannot substitute a key without detection.
5. **User-verifiable trust:** users have a practical out-of-band method to verify a contact's identity commitment.
6. **Auditable state change:** device-set changes are versioned, authenticated under the selected profile, and detectable by the account's other devices.
7. **No hidden recovery authority:** server-side recovery must not silently create a decryption or identity-signing capability for the service operator.

These objectives do not make a compromised endpoint trustworthy. A malicious or unlocked endpoint may expose plaintext and local secrets.

## 2. Identity layers and key separation

The architecture must keep these objects separate:

| Object | Purpose | Security boundary |
|---|---|---|
| Account handle | Human-readable routing and discovery label | Not an authentication credential |
| Account root identity | Long-term authority for account identity and device membership | Requires explicit custody, backup, rotation, and recovery rules |
| Device identity | Identifies one enrolled device | Unique per device; independently revocable |
| Device operational keys | Sign protocol messages or establish sessions where required | Scoped to an approved protocol and purpose |
| Session and group state | Protects conversations and MLS epochs | Not an account identity key |
| Verification record | Stores what a user actually checked and when | Distinguishes unknown, verified, changed, and revoked |

A display name, phone number, email address, account identifier, relay mailbox, bearer token, or key fingerprint is not proof of a real-world person. A fingerprint is only a compact identifier for key material.

The account root and device keys must not be reused as message-encryption keys, relay capabilities, or general-purpose storage keys. The exact root/device hierarchy and algorithms are intentionally unresolved.

## 3. Client-visible trust states

Clients should expose explicit trust states rather than a single ambiguous “secure” indicator:

- **Unknown:** independent verification has not been completed.
- **Verified:** the user completed the approved verification ceremony for the displayed identity commitment.
- **Changed:** a previously verified identity or device-set commitment differs from the newly presented state.
- **Revoked:** an authenticated state transition explicitly revoked the identity or device.
- **Unverifiable:** the client cannot establish freshness, authenticity, or transparency consistency.

A network lookup, successful relay delivery, successful MLS signature validation, or repeated account handle must never promote an unknown identity to verified. A changed identity must not be silently accepted or downgraded to unknown.

The UI must explain what the user verified, which devices are included, and what remains outside the verification claim.

## 4. Contact verification

The selected design should provide at least one out-of-band ceremony, such as QR comparison in person or comparison of a safety number over an independently trusted channel.

The ceremony must bind the identity commitment required by the selected protocol, not only a display name or one short device label. It should include context that prevents cross-protocol and cross-account substitution, including the protocol/profile identifier and a canonical account/device-set commitment.

The user-visible comparison must be stable and independently computed by both clients. If any compared value differs, the client must show a security-relevant warning and must not silently continue as verified.

A QR code is a transport for ceremony data, not the security protocol itself. The protocol must define freshness, transcript binding, replay behavior, and the exact statement being verified.

## 5. New-device enrollment proposal

The following is a high-level ceremony proposal, not a wire specification:

1. **Local key generation.** The new device generates its own device key material locally using the selected platform and cryptographic profile. Private key material does not leave that device during enrollment.
2. **Enrollment request.** The new device creates a fresh, single-use request binding the account context, new device public-key material, protocol/profile version, a cryptographically random nonce, and an ephemeral authenticated-channel key where required by the selected protocol.
3. **Existing-device authorization.** An already verified device scans or receives the request through an authenticated channel. The user sees the new device and account context, then explicitly approves or rejects the request.
4. **Cryptographic authorization.** The selected account-root or delegated-device authority signs an enrollment statement binding the new device to the account, request nonce, intended role, and current device-set version. The signing hierarchy remains an open decision; a device must not self-assert its own enrollment.
5. **Authenticated delivery.** The new device receives the authorization and minimum state required to join through an independently reviewed authenticated channel. The relay transports opaque data only and is not an enrollment authority.
6. **State publication and notification.** The updated device-set commitment is recorded using the selected transparency/consistency mechanism. Existing devices are notified and can detect conflicting or stale state.
7. **Completion.** The new device becomes trusted only after validating authorization, freshness, account binding, protocol version, and required transparency evidence.

An enrollment request must expire and be single-use. Rejection, timeout, malformed requests, duplicate requests, and concurrent enrollment attempts must have defined outcomes. Retrying an expired request requires a new request and nonce.

If the account root is offline, a delegated authorization model may be required. Delegation must be bounded by purpose, scope, validity, and revocation semantics. Whether one existing device can authorize new devices, or a quorum is required, remains unresolved.

## 6. Device revocation and key rotation

Revocation must be an authenticated state transition, not merely deletion of a local device label.

The selected design must specify:
- who is authorized to revoke a device;
- how a compromised or unavailable device is excluded;
- how all remaining trusted devices learn and verify the new device-set state;
- how relay mailbox capabilities and other transport credentials are invalidated;
- how one-to-one sessions and MLS group membership are re-established or updated;
- how stale, delayed, replayed, or conflicting revocation statements are handled;
- how identity-root rotation differs from routine device-key rotation.

Where MLS is used, removing a member must follow the selected MLS membership and epoch-transition rules. Updating a directory entry alone does not remove a member from an existing cryptographic group. A revoked endpoint cannot be made to forget plaintext or keys it already received.

A user must receive a visible warning when a verified contact's root identity or device-set commitment changes. The system must not silently reinterpret a new key as the previously verified identity.

## 7. Recovery and device loss

Recovery must distinguish identity recovery from message-history recovery.

The design must state:
- which account authority can be recovered;
- what user-controlled recovery material is required;
- whether an existing device or offline recovery factor is required;
- which group and session states can be restored;
- which past session secrets are deliberately not recoverable;
- how restored devices are re-enrolled and notified;
- how backup freshness and rollback are detected.

A backup must be encrypted under user-controlled recovery material and must not be stored in plaintext beside the profile database. Restoring an older valid SQLCipher snapshot must not silently roll back the trusted device set or verification state.

If every trusted device and every approved recovery factor is lost, the safe fallback may be creation of a new cryptographic identity and renewed contact verification. An unauthenticated support request or server-side account reset must not pretend to restore the previous cryptographic identity.

## 8. Key transparency and consistency

A directory that serves public keys is not sufficient by itself. The selected transparency design must define signed, versioned checkpoints; append-only or equivalent consistency properties; inclusion and consistency proofs; independent witnesses or monitors; client behavior when proofs are absent, stale, or contradictory; and a mechanism for users/devices to compare views and detect equivocation.

A relay or directory operator must not be the sole authority that decides which identity keys a client sees. Clients must fail visibly when the required consistency proof cannot be established; they must not fall back to unauthenticated key substitution.

No transparency service or log construction is selected by this record.

## 9. Relationship to MLS and relay transport

The MLS layer authenticates protocol credentials according to its configured credential and ciphersuite rules. The application still has to establish why the expected credential belongs to the intended account/device. `MlsCredentialPin` checks caller-supplied identity bytes and Ed25519 public key; the trust source for that pair remains outside the current prototype.

Relay mailbox writer/reader capabilities are transport access controls. They do not prove account ownership, device ownership, contact verification, or MLS membership. Administrator-created mailboxes in the current integration example are a test harness, not an authenticated enrollment ceremony.

Account/device authorization, the one-to-one session protocol, MLS membership policy, relay delivery, and transparency must remain separate interfaces with explicit authenticated bindings between them.

## 10. Required adversarial tests

Before implementation can be accepted, the design must be accompanied by tests for at least:
- a forged enrollment request using another account's identifier;
- replay of an expired or previously consumed enrollment nonce;
- a new device reusing an existing device identifier with a different key;
- a valid account label paired with an unexpected signing key;
- enrollment signed by an untrusted or revoked device;
- concurrent device additions based on the same stale device-set version;
- an old, valid but stale device-set snapshot;
- root-key or device-key rotation with correct user-visible change state;
- device revocation while offline messages and MLS membership changes are pending;
- a transparency service presenting conflicting views to two devices;
- recovery from a backup older than the current revocation state;
- total device loss, with and without a valid recovery factor;
- relay denial, replay, delay, reordering, and mailbox revocation during enrollment.

Tests must distinguish a rejected cryptographic statement from a network, storage, or availability failure. Error paths must not expose private keys, recovery secrets, or decrypted payloads.

## 11. Privacy and operational requirements

Enrollment and transparency must minimize unnecessary disclosure of contact graphs, IP addresses, device names, timestamps, and account handles. Device names are user-facing metadata and must not be treated as cryptographic identity.

Private keys and recovery secrets must never enter Git, issues, CI output, telemetry, crash reports, ordinary logs, or support tickets. Enrollment logs should record only the minimum non-secret audit data needed for diagnosis and consistency checks.

The threat model must be updated for the chosen enrollment, delegation, transparency, backup, and recovery model before production claims are considered.

## 12. Decisions required before implementation

The following decisions remain open and must be recorded explicitly:

1. **Cryptographic profile:** exact signature and key-agreement algorithms, parameter sets, library versions, platform support, and classical/PQ or hybrid transition rules.
2. **Root custody:** offline root, platform-backed root, delegated device authorities, or another reviewed hierarchy.
3. **Authorization policy:** whether one existing device, a quorum, or an offline recovery authority can enroll/revoke devices; required user-presence and reauthentication controls.
4. **Enrollment channel:** exact reviewed authenticated channel and transcript-binding profile for the QR or pairing ceremony.
5. **Canonical credential model:** account/device identifiers, credential schema, signed fields, versioning, domain separation, expiry, and key-rotation semantics.
6. **Contact verification:** exact fingerprint/safety-number construction, user flow, and behavior after a change.
7. **Transparency:** log construction, witnesses, monitors, checkpoint freshness, gossip, and equivocation handling.
8. **Recovery:** recovery factors, backup contents, anti-rollback state, and behavior after total device loss.
9. **MLS binding:** how the account/device credential is represented in MLS and how application trust maps to MLS credential pins.
10. **Interoperability and audit:** independent implementation test vectors, adversarial tests, and an external review scope.

No code in the current MLS prototype resolves these decisions. Approval of this design record must precede wire-format or cryptographic implementation work.

## 13. Explicit non-claims

This record does not claim that:
- an identity or enrollment protocol has been implemented;
- a particular root/device signature hierarchy has been selected;
- QR pairing alone authenticates an identity;
- a relay or key directory can authenticate users;
- the current MLS credential pin proves a person's identity;
- account recovery can restore forward secrecy or make lost devices forget prior plaintext;
- the system has key transparency, independent audit, or production-ready device lifecycle management.
