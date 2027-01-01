# Identity and Key Management

## Status

Requirements and an unapproved design proposal. The project has not implemented an identity service, device enrolment, key transparency, recovery, or revocation mechanism. The high-level ceremony and unresolved decisions are recorded in [Identity and Device Enrollment Design](IDENTITY_AND_DEVICE_ENROLLMENT.md). No root/device key hierarchy, signature suite, or enrollment wire protocol is approved for implementation. The project has not implemented an identity service, device enrolment, key transparency, recovery, or revocation mechanism. The concrete protocol/library decision remains open under [Protocol Selection](PROTOCOL_SELECTION.md); no identity-signature suite or root/device key hierarchy is approved for implementation. The untagged MLS prototype uses BasicCredential labels and checks them against expected values supplied by the caller; this is not an Authentication Service or real-world identity proof.

## 1. Identity layers

The design must distinguish:
- the human-readable account handle;
- a cryptographic root identity controlled by the user;
- each device's cryptographic identity;
- per-session and per-group keys;
- public-key fingerprints and contact-verification state.

A handle, display name, phone number, email address, or server account identifier is not a cryptographic identity proof. A fingerprint identifies key bytes; it does not establish the real-world identity of the key holder. The PQXDH reference design itself still relies on classical discrete-log hardness for mutual authentication; post-quantum forward secrecy must not be presented as post-quantum identity authentication.

## 2. Device key boundaries

Each device should have independently revocable credentials. Long-lived root material should be protected from routine message operations and preferably kept offline or in a platform-backed secure store where available.

The protocol must specify which keys sign device statements, which keys establish sessions, which secrets are ephemeral, and which state is retained locally. A single key must not silently serve all roles.

## 3. Contact verification

Users need a clear method to authenticate contacts' identity keys, such as QR-based comparison or a safety-number comparison over a trusted channel. The UI must explain what the comparison verifies and what it does not verify.

Key changes must be surfaced as security-relevant events. The client must not automatically suppress or silently accept a changed identity key.

## 4. Device enrolment

A new device must be authorized by an existing trusted device or by a separately specified recovery process. The enrolment protocol must:
- authenticate the authorizing device;
- bind the new device key to the user's identity;
- notify the user's existing devices;
- provide a revocation path;
- avoid sending plaintext keys to the relay;
- define what happens when all existing devices are lost.

QR transfer is a user interface for a cryptographic ceremony; it is not itself the security protocol.

## 5. Rotation and revocation

The design must define:
- identity-key rotation;
- device-key rotation;
- compromised-device revocation;
- stale-session invalidation;
- group membership consequences;
- re-establishment of trust after revocation;
- signed and auditable state transitions.

A revoked device must not be able to authorize future membership or receive newly established keys. Previously received plaintext cannot be remotely erased from a device that has already seen it.

## 6. Key transparency

A transparency design must specify signed checkpoints, append-only or equivalent consistency properties, witnesses or monitors, and client verification rules. A server-provided fingerprint list without independent consistency checking is not sufficient to prevent equivocation.

No key-transparency system is currently selected or implemented.

## 7. Backup and recovery

Backups must be encrypted under user-controlled recovery material. The recovery design must state which data is recoverable and which past session secrets are deliberately not recoverable. Syncing message history must not silently recreate forward secrecy or post-compromise security violations.

Recovery phrases, private keys, and backup secrets must never be placed in Git, public issue trackers, CI logs, analytics, or ordinary support tickets.

## 8. Delivery and availability

Identity and key distribution must continue to be secure when relays are offline, malicious, or inconsistent. Clients must fail visibly when trust information cannot be verified; they must not fall back to unauthenticated key substitution.
