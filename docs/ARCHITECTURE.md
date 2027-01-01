# Architecture

## 1. Status and design rule

This document describes the target architecture. The published `v0.2.0` release contains the experimental single-node opaque-envelope relay. The current untagged `main` branch additionally contains an isolated two-member MLS client prototype. Neither increment is a complete messaging application or production security boundary.

The governing rule is to use reviewed standards and implementations wherever possible. A bespoke cryptographic protocol or primitive is out of scope unless an external security review establishes a specific need.

## 2. Logical system

The intended system is divided into independently reviewable planes:

1. Client and local-data plane.
2. Identity and device-trust plane.
3. One-to-one session protocol.
4. Group messaging protocol.
5. Relay and offline-delivery plane.
6. Attachment and file-transfer plane.
7. Real-time media plane.
8. RFT-SIRM evidence plane.
9. Operational, update, and transparency plane.

The planes share authenticated identifiers and versioned envelopes, but they must not share security assumptions implicitly.

## 3. Client and local-data plane

Clients are expected to own:
- plaintext composition and rendering;
- local message history and search indexes;
- device private keys and session state;
- contact-verification state;
- encrypted local attachments and user-controlled backups;
- safety notifications for identity changes and protocol failures.

Local storage must be encrypted at rest using platform-appropriate, reviewed mechanisms. Key material must not be stored in source code, telemetry, crash reports, ordinary logs, or unencrypted backups.

A client must not mark a message as authenticated or verified merely because it was delivered by a relay.

## 4. Identity and device-trust plane

A user's long-term identity and each device's cryptographic identity are distinct concepts. The architecture must support:
- independently identifiable devices;
- explicit contact verification, including QR or safety-number comparison;
- adding a device through an authenticated existing-device flow or a carefully specified recovery ceremony;
- device revocation and key rotation;
- visible warnings when a trusted identity or device set changes;
- a transparency mechanism for signed key-state checkpoints, with a defined consistency and witness model.

A fingerprint is a compact identifier for a key. It is not proof of a person's civil identity. Identity recovery must not introduce a silent server-held decryption key.

See [Identity and Key Management](IDENTITY_AND_KEY_MANAGEMENT.md) and the unapproved [Identity and Device Enrollment Design](IDENTITY_AND_DEVICE_ENROLLMENT.md). Persistent profile key rotation, backup, restore, and rollback boundaries are separately recorded in the unapproved [Persistent MLS Profile Lifecycle design](PERSISTENT_PROFILE_LIFECYCLE.md); its abstract state machine is not a storage implementation. The platform anchor candidates, checkpoint contract, and backup-format limitations are recorded in [Anti-Rollback Anchor and Backup Format Decision Record](ANTI_ROLLBACK_AND_BACKUP_DECISIONS.md). A full-profile backup includes device signing material and cannot be used as device enrolment.

## 5. One-to-one session plane

One-to-one messaging requires a reviewed session protocol that supports:
- authenticated key establishment;
- forward secrecy;
- post-compromise security;
- message-key evolution;
- nonce uniqueness and authenticated associated data;
- explicit replay, duplication, ordering, and out-of-order handling;
- session reset and re-establishment rules;
- downgrade resistance and version negotiation.

The final one-to-one session protocol has not yet been selected. ML-KEM key establishment by itself is not a ratchet and does not provide forward secrecy for every subsequent message. Do not implement a project-specific ratchet before the protocol-selection review. The two-member MLS prototype is an implementation experiment for the group-protocol baseline, not a substitute for the one-to-one protocol decision.

## 6. Group messaging plane

The initial standards direction is MLS (RFC 9420) rather than a new group protocol. The selected implementation must be evaluated for:
- supported cipher suites and PQ key establishment;
- member add/remove and epoch-update behavior;
- sender authentication and membership authorization;
- forward secrecy and post-compromise security;
- multi-device membership semantics;
- interoperability and downgrade behavior.

The PQ MLS cipher-suite work is tracked as an evolving specification, not treated as a final RFC merely because a draft exists. The experimental two-member client prototype integrates OpenMLS 0.10.0 with the classical MLS MTI ciphersuite and an HTTP adapter to the existing opaque relay. It compares both the credential label and Ed25519 signing public key against an application-supplied `MlsCredentialPin` for incoming KeyPackages and Welcome senders; this is a key pin, not an implemented Authentication Service or proof of a real-world identity. It does not enable the PQ ciphersuite draft feature. An untagged persistent-profile variant uses the upstream SQLite provider over SQLCipher, with whole-database page encryption/authentication and transactionally coupled group-state updates. The default `PersistentMlsClient::open` path provisions and retrieves its profile key through the native OS credential store; `open_with_key` remains available for an application-managed key, and the explicitly named `open_with_development_key` method is the only environment-variable path. Keyring integration does not provide key rotation, backup, recovery, or rollback detection. SQLCipher detects modified pages but not rollback to an older valid database snapshot, so backup/snapshot lifecycle remains a trusted component. The prototype is not a post-quantum messaging implementation or a production group stack.

## 7. Relay and offline-delivery plane

Relays are transport infrastructure, not trusted plaintext processors. They should receive encrypted envelopes and only the routing data required to deliver them.

The relay may:
- accept, queue, route, and expire ciphertext;
- enforce size and rate limits;
- return delivery receipts that are cryptographically bound where appropriate;
- reject malformed or unauthenticated transport requests without decrypting payloads.

The relay must not receive client message keys or plaintext by design. It remains able to deny service, censor, delay, reorder, replay, or drop traffic, and may observe source network addresses, delivery timing, envelope sizes, and routing relationships. The design must document exactly which metadata is visible.

Push notifications should be opaque and avoid message content, contact names, or other sensitive plaintext.

The current relay implementation is a bounded SQLite store-and-forward service. It uses separate administrator, writer, and reader bearer capabilities; bounded binary envelope sizes and queue quotas; message expiry; idempotency records; polling and acknowledgement; and administrator mailbox revocation. Its exact API contract is documented in [Relay Contract](RELAY.md).

The relay accepts opaque bytes and does not decrypt or authenticate message contents. Its bearer capabilities are transport access controls, not user/device identities. The implementation is single-node and does not provide the selected end-to-end session protocol, forward secrecy, post-compromise security, or resistance to an actively malicious relay. A central relay is not automatically a single point for plaintext compromise, but it can remain a single point of availability and metadata concentration. The untagged main branch now includes an experimental Rust adapter that carries MLS wire artifacts over the relay API; the integration example is not a complete mailbox-enrolment, durable-state, or multi-device design. Decentralized routing is not assumed to be a security improvement and is not part of the current design baseline.

## 8. Attachments and file transfer

File transfer is a separate protocol surface. It requires:
- a fresh transfer context and authenticated binding to the conversation;
- authenticated chunk encryption and unambiguous chunk ordering;
- integrity protection for the complete object and its manifest;
- interrupted-transfer and resume semantics that do not reuse nonces;
- size limits, content-type handling, and safe temporary-file publication;
- key deletion and retention policies.

The SIRM-Security stream container is currently an archival ordered-stream format. It does not provide a real-time media transport, a messaging ratchet, or forward secrecy for a long-lived recipient KEM key. It must not be represented as the finished file-transfer or live-media protocol without a separate design and review.

## 9. Real-time media

Voice and video require a distinct media transport and key-management integration. The current standards direction is:
- WebRTC for real-time session establishment and transport;
- SRTP for RTP transport protection;
- SFrame for end-to-end protection of encoded media frames;
- a separately reviewed group or pairwise key-management protocol.

SFrame does not, by itself, hide all metadata or establish every sender-identity property. Media signaling and key distribution are separate from media encryption. No WebRTC, SRTP, or SFrame implementation is included here.

## 10. RFT-SIRM evidence layer

The evidence layer is optional and must remain separate from ordinary messaging.

- SIRM-Security may provide standardized cryptographic primitives and byte-preserving signatures for supported artifacts.
- ARITHION may verify only the proof-object calculus and exact computation domains that its specification actually supports.
- SIRM-Core may classify supported computation and verification outcomes. Its evidence labels must not be generalized to arbitrary message truth.
- Lean 4 may formalize protocol state transitions and invariants.
- SIRM-Studio is a local integration precedent, not a remote messaging server.

A valid signature proves that signed bytes were signed by the key corresponding to the verified public key under the assumed key-authentication process. It does not establish that the signed claim is true.

## 11. Operational and update plane

Future clients need signed update metadata, a reproducible build process, dependency pinning, release provenance, rollback protection, and a documented response to compromised release keys. These are security requirements, not optional packaging polish.

## 12. Explicitly rejected assumptions

- No Sierpinski graph routing or cryptographic primitive is assumed.
- No server-side plaintext processing is required for basic message delivery.
- No central identity provider is assumed to be an authority over user identity.
- No single KEM exchange is described as a complete forward-secure chat protocol.
- No formal proof is described as proof of the complete deployed system without an implementation-refinement argument.
