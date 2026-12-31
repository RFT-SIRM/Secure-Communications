# Protocol Requirements

## Status

These are requirements for the future end-to-end session, identity, and group protocols. This document is not a wire protocol specification and does not authorize implementation of a custom cryptographic protocol. The protocol research decision and current library-selection blockers are recorded in [Protocol Selection](PROTOCOL_SELECTION.md). The separate experimental relay transport API on `main` is documented in [Relay Contract](RELAY.md); it does not define or secure client sessions. The untagged `main` branch also contains a two-member OpenMLS experiment, but it does not change the final one-to-one protocol selection or satisfy the identity, persistence, Delivery Service, and interoperability requirements below.

## 1. Security and session requirements

Any selected one-to-one protocol must provide, or explicitly document why it cannot provide:
- authenticated key establishment with a documented identity-binding process;
- forward secrecy for past messages after later compromise of long-term keys;
- post-compromise security after recovery and successful key updates;
- unique message keys and nonce-safety under the protocol's state machine;
- authenticated encryption with domain-separated associated data;
- resistance to message modification, replay, duplication, and unintended reordering;
- safe handling of delayed, duplicated, missing, and out-of-order messages;
- authenticated protocol version negotiation and downgrade resistance;
- explicit session reset and recovery semantics;
- bounded parsing, size limits, and canonical encoding rules.

A KEM provides key encapsulation. It does not define the complete message protocol, identity model, or evolving session state.

## 2. Identity and device requirements

- Each device must have its own cryptographic identity and lifecycle.
- Contacts must be able to verify identity keys out of band.
- New-device enrolment must be visible to existing trusted devices.
- Device revocation must affect future session and group authorization.
- Key changes must produce explicit security events; silent identity replacement is unacceptable.
- Recovery must not create an undocumented server-held decryption capability.
- The system must distinguish key continuity from civil identity.

## 3. Group messaging

MLS (RFC 9420) is the initial design direction. Before integration, evaluate the concrete library, interoperability profile, security properties, supported cipher suites, multi-device model, and PQ transition path.

The PQ MLS cipher-suite Internet-Draft is a draft and may change. The project must not claim standards conformance to a draft as if it were a final RFC.

Group requirements include authenticated membership changes, epoch progression, removed-member exclusion from future epochs, replay and ordering rules, sender authentication, and consistent multi-device membership state.

## 4. Relay and delivery requirements

- The relay must not need plaintext or message decryption keys.
- Transport identifiers must be opaque where practical.
- Queue expiration, retry, delivery receipt, replay handling, and deletion semantics must be specified.
- Rate limits and abuse controls must not silently weaken end-to-end security.
- The server's observable metadata must be documented.
- The protocol must tolerate relay delay, duplication, reordering, censorship, and unavailability without corrupting client security state.
- Opaque push notifications are preferred.

## 5. File and attachment requirements

File transfer must use a separate authenticated transfer context. Each chunk must be bound to the transfer identifier, chunk index, and protocol version. Resume semantics must not repeat an AEAD nonce or reuse a message key. The receiver must not publish incomplete or unauthenticated output as a successfully received file.

## 6. Real-time media requirements

Media design must distinguish:
- WebRTC connection and transport setup;
- SRTP transport protection;
- SFrame end-to-end frame protection;
- identity authentication and media key distribution.

Packet loss, jitter, congestion control, rekeying, membership changes, and metadata visibility require explicit treatment. Archival stream encryption is not a substitute for media packet protection.

## 7. Encoding and parser requirements

- Define a single canonical serialization format before signing or hashing structured envelopes.
- Reject duplicate or ambiguous fields.
- Authenticate version, sender/device context, recipient or group context, message identifier, and relevant routing-independent metadata.
- Bound envelope size, nesting, string lengths, decompression, and parser work.
- Treat all relay-delivered input as untrusted.
- Define error behavior without leaking key material or sensitive plaintext.

## 8. Privacy requirements

Document every server-visible field and every third-party recipient of metadata. Minimize retained IP, timing, recipient, contact-graph, push, telemetry, and crash-report data. Do not promise anonymity or protection against traffic analysis unless a specific mechanism and adversary model substantiate that claim.

## 9. Interoperability and cryptographic agility

Algorithm identifiers, protocol versions, and key formats must be explicit and authenticated. A transition path must be designed before an algorithm is deprecated. Downgrade behavior must fail closed where security would otherwise be reduced. “Agility” must not permit arbitrary or unauthenticated algorithm negotiation.

## 10. Verification requirements

The protocol model should cover:
- state-machine transitions and legal message acceptance;
- nonce and message-key uniqueness;
- replay and out-of-order behavior;
- key update and recovery;
- device enrolment and revocation;
- group membership and epoch updates;
- version negotiation and downgrade prevention.

Formal verification must be tied to a precise model and explicit assumptions. Implementation conformance is a separate obligation.
