# Protocol Selection Record

**Record:** SC-ADR-001  
**Date:** 2026-12-31  
**Status:** Research decision; no production end-to-end protocol implementation is approved by this record  
**Scope:** One-to-one sessions, group messaging, and cryptographic implementation dependencies

## 1. Decision summary

Secure Communications will not implement a bespoke session protocol or compose primitives into a new ratchet.

The protocol research baselines are:

- **One-to-one:** evaluate Signal PQXDH followed by the revision 4 Double Ratchet design, including its Triple Ratchet / Sparse Post-Quantum Ratchet path, as the leading protocol reference.
- **Groups:** use MLS as standardized by RFC 9420, with RFC 9750 as the application-architecture reference. A post-quantum MLS suite is not selected until its specification, code points, implementation, and interoperability are stable.
- **Identity:** keep account identity, user-controlled root identity, device credentials, contact verification, session keys, and group epoch secrets as separate protocol roles. No key hierarchy or identity-signature suite is approved yet.
- **Implementation:** no candidate library is approved as a production dependency. The relay remains an opaque transport service and does not create, inspect, or derive session keys.

This is an explicit hold on production protocol selection, not permission to improvise a replacement.

## 2. One-to-one protocol evaluation

### 2.1 Reference design

Signal's PQXDH specification describes asynchronous authenticated key establishment and states that it provides post-quantum forward secrecy. The current published PQXDH revision still relies on the discrete-log problem for mutual authentication. PQ confidentiality and post-quantum identity authentication therefore must not be conflated.

The Signal Double Ratchet specification, revision 4 dated 4 November 2025, describes the classical Double Ratchet, the Sparse Post-Quantum Ratchet (SPQR), and the combined Triple Ratchet. The Triple Ratchet combines a classical Double Ratchet state and a post-quantum ratchet state to derive message keys. The selected SCKA construction, state persistence, skipped-message handling, and key deletion rules remain security-critical.

The published reference documents are:

- [Signal PQXDH specification](https://signal.org/docs/specifications/pqxdh/)
- [Signal Double Ratchet, revision 4](https://signal.org/docs/specifications/doubleratchet/)

### 2.2 Implementation and licensing findings

The official signalapp/libsignal repository contains a PQXDH implementation in Rust, but its README says the supported libraries are Java, Swift, and TypeScript and explicitly says use outside Signal is unsupported. Its PQXDH source is marked pub(crate), not a stable public application API. The repository is licensed under AGPL-3.0-only.

Signal's separate [SparsePostQuantumRatchet](https://github.com/signalapp/SparsePostQuantumRatchet) repository provides an SPQR/ML-KEM Braid Rust implementation that produces message keys; it is not a complete messaging protocol. It is also AGPL-3.0. Its README describes machine verification of panic freedom and finite-field arithmetic plus ProVerif models; those scoped results are not a security audit of a complete messaging application.

References:

- [libsignal implementation and usage policy](https://github.com/signalapp/libsignal)
- [libsignal PQXDH source](https://github.com/signalapp/libsignal/blob/main/rust/protocol/src/pqxdh.rs)
- [SPQR implementation, verification scope, and license](https://github.com/signalapp/SparsePostQuantumRatchet)

### 2.3 Decision

PQXDH + Triple Ratchet remains the leading one-to-one protocol reference for further evaluation. Neither libsignal nor SPQR is added as a dependency in this release. Before reconsidering them, the project requires:

1. a documented license-compatibility decision for the BUSL-1.1 project;
2. a supported, versioned external API or an independently maintained integration boundary;
3. a pinned upstream release/commit and reproducible build;
4. protocol test vectors and two-party interoperability tests;
5. state persistence, recovery, skipped-key expiry, replay, and device-lifecycle tests;
6. an independent review of the integrated composition and deployment.

The Signal PQXDH authentication caveat must remain visible in any future identity design. ML-DSA-87 from SIRM-Security is not substituted into PQXDH by simply adding a signature; any hybrid identity-binding change would itself require a specified and reviewed protocol.

## 3. Group protocol evaluation

### 3.1 Standard baseline

[RFC 9420](https://www.rfc-editor.org/rfc/rfc9420) specifies MLS group key establishment and is an IETF Standards Track RFC. It provides asynchronous group key establishment with forward secrecy and post-compromise security for groups from two to thousands of clients.

[RFC 9750](https://www.rfc-editor.org/rfc/rfc9750) describes the architecture for using MLS in a secure group messaging service. It is Informational, and it makes clear that authentication, delivery, privacy, and other application infrastructure remain outside the MLS wire protocol.

### 3.2 Library evaluation

- [OpenMLS](https://github.com/openmls/openmls) is a Rust implementation of RFC 9420. Its currently documented supported ciphersuites are X25519/Ed25519, P-256, and X25519/ChaCha20-Poly1305; those are classical suites, not the PQ MLS draft suites.
- [mls-rs](https://github.com/awslabs/mls-rs) is another Rust implementation of RFC 9420. Its documentation lists OpenSSL, AWS-LC, and RustCrypto providers. Its published security notice says it has been checked for RFC 9420 conformance but has not received a full third-party security audit.

Neither fact alone makes a library unsuitable; both are reasons to evaluate the exact release, crypto provider, supported platforms, persistence model, and review status before choosing it.

### 3.3 Post-quantum MLS status

As checked on 31 December 2026, the latest IETF work is [draft-ietf-mls-pq-ciphersuites-09](https://datatracker.ietf.org/doc/draft-ietf-mls-pq-ciphersuites/), published 23 December 2026. The Datatracker lists it as an Active Internet-Draft, submitted to the IESG with evaluation deferred; IANA actions remain listed. It is not a published RFC. Provisional code points or a library-specific experimental suite must not be presented as interoperable final MLS cipher suites.

References:

- [RFC 9420 — MLS Protocol](https://www.rfc-editor.org/rfc/rfc9420)
- [RFC 9750 — MLS Architecture](https://www.rfc-editor.org/rfc/rfc9750)
- [OpenMLS supported ciphersuites](https://github.com/openmls/openmls)
- [mls-rs security notice](https://docs.rs/crate/mls-rs/latest)
- [PQ MLS draft-09 and current IETF status](https://datatracker.ietf.org/doc/draft-ietf-mls-pq-ciphersuites/)

### 3.4 Decision

MLS is the group-protocol standards baseline. No production runtime profile or PQ cipher suite is selected by this record. A production PQ group profile is blocked on stable standardization, assigned identifiers, implementation support, interoperation between independent stacks, and security review. A classical RFC 9420 suite may be evaluated for a separate explicitly classical test profile, but it must not be labelled post-quantum.

## 4. Identity and device-key boundary

The protocol must distinguish:

1. a human-readable account handle;
2. a user-controlled root identity;
3. each enrolled device identity and signing credential;
4. protocol-specific signed prekeys and KEM prekeys;
5. one-to-one session state and message keys;
6. MLS credential, group state, and epoch secrets;
7. recovery material and encrypted backup keys.

One key must not silently serve all roles. The relay's administrator/writer/reader bearer tokens are transport capabilities and are not user or device identities. A fingerprint is a key identifier, not proof of a real-world identity.

No user/device identity signature suite, key-transparency service, enrolment ceremony, revocation protocol, secure-storage backend, or recovery protocol is approved in this release. Those designs must be bound to the selected session/group protocols rather than invented independently.

## 5. Architecture boundary

The Python relay remains protocol-agnostic:

- it accepts bounded opaque binary envelopes;
- it does not parse cryptographic fields or accept client public keys as authenticated identity;
- it does not issue protocol credentials or signed prekeys;
- it does not maintain session ratchet or MLS group state;
- relay sequence numbers are transport ordering only.

A future client cryptographic engine should have its own explicit language/runtime boundary and conformance tests. The Python relay must not grow a second cryptographic implementation merely to keep the application in one language.

## 6. Release implications

The 0.2.0 artifact is limited to an experimental relay-transport release. It must not be described as a functional end-to-end messaging alpha, a secure messenger, or a post-quantum messaging implementation.

A later functional messaging alpha requires an approved implementation profile, device identity/key lifecycle, client-side session/group state, end-to-end interoperability tests, persistence/recovery tests, and an independent review of the integrated protocol. Production use requires a separate security review and deployment assessment.

## 7. Post-v0.2.0 MLS client experiment

The untagged `main` branch contains an isolated Rust crate, `crates/sirm-mls-client`, using OpenMLS 0.10.0. It demonstrates an experimental two-member RFC 9420 group with the classical MTI ciphersuite `MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519` and a bounded HTTP adapter that carries opaque MLS messages through the existing relay.

This implementation is deliberately scoped as a client-integration experiment:

- it does not enable OpenMLS's `draft-ietf-mls-pq-ciphersuites` feature and does not claim PQ confidentiality or PQ authentication;
- it validates incoming KeyPackage signatures and protocol constraints before use;
- it requires an `MlsCredentialPin` containing both the expected BasicCredential identity bytes and Ed25519 signing public key for KeyPackages and Welcome senders; the pin must come from a trusted caller-side source, and the prototype does not implement the Authentication Service or contact-verification ceremony;
- the in-memory `MlsClient::new` provider remains available for isolated tests; a separate `PersistentMlsClient` variant uses the upstream OpenMLS SQLite storage provider over SQLCipher, with deterministic JSON key/value serialization, whole-database page encryption/authentication, transactional group-state updates, and an exclusive per-profile lock;
- `PersistentMlsClient::open` uses the native operating-system credential store by default (macOS Keychain, Windows Credential Manager, or Linux Secret Service) to provision and retrieve a random 256-bit profile key; its opaque account identifier is derived from the canonical profile path and identity label, and the per-profile lock is acquired before key lookup or creation;
- when an existing database has no matching credential-store entry, the stored key is malformed, or a credential exists without its database, opening fails closed rather than replacing the key or initializing a new profile; an orphaned credential after an interrupted first initialization requires explicit cleanup; moving a profile directory changes its keyring account identifier and requires application-managed migration;
- `PersistentMlsClient::open_with_system_keyring` remains an explicit alias for the native credential-store path; `open_with_key` remains available for an application-supplied key, while only `open_with_development_key` reads `SIRM_MLS_STORAGE_KEY_HEX` and is not a protected key store;
- the OS credential store is not necessarily hardware-backed; SQLCipher authenticates modified pages but does not detect rollback to an older valid database snapshot. Key rotation, backup, restore, and recovery remain unimplemented;
- no backup, restore, key rotation, key recovery, or device-loss workflow is implemented; WAL, filesystem snapshots, and copied databases may retain previous ciphertext;
- the Rust relay adapter transports opaque MLS artifacts through the existing relay, and the CI example exercises a two-member exchange. Its administrator-provisioned mailboxes are a test harness, not an authenticated user/device enrollment service;
- offline KeyPackage discovery, full Delivery Service behavior, complete proposal/commit authorization, and independent interoperability/security review remain open;
- it is not part of the published `v0.2.0` tag or Zenodo archive.

OpenMLS is MIT-licensed, so the pinned library is compatible with this repository's source-available distribution model. Version 0.10.0 includes upstream fixes for the October 2026 advisories GHSA-gc79-23g3-8g52, GHSA-p276-g3f3-wwgh, and GHSA-94v4-rg25-x625. This upstream remediation does not constitute an audit of this integration.

This experiment does not approve MLS as a replacement for the one-to-one Signal/PQXDH protocol research baseline, nor does it satisfy the functional messaging alpha gate. The experiment's exact code and limitations are documented in [MLS Client Prototype](MLS_CLIENT_PROTOTYPE.md).

## 8. Revisit conditions

Revisit this record when one or more of the following becomes true:

- a supported, license-compatible Signal-compatible protocol implementation is available for the chosen client runtime;
- a stable and interoperable PQ MLS RFC and compatible implementation are available;
- a separately reviewed protocol profile is approved for the exact identity, device, and key lifecycle;
- two independent client implementations pass the same protocol test vectors and interoperability suite.
