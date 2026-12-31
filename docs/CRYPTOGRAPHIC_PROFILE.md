# Cryptographic Profile and Standards Watch

## Status

This is a baseline review, not a locked application cipher suite and not a complete end-to-end messaging protocol. No end-to-end session protocol is implemented in this repository.

## 1. Existing RFT-SIRM baseline

The current SIRM-Security repository documents the following cryptographic profile:

| Purpose | Existing SIRM-Security baseline | Reference |
|---|---|---|
| Post-quantum key encapsulation | ML-KEM-1024 | NIST FIPS 203 |
| Post-quantum digital signatures | ML-DSA-87 | NIST FIPS 204 |
| Key derivation | HKDF-SHA-256 | RFC 5869 |
| Authenticated encryption | AES-256-GCM | NIST SP 800-38D |

This is a useful starting point for evaluation because it is already present in the RFT-SIRM security library. It is **not yet the final Secure Communications session profile**. Do not infer that this repository already implements those algorithms or that these primitives alone provide secure messaging.

## 2. KEM, signatures, and message encryption are different functions

- ML-KEM establishes a shared secret through encapsulation and decapsulation. The application must derive purpose-specific keys and use an authenticated encryption scheme for message content.
- ML-DSA provides digital signatures. It does not encrypt a message or establish a ratcheting session.
- HKDF derives keys from secret input and context. It does not replace authenticated key establishment.
- AES-GCM provides authenticated encryption only when key and nonce requirements are satisfied. Nonce uniqueness under each key is mandatory.

The session protocol must bind identities, device context, protocol version, message type, and other relevant fields through authenticated transcript/context handling.

## 3. Parameters under evaluation

The present baseline uses ML-KEM-1024 and ML-DSA-87 in SIRM-Security. The alternative ML-KEM-768 / ML-DSA-65 pair proposed in an earlier discussion is not silently adopted here. Any change requires a recorded analysis of security level, performance, protocol compatibility, implementation availability, and deployment cost.

Security category labels describe the parameter-set classification; they are not an unconditional guarantee or a promise of an exact quantum attack cost.

## 4. Requirements not met by the existing primitives alone

A messenger additionally needs:
- identity-key authentication and change detection;
- a reviewed session protocol and message-key ratchet;
- forward secrecy and post-compromise security;
- replay, ordering, and out-of-order processing;
- device lifecycle and revocation;
- group membership and epoch state;
- secure local storage and backup/recovery;
- media-specific key management and packet protection.

The existing SIRM-Security package explicitly is not a complete secure channel, identity provider, replay database, forward-secure ratchet, MLS implementation, or WebRTC/SFrame/SRTP stack.

## 5. Group messaging and PQ transition

MLS is standardized in RFC 9420. A post-quantum MLS cipher-suite specification is being tracked as a draft. The project must verify the draft's current status and the selected implementation's actual interoperability before claiming PQ MLS conformance. A draft is not a final RFC and a library name alone does not demonstrate support.

Standards watch:
- NIST FIPS 203 — ML-KEM: https://doi.org/10.6028/NIST.FIPS.203
- NIST FIPS 204 — ML-DSA: https://doi.org/10.6028/NIST.FIPS.204
- RFC 5869 — HKDF: https://www.rfc-editor.org/rfc/rfc5869
- NIST SP 800-38D — GCM: https://doi.org/10.6028/NIST.SP.800-38D
- RFC 9420 — MLS: https://www.rfc-editor.org/rfc/rfc9420
- RFC 9605 — SFrame: https://www.rfc-editor.org/rfc/rfc9605
- RFC 10024 — Hybrid Key Exchange in TLS 1.3: https://www.rfc-editor.org/rfc/rfc10024
- PQ MLS cipher-suite draft status: https://datatracker.ietf.org/doc/draft-ietf-mls-pq-ciphersuites/

## 6. TLS is not end-to-end encryption

Hybrid TLS key establishment protects a transport connection between its endpoints. It does not, by itself, provide end-to-end encryption between communicating users when a relay terminates TLS. Application-level E2EE remains a separate requirement.

## 7. Cryptographic selection gate

Before a suite is selected, record:
- exact standard and version;
- algorithm and parameter set;
- cryptographic library and version;
- platform/backend support;
- key and nonce lifecycle;
- authenticated transcript and domain separation;
- downgrade and migration behavior;
- independent implementation review;
- interoperability tests and performance measurements.

No custom primitive or cryptographic construction is approved by this document.
