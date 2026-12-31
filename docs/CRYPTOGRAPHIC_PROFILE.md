# Cryptographic Profile and Standards Watch

## Status

This document records the cryptographic baseline and standards watch for project planning. It distinguishes the capabilities available in the RFT-SIRM components from the protocol-level choices that still require selection, interoperability evidence, and review. The current one-to-one and group protocol/library findings, including licensing and external API limits, are maintained in [Protocol Selection](PROTOCOL_SELECTION.md). The untagged `main` branch includes an experimental two-member OpenMLS client using the classical RFC 9420 MTI ciphersuite `MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519`; it is not post-quantum and is not the final one-to-one protocol selection.

## 1. Existing RFT-SIRM baseline

The current SIRM-Security repository documents the following cryptographic profile:

| Purpose | Existing SIRM-Security baseline | Reference |
|---|---|---|
| Post-quantum key encapsulation | ML-KEM-1024 | NIST FIPS 203 |
| Post-quantum digital signatures | ML-DSA-87 | NIST FIPS 204 |
| Key derivation | HKDF-SHA-256 | RFC 5869 |
| Authenticated encryption | AES-256-GCM | NIST SP 800-38D |

Their availability in SIRM-Security provides a concrete baseline for evaluating protocol composition. These parameter sets are not, by themselves, a complete session profile; the final selection remains subject to the protocol, implementation, interoperability, and review gates in this document.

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

A complete communications system additionally requires:
- identity-key authentication and change detection;
- a reviewed session protocol and message-key ratchet;
- forward secrecy and post-compromise security;
- replay, ordering, and out-of-order processing;
- device lifecycle and revocation;
- group membership and epoch state;
- secure local storage and backup/recovery;
- media-specific key management and packet protection.

SIRM-Security supplies cryptographic primitives and signed/encrypted artifact formats. Session establishment, replay-state persistence, a forward-secure ratchet, MLS group state, identity lifecycle, and WebRTC/SFrame/SRTP integration are separate protocol and application components.

## 5. One-to-one session and authentication research

Signal's PQXDH specification provides post-quantum forward secrecy for asynchronous initial key agreement, but its current published revision still relies on the discrete-log problem for mutual authentication. The revision 4 Double Ratchet reference includes SPQR and the combined Triple Ratchet design for hybrid classical/post-quantum ratcheting. Neither specification authorizes a custom implementation in this repository. The upstream implementation and licensing constraints are evaluated in [Protocol Selection](PROTOCOL_SELECTION.md).

ML-DSA-87 from SIRM-Security is not a drop-in replacement for the authentication layer of PQXDH. Any change to identity binding or signature use must be defined as a protocol profile and independently reviewed.

## 6. Group messaging and PQ transition

MLS is standardized in RFC 9420. As checked on 31 December 2026, the current post-quantum cipher-suite work is draft-ietf-mls-pq-ciphersuites-09, published on 23 December 2026. The IETF Datatracker lists it as submitted to the IESG with evaluation deferred; it remains an Internet-Draft, not a published RFC. Recheck its status and verify the selected implementation's actual interoperability before fixing a PQ MLS profile.

Standards watch:
- NIST FIPS 203 — ML-KEM: https://doi.org/10.6028/NIST.FIPS.203
- NIST FIPS 204 — ML-DSA: https://doi.org/10.6028/NIST.FIPS.204
- RFC 5869 — HKDF: https://www.rfc-editor.org/rfc/rfc5869
- NIST SP 800-38D — GCM: https://doi.org/10.6028/NIST.SP.800-38D
- RFC 9420 — MLS: https://www.rfc-editor.org/rfc/rfc9420
- RFC 9605 — SFrame: https://www.rfc-editor.org/rfc/rfc9605
- RFC 10024 — Post-Quantum Traditional (PQ/T) Hybrid Key Agreement Mechanisms for TLS 1.3: https://www.rfc-editor.org/rfc/rfc10024
- draft-ietf-mls-pq-ciphersuites-09 — ML-KEM and Hybrid Cipher Suites for MLS (23 December 2026): https://datatracker.ietf.org/doc/html/draft-ietf-mls-pq-ciphersuites-09
- PQ MLS cipher-suite draft status and IESG state: https://datatracker.ietf.org/doc/draft-ietf-mls-pq-ciphersuites/

## 7. TLS is not end-to-end encryption

Hybrid TLS key establishment protects a transport connection between its endpoints. It does not, by itself, provide end-to-end encryption between communicating users when a relay terminates TLS. Application-level E2EE remains a separate requirement.

## 8. Cryptographic selection gate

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
