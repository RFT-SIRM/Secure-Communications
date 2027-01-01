# Project Passport

## Identification

| Field | Value |
|---|---|
| Project | RFT-SIRM / Secure Communications |
| Repository | https://github.com/RFT-SIRM/Secure-Communications |
| Owner namespace | RFT-SIRM |
| Author / rights holder stated for original project material | Evgeny Zaprudnov |
| ORCID | https://orcid.org/0009-0007-8052-390X |
| Affiliation | RFT-SIRM |
| Project type | Research and software engineering |
| Public status | Public repository |
| Version | 0.2.0 (published release; 2026-12-31) |
| Current stage | Published v0.2.0 relay; experimental relay-backed MLS client, encrypted persistent sqlite profiles, and native OS credential-store key provisioning on untagged main |
| Maturity | Experimental relay-backed MLS and persistent-profile integration; native profile-key storage is experimental; authenticated identity/device lifecycle, key recovery, and independent integration audit remain open |
| Initial documentation baseline | 31 December 2026 |
| License | BUSL-1.1; see the complete LICENSE file |
| Zenodo version DOI (v0.1.0) | https://doi.org/10.5281/zenodo.25832337 |
| Zenodo version DOI (v0.2.0) | https://doi.org/10.5281/zenodo.25837363 |
| Zenodo concept DOI | https://doi.org/10.5281/zenodo.25832336 |
| Current main branch | Untagged post-release research; published v0.2.0 tag identifies the archived relay snapshot |
| Protocol decision record | docs/PROTOCOL_SELECTION.md (research baseline; no session runtime approved) |

## Purpose

Design and develop a privacy-preserving communications platform with end-to-end encrypted messaging, user-controlled local data, authenticated device identity, secure session evolution, group communication, file exchange, and separately designed real-time media.

The RFT-SIRM distinction is the planned combination of a rigorous protocol state model, bounded exact evidence objects, cryptographic protection, and explicit verification boundaries.

## Intended deliverables

- A documented threat model and protocol requirements.
- A reviewed identity, device, and key-lifecycle design.
- A reviewed one-to-one session protocol with forward secrecy and post-compromise security.
- A group-messaging design based on a conforming MLS implementation, subject to PQ interoperability.
- Encrypted file and attachment transfer.
- Separate real-time media integration.
- Formal protocol models and implementation-level conformance evidence.
- Desktop and mobile clients, plus relay services, after the protocol is established.

These are objectives, not claims of existing functionality.

## Current contents

Version 0.1.0 is the archived architecture and protocol baseline. Version 0.2.0 is the published experimental single-node relay release for bounded opaque-envelope storage and delivery, documented in [Relay Contract](RELAY.md), with operational procedures in [Operations Guide](OPERATIONS.md). Its exact source snapshot is identified by the `v0.2.0` Git tag and archived under [Zenodo version DOI 10.5281/zenodo.25837363](https://doi.org/10.5281/zenodo.25837363). Protocol and library selection constraints are recorded in [Protocol Selection](PROTOCOL_SELECTION.md). The separate two-member MLS client prototype is untagged research on `main` and is not part of the v0.2.0 archive, which remains separate from the earlier v0.1.0 tag and DOI.

## Current main-branch implementation

The relay prototype supports temporary opaque-envelope transport with SQLite storage, separated bearer capabilities, queue limits, TTL, idempotent submission, polling, acknowledgement, and mailbox revocation. The relay itself does not implement end-to-end session cryptography, user/device identity, a ratchet, forward secrecy, post-compromise security, MLS group state, or media transport. Operational usage and deployment prerequisites are documented in [Operations Guide](OPERATIONS.md).

The current `main` branch separately contains an experimental two-member MLS client built on OpenMLS 0.10.0 and the classical RFC 9420 MTI ciphersuite. It validates signed KeyPackages, compares both the BasicCredential identity label and Ed25519 signing public key against a caller-supplied `MlsCredentialPin`, performs the same comparison on the verified Welcome sender, and exchanges private application payloads. A bounded Rust HTTP adapter transports opaque MLS artifacts through the existing Python relay; a CI example verifies the exchange in both directions. A persistent-profile variant uses the upstream OpenMLS SQLite provider over SQLCipher, whole-database page encryption/authentication, transactional MLS state updates, profile locking, and restart/replay regression tests. The default `PersistentMlsClient::open` path provisions a random profile key in the platform credential store and fails closed if an existing database has no matching key or a credential remains after the database disappears. `open_with_key` remains available for an application-managed key; the environment-variable path is isolated behind the explicitly named development-only `open_with_development_key` method. The credential-store integration is not necessarily hardware-backed and does not implement key rotation, backup, recovery, or rollback detection; SQLCipher page authentication does not detect restoration of an older valid database snapshot. The client is not post-quantum, and authenticated mailbox provisioning, complete membership lifecycle, full application UI, and independent security/interoperability review remain open. This work is untagged and is not part of the v0.2.0 archive; see [MLS Client Prototype](MLS_CLIENT_PROTOTYPE.md).

## Explicit non-claims

The project does not currently claim:
- production readiness or independent security certification;
- a completed one-to-one session protocol or post-quantum group ratchet;
- anonymity or metadata invisibility;
- proof that all implementations are free of backdoors;
- FIPS 140-3 validation or other certification;
- independent cryptographic audit;
- patent or trademark registration.

## RFT-SIRM dependencies and interfaces

The intended integration points are SIRM-Security, ARITHION, SIRM-Core, SIRM-Studio, and Lean 4. Their actual capabilities and limits remain those documented in their source repositories. This project will not silently expand or overstate those capabilities.

## Governance

Original project material is attributed to Evgeny Zaprudnov, with RFT-SIRM as the project affiliation. No legal entity, company registration, organizational identifier, or postal address is asserted. External contributions are not accepted as incorporated project material until a written contribution-rights process is in place.

## Versioning and archival

Each release is identified by its versioned Git tag and GitHub Release, then archived through Zenodo. The v0.1.0 source snapshot is archived under [version DOI 10.5281/zenodo.25832337](https://doi.org/10.5281/zenodo.25832337), and v0.2.0 under [version DOI 10.5281/zenodo.25837363](https://doi.org/10.5281/zenodo.25837363). The [Concept DOI 10.5281/zenodo.25832336](https://doi.org/10.5281/zenodo.25832336) identifies the project across versions.
