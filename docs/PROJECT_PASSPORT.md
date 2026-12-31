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
| Version | 0.1.0 |
| Current stage | Architecture and protocol baseline (v0.1.0 release) |
| Maturity | Versioned project foundation |
| Initial documentation baseline | 31 December 2026 |
| License | BUSL-1.1; see the complete LICENSE file |
| Zenodo version DOI (v0.1.0) | https://doi.org/10.5281/zenodo.25832337 |
| Zenodo concept DOI | https://doi.org/10.5281/zenodo.25832336 |
| Current main branch | Experimental opaque relay prototype; unreleased 0.2.0.dev0 |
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

Version 0.1.0 is the archived architecture and protocol baseline. The subsequent unreleased main-branch increment adds an experimental single-node relay for bounded opaque-envelope storage and delivery, documented in [Relay Contract](RELAY.md). The protocol/library evaluation is recorded in [Protocol Selection](PROTOCOL_SELECTION.md); no client session engine is integrated. The package version is 0.2.0.dev0; it is not part of the v0.1.0 Git tag or Zenodo archive.

## Current main-branch implementation

The relay prototype supports temporary opaque-envelope transport with SQLite storage, separated bearer capabilities, queue limits, TTL, idempotent submission, polling, acknowledgement, and mailbox revocation. It does not implement end-to-end session cryptography, user/device identity, a ratchet, forward secrecy, post-compromise security, MLS, or media transport. Operational usage and deployment prerequisites are documented in [Operations Guide](OPERATIONS.md).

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

Each release is identified by its versioned Git tag and GitHub Release, then archived through Zenodo. The v0.1.0 source snapshot is archived under the [version DOI](https://doi.org/10.5281/zenodo.25832337); the [Concept DOI](https://doi.org/10.5281/zenodo.25832336) identifies the project across versions.
