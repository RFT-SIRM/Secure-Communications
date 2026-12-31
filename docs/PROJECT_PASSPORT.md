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
| Current stage | Architecture and protocol requirements |
| Maturity | Pre-alpha; no working messenger released |
| Initial documentation baseline | 31 December 2026 |
| License | BUSL-1.1; see the complete LICENSE file |
| Zenodo DOI | Not yet assigned |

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

The initial repository baseline contains documentation, license and citation metadata, and ten status badges. It does not contain application source code, a deployed service, or a functioning protocol implementation.

## Explicit non-claims

The project does not currently claim:
- a secure or usable messenger;
- end-to-end encryption implemented in this repository;
- a completed post-quantum ratchet or group protocol;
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

Each published software or documentation baseline will use an immutable Git tag and a GitHub Release. The exact release artifact will then be archived through Zenodo. The version-specific DOI and the concept DOI will be added to this passport after Zenodo confirms publication.
