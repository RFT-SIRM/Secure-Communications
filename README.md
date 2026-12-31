<h1 align="center">RFT-SIRM / Secure Communications</h1>
<p align="center">
  <sub>END-TO-END COMMUNICATIONS / POST-QUANTUM CRYPTOGRAPHY / FORMAL PROTOCOL ENGINEERING</sub>
</p>

<p align="center">
  <a href="docs/PROJECT_PASSPORT.md"><img src="docs/badges/project-status.svg" width="151" height="31" alt="Project status: experimental relay prototype"></a>&nbsp;&nbsp;
  <a href="docs/ARCHITECTURE.md"><img src="docs/badges/e2ee-design.svg" width="151" height="31" alt="End-to-end encryption architecture target"></a>&nbsp;&nbsp;
  <a href="docs/CRYPTOGRAPHIC_PROFILE.md"><img src="docs/badges/pqc-baseline.svg" width="151" height="31" alt="Post-quantum cryptographic baseline under review"></a>&nbsp;&nbsp;
  <a href="docs/IDENTITY_AND_KEY_MANAGEMENT.md"><img src="docs/badges/device-identity.svg" width="151" height="31" alt="Device identity and lifecycle requirements"></a>&nbsp;&nbsp;
  <a href="docs/PROTOCOL_REQUIREMENTS.md"><img src="docs/badges/session-security.svg" width="151" height="31" alt="Forward secrecy and post-compromise security requirements"></a>
</p>

<p align="center">
  <a href="docs/PROTOCOL_REQUIREMENTS.md"><img src="docs/badges/group-messaging.svg" width="151" height="31" alt="Group messaging: MLS integration under evaluation"></a>&nbsp;&nbsp;
  <a href="docs/ARCHITECTURE.md"><img src="docs/badges/realtime-media.svg" width="151" height="31" alt="Real-time media: WebRTC and SFrame design"></a>&nbsp;&nbsp;
  <a href="docs/VERIFICATION_STRATEGY.md"><img src="docs/badges/formal-methods.svg" width="151" height="31" alt="Lean 4 formal protocol model planned"></a>&nbsp;&nbsp;
  <a href=".github/workflows/ci.yml"><img src="docs/badges/ci-workflow.svg" width="151" height="31" alt="Repository CI: relay tests, packaging and repository validation"></a>&nbsp;&nbsp;
  <a href="LICENSE"><img src="docs/badges/license.svg" width="151" height="31" alt="BUSL 1.1 source available license"></a>
</p>

**Project passport:** [docs/PROJECT_PASSPORT.md](docs/PROJECT_PASSPORT.md)  
**Latest published release:** [`v0.2.0`](https://github.com/RFT-SIRM/Secure-Communications/releases/tag/v0.2.0) · 31 December 2026 · [Zenodo DOI 10.5281/zenodo.25837363](https://doi.org/10.5281/zenodo.25837363)  
**Previous baseline:** [`v0.1.0`](https://github.com/RFT-SIRM/Secure-Communications/releases/tag/v0.1.0) · [Zenodo DOI 10.5281/zenodo.25832337](https://doi.org/10.5281/zenodo.25832337)  
**CI:** [Repository checks](https://github.com/RFT-SIRM/Secure-Communications/actions/workflows/ci.yml) — Ubuntu/Python 3.11–3.15, macOS/Windows/Python 3.15 · [CodeQL security analysis](https://github.com/RFT-SIRM/Secure-Communications/actions/workflows/codeql.yml)  
**License:** [BUSL-1.1](LICENSE) — source-available, not an Open Source license  
**Author:** Evgeny Zaprudnov · [ORCID 0009-0007-8052-390X](https://orcid.org/0009-0007-8052-390X) · RFT-SIRM

Secure Communications is a research and engineering project for a privacy-preserving communications platform. The intended scope includes private and group messaging, encrypted file exchange, device identity and lifecycle management, and — as separate future work — real-time audio/video and verifiable digital artifacts.

## Design principles

1. **End-to-end confidentiality.** Relays should handle ciphertext and routing data, not message plaintext or decryption keys.
2. **User-controlled data.** Message history, local keys, and backups should remain under the user's control.
3. **Authenticated identity and devices.** A key fingerprint is not a real-world identity. Device enrolment, verification, rotation, and revocation are protocol operations.
4. **Forward-secure sessions.** A one-time key exchange is not enough. Session evolution must provide forward secrecy and post-compromise security.
5. **Explicit security state.** Replay handling, ordering, group membership, and key epochs must be represented in the protocol, not left to UI conventions.
6. **Evidence with boundaries.** Mathematical and signed artifacts must preserve their inputs, assumptions, and verification status.

## Architecture direction

- Local-first desktop and mobile clients with encrypted local storage.
- Per-user identity and per-device cryptographic identities.
- A reviewed one-to-one session protocol with forward secrecy and post-compromise security.
- MLS-based group messaging when the selected implementation and cryptographic profile are suitable and interoperable.
- Untrusted relays that store and forward encrypted envelopes.
- Separate real-time media protection using established WebRTC, SRTP, and SFrame mechanisms.
- Optional signed, typed evidence attachments using the RFT-SIRM stack.

The detailed scope is in [Architecture](docs/ARCHITECTURE.md), [Protocol Requirements](docs/PROTOCOL_REQUIREMENTS.md), [Identity and Key Management](docs/IDENTITY_AND_KEY_MANAGEMENT.md), and [Threat Model](docs/THREAT_MODEL.md).

## RFT-SIRM integration

| Project | Intended role | Current boundary |
|---|---|---|
| [SIRM-Security](https://github.com/RFT-SIRM/SIRM-Security) | Post-quantum primitives and signed/encrypted artifacts | Existing package is not a complete messaging channel, ratchet, identity system, or MLS implementation |
| [ARITHION](https://github.com/RFT-SIRM/ARITHION) | Typed exact objects and limited proof-object verification | Not a general-purpose theorem prover |
| [SIRM-Core](https://github.com/RFT-SIRM/SIRM-Core) | Deterministic task contracts and evidence classification | Does not establish the truth of arbitrary messages or external claims |
| [SIRM-Studio](https://github.com/RFT-SIRM/SIRM-Studio) | Local integration precedent | Not the remote multi-user messenger or relay |
| Lean 4 | Formal models and proofs of explicitly stated protocol properties | A model proof does not automatically prove the deployed implementation |

Protocol implementation research and dependency gates are recorded in [Protocol Selection](docs/PROTOCOL_SELECTION.md). See [Verification Strategy](docs/VERIFICATION_STRATEGY.md) for the boundaries of each integration.

## Current relay implementation

The published `v0.2.0` release adds an experimental, single-node relay for opaque binary envelopes. Its exact source snapshot is archived under [Zenodo DOI 10.5281/zenodo.25837363](https://doi.org/10.5281/zenodo.25837363), separate from the earlier `v0.1.0` architecture baseline. The `v0.2.0` tag is the reference for reproducing and citing that release. The current `main` branch may contain post-release maintenance that is not part of the archived tag.

The implementation provides bounded SQLite storage, separate administrator/writer/reader bearer capabilities, message TTL, queue quotas, idempotent submission, polling, acknowledgement, and administrative mailbox revocation. The relay stores the binary envelope without parsing or decrypting it. The API contract and limits are recorded in [docs/RELAY.md](docs/RELAY.md); [docs/OPERATIONS.md](docs/OPERATIONS.md) explains local setup, mailbox lifecycle, request examples, storage permissions, and deployment boundaries.

This is the transport foundation only. It does not implement end-to-end session encryption, key exchange, sender/device identity, a ratchet, forward secrecy, post-compromise security, MLS, or real-time media. ARITHION, SIRM-Core, SIRM-Security, and SIRM-Studio are deliberately not forced into the relay as substitutes for those missing protocol components.

## Security boundaries

- Post-quantum algorithms alone do not make a messaging protocol secure.
- A server without decryption keys can still observe some metadata and can delay, reorder, replay, or drop traffic.
- End-to-end encryption does not protect a message after an endpoint is compromised.
- Formal verification of a model does not automatically prove that a deployed program refines the model.
- No claim is made that the system is unbreakable, anonymous, independently audited, FIPS-validated, or immune to server-side manipulation.
- Sierpinski or other research graph structures are not used as cryptographic primitives or routing mechanisms without a demonstrated security or performance advantage.

The current implementation status and excluded guarantees are recorded in [Threat Model](docs/THREAT_MODEL.md).

## Development status

**Published baseline:** `v0.1.0` remains the archived architecture and protocol foundation. **Latest published release:** `v0.2.0` packages the experimental relay transport and is archived on Zenodo under DOI [10.5281/zenodo.25837363](https://doi.org/10.5281/zenodo.25837363).

Next gates:

1. Review the relay contract, deployment boundary, storage limits, and operational procedures.
2. Resolve the implementation and licensing gates in [Protocol Selection](docs/PROTOCOL_SELECTION.md), then select the concrete one-to-one session and identity components.
3. Formalize critical protocol state transitions and invariants.
4. Implement a minimal, testable 1:1 text-message vertical slice using the selected protocol.
5. Add multi-device and group messaging only after the 1:1 protocol is independently reviewed.
6. Add files and real-time media as separate protocol surfaces.
7. Complete security testing and independent review before any production-readiness claim.

See [CI and repository checks](docs/CI.md) for the automated validation scope and [Release Plan](docs/RELEASE_PLAN.md) for release gates. The 0.2.0 release is transport-only; it is not the functional end-to-end messaging alpha.

## Citation and archival record

Citation metadata is maintained in [CITATION.cff](CITATION.cff) and [.zenodo.json](.zenodo.json). The v0.1.0 source snapshot is archived on Zenodo under the [version DOI 10.5281/zenodo.25832337](https://doi.org/10.5281/zenodo.25832337). The v0.2.0 source snapshot is archived under the [version DOI 10.5281/zenodo.25837363](https://doi.org/10.5281/zenodo.25837363). The [Concept DOI 10.5281/zenodo.25832336](https://doi.org/10.5281/zenodo.25832336) identifies the project across versions. Use the version-specific DOI when citing a particular release. DOI assignment identifies an archived record; it does not certify security, originality, or legal ownership.

## Security reporting

Security reporting, vulnerability disclosure, and handling of sensitive technical information are governed by [SECURITY.md](SECURITY.md).

## Intellectual property

Project attribution and legal boundaries are documented in [IP and Attribution](docs/IP_AND_ATTRIBUTION.md). No patent, trademark registration, independent security audit, or regulatory certification is claimed. Do not place passport numbers, scans of identity documents, home addresses, or private account data in this public repository.

## License

Copyright © 2026 Evgeny Zaprudnov.

The Licensed Work is distributed under [Business Source License 1.1](LICENSE). BUSL-1.1 is source-available and is **not** an Open Source license. Read the complete license before using, modifying, or distributing this work.
