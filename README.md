<h1 align="center">RFT-SIRM / Secure Communications</h1>
<p align="center">
  <sub>END-TO-END COMMUNICATIONS / POST-QUANTUM CRYPTOGRAPHY / FORMAL PROTOCOL ENGINEERING</sub>
</p>

<p align="center">
  <a href="docs/PROJECT_PASSPORT.md"><img src="docs/badges/project-status.svg" width="151" height="31" alt="Project status: architecture phase"></a>&nbsp;&nbsp;
  <a href="docs/ARCHITECTURE.md"><img src="docs/badges/e2ee-design.svg" width="151" height="31" alt="End-to-end encryption architecture target"></a>&nbsp;&nbsp;
  <a href="docs/CRYPTOGRAPHIC_PROFILE.md"><img src="docs/badges/pqc-baseline.svg" width="151" height="31" alt="Post-quantum cryptographic baseline under review"></a>&nbsp;&nbsp;
  <a href="docs/IDENTITY_AND_KEY_MANAGEMENT.md"><img src="docs/badges/device-identity.svg" width="151" height="31" alt="Device identity and lifecycle requirements"></a>&nbsp;&nbsp;
  <a href="docs/PROTOCOL_REQUIREMENTS.md"><img src="docs/badges/session-security.svg" width="151" height="31" alt="Forward secrecy and post-compromise security requirements"></a>
</p>

<p align="center">
  <a href="docs/PROTOCOL_REQUIREMENTS.md"><img src="docs/badges/group-messaging.svg" width="151" height="31" alt="Group messaging: MLS integration under evaluation"></a>&nbsp;&nbsp;
  <a href="docs/ARCHITECTURE.md"><img src="docs/badges/realtime-media.svg" width="151" height="31" alt="Real-time media: WebRTC and SFrame design"></a>&nbsp;&nbsp;
  <a href="docs/VERIFICATION_STRATEGY.md"><img src="docs/badges/formal-methods.svg" width="151" height="31" alt="Lean 4 formal protocol model planned"></a>&nbsp;&nbsp;
  <a href=".github/workflows/ci.yml"><img src="docs/badges/ci-workflow.svg" width="151" height="31" alt="Repository CI: documentation and metadata checks"></a>&nbsp;&nbsp;
  <a href="LICENSE"><img src="docs/badges/license.svg" width="151" height="31" alt="BUSL 1.1 source available license"></a>
</p>

**Project passport:** [docs/PROJECT_PASSPORT.md](docs/PROJECT_PASSPORT.md)  
**Status:** architecture and protocol requirements · pre-alpha · no usable messenger released  
**CI:** [GitHub Actions checks](https://github.com/RFT-SIRM/Secure-Communications/actions/workflows/ci.yml) — documentation, metadata, link, and SVG validation  
**License:** [BUSL-1.1](LICENSE) — source-available, not an Open Source license  
**Author:** Evgeny Zaprudnov · [ORCID 0009-0007-8052-390X](https://orcid.org/0009-0007-8052-390X) · RFT-SIRM

Secure Communications is a research and engineering project for a privacy-preserving communications platform. The intended scope includes private and group messaging, encrypted file exchange, device identity and lifecycle management, and — as separate future work — real-time audio/video and verifiable digital artifacts.

This repository starts with architecture, threat boundaries, and protocol requirements. It does **not** yet contain a working messenger, deployed relay, implemented end-to-end session protocol, production client, or independently audited cryptographic system.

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

See [Verification Strategy](docs/VERIFICATION_STRATEGY.md) for the boundaries of each integration.

## Security boundaries

- Post-quantum algorithms alone do not make a messaging protocol secure.
- A server without decryption keys can still observe some metadata and can delay, reorder, replay, or drop traffic.
- End-to-end encryption does not protect a message after an endpoint is compromised.
- Formal verification of a model does not automatically prove that a deployed program refines the model.
- No claim is made that the system is unbreakable, anonymous, independently audited, FIPS-validated, or immune to server-side manipulation.
- Sierpinski or other research graph structures are not used as cryptographic primitives or routing mechanisms without a demonstrated security or performance advantage.

The current implementation status and excluded guarantees are recorded in [Threat Model](docs/THREAT_MODEL.md).

## Development status

**Current stage: project foundation.** The initial public contents define scope, architecture, intended security properties, evidence boundaries, licensing, attribution, and the release process. Implementation has not yet started in this repository. A successful documentation commit is not a security review or a software release.

Planned gates:

1. Review and freeze protocol requirements and threat model.
2. Select reviewed cryptographic/session components; document interoperability and downgrade behavior.
3. Formalize critical protocol state transitions and invariants.
4. Implement a minimal, testable 1:1 text-message vertical slice.
5. Add multi-device and group messaging only after the 1:1 protocol is independently reviewed.
6. Add files and real-time media as separate protocol surfaces.
7. Complete security testing and independent review before any production-readiness claim.

See [CI and repository checks](docs/CI.md) for the automated validation scope.

## Citation and archival record

Citation metadata is maintained in [CITATION.cff](CITATION.cff) and [.zenodo.json](.zenodo.json). A Zenodo DOI will be added here only after a versioned GitHub Release has been successfully archived and published. DOI assignment records a version for citation; it does not certify security, originality, or legal ownership.

## Security reporting

This project is pre-alpha and must not be used for sensitive or production communications. Do not publish private keys, live exploit details, or personal data in public issues. See [SECURITY.md](SECURITY.md).

## Intellectual property

Project attribution and legal boundaries are documented in [IP and Attribution](docs/IP_AND_ATTRIBUTION.md). No patent, trademark registration, independent security audit, or regulatory certification is claimed. Do not place passport numbers, scans of identity documents, home addresses, or private account data in this public repository.

## License

Copyright © 2026 Evgeny Zaprudnov.

The Licensed Work is distributed under [Business Source License 1.1](LICENSE). BUSL-1.1 is source-available and is **not** an Open Source license. Read the complete license before using, modifying, or distributing this work.
