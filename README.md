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
**Experimental client:** [Two-member MLS prototype](docs/MLS_CLIENT_PROTOTYPE.md) · current `main` only, not part of published `v0.2.0`  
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

The published `v0.2.0` release adds an experimental, single-node relay for opaque binary envelopes. Its exact source snapshot is archived under [Zenodo DOI 10.5281/zenodo.25837363](https://doi.org/10.5281/zenodo.25837363), separate from the earlier `v0.1.0` architecture baseline. The `v0.2.0` tag is the reference for reproducing and citing that release. The current `main` branch may contain post-release maintenance and research increments that are not part of the archived tag.

The relay provides bounded SQLite storage, separate administrator/writer/reader bearer capabilities, message TTL, queue quotas, idempotent submission, polling, acknowledgement, and administrative mailbox revocation. It stores binary envelopes without parsing or decrypting them. The API contract and limits are recorded in [docs/RELAY.md](docs/RELAY.md); [docs/OPERATIONS.md](docs/OPERATIONS.md) explains local setup, mailbox lifecycle, request examples, storage permissions, and deployment boundaries.

The relay remains transport infrastructure only. It does not itself implement end-to-end session encryption, key exchange, sender/device identity, a ratchet, forward secrecy, post-compromise security, MLS group state, or real-time media.

## Experimental client-side MLS prototype

The current `main` branch contains a separate Rust crate, [`sirm-mls-client`](crates/sirm-mls-client), that demonstrates a two-member client-side MLS group using OpenMLS 0.10.0 and the classical RFC 9420 MTI ciphersuite. The client validates signed KeyPackages, checks both the BasicCredential identity label and Ed25519 signature public key against an application-supplied `MlsCredentialPin`, checks the selected ciphersuite, validates the Welcome sender against the same two-part pin, and exchanges authenticated private application payloads. A bounded HTTP adapter carries opaque MLS artifacts through the existing relay; a CI example verifies the complete two-way round trip against the actual Python relay. A persistent-profile variant adds SQLCipher whole-database encryption, transactional OpenMLS SQLite storage, profile locking, native OS credential-store key provisioning, and restart/replay regression tests.

This remains untagged experimental development, not a released feature. It is not post-quantum, does not replace the one-to-one Signal/PQXDH protocol evaluation, and does not yet provide profile-key rotation, backup/recovery, database anti-rollback protection, authenticated mailbox provisioning, a complete membership lifecycle, or a production-ready client. SQLCipher authenticates encrypted database pages but does not detect restoration of an older valid database snapshot. Its exact scope and limits are in [MLS Client Prototype](docs/MLS_CLIENT_PROTOTYPE.md). It is not part of the published `v0.2.0` tag or Zenodo archive.

## Security boundaries

- Post-quantum algorithms alone do not make a messaging protocol secure.
- A server without decryption keys can still observe some metadata and can delay, reorder, replay, or drop traffic.
- End-to-end encryption does not protect a message after an endpoint is compromised.
- Formal verification of a model does not automatically prove that a deployed program refines the model.
- No claim is made that the system is unbreakable, anonymous, independently audited, FIPS-validated, or immune to server-side manipulation.
- Sierpinski or other research graph structures are not used as cryptographic primitives or routing mechanisms without a demonstrated security or performance advantage.

The current implementation status and excluded guarantees are recorded in [Threat Model](docs/THREAT_MODEL.md).

## Development status

**Published baseline:** `v0.1.0` remains the archived architecture and protocol foundation. **Latest published release:** `v0.2.0` packages the experimental relay transport and is archived on Zenodo under DOI [10.5281/zenodo.25837363](https://doi.org/10.5281/zenodo.25837363). Subsequent work on `main`, including the MLS prototype, is untagged research development and is not included in that record.

Next gates:

1. Review and approve the authenticated identity and device-enrolment model, including out-of-band contact verification. The abstract Lean model covers versioned enrolment/revocation transitions and trust states; it does not select cryptographic authorization or a key hierarchy ([design](docs/IDENTITY_AND_DEVICE_ENROLLMENT.md), [formal model](docs/IDENTITY_LIFECYCLE_FORMAL_MODEL.md)).
2. Review and approve the anti-rollback and backup decision record. It distinguishes TPM NV-counter candidates from a remote witness and records why neither is implemented yet. The age v1.4 hybrid recipient is a candidate, not an approved backup profile: the age file key remains 128 bits, and passphrase mode is not a PQ KEM profile ([decision record](docs/ANTI_ROLLBACK_AND_BACKUP_DECISIONS.md)).
3. Validate the experimental Linux TPM 2.0 NV counter transport with the `swtpm` simulator and target hardware ([prototype boundary](docs/TPM2_ANCHOR_PROTOTYPE.md)). It attaches only to a pre-provisioned counter, does not authenticate physical TPM identity, and is not integrated with MLS state. Windows TBS and the independent remote witness remain separate work.
4. Refine and verify the per-transition journal/anchor protocol, including crash recovery and the externally visible commit points for MLS send, receive, KeyPackage, Welcome, and Commit operations.
5. Approve an interoperable backup security profile and device-recovery authorization before implementing backup import. A full profile snapshot contains the MLS signing private key and is not a safe device-add mechanism.
6. Integrate the client protocol with a Delivery Service for KeyPackages, Welcome, Commit, and application envelopes; complete membership policy, expiry, replay, and offline synchronization flows.
7. Finalize the one-to-one protocol decision separately; the two-member MLS experiment does not decide the Signal/PQXDH evaluation.
8. Add independent interoperability tests and an independent review of the integrated client, storage, and relay.
9. Add files and real-time media as separate protocol surfaces only after their security profiles are selected.

See [CI and repository checks](docs/CI.md) for automated validation and [Release Plan](docs/RELEASE_PLAN.md) for release gates. The 0.2.0 release remains transport-only; the current main-branch client experiment is not a functional messaging alpha.

## Citation and archival record

Citation metadata is maintained in [CITATION.cff](CITATION.cff) and [.zenodo.json](.zenodo.json). The v0.1.0 source snapshot is archived on Zenodo under the [version DOI 10.5281/zenodo.25832337](https://doi.org/10.5281/zenodo.25832337). The v0.2.0 source snapshot is archived under the [version DOI 10.5281/zenodo.25837363](https://doi.org/10.5281/zenodo.25837363). The [Concept DOI 10.5281/zenodo.25832336](https://doi.org/10.5281/zenodo.25832336) identifies the project across versions. Use the version-specific DOI when citing a particular release. DOI assignment identifies an archived record; it does not certify security, originality, or legal ownership.

## Security reporting

Security reporting, vulnerability disclosure, and handling of sensitive technical information are governed by [SECURITY.md](SECURITY.md).

## Intellectual property

Project attribution and legal boundaries are documented in [IP and Attribution](docs/IP_AND_ATTRIBUTION.md). No patent, trademark registration, independent security audit, or regulatory certification is claimed. Do not place passport numbers, scans of identity documents, home addresses, or private account data in this public repository.

## License

Copyright © 2026 Evgeny Zaprudnov.

The Licensed Work is distributed under [Business Source License 1.1](LICENSE). BUSL-1.1 is source-available and is **not** an Open Source license. Read the complete license before using, modifying, or distributing this work.
