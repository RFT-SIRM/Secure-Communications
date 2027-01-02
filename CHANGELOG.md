# Changelog

All notable project changes are recorded here. Dates use ISO 8601.

## [Unreleased]

- Added idempotent MLS signing-credential rotation for persistent two-member profiles with no queued OpenMLS proposals. The new Ed25519 signer, self-update group state, profile metadata, exact Commit outbox, generation, and operation identity are committed atomically. Retries and restart recovery return the same Commit; the initiator remains blocked until the peer has processed and approved the Commit and returned a domain-separated MLS application acknowledgement binding the rotation ID, group ID, and new signing key. On the receiving profile, the durable acknowledgement obligation blocks other MLS state transitions until the exact acknowledgement ciphertext has an accepted relay-delivery receipt; this establishes queue order but does not prove peer receipt or processing. The old signing private key is removed from the active OpenMLS key store in the same SQLCipher transaction that records the authenticated peer-acknowledgement hash. Relay queue acceptance alone does not complete rotation. The BasicCredential identity label remains unchanged. This does not rotate the SQLCipher profile-encryption key or add backup/restore or anti-rollback protection.

- Added a SQLCipher-protected local MLS profile generation counter, advanced atomically with committed persistent MLS transactions; added schema-v1 to schema-v2 metadata migration and restart/rollback regression tests. The counter remains inside the database and is not an independent anti-rollback anchor.

- Added an experimental, optional Linux TSS-ESAPI transport for pre-provisioned TPM 2.0 NV counters, a read/compare/increment/read-back protocol, failure-resolution tests, and an isolated swtpm CI job. The simulator test also checks the TCG same-Name counter high-water guarantee after index deletion/redefinition; the transport is not wired into MLS persistence and does not attest physical TPM identity.

- Added an anti-rollback anchor and backup-format decision record plus an abstract Lean 4 provider contract; TPM and remote-witness backends remain unimplemented, age is only a candidate, and cross-device profile restore remains blocked by device-enrollment authorization.
- Added an abstract per-transition MLS anchor-journal model for staged state, exact anchor advancement, authenticated read-back, database publication, result release, relay acknowledgement, and fail-closed crash recovery. It is a formal protocol model only; no runtime journal or anchor integration is implemented.

- Added an unapproved persistent MLS profile lifecycle design and an abstract Lean 4 model for staged key rotation, external-anchor publication, crash recovery, backup eligibility, and stale-snapshot rejection; no runtime storage behavior changed.

- Added an abstract Lean 4 identity/device lifecycle model with checked enrollment and revocation transitions, membership-version and nonce replay guards, trust-state rules, and explicit authorization boundaries; no cryptographic protocol was selected or implemented.

- Added a non-approved identity and device enrollment design record covering contact verification, device authorization and revocation, transparency, recovery, adversarial tests, and decisions required before implementation.
- Canonicalized the persistent profile directory once before lock, keyring, and database access. This keeps SQLite `SQLITE_OPEN_NOFOLLOW` enabled while supporting parent-path aliases such as macOS `/var` to `/private/var`; added a Unix regression test for symlinked parent paths.
- Extended the relay-backed MLS example to use separate SQLCipher-persistent profiles, reopen both clients after Welcome delivery, and complete bidirectional application-message delivery after restart.
- Made native OS credential-store provisioning the default for `PersistentMlsClient::open`; isolated environment-variable key loading behind the explicitly named development-only `open_with_development_key` method.
- Added two-part MLS credential pinning: validated KeyPackages and Welcome senders must match both the expected BasicCredential identity bytes and Ed25519 signature public key. Added same-label/different-key impersonation regression tests for in-memory and persistent clients.
- Added native OS credential-store provisioning for persistent MLS profile keys, with per-profile locking, random 256-bit key generation, opaque path/identity-derived keyring account names, and fail-closed handling for missing or malformed keys on existing databases. Existing credentials are also rejected when the database has disappeared, preventing silent profile reinitialization.
- Added SQLite `SQLITE_OPEN_NOFOLLOW` protection and regression coverage for final-component database symlinks. Added persistent-profile source and test files to source-archive validation.
- Added key-lifecycle regression tests using an isolated fake credential store; documented platform backends, profile-location binding, and the remaining backup, recovery, and key-rotation boundaries.
- Added a persistent two-member MLS profile variant using the OpenMLS SQLite provider with SQLCipher whole-database page encryption, deterministic storage-key serialization, exclusive profile locking, POSIX permission checks, and transactional MLS state updates.
- Added restart/replay, profile identity-binding, concurrent-open, ciphertext tamper, and private-file-permission regression tests. Added regression coverage for encrypted database files and wrong-key rejection. Documented that the environment-key wrapper is for development and that SQLCipher page authentication does not detect rollback to an older valid database snapshot; secure physical erasure and backup/recovery remain separate concerns.
- Added a bounded Rust HTTP client for the opaque relay with loopback-only plaintext HTTP, HTTPS support, redirect suppression, request timeouts, response-size limits, strict capability and idempotency validation, and zeroizing mailbox token storage.
- Separated mailbox writer and reader capabilities into non-Clone types and added explicit administrator mailbox revocation support.
- Added a relay-backed two-member MLS example that carries a signed KeyPackage, Welcome, and bidirectional encrypted application messages through the actual Python relay; CI runs the exchange end to end on Ubuntu.
- Added an isolated two-member MLS client prototype using OpenMLS 0.10.0 and the classical RFC 9420 MTI ciphersuite, with a runnable two-party example.
- Added strict KeyPackage parsing and cryptographic validation, expected peer/inviter credential-label checks, bounded MLS wire and bidirectional application payload sizes, and tests for inbound oversize rejection, tampering, replay, identity mismatch, public control-message rejection, and two-way application-message exchange.
- Added Rust formatting, Clippy, and test workflows for Ubuntu, Windows, and macOS; documented the prototype's non-PQ profile and its identity, persistence, and Delivery Service boundaries.
- Tightened POSIX SQLite database-file validation to require exactly mode `0600`; added a regression test for owner-execute permissions.
- Synchronized the published v0.2.0 status and Zenodo DOI across the README, project passport, and release documentation.

## [0.2.0] - 2026-12-31

- Introduced an experimental, single-node store-and-forward relay for opaque client-produced binary envelopes.
- Added bounded SQLite queues with separate administrator, writer, and reader bearer capabilities; mailbox creation and revocation; TTL; idempotent enqueue; polling; acknowledgement; and bounded idempotency records.
- Added strict HTTP request framing, origin-form request-target validation, bounded query strings and payload sizes, request-body idle and total receive deadlines, capability prevalidation, duplicate JSON field rejection, and bounded request concurrency.
- Hardened SQLite storage with private POSIX parent-directory and database-file permissions, WAL/full-synchronous settings, secure deletion, and explicit schema versioning that rejects unknown future schemas.
- Added the relay contract, operator guide, threat model updates, and protocol-selection record covering Signal PQXDH/Triple Ratchet and MLS/PQ MLS standards and implementation constraints.
- Added 34 repository, storage, and HTTP regression tests, including queue limits, capabilities, TTL, revocation, idempotency, concurrent sequence allocation, slow-upload deadlines, database permissions, schema version handling, and release-asset workflow policy.
- Verified source and wheel distributions, archive contents, the installed console entry point, and the isolated wheel module entry point on seven CI configurations: Ubuntu/Python 3.11–3.15, macOS 26 Intel/Python 3.15, and Windows/Python 3.15.
- Added a weekly and push/PR-triggered CodeQL analysis workflow; CodeQL analysis completed successfully on the published release commit.
- Added a release-published workflow that verifies tag/package version alignment, rebuilds source and wheel distributions, generates SHA-256 checksums, and attaches release assets.
- Retained BUSL-1.1 and the original author, email, affiliation, and ORCID attribution.

## [0.1.0] - 2026-12-31

- Established the RFT-SIRM Secure Communications project passport and versioned architecture baseline.
- Documented the system architecture, trust boundaries, protocol requirements, identity and device lifecycle, and threat model.
- Recorded the cryptographic profile and standards watch for ML-KEM-1024, ML-DSA-87, HKDF-SHA-256, AES-256-GCM, MLS, SFrame, and hybrid TLS key agreement.
- Defined the verification strategy and the integration boundaries for ARITHION, SIRM-Core, SIRM-Security, SIRM-Studio, and Lean 4.
- Added BUSL-1.1 licensing parameters, author attribution, ORCID citation metadata, and Zenodo archival metadata.
- Added ten custom SVG badges in the RFT-SIRM visual format.
- Added repository CI for documentation, metadata, local references, SVG validation, and release-policy checks across Python 3.11, 3.12, and 3.13.
- Added the release and archival procedure and weekly Dependabot updates for GitHub Actions.
