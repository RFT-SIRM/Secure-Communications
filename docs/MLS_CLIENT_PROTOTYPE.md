# Experimental two-member MLS client prototype

## Purpose and status

This post-v0.2.0 development increment introduces an isolated, standards-based client-side MLS prototype. It is a standalone Rust crate at `crates/sirm-mls-client`, built on OpenMLS 0.10.0 and the MLS protocol specified by RFC 9420. It demonstrates end-to-end protected application messages inside a two-member MLS group, but it does not yet constitute the approved one-to-one Signal/PQXDH session profile or a complete messaging client.

The prototype creates a two-member MLS group, validates the incoming KeyPackage signature and protocol profile, and checks both its BasicCredential identity bytes and Ed25519 signature public key against an independently supplied `MlsCredentialPin`. It applies the same two-part comparison to the verified Welcome sender before importing the group, then encrypts/authenticates application messages in both directions. A separate bounded Rust HTTP adapter submits and polls opaque envelopes through the existing relay; the CI integration example sends the KeyPackage and Welcome through a locally started instance of the actual Python relay, closes and reopens both SQLCipher profiles, and then completes the encrypted application-message exchange in both directions. A persistent-profile variant stores OpenMLS state in SQLCipher-encrypted SQLite pages, uses deterministic JSON serialization for OpenMLS lookup keys and values, and commits MLS state transitions transactionally. This remains an implementation increment, not a change to the final one-to-one protocol decision recorded in [Protocol Selection](PROTOCOL_SELECTION.md).

This is experimental code. It is not a functional messenger, a production-ready E2EE client, or an independently audited integration.

## Exact cryptographic profile

The prototype pins OpenMLS 0.10.0 and its matching 0.7.0 support crates. The selected ciphersuite is:

`MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519`

This is the classical RFC 9420 mandatory-to-implement ciphersuite: X25519 key agreement, AES-128-GCM authenticated encryption, SHA-256, and Ed25519 signatures. It is **not post-quantum**.

The `draft-ietf-mls-pq-ciphersuites` feature is intentionally disabled. OpenMLS 0.10.0's release notes describe its experimental PQ ciphersuites as following draft-08, whereas the current IETF document as checked on 31 December 2026 is draft-09. These draft versions are not treated as interoperable final standards. No PQ MLS claim is made by this prototype.

## OpenMLS version and security review

OpenMLS is published under the MIT license. Version 0.10.0 includes upstream fixes for the October 2026 advisories GHSA-gc79-23g3-8g52 (unbounded extension recursion), GHSA-p276-g3f3-wwgh (rejected messages advancing sender ratchets), and GHSA-94v4-rg25-x625 (removed members reappearing after certain external commits). The package is pinned exactly to avoid silently selecting an older vulnerable release.

The upstream security review status and vulnerability remediation must be evaluated against the exact pinned release. The repository's own CodeQL and Rust CI results do not replace an independent protocol/application review.

## What the code currently does

- Generates a separate Ed25519 signing key pair and BasicCredential for each local test client.
- Generates a signed MLS KeyPackage for the joining client and parses it into OpenMLS's untrusted input type before validating its signature, protocol version, and ciphersuite.
- Compares both the validated peer credential label and its Ed25519 signature public key with a caller-supplied `MlsCredentialPin` obtained from an independently trusted contact/directory layer.
- Creates a group and adds the joining client's KeyPackage.
- Serializes a Commit for delivery to existing members and a Welcome for the joining member.
- Stages the Welcome, checks both the verified sender credential label and Ed25519 signature public key against the expected inviter pin, then joins the new client and enables the Ratchet Tree Extension.
- Encrypts and authenticates private application messages with OpenMLS; public MLS wire messages and control contents are not accepted as application payloads.
- Rejects malformed, oversized, tampered, and replayed application messages.
- Bounds MLS wire messages to 256 KiB and enforces the 128 KiB application payload limit on both send and receive, leaving room below the relay's 256 KiB envelope limit.

The Rust CI workflow runs format checks, Clippy, the tests, and the runnable two-member example on Ubuntu, Windows, and macOS.

## Important gaps and security boundaries

### Credential pins require an external trust anchor

A BasicCredential contains an identity byte string and a signature public key, but the MLS protocol does not define an authentication service that binds the label to a real person or device. OpenMLS verifies the KeyPackage and Welcome signatures; that proves possession of the corresponding signing keys, not that a key belongs to the person named by a credential label.

The client therefore requires an `MlsCredentialPin` containing both the exact BasicCredential identity bytes and the 32-byte Ed25519 signing public key. `create_group_and_invite` checks both values in the validated KeyPackage leaf. `join_group` checks both values in the verified Welcome sender leaf before importing the group. Reusing a legitimate label with a different signing key is rejected at both boundaries. `MlsClient::credential_pin()` exports a client's public tuple; it does not authenticate that tuple or prove a natural-person identity.

The expected pin must be obtained through an independently authenticated directory or a user-verified out-of-band contact ceremony. This prototype does not implement an Authentication Service, device enrollment, key transparency, or the contact-verification ceremony itself. A display name, account handle, email address, or relay mailbox token must not be trusted as identity proof.

### Persistent profile storage

`PersistentMlsClient` uses OpenMLS's upstream `openmls_sqlite_storage` provider, pinned at 0.4.0 to match OpenMLS 0.10.0, over a rusqlite build linked to SQLCipher. The profile key is applied before the first database read; SQLCipher encrypts database pages and authenticates them with a per-page MAC. The OpenMLS codec is deterministic JSON for both lookup keys and stored values. This is important: the upstream provider serializes indexed keys through the same codec, so randomized per-record encryption would change key bytes on each lookup and make valid stored records unfindable. A missing SQLCipher build, incorrect key, malformed database, or authenticated page failure causes profile opening to fail closed.

`PersistentMlsClient::open_with_system_keyring` creates a random 256-bit profile key and stores it in the platform's native credential store (macOS Keychain, Windows Credential Manager, or the Linux Secret Service backend). The keyring account name is an opaque SHA-256 identifier derived from the canonical profile directory and identity label. The per-profile file lock is acquired before key lookup or creation so concurrent first opens cannot race. A key is generated only when neither a profile database nor a matching credential exists. If an existing database has no matching keyring entry, a saved key is malformed, or a credential exists but its database is missing, opening fails closed without replacing the key or silently initializing a new profile. An interrupted first initialization may therefore leave an orphaned keyring entry; that entry must be explicitly cleaned up before a retry. Moving the profile directory changes its keyring account identifier; use an explicit key migration or the `open_with_key` API to move a profile. The native store may be unavailable or locked (for example, when a Linux Secret Service session is not running), in which case opening fails rather than falling back to an environment variable or plaintext file.

`PersistentMlsClient::open` now uses the native OS credential store by default. `PersistentMlsClient::open_with_system_keyring` exposes the same behavior explicitly, and `open_with_key` remains available for an application-supplied 256-bit key and custom secret providers. Only `PersistentMlsClient::open_with_development_key` reads `SIRM_MLS_STORAGE_KEY_HEX`; this environment-variable path is not a protected key store. The platform credential store is not necessarily hardware-backed and does not protect against a compromised user account or unlocked session. SQLCipher profile-encryption-key rotation, recovery, backup, anti-rollback protection, and device-loss procedures remain unimplemented. CI tests the key lifecycle through an in-process fake store and does not access a developer's native keyring or inject a shared profile key through workflow environment variables.

The persistent client now also exposes `rotate_signing_credential_idempotent` for the *MLS signing credential* used by an active group. It creates a new Ed25519 signer, uses OpenMLS self-update to produce a Commit authenticated by the existing group credential and a new leaf signed by the new key, and commits the new signer, group state, profile metadata, generation, and exact Commit outbox atomically. The operation ID is bound to the previous signer, group, and expected peer pin; same-ID retries and restart recovery return the same Commit and new public pin. This increment fails closed unless the active MLS group has exactly two members, and it refuses to rotate while OpenMLS has queued proposals: OpenMLS's self-update builder can consume the proposal store, so proposals must be handled separately. Group state and new KeyPackage creation remain blocked on the initiating profile until the remote member processes and explicitly approves the Commit, then returns a private MLS application acknowledgement binding the rotation ID, group ID, and new signing public key. The sender authenticates that message against the peer pin persisted before rotation and checks its MLS group and epoch. The ratchet update, peer-acknowledgement hash, and removal of the old key from the active OpenMLS key store commit in one SQLCipher transaction. A relay queue receipt alone never completes rotation. The BasicCredential identity label remains unchanged. This does **not** rotate the SQLCipher database key in the native credential store and does not add a profile backup/restore or anti-rollback mechanism.

**Peer-side acknowledgement ordering:** after approving the self-update Commit, the receiving profile records a durable acknowledgement obligation in the same SQLCipher transaction as the Commit merge. While that obligation is pending, the client allows only creation or exact retry of the designated acknowledgement application message; other MLS state transitions remain blocked. Creating the ciphertext does not remove the lock: the exact outbound operation must first receive an accepted relay-delivery receipt, recorded against its operation ID and request commitment. Only then may the receiving profile advance the MLS group again. This orders the acknowledgement ahead of that device's subsequent MLS messages, but a relay receipt proves queue acceptance, not delivery to or processing by the initiating peer. The initiator remains locked until it authenticates the peer acknowledgement and commits the acknowledgement hash and old-key retirement. This is not an exactly-once guarantee for arbitrary application side effects.

On POSIX systems the profile directory must be mode `0700`, and the database and profile lock files must be mode `0600`. After validating the profile directory, the client canonicalizes it once and uses that physical path consistently for the exclusive lock, keyring account derivation, database existence check, and SQLCipher open. This resolves parent-directory aliases such as macOS `/var` mapping to `/private/var` before SQLite's `SQLITE_OPEN_NOFOLLOW` check. The final profile-directory, database-file, and lock-file path components are still checked to be non-symlinks; the database remains opened with `SQLITE_OPEN_NOFOLLOW`. Existing files with broader permissions are rejected. Filesystem replacement races involving ancestor directories or the separate lock file remain outside this prototype's guarantees. The profile lock prevents concurrent client instances from opening the same profile. On Windows, the application must use a per-user directory protected by a restrictive ACL; this prototype does not provision or verify Windows ACLs.

SQLCipher provides whole-database page encryption and page authentication rather than application-level per-record encryption. SQLite schema, indexes, row keys, and stored values are encrypted within database pages; external file names, file sizes, operating-system metadata, and general access/timing patterns are not concealed. Page authentication detects modification or corruption, but restoring an older, internally valid database snapshot is not detected. The local filesystem and snapshot/backup lifecycle remain trusted components until a separate authenticated monotonic-state or anti-rollback mechanism is designed.

SQLCipher also encrypts database pages written to WAL/journal files, but WAL files, filesystem snapshots, and backups can retain older encrypted states. SQLite secure-delete settings are enabled, but they are not a guarantee of physical erasure on SSDs, snapshots, backups, or copied database files. No backup, restore, rollback-detection, or key-recovery workflow is provided.

The profile metadata is now schema version 2 and contains a SQLCipher-protected local `state_generation` counter. Every committed persistent MLS transaction increments it in the same SQLite transaction as the OpenMLS storage mutation; a rolled-back operation does not advance it. The separate Welcome-staging transaction is counted because it can consume a one-time KeyPackage even when later sender checks reject the Welcome. Existing schema-v1 profiles are migrated atomically to schema v2 with a local baseline of zero while preserving their identity, signing-key binding, and group identifier. The `local_state_generation()` accessor is diagnostic only: the counter is stored inside the database and is restored along with an older valid SQLCipher snapshot. It is not an independent monotonic anchor and provides no anti-rollback guarantee.

Each persistent MLS operation and the corresponding profile metadata update use the same SQLite connection and transaction. If an operation fails after mutating an in-memory group, the transaction is rolled back and the group is reloaded from persisted state before the client can continue. Tests cover two-party state restoration after client shutdown/reopen, retained replay protection, post-restart message exchange, identity binding, database-wide page encryption/authentication, and profile locking. The relay-backed CI example also establishes the group through relayed KeyPackage and Welcome messages, reopens both persistent profiles, and then exchanges application messages through the relay.

The default `MlsClient::new` remains an in-memory test provider; it does not persist state. OpenMLS treats its `StorageProvider` as trusted. Its forward-secrecy model depends on storage providers correctly deleting obsolete key material without retaining copies. The SQLite backend still requires independent review of deletion semantics and interactions with WAL, backups, filesystem snapshots, and recovery. Welcome staging consumes the one-time KeyPackage private material; if the application rejects the staged inviter pin, that KeyPackage must be discarded and replenished.

### Control messages are not a complete membership service

This increment accepts application messages and handles the initial Welcome flow. It does not expose a complete proposal/commit authorization state machine, device add/remove/revocation, multi-device recovery, group policy, or conversation lifecycle. Control messages are not silently auto-approved by the application layer.

### Relay integration and mailbox capabilities

The Rust adapter now implements the relay's existing HTTP contract for opaque submission, polling, acknowledgement, and administrator mailbox revocation. It uses HTTPS for non-loopback endpoints, accepts plaintext HTTP only on loopback, disables redirects, bounds time and response size, and redacts/zeroizes its in-memory mailbox bearer capabilities. Writer and reader permissions are separate non-Clone types. The CI example provisions two mailboxes with the relay administrator token as a test harness and demonstrates an end-to-end MLS exchange through those mailboxes.

This is not a production enrolment flow or a complete Delivery Service implementation. The adapter transports already-addressed opaque envelopes; it does not provide offline KeyPackage publication/discovery, authenticated device enrollment, durable delivery scheduling, or synchronization. In a real deployment, mailbox capabilities must be delivered to each device through a separate authenticated setup; the relay's writer/reader capabilities are transport access controls, not MLS credentials or proof of identity. Durable credential storage, retry scheduling, mailbox rotation/revocation policy, and restart-safe protocol state remain open implementation gates.

## Reproduction

With Rust 1.94.0 installed:

    cargo fmt --all -- --check
    cargo clippy --workspace --all-targets -- -D warnings
    cargo test --workspace --all-targets
    cargo run --package sirm-mls-client --example two_party

The in-process example creates two independent in-memory clients and checks private application messages in both directions. The relay-backed example provisions two test mailboxes, establishes the group through relayed KeyPackage and Welcome messages, closes and reopens both SQLCipher profiles, and verifies a two-way MLS exchange through HTTP. Its mailbox setup is a test harness, not a secure device-enrolment ceremony. Persistent-profile integration tests separately verify restored group state, replay protection, and bidirectional message exchange.

The root `rust-toolchain.toml` pins the documented minimum toolchain. The workflow at `../.github/workflows/mls-client.yml` runs the same checks on the supported CI operating systems.

## Next implementation gates

Before this code can become an application feature, the project needs:

1. An authenticated identity and device-enrollment design, including out-of-band contact verification.
2. Review and approve the [Persistent MLS Profile Lifecycle design](PERSISTENT_PROFILE_LIFECYCLE.md) and its [abstract Lean model](IDENTITY_LIFECYCLE_FORMAL_MODEL.md), then implement SQLCipher profile-encryption-key rotation/recovery through the native credential store, consistent backup/restore, rollback detection, and independently reviewed profile-key migration/deletion semantics. These features remain unimplemented; they are distinct from the two-member MLS signing-credential self-update described above.
3. Replace test-harness mailbox setup with authenticated device enrollment and controlled capability distribution; add offline KeyPackage discovery and restart-safe delivery scheduling.
4. Add a reviewed authorization policy for proposal/commit handling, membership changes, multi-device use, replay, expiry, and offline synchronization.
5. Interoperate with an independent RFC 9420 implementation and test the integrated relay path across failure/retry boundaries.
6. Make a separate decision on a PQ MLS profile only after the IETF draft reaches a stable standard and the selected implementation supports the same version.
7. Independently review the integrated client, storage, relay, and operational deployment.
