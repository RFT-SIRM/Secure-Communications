# Experimental two-member MLS client prototype

## Purpose and status

This post-v0.2.0 development increment introduces an isolated, standards-based client-side MLS prototype. It is a standalone Rust crate at `crates/sirm-mls-client`, built on OpenMLS 0.10.0 and the MLS protocol specified by RFC 9420. It demonstrates end-to-end protected application messages inside a two-member MLS group, but it does not yet constitute the approved one-to-one Signal/PQXDH session profile or a complete messaging client.

The prototype creates a two-member MLS group, validates the incoming KeyPackage signature and protocol profile, checks the peer's credential label against an independently supplied expected identity, stages and checks the Welcome sender credential, and encrypts/authenticates application messages in both directions. The message bytes fit the relay's existing opaque-envelope boundary, but this increment does not yet implement HTTP delivery, mailbox provisioning, offline KeyPackage publication, durable client state, or a full client application. It is a bounded implementation experiment, not a change to the final one-to-one protocol decision recorded in [Protocol Selection](PROTOCOL_SELECTION.md).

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
- Compares the validated peer credential label with an identity value supplied by the calling application's trusted contact/directory layer.
- Creates a group and adds the joining client's KeyPackage.
- Serializes a Commit for delivery to existing members and a Welcome for the joining member.
- Stages the Welcome, checks its verified sender credential against the expected inviter label, then joins the new client and enables the Ratchet Tree Extension.
- Encrypts and authenticates private application messages with OpenMLS; public MLS wire messages and control contents are not accepted as application payloads.
- Rejects malformed, oversized, tampered, and replayed application messages.
- Bounds MLS wire messages to 256 KiB and enforces the 128 KiB application payload limit on both send and receive, leaving room below the relay's 256 KiB envelope limit.

The Rust CI workflow runs format checks, Clippy, the tests, and the runnable two-member example on Ubuntu, Windows, and macOS.

## Important gaps and security boundaries

### Identity labels require an external trust anchor

A BasicCredential carries an identity byte string and a signature key. A valid MLS signature proves possession of the corresponding signing key; it does not prove that the key belongs to a particular person or device. This prototype compares validated KeyPackage and Welcome credential labels against expected bytes supplied by its caller. That check only has meaning when the expected bytes came from an independently authenticated directory or a user-verified contact ceremony. The prototype does not implement an Authentication Service, enrollment, key transparency, or the contact-verification ceremony and must not silently trust a display name, account handle, or relay mailbox token as identity proof.

### State is ephemeral

`OpenMlsRustCrypto` currently supplies in-memory storage. Session state and private key material disappear when the process exits. No persistent database, encrypted key store, backup, recovery, migration, or secure deletion implementation is included.

OpenMLS treats its `StorageProvider` as trusted. Its forward-secrecy model depends on storage providers correctly deleting obsolete key material without retaining copies. A future persistent backend must protect integrity and confidentiality at rest, implement the required deletion operations, and undergo separate review. Welcome staging consumes the one-time KeyPackage private material; if the application rejects the staged inviter identity, that KeyPackage must be discarded and replenished.

### Control messages are not a complete membership service

This increment accepts application messages and handles the initial Welcome flow. It does not expose a complete proposal/commit authorization state machine, device add/remove/revocation, multi-device recovery, group policy, or conversation lifecycle. Control messages are not silently auto-approved by the application layer.

### Relay integration remains a separate task

The existing Python relay can carry opaque MLS bytes, but a production delivery service still needs authenticated KeyPackage publication/consumption, correct routing of Commit and Welcome messages, mailbox provisioning, replay/expiry policy, message acknowledgements, and restart-safe client state. The relay's writer/reader capabilities remain transport access tokens, not MLS credentials.

## Reproduction

With Rust 1.94.0 installed:

    cargo fmt --all -- --check
    cargo clippy --workspace --all-targets -- -D warnings
    cargo test --workspace --all-targets
    cargo run --package sirm-mls-client --example two_party

The runnable example creates two independent in-memory clients, exchanges a Welcome, and prints one decrypted application message in each direction. It runs locally in one process; it does not exercise a network or relay connection.

The root `rust-toolchain.toml` pins the documented minimum toolchain. The workflow at `../.github/workflows/mls-client.yml` runs the same checks on the supported CI operating systems.

## Next implementation gates

Before this code can become an application feature, the project needs:

1. An authenticated identity and device-enrollment design, including out-of-band contact verification.
2. A persistent, integrity-protected OpenMLS storage provider with correct key-deletion semantics and encrypted backup/recovery.
3. A client-side authenticated Delivery Service adapter for KeyPackages, Welcome messages, Commits, and application envelopes.
4. A reviewed policy for proposal/commit handling, membership changes, multi-device use, replay, expiry, and offline synchronization.
5. Interoperability tests with an independent RFC 9420 implementation.
6. A separate decision on a PQ MLS profile only after the IETF draft reaches a stable standard and the selected implementation supports the same version.
7. Independent review of the integrated client, storage, relay, and operational deployment.
