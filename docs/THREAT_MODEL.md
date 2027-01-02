# Threat Model

## Status

This threat model covers the design, the experimental single-node relay, and the boundaries of the untagged two-member MLS client prototype on `main`. The relay implements bounded opaque-envelope storage and transport controls. The Rust client demonstrates a limited classical RFC 9420 flow, an HTTP adapter to that relay, and an experimental persistent SQLite profile encrypted by SQLCipher at the database-page level. The default profile-opening API provisions and retrieves its key through the native OS credential store; an application-supplied key remains supported, and the environment-variable path is isolated behind an explicitly named development-only method. This is not a deployed end-to-end messenger or a completed client security boundary. Threat-model statements and passing tests are not evidence of complete communications security.

## 1. Assets

- Message plaintext, attachments, and metadata stored on clients.
- Identity private keys and device signing keys.
- KEM private keys, ratchet state, message keys, and group epoch secrets.
- Local contact-verification records and device membership state.
- Encrypted backups and recovery material.
- Relay queue data, routing identifiers, and delivery receipts.
- Signed evidence objects and their assumptions/provenance.
- Build, update, and release-signing credentials.

## 2. Adversaries

The design considers:
- a curious or malicious relay operator;
- a network observer able to monitor, delay, inject, replay, or drop traffic;
- an attacker who compromises a relay or storage provider;
- a malicious contact or a participant removed from a group;
- an attacker who steals a device or obtains access to an unlocked client;
- a compromised push-notification provider;
- a malicious or compromised dependency, build runner, update channel, or release key;
- a user who accidentally shares an identity secret, backup key, or recovery material.

## 3. Intended security properties

The future implementation should aim to ensure:
- relays cannot decrypt message content under the stated cryptographic and endpoint assumptions;
- unauthorized message modifications are rejected;
- replay and stale group-state acceptance are controlled by protocol state;
- device additions and revocations are authenticated and visible;
- past messages remain protected after later key compromise to the extent provided by the selected forward-secure session protocol;
- a recovered session can regain security after compromise to the extent provided by the selected PCS design;
- evidence signatures bind exact bytes and context.

These are requirements for a future implementation, not current guarantees.

## 4. Trust assumptions

The design necessarily depends on:
- uncompromised client endpoints and operating systems;
- correct use of selected cryptographic libraries;
- authenticated public-key verification and correct safety-number or equivalent checks;
- secure random generation and correct key/nonce lifecycle;
- correct implementation of the selected protocol;
- trustworthy release and update verification;
- users not disclosing their secrets or plaintext to an attacker.

If these assumptions fail, end-to-end encryption cannot preserve confidentiality.

## 5. Metadata and residual risks

Even when message content is encrypted, relays and network providers may observe some combination of:
- source and destination network addresses;
- timing, frequency, volume, and size of messages;
- online/offline patterns;
- opaque account, device, or routing identifiers;
- group delivery fan-out and traffic correlation;
- push-token and notification delivery metadata.

Padding, batching, proxying, and metadata minimization may reduce some exposures but introduce trade-offs and do not automatically provide anonymity.

## 6. Out of scope for the initial design baseline

The project does not currently promise:
- anonymity or resistance to global traffic analysis;
- availability against relay censorship, outages, or denial of service;
- confidentiality after endpoint compromise, screen capture, keylogging, or malicious accessibility software;
- protection against coercion or a user voluntarily forwarding plaintext;
- protection against insecure operating systems or malicious client updates;
- FIPS 140-3 validation, independent audit, or formal verification of a deployed application;
- mathematical impossibility of server-side backdoors in every component and environment.

## 7. Required review before release

Before any release is described as suitable for sensitive communications:
- the threat model must be checked against the actual wire protocol and deployment;
- cryptographic primitives and protocol composition must be reviewed independently;
- parsing, state transitions, key lifecycle, and recovery must be tested;
- multi-device and group-membership edge cases must be covered;
- endpoint storage, backups, logs, telemetry, and crash reporting must be reviewed;
- reproducible builds and update-key custody must be assessed;
- an independent security review must be commissioned and its scope published.

## 8. Current relay controls and residual risks

The current relay source implements:
- distinct administrator, writer, and reader bearer capabilities, with only capability digests persisted;
- capability validation before accepting a message request body and constant-time digest comparison;
- bounded envelope sizes, bounded concurrent request handlers, a maximum request-body idle wait and absolute receive deadline, per-mailbox/global queue and record quotas, and message/mailbox TTL;
- transactional sequence allocation, idempotency-key conflict detection, and administrative mailbox revocation;
- a private SQLite database file and private parent directory on POSIX systems;
- strict origin-form HTTP request targets, bounded query strings, and strict binary request framing;
- successful capability authorization before expiry cleanup or message-body processing.

These controls are specific to the relay transport code. They do not authenticate the human sender, prove envelope authenticity, encrypt message content, protect an endpoint, provide a session ratchet, or prevent an operator from delaying or deleting traffic. The service has no built-in public TLS termination or per-client rate limiter; non-loopback deployment requires a separately secured TLS reverse proxy and network controls. A relay database, WAL files, snapshots, and backups remain sensitive operational data.

## 9. Experimental MLS client residual risks

The `sirm-mls-client` prototype:
- validates incoming KeyPackages through OpenMLS and compares both the BasicCredential identity bytes and Ed25519 signing public key against a caller-supplied `MlsCredentialPin`;
- validates the Welcome and compares both values in its verified sender leaf against the expected inviter pin;
- uses the classical RFC 9420 MTI ciphersuite, not a post-quantum profile;
- retains an in-memory provider for isolated tests and adds a persistent profile based on the upstream OpenMLS SQLite provider;
- uses SQLCipher to encrypt and authenticate SQLite database pages, performs MLS state changes and metadata updates in one SQLite transaction, and locks each profile against concurrent opens;
- defaults to native OS credential-store key provisioning through `PersistentMlsClient::open`, retains `open_with_key` for application-managed keys, and confines environment-variable key loading to `open_with_development_key`; an MLS signing-credential self-update exists for exactly two-member groups and waits for authenticated peer application acknowledgement before retiring the previous signer, but SQLCipher profile-encryption-key rotation, backup, and recovery are not implemented;
- derives an opaque keyring account identifier from the canonical profile directory and identity label, and fails closed if an existing database has no matching keyring secret; moving the profile directory therefore requires an explicit key migration;
- uses SQLCipher page encryption and page authentication. This protects SQLite schema, row keys, indexes, and values within the encrypted database, but does not conceal external file metadata or detect rollback to an older valid database snapshot. WAL and backups may retain older encrypted pages; secure-delete is not a physical-erasure guarantee;
- has a bounded relay HTTP adapter and a CI example for a relay-backed two-member exchange, but administrator-based mailbox provisioning is only a test harness, not authenticated device enrollment;
- still lacks a trusted Authentication Service/contact-verification ceremony, complete membership/commit policy, offline KeyPackage discovery, full Delivery Service operation, and independent interoperability/security review.

The expected `MlsCredentialPin` must come from an independently trusted source. The pin binds a BasicCredential label to a specific Ed25519 signing public key, preventing a different key from reusing the label; it does not by itself prove civil identity or device ownership. Rejected Welcome staging consumes the one-time KeyPackage private material; the client must generate a new KeyPackage rather than reuse it.

No independently protected monotonic profile anchor is implemented. A local file, SQLite row, SQLCipher metadata field, OS credential-store item, or the relay database cannot detect rollback when it is restored with the profile. TPM NV counters and a separate remote witness are only candidates pending hardware/service tests. An optional Linux TSS-ESAPI transport now exists as an isolated experiment and is tested against `swtpm`; it is not connected to MLS state or profile persistence. The NV Name does not attest the physical TPM, and this adapter does not validate an EK, quote, or TPM manufacturer identity. Single-writer coordination, TPM endpoint authentication, physical TPM replacement handling, hardware conformance to the TCG same-Name lifetime counter guarantee, and performance remain unimplemented or unverified. TCG TPM Library Part 1 Rev. 1.83 specifies that deleting and redefining an NV counter with the same Name on the same TPM cannot roll its value back; that guarantee does not identify the physical TPM at a TCTI endpoint. A full SQLCipher backup contains the MLS device signing private key and group/ratchet state; restoring it to another device would duplicate the logical device identity and is blocked until authenticated device enrollment, revocation, and recovery authorization are implemented. The age v1.4 hybrid recipient is only a candidate: the format's file key is 128 bits, while passphrase mode uses scrypt and is not the hybrid PQ recipient. No post-quantum backup guarantee is claimed.

The persistent profile still has no SQLCipher profile-encryption-key rotation, backup/restore, or anti-rollback mechanism. The separate MLS signing-credential self-update is limited to two-member groups and is not a profile-key migration. SQLCipher page authentication does not detect restoration of an older valid database snapshot. The proposed lifecycle design requires an independently protected monotonic anchor and staged recovery journal, but neither is implemented or selected. Until then, the filesystem/snapshot lifecycle and the OS credential store remain trusted components; missing or inconsistent key/database state must fail closed.

## 10. Security claims policy

The project will not use absolute statements such as “unbreakable”, “impossible to hack”, “server can never interfere”, or “mathematically excludes every backdoor”. Claims must identify the exact property, assumptions, tested or proven component, and residual risks.
