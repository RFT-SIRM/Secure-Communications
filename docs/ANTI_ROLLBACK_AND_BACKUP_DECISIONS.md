# Anti-Rollback Anchor and Backup Format Decision Record

## Status

**Architecture decision proposal; no runtime implementation is approved by this record.** This is the next design gate after the persistent-profile lifecycle state model. It defines a platform capability contract and evaluates interoperable backup-container candidates. Platform-specific TPM behavior, backup cryptographic strength, and restore authorization still require implementation testing and review.

The current main branch remains an experimental classical two-member MLS client. SQLCipher page authentication does not detect restoration of an older, internally valid database snapshot.

## 1. Verified implementation facts

The persistent profile uses a random 256-bit SQLCipher key in the native OS credential store. The keyring account name is derived from the canonical profile path and identity label. The current key-store abstraction has only get/set operations; it has no monotonic counter, compare-and-advance operation, or rotation/delete lifecycle API.

The encrypted SQLite profile contains OpenMLS storage. The client stores its MLS signing key pair through the OpenMLS storage provider, and its metadata binds the identity label to the corresponding public signing key. Consequently, a complete database backup contains more than conversation data: it contains device signing material, MLS group/epoch state, ratchet state, and other OpenMLS persistent objects. Restoring a complete image creates a second copy of the same logical MLS device identity unless a separate device-enrollment/revocation protocol authorizes and resolves the copy.

The existing identity/device enrollment record remains explicitly unapproved. Its authorization authority, root/device hierarchy, and authenticated recovery protocol have not been selected. This is a hard dependency for cross-device profile restore.

## 2. Anti-rollback anchor decision

A strict anti-rollback provider must expose an authenticated per-profile monotonic generation. It must support an atomic compare-and-advance operation that accepts only the caller's expected current generation and the exact next generation. A local file, SQLite row, SQLCipher metadata field, OS keyring secret, or backup copy is not an anchor: these can be restored together with the database snapshot they are meant to validate.

The abstract provider contract is:

- read(profile commitment): return an authenticated current generation, or an explicit Unavailable, Reset, or Mismatch result;
- advance(profile commitment, expected generation, next generation): atomically accept only next generation = expected generation + 1, or report a stale writer, reset, unavailable backend, or policy failure;
- provider loss, reset, replacement, or mismatch transitions the profile to Unverifiable; it must never trigger a software-counter fallback;
- backup restore is accepted only when the backup's profile commitment and generation match the live, independently trusted checkpoint.

### Platform capability assessment

| Platform/mechanism | Publicly documented capability | Decision |
|---|---|---|
| macOS Secure Enclave / secure storage | Apple documents internal anti-replay values and secure-storage counter mechanisms that protect Secure Enclave state and lockboxes. These are not documented as an arbitrary application-facing per-profile monotonic-generation API. | Do not treat Keychain or Secure Enclave internals as an application monotonic-counter API. For strict portable restore, macOS needs an independent witness service or a separately documented Apple-supported API with equivalent semantics. |
| Windows TPM 2.0 NV counter | TCG defines NV counter indices that are incremented through TPM2_NV_Increment. Windows TPM Base Services provides an application API for submitting TPM commands. | Candidate backend only. Probe capabilities, provision under an explicit authorization policy, test TPM clear/reset, access denial, NV capacity, hardware/virtual-machine behavior, write throttling, and crash recovery. A successful TBS submission alone is not proof that the TPM command succeeded. |
| Linux TPM 2.0 NV counter | TPM 2.0 defines the same NV counter semantics; tpm2-tools exposes NV index definition, read, and increment operations. | Candidate backend only. Test supported TPM/TSS stacks, access control, provisioning, NV capacity, clear/reset, distro differences, and vTPM behavior. Absence or denied access must be explicit, not silently replaced by a file counter. |
| Remote append-only witness | Can provide a common cross-platform checkpoint if the service is independent of the relay, authenticates the profile, enforces compare-and-advance, and supplies signed receipts and verifiable log consistency. | Required architecture candidate for macOS and cross-device portability. A single ordinary server signature is not enough against equivocation: the service needs append-only consistency proofs and independent witness/cosigning policy. No such service is implemented in this repository. |
| OS credential store / local file / relay database | Stores secrets or mutable data, but does not by itself provide an application-visible monotonic generation that survives restoration of the same storage domain. | Not an anti-rollback backend. |

### Required security semantics

The anchor must advance for every durable MLS transition that consumes or advances security-sensitive state, not just at backup time or shutdown. This includes at least:

- outbound application-message creation before message bytes are returned to the caller or sent;
- inbound application-message processing before plaintext is released or the relay item is acknowledged;
- KeyPackage creation/consumption and Welcome acceptance;
- MLS Commit/proposal application and membership/epoch changes;
- credential, signing-key, or profile-key lifecycle changes.

The concrete transaction/journal protocol must stage recoverable state before advancing the anchor. A crash after anchor advancement must resume that exact staged transition or enter RecoveryRequired; it must not reopen an older database as current. The [Per-Transition MLS Anchor Journal](MLS_TRANSITION_JOURNAL.md) and [MlsTransitionLifecycle.lean](../formal/identity-lifecycle/MlsTransitionLifecycle.lean) now specify this sequence abstractly for the listed operation classes. They do not establish that the current Rust runtime implements or refines the model.

**Operational caveat:** strict per-transition anti-rollback is not yet demonstrated to be practical with TPM NV counters. NV capacity, write rate limits, write recovery timing, storage endurance, command latency, and uncertain command outcomes must be benchmarked on actual TPM hardware and vTPM implementations. A remote witness introduces network availability, privacy, latency, and service-trust trade-offs. Do not select either backend for production until those tests are complete.

Strict mode has an explicit availability cost: if neither a TPM anchor nor an authenticated witness is available, a client cannot safely create/consume a state-changing MLS operation and still claim strict rollback protection. It may preserve queued ciphertext and report Unverifiable, but it must not silently downgrade the profile to a software counter. An unanchored development mode may remain available only with a visible status and without restore/anti-rollback claims.

The existing relay is not a suitable witness. It is a single-node transport service, is controlled by a different trust boundary, and its own database/snapshots can be restored. The witness service must have separate signing keys, administration, storage, and recovery policy.

### Experimental Linux transport boundary

An optional Linux-only TSS-ESAPI 7.7.0 transport and a simulator integration test are now tracked in [Linux TPM 2.0 NV Counter Prototype](TPM2_ANCHOR_PROTOTYPE.md). The transport only attaches to a pre-provisioned, initialized counter with a pinned NV Name, SHA-256 Name algorithm, eight-byte size, synchronous NV persistence, and index-authenticated read/write attributes. It does not provision an index and is not connected to MLS persistence.

The TPM Name binds the NV public area, not the physical TPM. The transport does not verify an EK certificate, TPM quote, manufacturer identity, or remote attestation; a caller must independently authenticate the TCTI endpoint and bind the TPM identity to the profile. A single TSS context serializes its own commands, but it does not exclude other processes or other TPM clients. A single authorized writer and a durable profile journal remain external requirements. Windows TBS and the remote witness remain unimplemented.

TCG TPM Library Part 1 Revision 01.83, section 37.2.6.3, further specifies that the first increment of a newly created NV counter with a given Name must exceed every value previously held by a counter with that Name over the lifetime of the same TPM. The specification explicitly rules out rollback by deleting and redefining that same counter Name; its reference implementation tracks a high-water mark for deleted counters. The swtpm job now exercises same-index/same-Name deletion and recreation and checks that the first new value exceeds the prior value. This does not authenticate which physical TPM is at the TCTI endpoint: a different TPM may have a separate counter history despite an identical NV Name. It also does not replace the per-profile journal or authorized recovery behavior when the counter is ahead of the database.


## 3. Backup envelope assessment

The current interoperable candidate is the age file format, using the age-encryption.org/v1 wire format and a pinned implementation that supports the exact recipient type selected for the project. This is a **candidate for evaluation, not an approved product backup profile**.

The age v1 format provides:
- a fresh 16-byte random file key per backup;
- a header that wraps the file key for one or more recipients and authenticates the header;
- HKDF-SHA-256 derivation of a 256-bit payload key;
- ChaCha20-Poly1305 authenticated streaming in 64 KiB chunks, with a final-chunk marker that detects truncation;
- a passphrase recipient based on scrypt, using a fresh 16-byte salt and the parameters r = 8, p = 1, dkLen = 32.

The age scrypt recipient example uses logN = 18. That corresponds to N = 2^18 and approximately 256 MiB of scrypt working memory when r = 8. This is a significant client-side memory cost and must be benchmarked on target desktop and future mobile devices. The app must reject unsupported work factors before starting KDF work; the chosen profile must not allow attacker-controlled KDF resource growth. The age format requires the scrypt stanza to be the only stanza in the header, so passphrase wrapping cannot be combined with a second recipient type in that file.

### Post-quantum boundary

The current age v1.1.0 specification and age v1.4.0 release add a hybrid ML-KEM-768 + X25519 recipient type (X-Wing family). The Rust age 0.13.0 API exposes a post-quantum recipient module. This improves the recipient/key-wrapping side against a future quantum attack on X25519, provided both sides use the PQ recipient and the exact implementation is compatible.

However, the age file format still specifies a **128-bit random file key**. Its derived payload key is 256 bits, but HKDF cannot increase the entropy of the 128-bit file key. Therefore the hybrid recipient does not create a 256-bit symmetric content-key profile. The scrypt passphrase recipient also does not use a post-quantum KEM. Do not describe an age v1 backup as meeting a 256-bit post-quantum symmetric-security target.

Decision:
- age v1.4.0 with the hybrid PQ recipient is a strong interoperability candidate for further evaluation;
- age passphrase/scrypt mode is a classical recovery candidate and must be labeled as such;
- neither mode is approved as the final long-term backup profile until the project defines its symmetric security target and decides whether 128-bit file-key entropy is acceptable;
- if the required target is 256-bit symmetric key entropy, select a reviewed format/library that actually uses a 256-bit random content key. Do not modify age's fixed file-key size or invent a custom streaming AEAD construction.

The Rust age crate is documented as an age-compatible streaming implementation and exposes a PQ recipient API, but the exact crate and version must still be reviewed for license, transitive dependencies, parser behavior, platform support, and interoperation with the official Go age and rage implementations. No age dependency is added in this design increment.

## 4. Backup contents and restore boundary

A future full-profile snapshot must be generated through SQLite's online backup API while the profile lock is held. A live WAL database file must never be copied in isolation.

The backup operation must not export the existing OS keyring profile key. The proposed flow is:

1. Generate a fresh one-use 256-bit SQLCipher snapshot key in zeroizing memory.
2. Use SQLite's online backup API to create a transactionally consistent staged SQLCipher snapshot under that one-use key.
3. Checkpoint/close the staged database, verify its SQLCipher pages and profile metadata, and calculate the snapshot digest and byte length.
4. Stream an encrypted payload through the selected envelope containing a bounded manifest, the one-use snapshot key, and the staged database bytes. The entire payload, including the key and manifest, is protected by the envelope.
5. Remove the staged database and key only after the encrypted writer has completed its final authenticated chunk, the destination file has been synced, and the export result has been verified.

Restore must decrypt and authenticate the complete stream into a private staging location, validate the manifest and snapshot digest, check the live anti-rollback anchor, open the staged SQLCipher snapshot with the one-use snapshot key, and copy it into a fresh SQLCipher profile protected by a newly generated local OS-keyring key. The old profile keyring item is not exported or reused.

The complete SQLCipher image includes the MLS signing private key and ratchet/group secrets. Therefore this package is a **full logical-device recovery artifact**, not a data-only export. It must not be presented as a method for adding a device or moving a profile concurrently to another device. Anyone possessing the backup and recovery secret can potentially recreate the same MLS device identity. Cross-device restore is blocked until authenticated device enrollment, source-device revocation, and recovery authorization are designed and implemented. The current MlsCredentialPin is not sufficient authorization for this operation.

Backup restore must also remain blocked when the trusted anchor is unavailable, has been reset, or cannot establish the latest generation. A password-valid, internally authenticated backup is not proof that it is the latest profile state.

## 5. Formal contract

[AnchorContract.lean](../formal/identity-lifecycle/AnchorContract.lean) formalizes the provider boundary. It admits strict restore only for the abstract TPM NV counter and Remote Witness backend classes, requires exact profile/generation equality, and makes local files, OS credential stores, and unavailable providers insufficient for strict restore.

The model assumes that a backend classified as monotonic actually satisfies its platform/service contract. It does not prove TPM provisioning, secure hardware behavior, remote log honesty, witness quorum, signature validation, or the absence of implementation vulnerabilities.

## 6. Implementation gates

1. **TPM backend prototype:** implement capability discovery and a bounded NV counter prototype on Windows and Linux; test real hardware and vTPM, access denial, clear/reset, provisioning authorization, read/advance races, and recovery after interruption.
2. **Remote witness design:** specify the service trust roots, signed checkpoint format, append-only log, consistency proof, independent witness/cosigner model, privacy-preserving profile identifier, availability policy, and disaster recovery. Do not reuse the relay's administrator token or database as the witness.
3. **Per-transition journal:** refine the formal model for every MLS state-changing operation, including staging, anchor compare-and-advance, publication, crash recovery, and the exact point at which messages/plaintext/relay acknowledgements may become externally visible.
4. **Device restore authorization:** approve and implement the identity/device enrollment, revocation, and recovery ceremony before allowing a full MLS profile image to be restored to a different device.
5. **Age compatibility and parser tests:** verify official age/rage interoperability; reject KDF work factors outside the selected profile, multiple passphrase stanzas, malformed headers, truncation, reordered/truncated chunks, altered final markers, incorrect passphrases, and oversized inputs.
6. **SQLite snapshot/rekey tests:** test WAL-aware online backup, page authentication, fresh one-use snapshot key, restore under a new local profile key, crash points, and no plaintext temporary-file leakage.
7. **Independent review:** review the provider and backup format before any security claim or release.

## 7. Explicit non-claims

No anchor provider, remote witness service, backup export, restore, profile-key rotation, or old-key deletion is implemented by this record. The age v1 format alone is not a 256-bit symmetric-content-key profile; passphrase mode is not a PQ KEM profile. The hybrid PQ recipient improves key encapsulation but the fixed 128-bit file key remains a separate security bound. A TPM candidate is not a universal local solution, and a signed remote server is not non-equivocating without a witness/consistency design. Cross-device restore remains blocked by the unapproved identity/device authorization layer.

## References

- Apple Platform Security, The Secure Enclave: https://support.apple.com/guide/security/sec59b0b31ff/web
- Trusted Computing Group, TPM 2.0 Library, Part 1: Architecture, NV counter index: https://trustedcomputinggroup.org/wp-content/uploads/TPM-2.0-1.83-Part-1-Architecture.pdf
- Microsoft Learn, Tbsip_Submit_Command: https://learn.microsoft.com/en-us/windows/win32/api/tbs/nf-tbs-tbsip_submit_command
- tpm2-tools, tpm2_nvincrement: https://tpm2-tools.readthedocs.io/en/latest/man/tpm2_nvincrement.1/
- C2SP, age v1.1.0 specification: https://c2sp.org/age@v1.1.0
- age v1.4.0 post-quantum recipient release: https://github.com/FiloSottile/age/releases/tag/v1.4.0
- Rust age 0.13.0 PQ recipient API: https://docs.rs/age/latest/age/pq/
- IETF, RFC 7914: scrypt: https://www.rfc-editor.org/rfc/rfc7914
- IRTF, RFC 8439: ChaCha20 and Poly1305 for IETF Protocols: https://www.rfc-editor.org/rfc/rfc8439
