# Anti-Rollback Anchor and Backup Format Decision Record

## Status

**Architecture decision proposal; no runtime implementation is approved by this record.** This is the next design gate after the persistent-profile lifecycle state model. It resolves which mechanisms are technically plausible and defines the contract that a future provider and backup implementation must satisfy. Platform-specific TPM behavior and restore authorization still require implementation testing and review.

The current main branch remains an experimental classical two-member MLS client. SQLCipher page authentication does not detect restoration of an older, internally valid database snapshot.

## 1. Verified implementation facts

The persistent profile uses a random 256-bit SQLCipher key in the native OS credential store. The keyring account name is derived from the canonical profile path and identity label. The current key-store abstraction has only get/set operations; it has no monotonic counter, compare-and-advance operation, or rotation/delete lifecycle API.

The encrypted SQLite profile contains OpenMLS storage. The client stores its MLS signing key pair through the OpenMLS storage provider, and its metadata binds the identity label to the corresponding public signing key. Consequently, a complete database backup contains more than conversation data: it contains device signing material, MLS group/epoch state, ratchet state, and other OpenMLS persistent objects. Restoring a complete image creates a second copy of the same logical MLS device identity unless a separate device-enrollment/revocation protocol authorizes and resolves the copy.

The existing identity/device enrollment record remains explicitly unapproved. Its authorization authority, root/device hierarchy, and authenticated recovery protocol have not been selected. This is a hard dependency for cross-device profile restore.

## 2. Decision: anti-rollback anchor contract

A strict anti-rollback provider must expose an authenticated per-profile monotonic generation. It must support an atomic compare-and-advance operation that accepts only the caller's expected current generation and the exact next generation. A local file, SQLite row, SQLCipher metadata field, OS keyring secret, or backup copy is not an anchor: these can be restored together with the database snapshot they are meant to validate.

The abstract provider contract is:

- read(profile commitment): return an authenticated current generation, or an explicit Unavailable, Reset, or Mismatch result;
- advance(profile commitment, expected generation, next generation): atomically accept only next generation = expected generation + 1, or report a stale writer, reset, unavailable backend, or policy failure;
- provider loss, reset, replacement, or mismatch transitions the profile to Unverifiable; it must never trigger a software-counter fallback;
- backup restore is accepted only when the backup's profile commitment and generation match the live, independently trusted checkpoint.

### Platform capability assessment

| Platform/mechanism | What the public mechanism provides | Decision |
|---|---|---|
| macOS Secure Enclave / secure storage | Apple documents internal Secure Enclave anti-replay values and secure-storage counter mechanisms. These protect Apple-controlled Secure Enclave state and lockboxes; they are not documented as an arbitrary application-facing per-profile monotonic generation API. | Do not treat Keychain or Secure Enclave internals as an application monotonic-counter API. For strict portable restore, macOS needs an independent witness service or a separately documented Apple-supported API with equivalent semantics. |
| Windows TPM 2.0 NV counter | TCG defines NV counter indices that are incremented through TPM2_NV_Increment. Windows TPM Base Services provides an application API for submitting TPM commands. This is a viable backend candidate on machines where a usable TPM 2.0 is present and the application's index can be provisioned and authorized. | Candidate backend only. Probe capabilities, provision under an explicit authorization policy, test TPM clear/reset, access denial, NV capacity, hardware/virtual-machine behavior, write throttling, and crash recovery. A successful TBS submission alone is not proof that the TPM command succeeded. |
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

The concrete transaction/journal protocol must stage recoverable state before advancing the anchor. A crash after anchor advancement must resume that exact staged transition or enter RecoveryRequired; it must not reopen an older database as current. The existing rotation model provides the shape of this boundary but does not yet model every message/MLS state transaction.

**Operational caveat:** strict per-transition anti-rollback is not yet demonstrated to be practical with TPM NV counters. NV capacity, write rate limits, write recovery timing, storage endurance, command latency, and uncertain command outcomes must be benchmarked on actual TPM hardware and vTPM implementations. A remote witness introduces network availability, privacy, latency, and service-trust trade-offs. Do not select either backend for production until those tests are complete.

Strict mode has an explicit availability cost: if neither a TPM anchor nor an authenticated witness is available, a client cannot safely create/consume a state-changing MLS operation and still claim strict rollback protection. It may preserve queued ciphertext and report Unverifiable, but it must not silently downgrade the profile to a software counter. An unanchored development mode may remain available only with a visible status and without restore/anti-rollback claims.

The existing relay is not a suitable witness. It is a single-node transport service, is controlled by a different trust boundary, and its own database/snapshots can be restored. The witness service must have separate signing keys, administration, storage, and recovery policy.

## 3. Decision: backup envelope

The preferred v1 backup envelope is the interoperable age age-encryption.org/v1 passphrase format, implemented through a maintained, reviewed age-compatible library rather than a project-written cipher or stream construction.

The proposed v1 profile is:

- scrypt password KDF from RFC 7914, with work factor logN = 18 (N = 2^18), r = 8, p = 1;
- a fresh 16-byte scrypt salt for each backup;
- the age v1 random 128-bit file key, never reused between backup files;
- the age v1 HKDF-SHA-256 payload-key derivation;
- ChaCha20-Poly1305 AEAD as specified by RFC 8439, with age's 64 KiB authenticated streaming chunks and final-chunk marker;
- the age v1 header MAC and recipient-stanza validation as specified by the age v1 file-format document.

This choice avoids writing a custom KDF, nonce schedule, chunked AEAD framing, or truncation-detection protocol. The application must bound decryption KDF work before allocating memory; for this proposed profile, it emits and accepts logN = 18 only. The passphrase recipient must be the only recipient stanza. Unknown recipient types, multiple scrypt stanzas, malformed salts, non-canonical header encodings, truncated streams, and missing final authentication must fail closed. Decryption must read through the final chunk and verify terminal authentication before a restore can begin.

**Cryptographic limit:** age v1 uses a 128-bit random file key. Its payload key is derived to 256 bits, but that does not change the 128-bit entropy of the file key. This is a classical 128-bit symmetric profile, not a post-quantum backup claim. It is suitable only as a candidate for the current classical prototype's scope. Before any product claim of long-term post-quantum backup confidentiality, the backup envelope must be re-evaluated for a format with a 256-bit random file key or a separately reviewed PQ-capable backup format. Do not describe age v1 passphrase backups as post-quantum.

The Rust age crate is documented as an age v1-compatible streaming implementation, but the currently surfaced release is beta/pre-1.0. No age dependency is added in this design increment. Implementation must pin and review an exact version (or another interoperable implementation), audit its license and dependency tree, benchmark its memory use on target devices, and verify interoperability against the reference age and rage implementations before adoption.

## 4. Backup contents and restore boundary

A future full-profile snapshot must be generated through SQLite's online backup API while the profile lock is held. A live WAL database file must never be copied in isolation.

The backup operation must not export the existing OS keyring profile key. The proposed flow is:

1. Generate a fresh one-use 256-bit SQLCipher snapshot key in zeroizing memory.
2. Use SQLite's online backup API to create a transactionally consistent staged SQLCipher snapshot under that one-use key.
3. Checkpoint/close the staged database, verify its SQLCipher pages and profile metadata, and calculate the snapshot digest and byte length.
4. Stream an encrypted payload through age v1 containing a bounded manifest, the one-use snapshot key, and the staged database bytes. The entire payload, including the key and manifest, is protected by age.
5. Remove the staged database and key only after the age writer has completed its final authenticated chunk, the destination file has been synced, and the export result has been verified.

Restore must decrypt and authenticate the complete age stream into a private staging location, validate the manifest and snapshot digest, check the live anti-rollback anchor, open the staged SQLCipher snapshot with the one-use snapshot key, and copy it into a fresh SQLCipher profile protected by a newly generated local OS-keyring key. The old profile keyring item is not exported or reused.

The complete SQLCipher image includes the MLS signing private key and ratchet/group secrets. Therefore this package is a **full logical-device recovery artifact**, not a data-only export. It must not be presented as a method for adding a device or moving a profile concurrently to another device. Anyone possessing the backup and passphrase can potentially recreate the same MLS device identity. Cross-device restore is blocked until authenticated device enrollment, source-device revocation, and recovery authorization are designed and implemented. The current MlsCredentialPin is not sufficient authorization for this operation.

Backup restore must also remain blocked when the trusted anchor is unavailable, has been reset, or cannot establish the latest generation. A password-valid, internally authenticated backup is not proof that it is the latest profile state.

## 5. Formal contract

[AnchorContract.lean](../formal/identity-lifecycle/AnchorContract.lean) formalizes the provider boundary. It admits strict restore only for the abstract TPM NV counter and Remote Witness backend classes, requires exact profile/generation equality, and makes local files, OS credential stores, and unavailable providers insufficient for strict restore.

The model assumes that a backend classified as monotonic actually satisfies its platform/service contract. It does not prove TPM provisioning, secure hardware behavior, remote log honesty, witness quorum, signature validation, or the absence of implementation vulnerabilities.

## 6. Implementation gates

1. **TPM backend prototype:** implement capability discovery and a bounded NV counter prototype on Windows and Linux; test real hardware and vTPM, access denial, clear/reset, provisioning authorization, read/advance races, and recovery after interruption.
2. **Remote witness design:** specify the service trust roots, signed checkpoint format, append-only log, consistency proof, independent witness/cosigner model, privacy-preserving profile identifier, availability policy, and disaster recovery. Do not reuse the relay's administrator token or database as the witness.
3. **Per-transition journal:** refine the formal model for every MLS state-changing operation, including staging, anchor compare-and-advance, publication, crash recovery, and the exact point at which messages/plaintext/relay acknowledgements may become externally visible.
4. **Device restore authorization:** approve and implement the identity/device enrollment, revocation, and recovery ceremony before allowing a full MLS profile image to be restored to a different device.
5. **Age compatibility and parser tests:** verify reference age/rage interoperability; reject KDF work factors outside the selected profile, multiple passphrase stanzas, malformed headers, truncation, reordered/truncated chunks, altered final markers, incorrect passphrases, and oversized inputs.
6. **SQLite snapshot/rekey tests:** test WAL-aware online backup, page authentication, fresh one-use snapshot key, restore under a new local profile key, crash points, and no plaintext temporary-file leakage.
7. **Independent review:** review the provider and backup format before any security claim or release.

## 7. Explicit non-claims

No anchor provider, remote witness service, backup export, restore, profile-key rotation, or old-key deletion is implemented by this record. The age v1 proposal is not post-quantum. A TPM candidate is not a universal local solution, and a signed remote server is not non-equivocating without a witness/consistency design. Cross-device restore remains blocked by the unapproved identity/device authorization layer.

## References

- Apple Platform Security, The Secure Enclave: https://support.apple.com/guide/security/sec59b0b31ff/web
- Trusted Computing Group, TPM 2.0 Library, Part 1: Architecture, NV counter index: https://trustedcomputinggroup.org/wp-content/uploads/TPM-2.0-1.83-Part-1-Architecture.pdf
- Microsoft Learn, Tbsip_Submit_Command: https://learn.microsoft.com/en-us/windows/win32/api/tbs/nf-tbs-tbsip_submit_command
- tpm2-tools, tpm2_nvincrement: https://tpm2-tools.readthedocs.io/en/latest/man/tpm2_nvincrement.1/
- C2SP, age v1.0.0 file format: https://c2sp.org/age@v1.0.0
- IETF, RFC 7914: scrypt: https://www.rfc-editor.org/rfc/rfc7914
- IRTF, RFC 8439: ChaCha20 and Poly1305 for IETF Protocols: https://www.rfc-editor.org/rfc/rfc8439
- Rust age-compatible implementation documentation: https://docs.rs/age/latest/age/
