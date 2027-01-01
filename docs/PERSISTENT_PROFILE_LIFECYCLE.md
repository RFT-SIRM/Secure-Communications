# Persistent MLS Profile Lifecycle Design

## Status

**Design proposal; not approved for implementation.** This record defines the required lifecycle boundaries for profile-key rotation, consistent backup, restore, rollback detection, crash recovery, and old-key deletion. It does not choose a hardware/remote monotonic anchor, backup KDF, key-wrapping construction, serialization format, or platform key-store migration API.

The current implementation remains the single-key profile described in the MLS Client Prototype. No runtime storage behavior is changed by this design record.

## 1. Verified current implementation

The current PersistentMlsClient::open uses a random 256-bit profile key stored in the native OS credential store. The opaque keyring account identifier is derived from the canonical profile directory and identity label. The profile lock is acquired before key lookup or creation. Existing DB without a matching key, a malformed stored key, or a credential whose DB is missing fail closed; the code does not silently replace the key or create a new profile.

The SQLite database is encrypted and page-authenticated by SQLCipher. MLS state and client metadata are committed through the same SQLite connection and transaction. WAL mode is enabled, and persistent-profile tests cover restart/replay, database encryption, profile locking, POSIX file modes, and the fake key-store lifecycle.

The profile metadata is schema version 2 and includes a local 64-bit `state_generation` counter. Each committed persistent MLS transaction advances that counter in the same SQLite transaction as the OpenMLS mutation; a rolled-back transaction leaves it unchanged. Existing schema-v1 metadata is migrated atomically to schema v2 with generation zero while preserving the stored identity, signing key, and group identifier. This is local bookkeeping only: the generation resides inside SQLCipher and rolls back with an older valid database snapshot, so it is not an anti-rollback anchor.

These controls do **not** implement rotation, backup, restore, rollback detection, or key recovery. The OS keyring adapter in the current prototype exposes get/set operations only; there is no delete/replace lifecycle API. Path-derived keyring account naming means moving the profile directory changes the account name and needs an explicit migration. SQLCipher page authentication verifies page integrity, not freshness: restoring an older internally valid database is not detected.

## 2. Security objectives

A completed lifecycle must preserve all of the following:

1. **Key/database correspondence:** an active database can only be opened with the key generation assigned to that database and profile identity.
2. **Crash consistency:** after interruption at any rotation step, startup either resumes a fully staged rotation, safely retains the previous active profile, or enters a fail-closed recovery state. It must not guess which key belongs to which database.
3. **Anti-rollback:** a previously valid but stale database or backup must not be accepted as current after a later MLS state transition has been committed.
4. **Consistent backup:** backups must represent one committed SQLite state, including the WAL-visible state, and must be independently authenticated.
5. **User-controlled recovery:** backup recovery material must be controlled by the user and separate from the live profile key stored in the OS credential store.
6. **Safe key deletion:** old keys are not deleted while an active DB, staged DB, retained backup, or incomplete recovery path still requires them.
7. **Identity binding:** a backup cannot be substituted between different account/device profiles merely because the same password or storage key was supplied.
8. **Explicit recovery failure:** if the trusted monotonic checkpoint is ahead of every available database copy, the client must fail closed and offer a separately designed new-identity/reverification path rather than silently accepting an old state.

## 3. Required state and trust boundaries

The lifecycle must distinguish at least:

- profile identity commitment;
- active database generation and active key generation;
- staged database/key generation during rotation;
- a durable rotation journal and its phase;
- a trusted monotonic generation/checkpoint held outside the database and outside the backup being checked;
- backup generation, identity commitment, authenticated manifest, and recovery-key identifier;
- old-key references retained by active DBs, staged DBs, or retained backups.

The local SQLCipher database cannot be its own anti-rollback authority. A database and an anchor copied or restored together provide no evidence that either is current. The anchor must be independently protected and monotonic for the threat being claimed. Candidate trust locations include a hardware-backed monotonic store, an independently authenticated companion device, or a remote append-only consistency service; no one option is selected here. A normal file, preference, database row, or backup stored alongside the profile is not an adequate independent anchor against rollback of that storage domain.

The anti-rollback guarantee must state its granularity. If the anchor advances only during backup or shutdown, message/MLS state changes after the last checkpoint can still be rolled back. Strict replay-state rollback protection requires the anchor to cover every durable MLS state transition that consumes or advances security-sensitive state, or else the documented guarantee must explicitly state the remaining rollback window.

## 4. Two-phase key rotation proposal

A rotation changes the profile key and encrypted database as one recoverable operation. The old key is retained until the new DB is confirmed active at the externally anchored generation.

### Phase A — prepare

- Acquire the exclusive profile lock.
- Confirm that the current DB, active key, and trusted anchor agree on the profile generation.
- Generate a new random profile key through the selected CSPRNG.
- Persist the new key in a separate staged key slot in the OS credential store; do not overwrite the old slot.
- Create a transactionally consistent staged DB using SQLite's online backup mechanism, not a byte copy of a live DB/WAL pair.
- Encrypt the staged DB under the new key, authenticate/read it back, and verify profile identity, schema, group state, and generation.
- Write and sync a bounded rotation journal identifying old/new generations, key-slot IDs, staged DB identity/hash, and exact operation phase.
- Keep the old DB and old key intact.

Before anchor advancement, an interrupted preparation may be safely discarded because the old database generation is still current. The staged key can be deleted only after the journal and active-state check establish that the anchor did not advance.

### Phase B — anchor and publish

- Advance the independent monotonic anchor to the new generation only after the new key, staged DB, and rotation journal are durably persisted and verified.
- Once the anchor has advanced, the old DB is stale and must not be opened as current.
- Atomically publish the staged DB on the same filesystem/volume using a platform-appropriate replacement procedure, with required file and parent-directory synchronization.
- Reopen the published DB under the new key and verify its authenticated pages, profile identity, schema, and generation against the anchor.
- Mark rotation published in the journal. Keep the old key until all retained backup and recovery references to it have been resolved.
- Only then remove obsolete DB copies, the rotation journal, and old key slots according to the retention policy.

The anchor/database and credential-store/filesystem updates cannot be assumed to share one atomic transaction. Recovery must therefore be explicit for crashes between each operation. In particular, if the anchor is ahead but the staged DB or its journal is missing or damaged, startup enters RecoveryRequired; it does not reopen the old database or synthesize a replacement key.

## 5. Consistent backup and restore proposal

A backup must use SQLite's online backup API or an equivalent documented SQLite-consistent snapshot mechanism. Copying mls-state.sqlite3 while WAL mode is active is not accepted as a backup procedure because committed state may also reside in WAL.

The exported snapshot must be wrapped with user-controlled recovery material distinct from the current OS keyring key. The wrapping construction must use an established, reviewed KDF and AEAD; no project-specific cryptography is allowed. The KDF parameters, salt, nonce, algorithm/profile identifiers, lengths, and version are authenticated as part of the backup manifest/associated data. Raw live profile keys must not be placed next to the database or unprotected inside the archive.

The authenticated manifest should bind:
- format and schema version;
- profile identity commitment;
- anchored database generation;
- snapshot byte length and digest;
- KDF and AEAD identifiers and parameters;
- backup creation context needed for policy/audit, without unnecessary sensitive metadata.

Restore must stage to a new location, authenticate and unwrap the package, verify its profile binding and generation against the independently trusted anchor, open it with SQLCipher, validate metadata and MLS state, and only then atomically promote it. It must not overwrite the current profile before validation. A snapshot older than the anchor is rejected even if its SQLCipher pages and backup authentication are valid. A snapshot with another profile identity commitment or invalid authentication is rejected.

If all trusted devices and user-controlled recovery factors are lost, recovery may require creation of a new identity and renewed contact verification. This is not a restoration of the previous identity or MLS session state.

## 6. Crash and failure matrix

| Interruption point | Required startup behavior |
|---|---|
| Before staged key exists | Keep the old profile; no generation change |
| Staged key saved, no anchor advance | Keep old profile; discard incomplete staging only after proving anchor is unchanged |
| Staged DB verified, journal saved, anchor unchanged | Resume or safely abort preparation; old profile remains current |
| Anchor advanced, staged DB and key valid | Complete publication; never open old DB as current |
| Anchor advanced, staged file/key/journal unavailable or invalid | Enter RecoveryRequired; preserve artifacts for recovery, do not reset |
| New DB published, cleanup incomplete | Verify new DB against anchor, then complete cleanup; retain old key until references are resolved |
| Backup older than anchor | Reject as stale; do not restore |
| Backup identity/authentication mismatch | Reject without changing current profile |
| OS keyring missing/corrupt | Fail closed; do not generate a replacement for an existing profile |
| Profile directory moved | Require explicit rebind/migration; do not infer a new empty profile |

Errors must distinguish authentication failure, unsupported format, stale generation, unavailable anchor, and storage/network availability. A transient failure must never downgrade a RecoveryRequired or Unverifiable profile into a normal ready state.

## 7. Per-transition MLS journal model

The [Per-Transition MLS Anchor Journal](MLS_TRANSITION_JOURNAL.md) records the required transaction order for each security-sensitive MLS state change. Its abstract Lean source is [MlsTransitionLifecycle.lean](../formal/identity-lifecycle/MlsTransitionLifecycle.lean).

The model stages the exact next database state, operation journal, and result/outbox evidence before advancing the external anchor. It then requires an authenticated read-back of the exact next generation, publication of the staged database, and only then the release of outbound ciphertext or inbound plaintext. Inbound relay acknowledgement is also gated by publication; the journal is retained until both the application result and required relay acknowledgement have completed.

If the increment outcome is uncertain, startup must not retry blindly. A fresh authenticated read may prove the old generation unchanged (allowing the staged operation to be aborted) or prove the exact next generation (allowing the same operation to resume). Any other value, a missing journal, or missing staged evidence after anchor advancement keeps the profile in RecoveryRequired.

This is a formal protocol model only. The current PersistentMlsClient does not persist this journal, stage a separate database generation, call an anchor provider, gate returned messages/plaintext, or delay relay acknowledgement on an anchor checkpoint. The model's durability flags are assumptions, not proofs of SQLite/fsync/OS-key-store/TPM behavior, and no Rust implementation-refinement proof exists. Runtime integration remains blocked on a platform anchor, cross-process writer lease, durable journal format, crash-injection testing, and refinement review.

## 7. Formal model

The abstract state machine is in [ProfileLifecycle.lean](../formal/identity-lifecycle/ProfileLifecycle.lean) and is summarized in the [Identity Lifecycle Formal Model](IDENTITY_LIFECYCLE_FORMAL_MODEL.md). It models preparation, anchor advancement, publication, finalization, crash recovery, backup eligibility, and snapshot freshness.

The model assumes that a lower-level component supplies true evidence flags for key durability, staged database verification, and journal durability. It does not implement or prove those platform operations, the OS credential store, SQLite synchronization, SQLCipher, the cryptographic backup wrapper, or the external monotonic anchor.

The formal results are limited to the transition properties stated in that module. They do not prove that the Rust implementation refines the model.

## 8. Decisions required before runtime implementation

The platform capability and backup-envelope assessment is now recorded in [Anti-Rollback Anchor and Backup Format Decision Record](ANTI_ROLLBACK_AND_BACKUP_DECISIONS.md). It does not approve a provider or a final backup format.

1. **Anchor provider:** prototype TPM 2.0 NV counters on Windows/Linux and independently evaluate a remote append-only witness for macOS/cross-platform use. Neither backend is implemented or selected.
2. **Anchor granularity:** decide whether checkpoints advance on every MLS state transaction or identify a weaker, explicitly bounded rollback window. Per-transition TPM NV writes require hardware latency, rate-limit, endurance, and recovery measurements.
3. **Backup KDF and AEAD:** complete the security-strength decision. Age v1.4.0 with a hybrid PQ recipient is an interoperability candidate, but its file key remains 128 bits; age passphrase mode uses scrypt and is not a PQ KEM profile.
4. **Backup contents:** specify policy for MLS group/session secrets, pending KeyPackages, consumed one-time state, local identity key, device signing private key, and relay capabilities. The complete SQLCipher image clones the current logical MLS device.
5. **Device restore authorization:** approve and implement authenticated enrollment, source-device revocation, and recovery authorization before allowing full-profile restore on another device.
6. **Key-store slots:** specify versioned key identifiers, atomic create/replace/delete semantics, crash recovery, and cross-platform behavior.
7. **SQLite snapshot and publish:** specify online-backup behavior with WAL, file permissions, same-volume atomic replacement, sync ordering, and recovery journal placement.
8. **Retention policy:** decide how long old DBs, old key slots, and backups remain and which references prevent key deletion.
9. **Profile migration and total loss:** define safe migration across directories, disks, OS accounts, and devices without deriving an accidental new keyring identity. If all trusted devices and recovery factors are lost, specify whether the only safe path is new identity plus renewed contact verification.

No runtime backup, restore, anchor, or rotation code is approved by this design stage. The identity/device authorization dependency remains a hard block on cross-device restore.

## 9. Explicit non-claims

This proposal does not claim that profile-key rotation, backup, restore, anti-rollback, a recovery KDF, an external monotonic anchor, or old-key deletion has been implemented. SQLCipher page authentication does not detect rollback to an older valid snapshot. A passing model check does not prove crash atomicity or secure key erasure in the operating system or filesystem.
