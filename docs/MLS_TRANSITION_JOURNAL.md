# Per-Transition MLS Anchor Journal

## Status

**Formal protocol model plus persistent application-message, KeyPackage, Welcome, group-invitation, control-review, and MLS signing-credential rotation increments.** This document specifies the transaction boundary that must exist before a monotonic anchor can safely protect persistent MLS state. The Lean model is [MlsTransitionLifecycle.lean](../formal/identity-lifecycle/MlsTransitionLifecycle.lean).

The persistent client has opt-in idempotent outbound and inbound application-message APIs. Its SQLCipher operation ledger stores the request commitment, exact pending result, and local generation in the same SQLite transaction as the OpenMLS ratchet update. Inbound application acknowledgement and relay acknowledgement are separate durable updates; outbound relay acceptance retires the stored ciphertext while retaining a tombstone. Relay DELETE acknowledgement is idempotent while its message tombstone remains within the configured TTL.

The persistent client also has an idempotent KeyPackage-generation API. It stores the public KeyPackage bytes, KeyPackage reference, request commitment, and local generation in the same SQLCipher transaction as OpenMLS private KeyPackage creation. When Welcome staging removes the matching private KeyPackage, the registry records a consumed tombstone in that same transaction, before inviter-pin validation. Repeating the generation operation after consumption returns `AlreadyCompleted` and cannot mint another private KeyPackage under the same operation ID.

The opt-in `join_group_idempotent` path persists the exact Welcome, inviter pin, and a protected serialized copy of the matching `KeyPackageBundle` in a separate SQLCipher journal before staging. The journal distinguishes prepared, staged, completed, and rejected states. If the process stops after OpenMLS consumes the live bundle but before group import, `recover_join_group` restores the protected bundle, stages the same Welcome again, and imports the group. The final group state, metadata, generation update, and completed tombstone commit in one transaction. The new table and cross-kind operation-ID guards are initialized idempotently when older profiles are opened.

Initial group creation has a separate `create_group_and_invite_idempotent` outbox. It binds the operation ID to the exact peer KeyPackage bytes and authenticated peer pin, then stores the created group state, generation, and exact Commit/Welcome pair in the same SQLCipher transaction. Retries and restart recovery return the same pair without creating another group. `mark_group_invitation_delivered` retires the result bytes only after the caller confirms that both artifacts have been durably accepted by their delivery paths; the operation tombstone remains. Cross-kind operation-ID uniqueness includes this outbox.

Inbound member Proposal and Commit messages now use a separate durable control-review journal. The client authenticates the current member sender against an application-supplied credential/signing-key pin, processes the original wire message once, and commits the sender-ratchet state together with the serialized `QueuedProposal` or `StagedCommit` and a review summary. After restart the application recovers the same review object without reprocessing the original message. Approving a Proposal inserts it into OpenMLS's proposal store; approving a Commit merges the exact staged Commit. A standalone Proposal may instead be rejected, leaving a terminal tombstone while retaining the already-consumed message processing state. A staged Commit cannot be rejected after its sender ratchet has been consumed; it remains pending until explicitly approved. While any control review is pending, new group-state transitions are blocked. The new journal and cross-kind operation-ID guards are initialized for existing profiles.

The persistent profile now supports an idempotent MLS signing-credential rotation for an active group. It generates a new Ed25519 signing key, asks OpenMLS to build and merge a self-update Commit using the old key to authenticate the Commit and the new key to self-sign the updated leaf, and atomically stores the new signer, updated group state, profile metadata, generation, and exact Commit in a SQLCipher-backed outbox. The operation ID is bound to the profile, group, and old signing public key; retry and restart recovery return the same Commit and new public pin rather than generating another key or epoch transition. Rotation is rejected while OpenMLS has queued proposals, because the self-update builder consumes the proposal store. On the initiating profile, group-state changes, KeyPackage creation, and other application/control transitions remain blocked until the authenticated peer application acknowledgement is processed. The old signing private key is retained until the sender receives and authenticates a private MLS application acknowledgement from the intended peer. The acknowledgement binds the rotation operation ID, group ID, and new signing public key, and is accepted only from the peer pin persisted before rotation in the new MLS epoch. The sender's inbound ratchet update, acknowledgement hash, active-key-store removal of the old signer, generation advance, and terminal tombstone commit together. A relay queue receipt is not evidence that the peer applied the Commit. This runtime increment is deliberately limited to exactly two-member groups. The BasicCredential identity label does not change.

After approving the self-update Commit, the receiver records a durable acknowledgement obligation in the same transaction as the group merge. Until the designated acknowledgement application message is created and its exact outbound operation receives an accepted relay-delivery receipt, the receiver blocks other MLS group-state transitions. The only permitted stateful operation is creation or exact retry of that acknowledgement, bound to its operation ID and request commitment. The relay receipt proves that the relay accepted the ciphertext into its queue; it does not prove that the initiator received or processed it. The initiator remains locked until it authenticates the private MLS acknowledgement and commits the acknowledgement hash and old-key retirement. This prevents the receiver from advancing its MLS epoch ahead of the acknowledgement being queued, but does not make arbitrary application side effects exactly-once.

This signing-credential operation does not rotate the SQLCipher profile-encryption key. It does not provide keyring migration, profile backup/restore, snapshot rollback detection, or independent hardware anchoring. Those remain the separate, unapproved persistent-profile lifecycle workstream and are not implied by the MLS self-update.

This remains an opt-in runtime increment, not a complete implementation of the formal journal. Legacy convenience APIs remain available and do not gain caller-supplied operation idempotency; callers must use `join_group_idempotent` and `recover_join_group` for restart recovery. The journal and MLS state share the same SQLCipher database and can be rolled back together; the implementation does not detect restoration of an older valid SQLCipher snapshot. The experimental Linux TPM transport is not called by the client.

## Security objective

Every durable MLS operation that consumes or advances security-sensitive state must bind exactly one staged state transition to exactly one external generation advance. The resulting ciphertext, plaintext, or relay acknowledgement must not become externally visible before the staged state has been anchored and published.

The operation classes represented in the model are:

- outbound application-message creation;
- inbound application-message processing;
- initial group creation and outbound Commit/Welcome invitation;
- inbound authenticated control-message review and decision;
- KeyPackage creation or consumption;
- Welcome acceptance;
- Commit or proposal application;
- credential or profile-key change.

The model uses natural numbers as abstract identifiers and commitments. It does not choose wire encodings, a digest construction, a journal serialization, or an authentication format.

The model represents the caller's exclusive per-profile writer lease as a required state predicate: every transaction constructor requires the lease to be held, and the transition relation preserves it. This captures the sequencing precondition; it does not implement, acquire, renew, or prove an operating-system/cross-process lock.

## Operation identity and retry contract

The journal's `operationId` is a durable idempotency key, not merely a trace identifier. A runtime implementation must persist the identifier and request commitment before any MLS result is exposed, and must preserve enough result evidence to recover the same operation after process restart.

### Identifier and request binding

- An application caller supplies a cryptographically random 128-bit identifier before the first outbound operation and durably retains it until completion. Its 32-character lowercase hexadecimal representation is also used as the relay `Idempotency-Key`; retries must use the same identifier and exact ciphertext bytes.
- For an inbound relay delivery, the stable delivery identity is the pair (mailbox ID, relay sequence). A client adapter may derive the 128-bit operation identifier as the first 16 bytes of SHA-256 over the domain separator `RFT-SIRM/Secure-Communications/MLS-inbound-delivery/v1\0`, the 16-byte mailbox ID, and the 8-byte big-endian sequence. A relay sequence without its mailbox ID is not a globally unique identifier. Direct non-relay callers must supply and retain their own stable 128-bit identifier.
- The request commitment is domain-separated and binds the profile, operation kind, MLS group identifier where applicable, and exact request bytes. For outbound application messages the request bytes are the plaintext supplied to the API; for inbound application messages they are the exact serialized MLS ciphertext. No trimming, re-encoding, or semantic normalization is allowed.
- An identifier is scoped to one persistent profile. It is not a credential, proof of sender identity, or replacement for MLS authentication and replay protection.

### Retry and acknowledgement semantics

- First use of an identifier may perform one MLS state transition and must atomically persist its request commitment, exact result, and target local generation with the MLS state.
- Repeating the same identifier with the same operation kind and request commitment while its published result is still pending returns the previously persisted result. It must not invoke OpenMLS again or advance the profile generation a second time. Once an inbound application acknowledgement is durable, recovery resumes the remaining relay acknowledgement without redelivering plaintext; once an outbound relay receipt is durable, recovery resumes journal completion without resending the ciphertext. After the completion/tombstone commit, a later retry returns an `already completed` outcome from the retained tombstone and never re-executes the MLS operation.
- Reusing an identifier with a different operation kind or request commitment is an idempotency conflict. The operation must fail without modifying MLS state or replacing the original record.
- An outbound result remains in the durable outbox until the relay has returned an accepted delivery receipt. A retry before that acknowledgement resubmits the exact stored ciphertext with the same relay idempotency key. A timeout is an unknown delivery outcome, not proof of rejection.
- An inbound plaintext result remains recoverable until the consuming application confirms that it has durably handled the result. The application acknowledgement and relay acknowledgement are separate effects: the relay item is acknowledged only after the local result has been durably consumed. If the process stops between those effects, recovery must recognize the already-acknowledged local operation and finish the relay acknowledgement without reprocessing the MLS message.
- Acknowledged identifiers remain as tombstones containing at least the identifier, operation kind, and request commitment. A tombstone must never be silently expired and then treated as a new operation. The completed ledger must contain at most one tombstone per operation ID: a non-unique ledger is treated as a recovery condition, and completion is allowed only for an ID absent from the ledger. The model proves that every transition preserves this uniqueness invariant. The prototype has not selected a bounded compaction or retention protocol; until one is formally specified, tombstones are retained for the lifetime of the profile and storage growth is an explicit limitation.
- Result delivery is at-least-once until the consuming side acknowledges it. This contract makes the local MLS transition idempotent; it does not make arbitrary application side effects exactly-once. A consumer must make its own durable side effect and local acknowledgement atomic, or make the side effect idempotent.

The relay currently retains its own idempotency record only for its configured message TTL (seven days by default). That transport window does not replace the longer-lived profile outbox: after relay expiry, resubmitting an unacknowledged stored ciphertext may create a new relay sequence, while MLS replay protection remains the recipient-side guard against applying the same MLS message twice.

### Formal and implementation boundary

The Lean transition model represents completed-operation tombstones, pending-retry classification, idempotency conflicts, application acknowledgement for inbound plaintext, outbound delivery receipts, and an explicit control-review decision before completion. The Rust runtime now has durable SQLCipher journals for outbound/inbound application messages, initial group creation and its exact Commit/Welcome outbox, KeyPackage creation/consumption, idempotent Welcome acceptance, authenticated inbound Proposal/Commit review, and MLS signing-credential rotation. The model still does not prove that the Rust runtime, SQLite durability, or relay integration refines every transition.

The Welcome journal does not serialize OpenMLS's in-memory `StagedWelcome`. Instead, it retains the exact Welcome and a protected copy of the matching `KeyPackageBundle`, then reconstructs the staged object by re-running OpenMLS staging after restart. The prepared/staged phase and one-time KeyPackage consumption are committed atomically. If the inviter pin fails, the Welcome operation becomes a rejected tombstone and its recovery material is cleared; ordinary one-time KeyPackage consumption remains recorded. The imported group and completed Welcome tombstone are committed together. The control journal serializes the authenticated OpenMLS `QueuedProposal` or `StagedCommit`, so approval after restart does not reprocess the original wire message. A standalone Proposal can be rejected; a staged Commit cannot, because the receiver has already consumed its sender-ratchet state. Incoming Commit/Proposal review is now covered by the runtime but remains only partially represented by the abstract Lean relation. The Lean relation requires a distinct authenticated peer acknowledgement before a credential change can complete; a relay enqueue receipt is not sufficient. The Rust runtime implements the MLS signing-credential path for exactly two-member groups; SQLCipher profile-key rotation, native credential-store migration, profile backup/restore, and anti-rollback remain unimplemented. Strict per-transition anchoring must remain disabled until all state-changing paths have equivalent durable recovery semantics. The SQLCipher-backed operation ledgers alone do not detect restoration of an older valid profile snapshot and must not be described as anti-rollback protection.

## Required transaction order

1. **Acquire ownership and verify the base.** Hold an exclusive per-profile writer lease across the complete transition, including recovery. Authenticate the selected anchor endpoint and verify that the local database generation equals the independently observed anchor generation. The TPM read/increment primitive is not compare-and-swap; another authorized writer must not race the sequence.

2. **Prepare durable evidence.** Build a recoverable staged representation of the exact next MLS state. Persist an operation journal binding the profile commitment, operation identifier and kind, expected old and next generations, request commitment, staged-state commitment, and result/outbox commitment. Persist any ciphertext or protected inbound result needed to finish the operation after restart. Sync and validate all of these artifacts before requesting the anchor advance.

   The staged representation cannot be merely an uncommitted in-memory OpenMLS object. Nor can the already-live database be modified in place and then assumed to be recoverable. The implementation must choose a separate staged database or an equally rigorous durable transactional representation.

3. **Advance the external anchor exactly once.** Request the exact next generation under the exclusive writer lease. Never automatically retry a command whose outcome may be unknown. A TPM NV counter's read/compare/increment/read-back sequence is not atomic across independent writers.

4. **Authenticate the read-back.** Record the target generation only after an authenticated read confirms the exact expected next value. The model deliberately distinguishes the hardware increment from recording the local journal phase: a crash can happen after the TPM increment but before the local phase update.

5. **Publish the database state.** Promote the exact staged state only after the external anchor is at the journal's target generation. The active database and anchor must then agree. An older database must never be opened as current merely because the application restarted.

6. **Expose the operation result.** Return outbound ciphertext or release authenticated inbound plaintext only after the database and anchor agree at the target generation and the journal/result evidence is durable.

7. **Acknowledge relay delivery.** For inbound relay items, send the relay acknowledgement only after the anchored MLS state and recoverable inbound result are durably published and the consuming application has confirmed durable handling of that result. Plaintext release, application acknowledgement, and relay acknowledgement are separate external effects; all are gated by the same published generation. Keep the journal until the result has been released and both required acknowledgements have completed.

8. **Complete and retire the journal.** Only after the operation's external effects are complete may the journal and staged-transition markers be retired and the profile return to Ready.

## Failure and restart behavior

| Failure point | Required behavior |
|---|---|
| Before preparation is durable | Keep the old profile authoritative; no anchor change |
| Prepared state exists; authenticated anchor is still at the old generation | Discard or resume the staged operation only after verifying the journal and writer lease; the old profile remains current |
| Anchor increment succeeded but its response/read-back was lost | Mark the profile RecoveryRequired/Unverifiable. Do not retry. Reconnect and perform a fresh authenticated read |
| Fresh read proves the old generation is unchanged | The exact staged operation may be aborted; clear it only after confirming the old generation |
| Fresh read proves the exact next generation | Resume the same staged operation and publish it; do not generate a different result or operation |
| Fresh read returns any other generation | Keep RecoveryRequired. Preserve evidence and require an explicit recovery procedure; do not guess or repair the counter |
| Anchor is advanced but staged DB, result, or durable journal is missing or invalid | RecoveryRequired; never reopen the old database as current |
| Database is published but result release or relay acknowledgement is incomplete | Resume only the journaled external effect; do not reapply the MLS transition |

An unavailable anchor is not equivalent to an unchanged anchor. A command error is not proof that the hardware did not execute the command. No software counter, SQLite value, local file, OS keyring entry, or relay database may be substituted as an anti-rollback fallback.

## Formal model coverage

The Lean transition relation models these boundaries:

- an explicitly held, exclusive per-profile writer lease that every transition requires and preserves;
- staging before external advance;
- external advance followed by an explicit authenticated read-back record;
- publication only at the exact anchored generation;
- result release and relay acknowledgement only after publication;
- journal completion only after result release and any inbound relay acknowledgement;
- safe abort when an authenticated read proves the anchor unchanged;
- RecoveryRequired when the command outcome is unknown or the observed value is unexpected;
- restart recovery when the exact target generation is observed;
- fail-closed startup when no recoverable journal accompanies a DB/anchor mismatch;
- unique completed-operation identifiers, with fail-closed classification of a corrupted/non-unique ledger and transition-preservation proof.

The model includes theorem statements for profile-commitment preservation, pre-anchor generation preservation, publication alignment, release/acknowledgement ordering, unknown-outcome fail-closed behavior, unusable RecoveryRequired states, inbound completion acknowledgement, and preservation of unique completed-operation identifiers.

## Explicit limitations and next implementation gates

This is an abstract protocol model, not a Rust implementation-refinement proof. Its durability booleans represent evidence that lower layers would need to supply. It does not prove that filesystem syncs, SQLCipher commits, key-store operations, TPM commands, or relay acknowledgements actually satisfy those properties. It also does not implement a cross-process lease, TPM attestation, a remote witness, hardware capability discovery, or per-operation rate/latency policy.

The Linux `swtpm` test validates the command path and adapter logic only. It does not establish physical TPM behavior, NV endurance, firmware behavior, vTPM isolation, target hardware latency, or production performance.

The remaining gates before strict per-transition anchoring are: an independently authenticated anchor provider on each supported platform; staged SQLite/MLS state and atomic publication rules; a cross-process profile-writer lease that survives recovery; an exact policy for handling an anchor outcome that is unknown or unexpected; crash-injection tests at every anchor/publication boundary; idempotent semantics for the remaining state-changing MLS operations (credential/profile-key changes); and a reviewed refinement argument connecting the Rust implementation to this model. The current operation ledger is unbounded and has no compaction protocol. Until these gates are closed, strict anti-rollback claims remain unsupported.
