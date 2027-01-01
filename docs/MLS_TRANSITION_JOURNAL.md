# Per-Transition MLS Anchor Journal

## Status

**Formal protocol model only; runtime implementation is not approved or connected.** This document specifies the transaction boundary that must exist before a monotonic anchor can safely protect persistent MLS state. The Lean model is [MlsTransitionLifecycle.lean](../formal/identity-lifecycle/MlsTransitionLifecycle.lean).

The current `PersistentMlsClient` still commits operations through its SQLite transaction helper and returns from the operation without an independent TPM or witness checkpoint. The experimental Linux TPM transport is not called by the client. This record must not be interpreted as evidence that the current client detects rollback.

## Security objective

Every durable MLS operation that consumes or advances security-sensitive state must bind exactly one staged state transition to exactly one external generation advance. The resulting ciphertext, plaintext, or relay acknowledgement must not become externally visible before the staged state has been anchored and published.

The operation classes represented in the model are:

- outbound application-message creation;
- inbound application-message processing;
- KeyPackage creation or consumption;
- Welcome acceptance;
- Commit or proposal application;
- credential or profile-key change.

The model uses natural numbers as abstract identifiers and commitments. It does not choose wire encodings, a digest construction, a journal serialization, or an authentication format.

The model represents the caller's exclusive per-profile writer lease as a required state predicate: every transaction constructor requires the lease to be held, and the transition relation preserves it. This captures the sequencing precondition; it does not implement, acquire, renew, or prove an operating-system/cross-process lock.

## Required transaction order

1. **Acquire ownership and verify the base.** Hold an exclusive per-profile writer lease across the complete transition, including recovery. Authenticate the selected anchor endpoint and verify that the local database generation equals the independently observed anchor generation. The TPM read/increment primitive is not compare-and-swap; another authorized writer must not race the sequence.

2. **Prepare durable evidence.** Build a recoverable staged representation of the exact next MLS state. Persist an operation journal binding the profile commitment, operation identifier and kind, expected old and next generations, request commitment, staged-state commitment, and result/outbox commitment. Persist any ciphertext or protected inbound result needed to finish the operation after restart. Sync and validate all of these artifacts before requesting the anchor advance.

   The staged representation cannot be merely an uncommitted in-memory OpenMLS object. Nor can the already-live database be modified in place and then assumed to be recoverable. The implementation must choose a separate staged database or an equally rigorous durable transactional representation.

3. **Advance the external anchor exactly once.** Request the exact next generation under the exclusive writer lease. Never automatically retry a command whose outcome may be unknown. A TPM NV counter's read/compare/increment/read-back sequence is not atomic across independent writers.

4. **Authenticate the read-back.** Record the target generation only after an authenticated read confirms the exact expected next value. The model deliberately distinguishes the hardware increment from recording the local journal phase: a crash can happen after the TPM increment but before the local phase update.

5. **Publish the database state.** Promote the exact staged state only after the external anchor is at the journal's target generation. The active database and anchor must then agree. An older database must never be opened as current merely because the application restarted.

6. **Expose the operation result.** Return outbound ciphertext or release authenticated inbound plaintext only after the database and anchor agree at the target generation and the journal/result evidence is durable.

7. **Acknowledge relay delivery.** For inbound relay items, send the relay acknowledgement only after the anchored MLS state and recoverable inbound result are durably published. Plaintext release and relay acknowledgement are separate external effects; both are gated by the same published generation. Keep the journal until the result has been released and the required relay acknowledgement has completed.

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
- fail-closed startup when no recoverable journal accompanies a DB/anchor mismatch.

The model includes theorem statements for profile-commitment preservation, pre-anchor generation preservation, publication alignment, release/acknowledgement ordering, unknown-outcome fail-closed behavior, unusable RecoveryRequired states, and the inbound completion acknowledgement condition.

## Explicit limitations and next implementation gates

This is an abstract protocol model, not a Rust implementation-refinement proof. Its durability booleans represent evidence that lower layers would need to supply. It does not prove that filesystem syncs, SQLCipher commits, key-store operations, TPM commands, or relay acknowledgements actually satisfy those properties. It also does not implement a cross-process lease, TPM attestation, a remote witness, hardware capability discovery, or per-operation rate/latency policy.

The Linux `swtpm` test validates the command path and adapter logic only. It does not establish physical TPM behavior, NV endurance, firmware behavior, vTPM isolation, target hardware latency, or production performance.

Before runtime integration, the project still needs: an independently authenticated anchor provider on each supported platform; a durable and bounded journal format; staged SQLite/MLS state and atomic publication rules; a cross-process profile-writer lease that survives recovery; an exact policy for handling an anchor outcome that is unknown or unexpected; tests for crash injection at every boundary; and a reviewed refinement argument connecting the Rust implementation to this model. Until then, strict anti-rollback claims remain unsupported.
