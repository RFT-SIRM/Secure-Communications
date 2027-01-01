# Identity and Persistent Profile Lifecycle Formal Models

## Status and scope

This is an initial abstract identity/device lifecycle model written in Lean 4. It captures selected state-transition requirements from [Identity and Device Enrollment](IDENTITY_AND_DEVICE_ENROLLMENT.md). It is not an approved cryptographic protocol, enrollment implementation, authentication service, or implementation-refinement proof.

Source: [IdentityLifecycle.lean](../formal/identity-lifecycle/IdentityLifecycle.lean). The model uses Lean 4.37.1 and the standard library only.

## State and transitions

The abstract account state contains a membership version, active-device list, revoked-device list, and consumed-request nonce list. Device identifiers and nonces are natural numbers solely as abstract model values; this does not select production encodings or a nonce generator.

Enrollment requires an abstract authorization result bound to the exact prior state and request, the enrollment action, an expected membership version matching the current version, an unexpired request, an unused nonce, a device that is neither active nor revoked, and a valid active/revoked separation invariant. A successful transition increments the version, activates the device, and consumes the nonce.

Revocation has the same authorization, action, version, expiry, and nonce requirements, and requires the target device to be active. A successful transition increments the version, removes the device from the active list, records it as revoked, and consumes the nonce.

The checked theorems cover version increments, successful state updates, nonce consumption, preservation of active/revoked separation, rejection of stale versions, expired requests, replayed nonces, duplicate enrollment, re-enrollment of a revoked device, and revocation of a non-active device.

Trust status is modeled as Unknown, Verified, Changed, Revoked, or Unverifiable. Revocation is absorbing. A Changed status stays visible when verification is unavailable; an independent successful verification is required to move it back to Verified.

## Authorization boundary

Enrollment and revocation relations are parameterized by an abstract authorization proposition indexed by the exact prior account state and request. This deliberately does not choose root-key custody, delegated-device authority, a single-device rule, quorum, offline recovery, signature suite, or pairing protocol.

The model does not treat an abstract proof as a cryptographic signature. A future reviewed authorization component must validate the signed statement and only then supply the corresponding authorization result.

## Explicit non-claims

The model does not prove signature validity, key possession or custody, account ownership, civil identity, nonce unpredictability, entropy quality, clock trustworthiness, persistence, rollback resistance, MLS membership correctness, delivery behavior, session ratchets, or forward secrecy. It does not show that Rust or Python runtime code refines these transitions. It selects no production key hierarchy, credential schema, wire format, transparency system, or recovery construction.

These remain separate design and implementation gates. No end-to-end-security or production-readiness claim follows from this model.

## Reproducible verification

With Lean 4.37.1 installed, run:

```sh
lake build
lake check
```

The [Identity Lifecycle Formal Model workflow](../.github/workflows/identity-lifecycle-formal.yml) runs paranoid Lake checkers and an axiom audit. The workflow is read-only. CI success validates the Lean source against the pinned toolchain; it does not validate the assumptions supplied at the authorization boundary.


## Persistent profile lifecycle model

The second abstract module, [ProfileLifecycle.lean](../formal/identity-lifecycle/ProfileLifecycle.lean), covers the next storage milestone: staged key rotation, external anchor advancement, database publication, deferred old-key deletion, crash recovery, backup eligibility, and snapshot freshness.

It proves that preparation preserves the old active DB/key/anchor, anchor advancement makes the prior DB generation stale, publication aligns DB and key generations with the anchor while retaining the old key, and finalization returns to a consistent Ready state only after old-key references are resolved. It models abort before anchor advancement, resume after anchor advancement when the staged artifacts remain valid, and RecoveryRequired when those artifacts are not available. Stale, identity-substituted, unauthenticated snapshots and backups during rotation are rejected.

This module also deliberately leaves the anchor provider and backup cryptography abstract. Its durability booleans are assumptions, not proofs of actual filesystem synchronization or OS key-store persistence. It does not decide the anti-rollback checkpoint granularity; strict rollback protection requires the trusted anchor to cover every security-sensitive MLS state transition, or the remaining rollback window must be stated explicitly.

## Anti-rollback anchor contract model

The third abstract module, [AnchorContract.lean](../formal/identity-lifecycle/AnchorContract.lean), defines the provider boundary for strict restore. It distinguishes TPM NV counters and an independent remote witness from local files, OS credential stores, and unavailable providers. Strict restore requires a trusted backend and exact profile-commitment and generation equality. The checkpoint-advance relation preserves the profile commitment and advances the generation by exactly one.

The backend classification is an explicit assumption of this model. Lean does not prove that a physical TPM is provisioned correctly, that a TPM NV operation is crash-safe on a particular device, that a remote log is honest or non-equivocating, or that a witness quorum is independent. The model also does not establish that the current Rust client performs an anchor operation for each MLS state transition.


## Per-transition MLS journal model

The fourth abstract module, [MlsTransitionLifecycle.lean](../formal/identity-lifecycle/MlsTransitionLifecycle.lean), models the journal protocol required before anti-rollback can cover MLS state changes. It distinguishes outbound and inbound application messages, KeyPackage operations, Welcome acceptance, Commit/proposal application, and credential/profile-key changes.

The transition relation separates durable preparation, external anchor advancement, authenticated read-back, database publication, result release, relay acknowledgement, and journal retirement. It also distinguishes a command with an unknown outcome from a confirmed unchanged or confirmed advanced anchor value. Unknown or unexpected outcomes remain fail-closed; a confirmed target value resumes the same staged operation rather than creating a replacement.

The model's result-release and relay-acknowledgement transitions require publication at the anchored generation. Completing an inbound operation requires that the relay acknowledgement condition is satisfied. A profile returns to Ready only after the operation is fully reconciled.

This model does not implement a journal, staged database, hardware provider, cross-process lease, SQLCipher transaction, relay acknowledgement, or result-release mechanism. Its durability predicates and commitments are abstract assumptions. It is not a proof that the existing Rust client refines the model. The protocol and implementation gates are documented in [Per-Transition MLS Anchor Journal](MLS_TRANSITION_JOURNAL.md).


The transition model also makes the exclusive per-profile writer lease an explicit precondition for every transaction step and proves that a step preserves the lease. This represents an assumption supplied by the caller; it does not prove the correctness of the operating-system lock or provide a lease implementation.
