# Verification Strategy

## Status

The end-to-end protocol verification strategy remains prospective; an initial abstract identity/device lifecycle state model is now machine-checked, but no implementation-refinement proof has been added. The relay has finite unit and HTTP regression tests, and the untagged main branch contains an experimental two-member MLS client with application-level regression tests. Neither runtime test suite is a formal proof, protocol conformance suite, or independent security review.

## 1. What formal verification can establish

A formal model may establish properties of explicitly stated protocol states, transitions, and assumptions. Candidate properties include:
- message acceptance only under an authenticated session state;
- uniqueness constraints for message identifiers, keys, and nonces;
- no acceptance of stale or replayed messages under the defined state model;
- correct key-update and session-epoch transitions;
- authorization of device enrolment and revocation;
- group membership and epoch-change invariants;
- version negotiation and downgrade prevention;
- explicit error states for failed authentication and malformed messages.

A proof is valid only for the definitions and assumptions actually represented in the formal model.

## 2. Lean 4

Lean 4 is a candidate for machine-checking the protocol state model, invariants, and selected refinement lemmas. The model must identify assumptions, imported axioms, and trusted components. A proof about an abstract state machine does not automatically prove that application code, network framing, parsers, cryptographic libraries, or deployed binaries implement that machine.

Implementation refinement requires a separate correspondence argument and appropriate testing or verification of each boundary.

### Initial identity lifecycle model

The initial model at [formal/identity-lifecycle/IdentityLifecycle.lean](../formal/identity-lifecycle/IdentityLifecycle.lean) defines successful enrollment and revocation transitions over an abstract account state. Lean checks membership-version increments, expiry and nonce guards, consumed-nonce recording, active/revoked separation, and the absorbing revocation trust state.

The authorization proposition is indexed by the exact prior account state and request. This keeps account-root, delegated-device, and quorum policy unresolved instead of silently choosing one. The model assumes that a future verifier supplies a valid authorization result; it does not prove signature validity or implement that verifier. Device identifiers and nonces are abstract values, not a wire representation or a claim about nonce entropy.

CI runs Lean 4.37.1 paranoid checks and an axiom audit. The full scope and non-claims are recorded in [Identity Lifecycle Formal Model](IDENTITY_LIFECYCLE_FORMAL_MODEL.md). These proofs do not establish that Rust or Python runtime code refines the model.

### Persistent profile lifecycle model

The abstract model at [formal/identity-lifecycle/ProfileLifecycle.lean](../formal/identity-lifecycle/ProfileLifecycle.lean) covers staged key rotation, external anchor advancement, DB publication, delayed old-key removal, crash recovery, backup eligibility, and snapshot freshness. It proves properties of those abstract transitions only. Durability flags are assumptions supplied by a future platform/storage layer; they do not prove that the OS key store, SQLCipher, SQLite WAL, atomic file replacement, or external monotonic anchor behaves as modeled. The unresolved anchor granularity is material: strict anti-rollback of MLS replay state requires the trusted checkpoint to cover every relevant durable state transition, or a narrower rollback guarantee must be stated.

### Anti-rollback anchor contract model

The abstract model at [formal/identity-lifecycle/AnchorContract.lean](../formal/identity-lifecycle/AnchorContract.lean) specifies which provider classes may authorize strict restore, exact profile/generation matching, and a one-step checkpoint-advance relation. It classifies TPM NV-counter and independent remote-witness providers as candidates, while local files, OS credential stores, and unavailable providers cannot authorize strict restore.

These classifications are explicit assumptions about provider contracts. The model does not prove a TPM's provisioning, NV write rate/durability, a remote append-only log's consistency or witness independence, or the Rust implementation's per-MLS-transition integration. CI separately audits the AnchorContract root. The operational decision record remains a proposal; no runtime provider or backup cryptography is implemented.

## 3. ARITHION

ARITHION may be used for typed exact computations and its explicitly supported proof-object calculus. Its current proof kernel is a bounded rational-equality calculus. It is not a universal theorem prover, and it does not automatically prove properties of arbitrary application code or cryptographic implementations.

## 4. SIRM-Core

SIRM-Core may provide task contracts and evidence classification for supported exact computations. Its status labels must retain their documented meanings. They must not be used to imply that arbitrary message content is factually true or that a messaging session is cryptographically secure.

## 5. SIRM-Security

SIRM-Security may provide supported post-quantum cryptographic primitives and signed/sealed artifacts. It does not currently supply the full identity, session-ratchet, replay, group, media, or secure-channel architecture required by this project.

A signature over proof-object bytes proves a signature over those bytes under the assumed key-authentication process. It does not prove that the mathematical statement is true.

## 6. Evidence record

Every verification result should record:
- exact repository commit and source version;
- toolchain and dependency versions;
- theorem or test target;
- assumptions and imported axioms;
- verification scope;
- independent checker status where applicable;
- known limitations and remaining obligations.

## 7. Current relay test scope

The experimental relay test suite covers capability separation, private database-file permissions, bounded queues and idempotency records, TTL cleanup, transactional monotonic sequence allocation under concurrent submissions, mailbox revocation, strict HTTP input handling, and opaque send/poll/ack behavior. These are regression checks for the implemented code paths; they do not prove security against all inputs or deployment environments.

## 8. Experimental MLS client test scope

The experimental MLS client tests exercise a two-member RFC 9420 flow, signature-validated KeyPackage input, credential-label matching for the peer and Welcome sender, application-message authentication in both directions, malformed and oversized input, tampering, and replay rejection. These tests run against the pinned OpenMLS release; they do not establish interoperability with an independent MLS implementation, identity-service correctness, persistent-storage safety, PQ support, or production readiness.

## 9. Security testing beyond proofs

The release process must include adversarial parser tests, fuzzing, state-machine testing, replay and reordering scenarios, key lifecycle tests, dependency review, build provenance, and independent cryptographic review. Passing tests is evidence about tested cases, not a mathematical proof of overall security.
