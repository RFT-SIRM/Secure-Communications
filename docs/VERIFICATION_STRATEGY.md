# Verification Strategy

## Status

The end-to-end protocol verification strategy remains prospective; no protocol state model or implementation-refinement proof has been added. The current relay source has finite unit and HTTP regression tests, but those tests are not a formal proof or independent security review.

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

## 8. Security testing beyond proofs

The release process must include adversarial parser tests, fuzzing, state-machine testing, replay and reordering scenarios, key lifecycle tests, dependency review, build provenance, and independent cryptographic review. Passing tests is evidence about tested cases, not a mathematical proof of overall security.
