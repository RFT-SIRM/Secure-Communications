# Identity Lifecycle Formal Model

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
