namespace SecureCommunications.AnchorContract

/- Abstract provider contract only; no TPM or remote-service code is present. -/

inductive AnchorBackend where
  | tpm2NvCounter
  | remoteWitness
  | osCredentialStore
  | localFile
  | unavailable
  deriving DecidableEq, Repr

/--
Only backends whose monotonicity and independence have been established by
their own platform/service contract may authorize strict anti-rollback.
These propositions classify abstract backend contracts; they do not prove
that a physical TPM or remote service is configured correctly.
-/
def TrustedMonotonicGeneration : AnchorBackend → Prop
  | .tpm2NvCounter => True
  | .remoteWitness => True
  | .osCredentialStore => False
  | .localFile => False
  | .unavailable => False

structure ProfileCheckpoint where
  profileCommitment : Nat
  generation : Nat
  deriving DecidableEq, Repr

def SnapshotMatchesCheckpoint
    (checkpoint snapshot : ProfileCheckpoint) : Prop :=
  snapshot.profileCommitment = checkpoint.profileCommitment ∧
  snapshot.generation = checkpoint.generation

def StrictRestoreAllowed
    (backend : AnchorBackend)
    (checkpoint snapshot : ProfileCheckpoint) : Prop :=
  TrustedMonotonicGeneration backend ∧
  SnapshotMatchesCheckpoint checkpoint snapshot

theorem strict_restore_requires_trusted_backend
    (backend : AnchorBackend)
    (checkpoint snapshot : ProfileCheckpoint)
    (allowed : StrictRestoreAllowed backend checkpoint snapshot) :
    TrustedMonotonicGeneration backend :=
  allowed.1

theorem os_keyring_cannot_authorize_strict_restore
    (checkpoint snapshot : ProfileCheckpoint) :
    ¬ StrictRestoreAllowed .osCredentialStore checkpoint snapshot := by
  simp [StrictRestoreAllowed, TrustedMonotonicGeneration]

theorem local_file_cannot_authorize_strict_restore
    (checkpoint snapshot : ProfileCheckpoint) :
    ¬ StrictRestoreAllowed .localFile checkpoint snapshot := by
  simp [StrictRestoreAllowed, TrustedMonotonicGeneration]

theorem unavailable_anchor_cannot_authorize_strict_restore
    (checkpoint snapshot : ProfileCheckpoint) :
    ¬ StrictRestoreAllowed .unavailable checkpoint snapshot := by
  simp [StrictRestoreAllowed, TrustedMonotonicGeneration]

theorem strict_restore_requires_exact_checkpoint
    (backend : AnchorBackend)
    (checkpoint snapshot : ProfileCheckpoint)
    (allowed : StrictRestoreAllowed backend checkpoint snapshot) :
    snapshot.profileCommitment = checkpoint.profileCommitment ∧
    snapshot.generation = checkpoint.generation :=
  allowed.2

theorem stale_snapshot_is_rejected
    (backend : AnchorBackend)
    (checkpoint snapshot : ProfileCheckpoint)
    (stale : snapshot.generation < checkpoint.generation) :
    ¬ StrictRestoreAllowed backend checkpoint snapshot := by
  intro allowed
  exact Nat.ne_of_lt stale allowed.2.2

theorem substituted_profile_is_rejected
    (backend : AnchorBackend)
    (checkpoint snapshot : ProfileCheckpoint)
    (wrongProfile : snapshot.profileCommitment ≠ checkpoint.profileCommitment) :
    ¬ StrictRestoreAllowed backend checkpoint snapshot := by
  intro allowed
  exact wrongProfile allowed.2.1

/--
A provider accepts only the next generation for the same profile.
Serialization, authentication, compare-and-advance atomicity, and recovery
from an uncertain command result remain obligations of the implementation.
-/
inductive AdvanceCheckpoint
    (backend : AnchorBackend)
    (current next : ProfileCheckpoint) : Prop where
  | accepted
      (trustedBackend : TrustedMonotonicGeneration backend)
      (sameProfile : next.profileCommitment = current.profileCommitment)
      (nextGeneration : next.generation = current.generation + 1)
      : AdvanceCheckpoint backend current next

theorem anchor_advance_requires_trusted_backend
    (backend : AnchorBackend)
    (current next : ProfileCheckpoint)
    (transition : AdvanceCheckpoint backend current next) :
    TrustedMonotonicGeneration backend := by
  cases transition with
  | accepted trustedBackend _ _ =>
      exact trustedBackend

theorem anchor_advance_preserves_profile
    (backend : AnchorBackend)
    (current next : ProfileCheckpoint)
    (transition : AdvanceCheckpoint backend current next) :
    next.profileCommitment = current.profileCommitment := by
  cases transition with
  | accepted _ sameProfile _ =>
      exact sameProfile

theorem anchor_advance_increments_generation
    (backend : AnchorBackend)
    (current next : ProfileCheckpoint)
    (transition : AdvanceCheckpoint backend current next) :
    next.generation = current.generation + 1 := by
  cases transition with
  | accepted _ _ nextGeneration =>
      exact nextGeneration

theorem os_keyring_cannot_advance_anchor
    (current next : ProfileCheckpoint) :
    ¬ AdvanceCheckpoint .osCredentialStore current next := by
  intro transition
  have trusted := anchor_advance_requires_trusted_backend
    .osCredentialStore current next transition
  exact trusted

theorem local_file_cannot_advance_anchor
    (current next : ProfileCheckpoint) :
    ¬ AdvanceCheckpoint .localFile current next := by
  intro transition
  have trusted := anchor_advance_requires_trusted_backend
    .localFile current next transition
  exact trusted

theorem unavailable_backend_cannot_advance_anchor
    (current next : ProfileCheckpoint) :
    ¬ AdvanceCheckpoint .unavailable current next := by
  intro transition
  have trusted := anchor_advance_requires_trusted_backend
    .unavailable current next transition
  exact trusted

end SecureCommunications.AnchorContract
