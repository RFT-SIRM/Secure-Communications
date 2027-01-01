namespace SecureCommunications.ProfileLifecycle

/- Abstract persistent-profile lifecycle model; no cryptography is implemented. -/

inductive RotationPhase where
  | ready
  | prepared
  | anchorAdvanced
  | published
  | recoveryRequired
  deriving DecidableEq, Repr

structure ProfileState where
  identityCommitment : Nat
  databaseGeneration : Nat
  anchorGeneration : Nat
  activeKeyGeneration : Nat
  phase : RotationPhase
  stagedGeneration : Option Nat
  stagedKeyDurable : Bool
  stagedDatabaseVerified : Bool
  journalDurable : Bool
  previousKeyRetained : Bool
  deriving DecidableEq, Repr

def ProfileUsable (state : ProfileState) : Prop :=
  state.phase = .ready ∧
  state.databaseGeneration = state.anchorGeneration ∧
  state.activeKeyGeneration = state.anchorGeneration ∧
  state.stagedGeneration = none ∧
  state.stagedKeyDurable = false ∧
  state.stagedDatabaseVerified = false ∧
  state.journalDurable = false ∧
  state.previousKeyRetained = false

/--
A snapshot is acceptable only when its profile commitment and generation
match the independently trusted anchor and its authenticated format verifier
has accepted it. This relation does not implement that verifier or the anchor.
-/
structure Snapshot where
  identityCommitment : Nat
  generation : Nat
  authenticated : Bool
  deriving DecidableEq, Repr

def SnapshotAcceptable
    (anchorGeneration identityCommitment : Nat)
    (snapshot : Snapshot) : Prop :=
  snapshot.generation = anchorGeneration ∧
  snapshot.identityCommitment = identityCommitment ∧
  snapshot.authenticated = true

def BackupAllowed (state : ProfileState) (snapshot : Snapshot) : Prop :=
  ProfileUsable state ∧
  SnapshotAcceptable state.anchorGeneration state.identityCommitment snapshot ∧
  snapshot.generation = state.databaseGeneration

/--
Preparation creates and validates a staged database/key pair while preserving
the currently active database, key, and external anchor. The Boolean fields
represent evidence supplied by lower layers; this model does not prove fsync,
SQLCipher authentication, or credential-store durability.
-/
inductive PrepareRotation : ProfileState → ProfileState → Prop where
  | accepted
      (state : ProfileState)
      (isReady : state.phase = .ready)
      (databaseMatchesAnchor : state.databaseGeneration = state.anchorGeneration)
      (keyMatchesAnchor : state.activeKeyGeneration = state.anchorGeneration)
      (noExistingStage : state.stagedGeneration = none)
      (noStagedKey : state.stagedKeyDurable = false)
      (noStagedDatabase : state.stagedDatabaseVerified = false)
      (noJournal : state.journalDurable = false)
      (noRetainedPreviousKey : state.previousKeyRetained = false)
      : PrepareRotation state
          { state with
            phase := .prepared
            stagedGeneration := some (state.anchorGeneration + 1)
            stagedKeyDurable := true
            stagedDatabaseVerified := true
            journalDurable := true
            previousKeyRetained := true }

/-- Anchor advancement is allowed only after the new key, staged DB, and journal are durable. -/
inductive AdvanceRotationAnchor : ProfileState → ProfileState → Prop where
  | accepted
      (state : ProfileState)
      (isPrepared : state.phase = .prepared)
      (databaseMatchesAnchor : state.databaseGeneration = state.anchorGeneration)
      (activeKeyMatchesAnchor : state.activeKeyGeneration = state.anchorGeneration)
      (stagedGenerationMatches : state.stagedGeneration = some (state.anchorGeneration + 1))
      (keyIsDurable : state.stagedKeyDurable = true)
      (databaseIsVerified : state.stagedDatabaseVerified = true)
      (journalIsDurable : state.journalDurable = true)
      (oldKeyIsRetained : state.previousKeyRetained = true)
      : AdvanceRotationAnchor state
          { state with
            phase := .anchorAdvanced
            anchorGeneration := state.anchorGeneration + 1 }

/-- The staged DB becomes active only after the external anchor has advanced. -/
inductive PublishRotation : ProfileState → ProfileState → Prop where
  | accepted
      (state : ProfileState)
      (isAnchored : state.phase = .anchorAdvanced)
      (oldDatabaseIsBehind : state.databaseGeneration + 1 = state.anchorGeneration)
      (stagedGenerationMatches : state.stagedGeneration = some state.anchorGeneration)
      (keyIsDurable : state.stagedKeyDurable = true)
      (databaseIsVerified : state.stagedDatabaseVerified = true)
      (journalIsDurable : state.journalDurable = true)
      (oldKeyIsRetained : state.previousKeyRetained = true)
      : PublishRotation state
          { state with
            phase := .published
            databaseGeneration := state.anchorGeneration
            activeKeyGeneration := state.anchorGeneration }

/--
Old key material may be removed only after the new DB and key are active at
the anchored generation and all external references requiring the old key
have been resolved by the backup-retention/recovery policy.
-/
inductive FinalizeRotation : ProfileState → ProfileState → Prop where
  | accepted
      (state : ProfileState)
      (isPublished : state.phase = .published)
      (databaseMatchesAnchor : state.databaseGeneration = state.anchorGeneration)
      (keyMatchesAnchor : state.activeKeyGeneration = state.anchorGeneration)
      (stagedGenerationMatches : state.stagedGeneration = some state.anchorGeneration)
      (oldKeyReferencesResolved : Prop)
      (oldKeyReferencesAreResolved : oldKeyReferencesResolved)
      : FinalizeRotation state
          { state with
            phase := .ready
            stagedGeneration := none
            stagedKeyDurable := false
            stagedDatabaseVerified := false
            journalDurable := false
            previousKeyRetained := false }

/--
Crash recovery distinguishes the three commit boundaries:
* before anchor advancement, the old active profile is still authoritative;
* after anchor advancement, a valid staged DB must be published or the profile
  is put into RecoveryRequired; the old DB is never reopened as current;
* after publication, cleanup can finish only when old-key references are resolved.
-/
inductive CrashRecovery : ProfileState → ProfileState → Prop where
  | abortUnanchoredPreparation
      (state : ProfileState)
      (isPrepared : state.phase = .prepared)
      (databaseMatchesAnchor : state.databaseGeneration = state.anchorGeneration)
      (keyMatchesAnchor : state.activeKeyGeneration = state.anchorGeneration)
      : CrashRecovery state
          { state with
            phase := .ready
            stagedGeneration := none
            stagedKeyDurable := false
            stagedDatabaseVerified := false
            journalDurable := false
            previousKeyRetained := false }
  | resumeAnchoredPreparation
      (state : ProfileState)
      (isAnchored : state.phase = .anchorAdvanced)
      (oldDatabaseIsBehind : state.databaseGeneration + 1 = state.anchorGeneration)
      (stagedGenerationMatches : state.stagedGeneration = some state.anchorGeneration)
      (keyIsDurable : state.stagedKeyDurable = true)
      (databaseIsVerified : state.stagedDatabaseVerified = true)
      (journalIsDurable : state.journalDurable = true)
      (oldKeyIsRetained : state.previousKeyRetained = true)
      : CrashRecovery state
          { state with
            phase := .published
            databaseGeneration := state.anchorGeneration
            activeKeyGeneration := state.anchorGeneration }
  | failClosedAfterAnchoring
      (state : ProfileState)
      (isAnchored : state.phase = .anchorAdvanced)
      (stagedKeyMissing : state.stagedKeyDurable = false ∨
        state.stagedDatabaseVerified = false ∨ state.journalDurable = false)
      : CrashRecovery state
          { state with phase := .recoveryRequired }
  | finishPublishedCleanup
      (state : ProfileState)
      (isPublished : state.phase = .published)
      (databaseMatchesAnchor : state.databaseGeneration = state.anchorGeneration)
      (keyMatchesAnchor : state.activeKeyGeneration = state.anchorGeneration)
      (stagedGenerationMatches : state.stagedGeneration = some state.anchorGeneration)
      (oldKeyReferencesResolved : Prop)
      (oldKeyReferencesAreResolved : oldKeyReferencesResolved)
      : CrashRecovery state
          { state with
            phase := .ready
            stagedGeneration := none
            stagedKeyDurable := false
            stagedDatabaseVerified := false
            journalDurable := false
            previousKeyRetained := false }

theorem preparation_preserves_active_database_and_anchor
    (state next : ProfileState)
    (transition : PrepareRotation state next) :
    next.databaseGeneration = state.databaseGeneration ∧
    next.anchorGeneration = state.anchorGeneration ∧
    next.activeKeyGeneration = state.activeKeyGeneration := by
  cases transition
  simp

theorem anchor_advance_makes_old_database_stale
    (state next : ProfileState)
    (transition : AdvanceRotationAnchor state next) :
    state.databaseGeneration < next.anchorGeneration := by
  cases transition with
  | accepted _ hDatabaseMatches _ _ _ _ _ _ =>
      simpa [hDatabaseMatches] using Nat.lt_succ_self state.anchorGeneration

theorem old_key_is_retained_until_publication
    (state next : ProfileState)
    (transition : AdvanceRotationAnchor state next) :
    next.previousKeyRetained = true := by
  cases transition with
  | accepted _ _ _ _ _ _ hOldKeyRetained =>
      exact hOldKeyRetained

theorem publication_aligns_database_and_key_with_anchor
    (state next : ProfileState)
    (transition : PublishRotation state next) :
    next.databaseGeneration = next.anchorGeneration ∧
    next.activeKeyGeneration = next.anchorGeneration ∧
    next.previousKeyRetained = true := by
  cases transition with
  | accepted _ _ _ _ _ _ hOldKeyRetained =>
      simp [hOldKeyRetained]

theorem finalization_returns_consistent_profile
    (state next : ProfileState)
    (transition : FinalizeRotation state next) :
    ProfileUsable next ∧ next.previousKeyRetained = false := by
  cases transition with
  | accepted _ hDatabaseMatches hKeyMatches _ _ _ =>
      simp [ProfileUsable, hDatabaseMatches, hKeyMatches]

theorem unanchored_crash_can_retain_old_profile
    (state next : ProfileState)
    (transition : CrashRecovery state next)
    (isPrepared : state.phase = .prepared)
    (oldDatabaseMatches : state.databaseGeneration = state.anchorGeneration)
    (oldKeyMatches : state.activeKeyGeneration = state.anchorGeneration) :
    ProfileUsable next := by
  cases transition with
  | abortUnanchoredPreparation _ hDatabaseMatches hKeyMatches =>
      simp [ProfileUsable, hDatabaseMatches, hKeyMatches]
  | resumeAnchoredPreparation h _ _ _ _ _ _ =>
      simp [h] at isPrepared
  | failClosedAfterAnchoring h _ =>
      simp [h] at isPrepared
  | finishPublishedCleanup h _ _ _ _ _ =>
      simp [h] at isPrepared

theorem anchored_crash_without_durable_stage_fails_closed
    (state next : ProfileState)
    (transition : CrashRecovery state next)
    (isAnchored : state.phase = .anchorAdvanced)
    (stageUnavailable :
      state.stagedKeyDurable = false ∨
      state.stagedDatabaseVerified = false ∨ state.journalDurable = false) :
    next.phase = .recoveryRequired := by
  cases transition with
  | abortUnanchoredPreparation h _ _ =>
      simp [h] at isAnchored
  | resumeAnchoredPreparation _ _ _ hKey hDatabase hJournal _ =>
      simp [hKey, hDatabase, hJournal] at stageUnavailable
  | failClosedAfterAnchoring _ _ =>
      rfl
  | finishPublishedCleanup h _ _ _ _ _ =>
      simp [h] at isAnchored

theorem published_crash_cleanup_preserves_usable_profile
    (state next : ProfileState)
    (transition : CrashRecovery state next)
    (isPublished : state.phase = .published)
    (databaseMatches : state.databaseGeneration = state.anchorGeneration)
    (keyMatches : state.activeKeyGeneration = state.anchorGeneration) :
    ProfileUsable next := by
  cases transition with
  | abortUnanchoredPreparation h _ _ =>
      simp [h] at isPublished
  | resumeAnchoredPreparation h _ _ _ _ _ _ =>
      simp [h] at isPublished
  | failClosedAfterAnchoring h _ =>
      simp [h] at isPublished
  | finishPublishedCleanup _ _ _ _ _ _ =>
      simp [ProfileUsable, databaseMatches, keyMatches]

theorem stale_snapshot_is_rejected
    (anchor identity : Nat) (snapshot : Snapshot)
    (isStale : snapshot.generation < anchor) :
    ¬ SnapshotAcceptable anchor identity snapshot := by
  intro accepted
  exact Nat.ne_of_lt isStale accepted.1

theorem substituted_identity_snapshot_is_rejected
    (anchor identity : Nat) (snapshot : Snapshot)
    (wrongIdentity : snapshot.identityCommitment ≠ identity) :
    ¬ SnapshotAcceptable anchor identity snapshot := by
  intro accepted
  exact wrongIdentity accepted.2.1

theorem unauthenticated_snapshot_is_rejected
    (anchor identity : Nat) (snapshot : Snapshot)
    (notAuthenticated : snapshot.authenticated = false) :
    ¬ SnapshotAcceptable anchor identity snapshot := by
  intro accepted
  change snapshot.generation = anchor ∧
    snapshot.identityCommitment = identity ∧
    snapshot.authenticated = true at accepted
  rcases accepted with ⟨_, _, authenticated⟩
  rw [notAuthenticated] at authenticated
  cases authenticated

theorem backup_is_blocked_during_rotation
    (state : ProfileState) (snapshot : Snapshot)
    (notReady : state.phase ≠ .ready) :
    ¬ BackupAllowed state snapshot := by
  intro allowed
  exact notReady allowed.1.1

theorem recovery_required_profile_is_not_usable
    (state : ProfileState)
    (isRecoveryRequired : state.phase = .recoveryRequired) :
    ¬ ProfileUsable state := by
  intro usable
  have isReady : state.phase = .ready := usable.1
  rw [isRecoveryRequired] at isReady
  cases isReady

end SecureCommunications.ProfileLifecycle
