namespace SecureCommunications.IdentityLifecycle

/- Abstract state model only; this file does not implement cryptography. -/

abbrev DeviceId := Nat
abbrev RequestNonce := Nat

structure AccountState where
  membershipVersion : Nat
  activeDevices : List DeviceId
  revokedDevices : List DeviceId
  consumedNonces : List RequestNonce
  deriving DecidableEq, Repr

def AccountInvariant (state : AccountState) : Prop :=
  ∀ device, device ∈ state.activeDevices → device ∉ state.revokedDevices

def emptyAccount : AccountState :=
  { membershipVersion := 0
    activeDevices := []
    revokedDevices := []
    consumedNonces := [] }

theorem emptyAccount_is_invariant : AccountInvariant emptyAccount := by
  intro device hActive
  simp [emptyAccount] at hActive

inductive LifecycleAction where
  | enrollDevice
  | revokeDevice
  deriving DecidableEq, Repr

structure LifecycleRequest where
  action : LifecycleAction
  device : DeviceId
  nonce : RequestNonce
  expectedVersion : Nat
  expiresAt : Nat
  deriving DecidableEq, Repr

/-
  PolicyApproval is an abstract authorization result bound to the exact
  account state and request. It is not a signature and has no implementation
  in this model.
-/
inductive EnrollmentTransition
    (PolicyApproval : AccountState → LifecycleRequest → Prop)
    (state : AccountState)
    (request : LifecycleRequest)
    (now : Nat)
    : AccountState → Prop where
  | accepted
      (approval : PolicyApproval state request)
      (actionMatches : request.action = LifecycleAction.enrollDevice)
      (versionMatches : request.expectedVersion = state.membershipVersion)
      (requestIsFresh : now < request.expiresAt)
      (nonceIsUnused : request.nonce ∉ state.consumedNonces)
      (deviceIsNew : request.device ∉ state.activeDevices)
      (deviceWasNotRevoked : request.device ∉ state.revokedDevices)
      (stateIsInvariant : AccountInvariant state)
      : EnrollmentTransition PolicyApproval state request now
          { state with
            membershipVersion := state.membershipVersion + 1
            activeDevices := request.device :: state.activeDevices
            consumedNonces := request.nonce :: state.consumedNonces }

theorem enrollment_increments_version
    (PolicyApproval : AccountState → LifecycleRequest → Prop)
    (state : AccountState) (req : LifecycleRequest) (now : Nat)
    (next : AccountState)
    (transition : EnrollmentTransition PolicyApproval state req now next) :
    next.membershipVersion = state.membershipVersion + 1 := by
  cases transition
  rfl

theorem enrollment_activates_device
    (PolicyApproval : AccountState → LifecycleRequest → Prop)
    (state : AccountState) (req : LifecycleRequest) (now : Nat)
    (next : AccountState)
    (transition : EnrollmentTransition PolicyApproval state req now next) :
    req.device ∈ next.activeDevices := by
  cases transition
  simp

theorem enrollment_consumes_nonce
    (PolicyApproval : AccountState → LifecycleRequest → Prop)
    (state : AccountState) (req : LifecycleRequest) (now : Nat)
    (next : AccountState)
    (transition : EnrollmentTransition PolicyApproval state req now next) :
    req.nonce ∈ next.consumedNonces := by
  cases transition
  simp

theorem enrollment_preserves_invariant
    (PolicyApproval : AccountState → LifecycleRequest → Prop)
    (state : AccountState) (req : LifecycleRequest) (now : Nat)
    (next : AccountState)
    (transition : EnrollmentTransition PolicyApproval state req now next) :
    AccountInvariant next := by
  cases transition with
  | accepted _ _ _ _ _ _ hNotRevoked hInvariant =>
      intro device hActive hRevoked
      change device = req.device ∨ device ∈ state.activeDevices at hActive
      rcases hActive with hNew | hExisting
      · subst device
        exact hNotRevoked hRevoked
      · exact hInvariant device hExisting hRevoked

theorem stale_enrollment_is_rejected
    (PolicyApproval : AccountState → LifecycleRequest → Prop)
    (state : AccountState) (req : LifecycleRequest) (now : Nat)
    (next : AccountState)
    (transition : EnrollmentTransition PolicyApproval state req now next)
    (stale : req.expectedVersion ≠ state.membershipVersion) :
    False := by
  cases transition with
  | accepted _ _ hVersionMatches _ _ _ _ _ =>
      exact stale hVersionMatches

theorem expired_enrollment_is_rejected
    (PolicyApproval : AccountState → LifecycleRequest → Prop)
    (state : AccountState) (req : LifecycleRequest) (now : Nat)
    (next : AccountState)
    (transition : EnrollmentTransition PolicyApproval state req now next)
    (expired : req.expiresAt ≤ now) :
    False := by
  cases transition with
  | accepted _ _ _ hRequestIsFresh _ _ _ _ =>
      exact Nat.not_lt_of_ge expired hRequestIsFresh

theorem replayed_enrollment_nonce_is_rejected
    (PolicyApproval : AccountState → LifecycleRequest → Prop)
    (state : AccountState) (req : LifecycleRequest) (now : Nat)
    (next : AccountState)
    (transition : EnrollmentTransition PolicyApproval state req now next)
    (alreadyConsumed : req.nonce ∈ state.consumedNonces) :
    False := by
  cases transition with
  | accepted _ _ _ _ hNonceIsUnused _ _ _ =>
      exact hNonceIsUnused alreadyConsumed

theorem duplicate_enrollment_is_rejected
    (PolicyApproval : AccountState → LifecycleRequest → Prop)
    (state : AccountState) (req : LifecycleRequest) (now : Nat)
    (next : AccountState)
    (transition : EnrollmentTransition PolicyApproval state req now next)
    (alreadyActive : req.device ∈ state.activeDevices) :
    False := by
  cases transition with
  | accepted _ _ _ _ _ hDeviceIsNew _ _ =>
      exact hDeviceIsNew alreadyActive

theorem revoked_device_reenrollment_is_rejected
    (PolicyApproval : AccountState → LifecycleRequest → Prop)
    (state : AccountState) (req : LifecycleRequest) (now : Nat)
    (next : AccountState)
    (transition : EnrollmentTransition PolicyApproval state req now next)
    (wasRevoked : req.device ∈ state.revokedDevices) :
    False := by
  cases transition with
  | accepted _ _ _ _ _ _ hDeviceWasNotRevoked _ =>
      exact hDeviceWasNotRevoked wasRevoked

inductive RevocationTransition
    (PolicyApproval : AccountState → LifecycleRequest → Prop)
    (state : AccountState)
    (request : LifecycleRequest)
    (now : Nat)
    : AccountState → Prop where
  | accepted
      (approval : PolicyApproval state request)
      (actionMatches : request.action = LifecycleAction.revokeDevice)
      (versionMatches : request.expectedVersion = state.membershipVersion)
      (requestIsFresh : now < request.expiresAt)
      (nonceIsUnused : request.nonce ∉ state.consumedNonces)
      (deviceIsActive : request.device ∈ state.activeDevices)
      (stateIsInvariant : AccountInvariant state)
      : RevocationTransition PolicyApproval state request now
          { state with
            membershipVersion := state.membershipVersion + 1
            activeDevices := state.activeDevices.filter (fun device => decide (device ≠ request.device))
            revokedDevices := request.device :: state.revokedDevices
            consumedNonces := request.nonce :: state.consumedNonces }

theorem revocation_increments_version
    (PolicyApproval : AccountState → LifecycleRequest → Prop)
    (state : AccountState) (req : LifecycleRequest) (now : Nat)
    (next : AccountState)
    (transition : RevocationTransition PolicyApproval state req now next) :
    next.membershipVersion = state.membershipVersion + 1 := by
  cases transition
  rfl

theorem revocation_removes_device
    (PolicyApproval : AccountState → LifecycleRequest → Prop)
    (state : AccountState) (req : LifecycleRequest) (now : Nat)
    (next : AccountState)
    (transition : RevocationTransition PolicyApproval state req now next) :
    req.device ∉ next.activeDevices := by
  cases transition
  simp [List.mem_filter]

theorem revocation_records_device
    (PolicyApproval : AccountState → LifecycleRequest → Prop)
    (state : AccountState) (req : LifecycleRequest) (now : Nat)
    (next : AccountState)
    (transition : RevocationTransition PolicyApproval state req now next) :
    req.device ∈ next.revokedDevices := by
  cases transition
  simp

theorem revocation_consumes_nonce
    (PolicyApproval : AccountState → LifecycleRequest → Prop)
    (state : AccountState) (req : LifecycleRequest) (now : Nat)
    (next : AccountState)
    (transition : RevocationTransition PolicyApproval state req now next) :
    req.nonce ∈ next.consumedNonces := by
  cases transition
  simp

theorem revocation_preserves_invariant
    (PolicyApproval : AccountState → LifecycleRequest → Prop)
    (state : AccountState) (req : LifecycleRequest) (now : Nat)
    (next : AccountState)
    (transition : RevocationTransition PolicyApproval state req now next) :
    AccountInvariant next := by
  cases transition with
  | accepted _ _ _ _ _ _ hInvariant =>
      intro device hActive hRevoked
      rcases List.mem_filter.mp hActive with ⟨hWasActive, hPredicate⟩
      have hNotTarget : device ≠ req.device := by
        simpa using hPredicate
      change device = req.device ∨ device ∈ state.revokedDevices at hRevoked
      rcases hRevoked with hTarget | hWasRevoked
      · exact hNotTarget hTarget
      · exact hInvariant device hWasActive hWasRevoked

theorem stale_revocation_is_rejected
    (PolicyApproval : AccountState → LifecycleRequest → Prop)
    (state : AccountState) (req : LifecycleRequest) (now : Nat)
    (next : AccountState)
    (transition : RevocationTransition PolicyApproval state req now next)
    (stale : req.expectedVersion ≠ state.membershipVersion) :
    False := by
  cases transition with
  | accepted _ _ hVersionMatches _ _ _ _ =>
      exact stale hVersionMatches

theorem expired_revocation_is_rejected
    (PolicyApproval : AccountState → LifecycleRequest → Prop)
    (state : AccountState) (req : LifecycleRequest) (now : Nat)
    (next : AccountState)
    (transition : RevocationTransition PolicyApproval state req now next)
    (expired : req.expiresAt ≤ now) :
    False := by
  cases transition with
  | accepted _ _ _ hRequestIsFresh _ _ _ =>
      exact Nat.not_lt_of_ge expired hRequestIsFresh

theorem replayed_revocation_nonce_is_rejected
    (PolicyApproval : AccountState → LifecycleRequest → Prop)
    (state : AccountState) (req : LifecycleRequest) (now : Nat)
    (next : AccountState)
    (transition : RevocationTransition PolicyApproval state req now next)
    (alreadyConsumed : req.nonce ∈ state.consumedNonces) :
    False := by
  cases transition with
  | accepted _ _ _ _ hNonceIsUnused _ _ =>
      exact hNonceIsUnused alreadyConsumed

theorem inactive_device_revocation_is_rejected
    (PolicyApproval : AccountState → LifecycleRequest → Prop)
    (state : AccountState) (req : LifecycleRequest) (now : Nat)
    (next : AccountState)
    (transition : RevocationTransition PolicyApproval state req now next)
    (notActive : req.device ∉ state.activeDevices) :
    False := by
  cases transition with
  | accepted _ _ _ _ _ hDeviceIsActive _ =>
      exact notActive hDeviceIsActive

inductive TrustStatus where
  | unknown
  | verified
  | changed
  | revoked
  | unverifiable
  deriving DecidableEq, Repr

inductive TrustEvent where
  | independentVerificationSucceeded
  | commitmentMismatchObserved
  | verificationUnavailable
  | authenticatedRevocation
  deriving DecidableEq, Repr

def advanceTrust : TrustStatus → TrustEvent → TrustStatus
  | .revoked, _ => .revoked
  | _, .authenticatedRevocation => .revoked
  | .changed, .verificationUnavailable => .changed
  | .changed, .commitmentMismatchObserved => .changed
  | .verified, .commitmentMismatchObserved => .changed
  | .unverifiable, .commitmentMismatchObserved => .changed
  | _, .independentVerificationSucceeded => .verified
  | _, .commitmentMismatchObserved => .unverifiable
  | _, .verificationUnavailable => .unverifiable

theorem revoked_trust_is_absorbing (event : TrustEvent) :
    advanceTrust .revoked event = .revoked := by
  cases event <;> rfl

end SecureCommunications.IdentityLifecycle
