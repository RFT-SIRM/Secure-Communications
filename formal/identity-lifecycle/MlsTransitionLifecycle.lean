namespace SecureCommunications.MlsTransitionLifecycle

/-!
Abstract transaction protocol for security-sensitive MLS state changes.

This model contains no cryptography, SQLite calls, filesystem synchronization,
TPM commands, or relay implementation. Its durability booleans are evidence
supplied by lower layers. The model states the ordering obligations those
layers must satisfy before a result becomes externally visible.
-/

inductive OperationKind where
  | outboundApplicationMessage
  | inboundApplicationMessage
  | keyPackageCreationOrConsumption
  | welcomeAcceptance
  | groupInvitationCreation
  | inboundControlMessageReview
  | commitOrProposalApplication
  | credentialOrProfileKeyChange
  deriving DecidableEq, Repr

inductive TransactionPhase where
  | ready
  | prepared
  | anchored
  | published
  | recoveryRequired
  deriving DecidableEq, Repr

/-- Result of classifying a retry against the current profile operation state. -/
inductive RetryDisposition where
  | executeNew
  | returnPublishedResult
  | alreadyCompleted
  | rejectConflict
  | resumePending
  | recoveryRequired
  | blockedByPendingOperation
  deriving DecidableEq, Repr

/-- An inbound relay item must not be acknowledged before its MLS state is durable. -/
def RelayAcknowledgementRequired : OperationKind → Prop
  | .inboundApplicationMessage => True
  | _ => False

/-- Inbound plaintext is not complete until its consuming application confirms durable handling. -/
def ApplicationAcknowledgementRequired : OperationKind → Prop
  | .inboundApplicationMessage => True
  | _ => False

/-- Outbound ciphertext or group-invitation artifacts require an accepted delivery receipt. -/
def OutboundDeliveryReceiptRequired : OperationKind → Prop
  | .outboundApplicationMessage => True
  | .groupInvitationCreation => True
  | _ => False

/-- A credential update completes only after the authenticated peer applies it. -/
def CredentialUpdateAcknowledgementRequired : OperationKind → Prop
  | .credentialOrProfileKeyChange => True
  | _ => False

/-- An incoming Proposal or Commit remains pending until explicit application review. -/
def ControlReviewDecisionRequired : OperationKind → Prop
  | .inboundControlMessageReview => True
  | _ => False

/--
A durable journal binds one operation to one profile and one exact generation
step. Commitments stand for authenticated digests supplied by an implementation;
they are not cryptographic constructions in this model.
-/
structure TransitionJournal where
  profileCommitment : Nat
  operationId : Nat
  kind : OperationKind
  fromGeneration : Nat
  toGeneration : Nat
  requestCommitment : Nat
  stagedStateCommitment : Nat
  resultCommitment : Nat
  deriving DecidableEq, Repr

/--
A completed-operation tombstone is retained after its result has been
acknowledged. The result bytes may then be retired, but the operation identity
and commitments remain to prevent a later retry from executing again.
-/
structure CompletedOperation where
  operationId : Nat
  kind : OperationKind
  requestCommitment : Nat
  resultCommitment : Nat
  generation : Nat
  deriving DecidableEq, Repr

def findCompletedOperation :
    List CompletedOperation → Nat → Option CompletedOperation
  | [], _ => none
  | operation :: rest, operationId =>
      if operation.operationId = operationId then
        some operation
      else
        findCompletedOperation rest operationId

/--
databaseGeneration describes the generation opened from the local database.
anchorGeneration is the last authenticated value observed from the external
provider. When anchorAvailable is false, anchorGeneration is only the last
known value and must not be used for a decision.
-/
structure ProfileState where
  profileCommitment : Nat
  databaseGeneration : Nat
  anchorGeneration : Nat
  anchorAvailable : Bool
  writerLeaseHeld : Bool
  phase : TransactionPhase
  journal : Option TransitionJournal
  stagedDatabaseDurable : Bool
  journalDurable : Bool
  resultDurable : Bool
  resultReleased : Bool
  applicationAcknowledged : Bool
  relayAcknowledged : Bool
  relayDeliveryAcknowledged : Bool
  credentialUpdateAcknowledged : Bool
  controlReviewPending : Bool
  controlReviewDecided : Bool
  completedLedgerDurable : Bool
  completedOperations : List CompletedOperation
  deriving DecidableEq, Repr

/-- The completed-operation ledger has at most one tombstone for each operation identifier. -/
def CompletedOperationIdsUnique (state : ProfileState) : Prop :=
  (state.completedOperations.map (fun operation => operation.operationId)).Nodup

def initialState (profileCommitment : Nat) : ProfileState :=
  { profileCommitment := profileCommitment
    databaseGeneration := 0
    anchorGeneration := 0
    anchorAvailable := true
    writerLeaseHeld := true
    phase := .ready
    journal := none
    stagedDatabaseDurable := false
    journalDurable := false
    resultDurable := false
    resultReleased := false
    applicationAcknowledged := false
    relayAcknowledged := false
    relayDeliveryAcknowledged := false
    credentialUpdateAcknowledged := false
    controlReviewPending := false
    controlReviewDecided := false
    completedLedgerDurable := true
    completedOperations := [] }

/-- Only a fully reconciled Ready profile may start another state transition. -/
def ProfileUsable (state : ProfileState) : Prop :=
  state.phase = .ready ∧
  state.anchorAvailable = true ∧
  state.writerLeaseHeld = true ∧
  state.databaseGeneration = state.anchorGeneration ∧
  state.journal = none ∧
  state.stagedDatabaseDurable = false ∧
  state.journalDurable = false ∧
  state.resultDurable = false ∧
  state.resultReleased = false ∧
  state.applicationAcknowledged = false ∧
  state.relayAcknowledged = false ∧
  state.relayDeliveryAcknowledged = false ∧
  state.credentialUpdateAcknowledged = false ∧
  state.controlReviewPending = false ∧
  state.controlReviewDecided = false ∧
  state.completedLedgerDurable = true ∧
  CompletedOperationIdsUnique state


/--
Classify a retry without changing profile state.

An exact retry of a published in-flight operation may read its durable result.
A matching operation whose anchor transition is still pending must resume that
same journal; it must not start another MLS transition. A different request
using the same identifier is a conflict. After acknowledgement and completion,
the retained tombstone returns an already-completed disposition and prevents
re-execution without redelivering retired plaintext/ciphertext.
-/
noncomputable def retryDisposition
    (state : ProfileState)
    (operationId : Nat)
    (kind : OperationKind)
    (requestCommitment : Nat) : RetryDisposition := by
  classical
  exact
    if state.completedLedgerDurable then
      if CompletedOperationIdsUnique state then
        match state.journal with
        | some journal =>
            if journal.operationId = operationId then
              if journal.kind = kind then
                if journal.requestCommitment = requestCommitment then
                  if state.phase = .recoveryRequired then
                    .recoveryRequired
                  else if state.phase = .published then
                    if state.anchorAvailable then
                      if state.databaseGeneration = state.anchorGeneration then
                        if state.resultDurable then
                          if journal.kind = .inboundApplicationMessage then
                            if state.applicationAcknowledged then .resumePending
                            else .returnPublishedResult
                          else if journal.kind = .outboundApplicationMessage then
                            if state.relayDeliveryAcknowledged then .resumePending
                            else .returnPublishedResult
                          else if journal.kind = .groupInvitationCreation then
                            if state.relayDeliveryAcknowledged then .resumePending
                            else .returnPublishedResult
                          else if journal.kind = .credentialOrProfileKeyChange then
                            if state.credentialUpdateAcknowledged then .resumePending
                            else .returnPublishedResult
                          else if journal.kind = .inboundControlMessageReview then
                            if state.controlReviewDecided then .resumePending
                            else .returnPublishedResult
                          else
                            .returnPublishedResult
                        else
                          .recoveryRequired
                      else
                        .recoveryRequired
                    else
                      .recoveryRequired
                  else
                    .resumePending
                else
                  .rejectConflict
              else
                .rejectConflict
            else
              .blockedByPendingOperation
        | none =>
            if state.phase = .ready then
              match findCompletedOperation state.completedOperations operationId with
              | none => .executeNew
              | some completed =>
                  if completed.kind = kind then
                    if completed.requestCommitment = requestCommitment then
                      .alreadyCompleted
                    else
                      .rejectConflict
                  else
                    .rejectConflict
            else
              .recoveryRequired
      else
        .recoveryRequired
    else
      .recoveryRequired

/--
The result is staged durably with the new MLS state. For an inbound message
this represents protected storage from which plaintext can be released after
publication; for an outbound message it represents a durable outbox artifact.
-/
inductive TransitionStep : ProfileState → ProfileState → Prop where
  | prepare
      (state : ProfileState)
      (writerLeaseHeld : state.writerLeaseHeld = true)
      (kind : OperationKind)
      (operationId requestCommitment stagedStateCommitment resultCommitment : Nat)
      (isReady : state.phase = .ready)
      (completedLedgerIsDurable : state.completedLedgerDurable = true)
      (identifierIsNew :
        retryDisposition state operationId kind requestCommitment = .executeNew)
      (anchorIsAvailable : state.anchorAvailable = true)
      (databaseMatchesAnchor : state.databaseGeneration = state.anchorGeneration)
      (noJournal : state.journal = none)
      (noStagedDatabase : state.stagedDatabaseDurable = false)
      (noDurableJournal : state.journalDurable = false)
      (noDurableResult : state.resultDurable = false)
      (noReleasedResult : state.resultReleased = false)
      (noApplicationAcknowledgement : state.applicationAcknowledged = false)
      (noRelayAcknowledgement : state.relayAcknowledged = false)
      (noRelayDeliveryAcknowledgement : state.relayDeliveryAcknowledged = false)
      (noControlReviewPending : state.controlReviewPending = false)
      (noControlReviewDecision : state.controlReviewDecided = false)
      : TransitionStep state
          { state with
            phase := .prepared
            journal := some
              { profileCommitment := state.profileCommitment
                operationId := operationId
                kind := kind
                fromGeneration := state.anchorGeneration
                toGeneration := state.anchorGeneration + 1
                requestCommitment := requestCommitment
                stagedStateCommitment := stagedStateCommitment
                resultCommitment := resultCommitment }
            stagedDatabaseDurable := true
            journalDurable := true
            resultDurable := true
            controlReviewPending := decide (kind = .inboundControlMessageReview)
            controlReviewDecided := false }

  /--
  The external monotonic provider advances only after the staged state,
  operation journal, and result/outbox artifact are durable. The local database
  and journal phase are not yet published by this step.
  -/
  | advanceAnchor
      (state : ProfileState)
      (writerLeaseHeld : state.writerLeaseHeld = true)
      (entry : TransitionJournal)
      (isPrepared : state.phase = .prepared)
      (anchorIsAvailable : state.anchorAvailable = true)
      (journalMatches : state.journal = some entry)
      (profileMatches : entry.profileCommitment = state.profileCommitment)
      (databaseMatchesBase : state.databaseGeneration = entry.fromGeneration)
      (anchorMatchesBase : state.anchorGeneration = entry.fromGeneration)
      (nextIsExact : entry.toGeneration = entry.fromGeneration + 1)
      (stagedDatabaseIsDurable : state.stagedDatabaseDurable = true)
      (journalIsDurable : state.journalDurable = true)
      (resultIsDurable : state.resultDurable = true)
      (resultNotReleased : state.resultReleased = false)
      (relayNotAcknowledged : state.relayAcknowledged = false)
      : TransitionStep state
          { state with anchorGeneration := entry.toGeneration }

  /--
  Records an authenticated read-back of the exact next anchor generation.
  This step also models recovery after a crash between the hardware increment
  and the local journal phase update.
  -/
  | recordAnchorAdvance
      (state : ProfileState)
      (writerLeaseHeld : state.writerLeaseHeld = true)
      (entry : TransitionJournal)
      (isPrepared : state.phase = .prepared)
      (anchorIsAvailable : state.anchorAvailable = true)
      (journalMatches : state.journal = some entry)
      (profileMatches : entry.profileCommitment = state.profileCommitment)
      (databaseMatchesBase : state.databaseGeneration = entry.fromGeneration)
      (anchorMatchesTarget : state.anchorGeneration = entry.toGeneration)
      (nextIsExact : entry.toGeneration = entry.fromGeneration + 1)
      (stagedDatabaseIsDurable : state.stagedDatabaseDurable = true)
      (journalIsDurable : state.journalDurable = true)
      (resultIsDurable : state.resultDurable = true)
      (resultNotReleased : state.resultReleased = false)
      (relayNotAcknowledged : state.relayAcknowledged = false)
      : TransitionStep state
          { state with phase := .anchored }

  /-- Publish the staged SQLite state only after the trusted anchor is at target. -/
  | publish
      (state : ProfileState)
      (writerLeaseHeld : state.writerLeaseHeld = true)
      (entry : TransitionJournal)
      (isAnchored : state.phase = .anchored)
      (anchorIsAvailable : state.anchorAvailable = true)
      (journalMatches : state.journal = some entry)
      (profileMatches : entry.profileCommitment = state.profileCommitment)
      (databaseMatchesBase : state.databaseGeneration = entry.fromGeneration)
      (anchorMatchesTarget : state.anchorGeneration = entry.toGeneration)
      (nextIsExact : entry.toGeneration = entry.fromGeneration + 1)
      (stagedDatabaseIsDurable : state.stagedDatabaseDurable = true)
      (journalIsDurable : state.journalDurable = true)
      (resultIsDurable : state.resultDurable = true)
      (resultNotReleased : state.resultReleased = false)
      (relayNotAcknowledged : state.relayAcknowledged = false)
      : TransitionStep state
          { state with
            phase := .published
            databaseGeneration := state.anchorGeneration }

  /-- Release a result only after the database and trusted anchor agree. -/
  | releaseResult
      (state : ProfileState)
      (writerLeaseHeld : state.writerLeaseHeld = true)
      (entry : TransitionJournal)
      (isPublished : state.phase = .published)
      (anchorIsAvailable : state.anchorAvailable = true)
      (journalMatches : state.journal = some entry)
      (profileMatches : entry.profileCommitment = state.profileCommitment)
      (databaseMatchesTarget : state.databaseGeneration = entry.toGeneration)
      (anchorMatchesTarget : state.anchorGeneration = entry.toGeneration)
      (stagedDatabaseIsDurable : state.stagedDatabaseDurable = true)
      (journalIsDurable : state.journalDurable = true)
      (resultIsDurable : state.resultDurable = true)
      (notYetReleased : state.resultReleased = false)
      : TransitionStep state
          { state with resultReleased := true }

  /--
  The consuming application confirms that the released inbound plaintext has
  been durably handled. This is separate from acknowledging/removing the relay
  delivery, which may be retried after a crash.
  -/
  | acknowledgeApplication
      (state : ProfileState)
      (writerLeaseHeld : state.writerLeaseHeld = true)
      (entry : TransitionJournal)
      (isPublished : state.phase = .published)
      (isInbound : entry.kind = .inboundApplicationMessage)
      (anchorIsAvailable : state.anchorAvailable = true)
      (journalMatches : state.journal = some entry)
      (profileMatches : entry.profileCommitment = state.profileCommitment)
      (databaseMatchesTarget : state.databaseGeneration = entry.toGeneration)
      (anchorMatchesTarget : state.anchorGeneration = entry.toGeneration)
      (journalIsDurable : state.journalDurable = true)
      (resultIsDurable : state.resultDurable = true)
      (resultWasReleased : state.resultReleased = true)
      (notYetAcknowledged : state.applicationAcknowledged = false)
      : TransitionStep state
          { state with applicationAcknowledged := true }

  /--
  Relay acknowledgement is allowed only after the inbound MLS state and its
  recoverable result have been published and the consuming application has
  durably acknowledged the plaintext.
  -/
  | acknowledgeRelay
      (state : ProfileState)
      (writerLeaseHeld : state.writerLeaseHeld = true)
      (entry : TransitionJournal)
      (isPublished : state.phase = .published)
      (isInbound : entry.kind = .inboundApplicationMessage)
      (anchorIsAvailable : state.anchorAvailable = true)
      (journalMatches : state.journal = some entry)
      (profileMatches : entry.profileCommitment = state.profileCommitment)
      (databaseMatchesTarget : state.databaseGeneration = entry.toGeneration)
      (anchorMatchesTarget : state.anchorGeneration = entry.toGeneration)
      (stagedDatabaseIsDurable : state.stagedDatabaseDurable = true)
      (journalIsDurable : state.journalDurable = true)
      (resultIsDurable : state.resultDurable = true)
      (applicationWasAcknowledged : state.applicationAcknowledged = true)
      (notYetAcknowledged : state.relayAcknowledged = false)
      : TransitionStep state
          { state with relayAcknowledged := true }

  /--
  An outbound relay receipt is recorded only after the published ciphertext or
  group-invitation artifacts have been released and the relay has accepted the
  exact idempotency key.
  -/
  | acknowledgeOutboundDelivery
      (state : ProfileState)
      (writerLeaseHeld : state.writerLeaseHeld = true)
      (entry : TransitionJournal)
      (isPublished : state.phase = .published)
      (isOutbound :
        entry.kind = .outboundApplicationMessage ∨
        entry.kind = .groupInvitationCreation ∨
        entry.kind = .credentialOrProfileKeyChange)
      (anchorIsAvailable : state.anchorAvailable = true)
      (journalMatches : state.journal = some entry)
      (profileMatches : entry.profileCommitment = state.profileCommitment)
      (databaseMatchesTarget : state.databaseGeneration = entry.toGeneration)
      (anchorMatchesTarget : state.anchorGeneration = entry.toGeneration)
      (journalIsDurable : state.journalDurable = true)
      (resultIsDurable : state.resultDurable = true)
      (resultWasReleased : state.resultReleased = true)
      (notYetAcknowledged : state.relayDeliveryAcknowledged = false)
      : TransitionStep state
          { state with relayDeliveryAcknowledged := true }

  /--
  A credential change is not complete when a relay queues the outbound
  Commit. It completes only after the intended authenticated peer has applied
  the new credential and returned a protocol-bound acknowledgement.
  -/
  | acknowledgeCredentialUpdate
      (state : ProfileState)
      (writerLeaseHeld : state.writerLeaseHeld = true)
      (entry : TransitionJournal)
      (isPublished : state.phase = .published)
      (isCredentialChange : entry.kind = .credentialOrProfileKeyChange)
      (anchorIsAvailable : state.anchorAvailable = true)
      (journalMatches : state.journal = some entry)
      (profileMatches : entry.profileCommitment = state.profileCommitment)
      (databaseMatchesTarget : state.databaseGeneration = entry.toGeneration)
      (anchorMatchesTarget : state.anchorGeneration = entry.toGeneration)
      (journalIsDurable : state.journalDurable = true)
      (resultIsDurable : state.resultDurable = true)
      (resultWasReleased : state.resultReleased = true)
      (peerHasNotAcknowledged : state.credentialUpdateAcknowledged = false)
      : TransitionStep state
          { state with credentialUpdateAcknowledged := true }

  /--
  An authenticated Proposal or staged Commit is persisted before returning its
  review summary. The consuming application must explicitly approve or reject
  the item before the profile can return to Ready. A Commit cannot be rejected
  by the runtime, but it still requires an explicit approval decision.
  -/
  | recordControlReviewDecision
      (state : ProfileState)
      (writerLeaseHeld : state.writerLeaseHeld = true)
      (entry : TransitionJournal)
      (isPublished : state.phase = .published)
      (anchorIsAvailable : state.anchorAvailable = true)
      (isControlReview : entry.kind = .inboundControlMessageReview)
      (journalMatches : state.journal = some entry)
      (profileMatches : entry.profileCommitment = state.profileCommitment)
      (databaseMatchesTarget : state.databaseGeneration = entry.toGeneration)
      (anchorMatchesTarget : state.anchorGeneration = entry.toGeneration)
      (journalIsDurable : state.journalDurable = true)
      (resultIsDurable : state.resultDurable = true)
      (resultWasReleased : state.resultReleased = true)
      (reviewIsPending : state.controlReviewPending = true)
      (decisionNotYetRecorded : state.controlReviewDecided = false)
      : TransitionStep state
          { state with
            controlReviewPending := false
            controlReviewDecided := true }

  /-- Retire the journal only after the result and any required relay ack complete. -/
  | complete
      (state : ProfileState)
      (writerLeaseHeld : state.writerLeaseHeld = true)
      (entry : TransitionJournal)
      (isPublished : state.phase = .published)
      (anchorIsAvailable : state.anchorAvailable = true)
      (journalMatches : state.journal = some entry)
      (profileMatches : entry.profileCommitment = state.profileCommitment)
      (databaseMatchesTarget : state.databaseGeneration = entry.toGeneration)
      (anchorMatchesTarget : state.anchorGeneration = entry.toGeneration)
      (stagedDatabaseIsDurable : state.stagedDatabaseDurable = true)
      (journalIsDurable : state.journalDurable = true)
      (resultIsDurable : state.resultDurable = true)
      (resultWasReleased : state.resultReleased = true)
      (requiredApplicationAckCompleted :
        ApplicationAcknowledgementRequired entry.kind →
          state.applicationAcknowledged = true)
      (requiredRelayAckCompleted :
        RelayAcknowledgementRequired entry.kind → state.relayAcknowledged = true)
      (requiredOutboundReceiptCompleted :
        OutboundDeliveryReceiptRequired entry.kind →
          state.relayDeliveryAcknowledged = true)
      (requiredControlReviewDecisionCompleted :
        ControlReviewDecisionRequired entry.kind →
          state.controlReviewDecided = true)
      (requiredCredentialUpdateAcknowledgementCompleted :
        CredentialUpdateAcknowledgementRequired entry.kind →
          state.credentialUpdateAcknowledged = true)
      (completedOperationIdIsFresh :
        entry.operationId ∉ state.completedOperations.map
          (fun operation => operation.operationId))
      : TransitionStep state
          { state with
            phase := .ready
            journal := none
            stagedDatabaseDurable := false
            journalDurable := false
            resultDurable := false
            resultReleased := false
            applicationAcknowledged := false
            relayAcknowledged := false
            relayDeliveryAcknowledged := false
            credentialUpdateAcknowledged := false
            controlReviewPending := false
            controlReviewDecided := false
            completedLedgerDurable := true
            completedOperations :=
              { operationId := entry.operationId
                kind := entry.kind
                requestCommitment := entry.requestCommitment
                resultCommitment := entry.resultCommitment
                generation := entry.toGeneration } :: state.completedOperations }

  /-- Before anchor advancement, the old database remains authoritative. -/
  | abortPreparedBeforeAnchor
      (state : ProfileState)
      (writerLeaseHeld : state.writerLeaseHeld = true)
      (entry : TransitionJournal)
      (isPrepared : state.phase = .prepared)
      (anchorIsAvailable : state.anchorAvailable = true)
      (journalMatches : state.journal = some entry)
      (profileMatches : entry.profileCommitment = state.profileCommitment)
      (databaseMatchesBase : state.databaseGeneration = entry.fromGeneration)
      (anchorUnchanged : state.anchorGeneration = entry.fromGeneration)
      (nextIsExact : entry.toGeneration = entry.fromGeneration + 1)
      (completedLedgerIsDurable : state.completedLedgerDurable = true)
      (resultNotReleased : state.resultReleased = false)
      (applicationNotAcknowledged : state.applicationAcknowledged = false)
      (relayNotAcknowledged : state.relayAcknowledged = false)
      (outboundDeliveryNotAcknowledged : state.relayDeliveryAcknowledged = false)
      (credentialUpdateNotAcknowledged : state.credentialUpdateAcknowledged = false)
      : TransitionStep state
          { state with
            phase := .ready
            journal := none
            stagedDatabaseDurable := false
            journalDurable := false
            resultDurable := false
            controlReviewPending := false
            controlReviewDecided := false }

  /--
  An increment response/read-back may be lost after the command executed.
  The last-known generation is retained only for diagnostics; the anchor is
  marked unavailable and the profile cannot continue in normal operation.
  -/
  | anchorOutcomeUnknown
      (state : ProfileState)
      (writerLeaseHeld : state.writerLeaseHeld = true)
      (isPrepared : state.phase = .prepared)
      (anchorWasAvailable : state.anchorAvailable = true)
      (resultNotReleased : state.resultReleased = false)
      (relayNotAcknowledged : state.relayAcknowledged = false)
      : TransitionStep state
          { state with
            phase := .recoveryRequired
            anchorAvailable := false }

  /--
  After restart, an authenticated read can prove that the uncertain increment
  did not occur. Only then may the unanchored staged operation be discarded.
  -/
  | resolveUnknownUnchanged
      (state : ProfileState)
      (writerLeaseHeld : state.writerLeaseHeld = true)
      (entry : TransitionJournal)
      (isRecoveryRequired : state.phase = .recoveryRequired)
      (anchorIsUnavailable : state.anchorAvailable = false)
      (journalMatches : state.journal = some entry)
      (profileMatches : entry.profileCommitment = state.profileCommitment)
      (databaseMatchesBase : state.databaseGeneration = entry.fromGeneration)
      (observedGeneration : Nat)
      (observedUnchanged : observedGeneration = entry.fromGeneration)
      (nextIsExact : entry.toGeneration = entry.fromGeneration + 1)
      (completedLedgerIsDurable : state.completedLedgerDurable = true)
      (resultNotReleased : state.resultReleased = false)
      (applicationNotAcknowledged : state.applicationAcknowledged = false)
      (relayNotAcknowledged : state.relayAcknowledged = false)
      (outboundDeliveryNotAcknowledged : state.relayDeliveryAcknowledged = false)
      (credentialUpdateNotAcknowledged : state.credentialUpdateAcknowledged = false)
      : TransitionStep state
          { state with
            phase := .ready
            anchorAvailable := true
            anchorGeneration := observedGeneration
            journal := none
            stagedDatabaseDurable := false
            journalDurable := false
            resultDurable := false
            controlReviewPending := false
            controlReviewDecided := false }

  /--
  If a fresh authenticated read proves that the uncertain increment did occur,
  retain the exact staged transition and continue from the anchored phase.
  -/
  | resolveUnknownAdvanced
      (state : ProfileState)
      (writerLeaseHeld : state.writerLeaseHeld = true)
      (entry : TransitionJournal)
      (isRecoveryRequired : state.phase = .recoveryRequired)
      (anchorIsUnavailable : state.anchorAvailable = false)
      (journalMatches : state.journal = some entry)
      (profileMatches : entry.profileCommitment = state.profileCommitment)
      (databaseMatchesBase : state.databaseGeneration = entry.fromGeneration)
      (observedGeneration : Nat)
      (observedTarget : observedGeneration = entry.toGeneration)
      (nextIsExact : entry.toGeneration = entry.fromGeneration + 1)
      (stagedDatabaseIsDurable : state.stagedDatabaseDurable = true)
      (journalIsDurable : state.journalDurable = true)
      (resultIsDurable : state.resultDurable = true)
      (resultNotReleased : state.resultReleased = false)
      (relayNotAcknowledged : state.relayAcknowledged = false)
      : TransitionStep state
          { state with
            phase := .anchored
            anchorAvailable := true
            anchorGeneration := observedGeneration }

  /--
  A counter value other than the exact old or next generation is not repaired
  by guessing. The observed value is recorded, but the profile remains blocked.
  -/
  | resolveUnknownUnexpected
      (state : ProfileState)
      (writerLeaseHeld : state.writerLeaseHeld = true)
      (entry : TransitionJournal)
      (isRecoveryRequired : state.phase = .recoveryRequired)
      (anchorIsUnavailable : state.anchorAvailable = false)
      (journalMatches : state.journal = some entry)
      (observedGeneration : Nat)
      (observedUnexpected :
        observedGeneration ≠ entry.fromGeneration ∧
        observedGeneration ≠ entry.toGeneration)
      (resultNotReleased : state.resultReleased = false)
      (relayNotAcknowledged : state.relayAcknowledged = false)
      : TransitionStep state
          { state with
            anchorAvailable := true
            anchorGeneration := observedGeneration }

  /--
  A crash after anchor advancement but before the local phase update is
  recoverable only while the exact staged DB, journal, and result remain valid.
  This is the same proof obligation used by the normal recordAnchorAdvance step.
  -/
  | resumePreparedAfterAnchorAdvance
      (state : ProfileState)
      (writerLeaseHeld : state.writerLeaseHeld = true)
      (entry : TransitionJournal)
      (isPrepared : state.phase = .prepared)
      (anchorIsAvailable : state.anchorAvailable = true)
      (journalMatches : state.journal = some entry)
      (profileMatches : entry.profileCommitment = state.profileCommitment)
      (databaseMatchesBase : state.databaseGeneration = entry.fromGeneration)
      (anchorMatchesTarget : state.anchorGeneration = entry.toGeneration)
      (nextIsExact : entry.toGeneration = entry.fromGeneration + 1)
      (stagedDatabaseIsDurable : state.stagedDatabaseDurable = true)
      (journalIsDurable : state.journalDurable = true)
      (resultIsDurable : state.resultDurable = true)
      (resultNotReleased : state.resultReleased = false)
      (relayNotAcknowledged : state.relayAcknowledged = false)
      : TransitionStep state
          { state with phase := .anchored }

  /-- Missing staged evidence after anchor advancement is a hard recovery stop. -/
  | failClosedAnchored
      (state : ProfileState)
      (writerLeaseHeld : state.writerLeaseHeld = true)
      (entry : TransitionJournal)
      (isAnchored : state.phase = .anchored)
      (journalMatches : state.journal = some entry)
      (anchorMatchesTarget : state.anchorGeneration = entry.toGeneration)
      (missingEvidence :
        state.stagedDatabaseDurable = false ∨
        state.journalDurable = false ∨
        state.resultDurable = false)
      (resultNotReleased : state.resultReleased = false)
      (relayNotAcknowledged : state.relayAcknowledged = false)
      : TransitionStep state
          { state with phase := .recoveryRequired }

  /-- An unexpected DB/anchor mismatch with no recoverable journal also blocks startup. -/
  | failClosedUnjournaledMismatch
      (state : ProfileState)
      (writerLeaseHeld : state.writerLeaseHeld = true)
      (isReady : state.phase = .ready)
      (anchorIsAvailable : state.anchorAvailable = true)
      (noJournal : state.journal = none)
      (noStagedDatabase : state.stagedDatabaseDurable = false)
      (noDurableJournal : state.journalDurable = false)
      (noDurableResult : state.resultDurable = false)
      (noReleasedResult : state.resultReleased = false)
      (noRelayAcknowledgement : state.relayAcknowledged = false)
      (mismatch : state.databaseGeneration ≠ state.anchorGeneration)
      : TransitionStep state
          { state with phase := .recoveryRequired }

/- Basic consistency and transition-order theorems. -/

theorem initialState_is_usable (profileCommitment : Nat) :
    ProfileUsable (initialState profileCommitment) := by
  simp [ProfileUsable, CompletedOperationIdsUnique, initialState]

theorem transition_preserves_profile_commitment
    (state next : ProfileState)
    (step : TransitionStep state next) :
    next.profileCommitment = state.profileCommitment := by
  cases step <;> rfl

theorem transition_preserves_exclusive_writer_lease
    (state next : ProfileState)
    (step : TransitionStep state next) :
    next.writerLeaseHeld = true := by
  cases step <;> simp_all

theorem preparation_preserves_active_generations
    (state next : ProfileState)
    (step : TransitionStep state next)
    (stateWasReady : state.phase = .ready)
    (nextIsPrepared : next.phase = .prepared) :
    next.databaseGeneration = state.databaseGeneration ∧
    next.anchorGeneration = state.anchorGeneration := by
  cases step <;> simp_all

theorem result_release_requires_publication
    (state next : ProfileState)
    (step : TransitionStep state next)
    (resultReleased : next.resultReleased = true) :
    next.phase = .published ∧
    next.databaseGeneration = next.anchorGeneration := by
  cases step <;> simp_all

theorem relay_acknowledgement_requires_publication
    (state next : ProfileState)
    (step : TransitionStep state next)
    (acknowledged : next.relayAcknowledged = true) :
    next.phase = .published ∧
    next.databaseGeneration = next.anchorGeneration := by
  cases step <;> simp_all

theorem published_state_matches_anchor
    (state next : ProfileState)
    (step : TransitionStep state next)
    (published : next.phase = .published) :
    next.databaseGeneration = next.anchorGeneration := by
  cases step <;> simp_all

theorem failed_anchor_outcome_is_unavailable
    (state next : ProfileState)
    (step : TransitionStep state next)
    (unknown : next.anchorAvailable = false) :
    next.phase = .recoveryRequired := by
  cases step <;> simp_all

theorem unexpected_anchor_observation_stays_blocked
    (state next : ProfileState)
    (step : TransitionStep state next)
    (isRecoveryRequired : state.phase = .recoveryRequired)
    (_anchorWasUnavailable : state.anchorAvailable = false)
    (entry : TransitionJournal)
    (journalMatches : state.journal = some entry)
    (observedGeneration : Nat)
    (nextObservationMatches : next.anchorGeneration = observedGeneration)
    (unexpected :
      observedGeneration ≠ entry.fromGeneration ∧
      observedGeneration ≠ entry.toGeneration) :
    next.phase = .recoveryRequired ∧
    next.anchorAvailable = true := by
  cases step <;> simp_all

theorem completion_or_safe_abort_restores_usable_profile
    (state next : ProfileState)
    (step : TransitionStep state next)
    (ledgerIdsWereUnique : CompletedOperationIdsUnique state)
    (nextIsReady : next.phase = .ready) :
    ProfileUsable next := by
  cases step <;> simp_all [ProfileUsable, CompletedOperationIdsUnique, List.nodup_cons]
  
theorem ready_transition_from_prepared_or_recovery_requires_bound_exact_journal
    (state next : ProfileState)
    (step : TransitionStep state next)
    (sourceCanAbort :
      state.phase = .prepared ∨ state.phase = .recoveryRequired)
    (nextIsReady : next.phase = .ready) :
    ∃ entry, state.journal = some entry ∧
      entry.profileCommitment = state.profileCommitment ∧
      entry.toGeneration = entry.fromGeneration + 1 := by
  cases step <;> simp_all

theorem recovery_required_is_not_usable
    (state : ProfileState)
    (isRecoveryRequired : state.phase = .recoveryRequired) :
    ¬ ProfileUsable state := by
  intro usable
  have isReady : state.phase = .ready := usable.1
  rw [isRecoveryRequired] at isReady
  cases isReady

theorem inbound_completion_requires_relay_ack
    (state next : ProfileState)
    (step : TransitionStep state next)
    (stateWasPublished : state.phase = .published)
    (entry : TransitionJournal)
    (journalMatches : state.journal = some entry)
    (isInbound : entry.kind = .inboundApplicationMessage)
    (isComplete : next.phase = .ready) :
    state.applicationAcknowledged = true ∧
    state.relayAcknowledged = true := by
  cases step <;> simp_all
    [RelayAcknowledgementRequired, ApplicationAcknowledgementRequired]

theorem outbound_completion_requires_delivery_receipt
    (state next : ProfileState)
    (step : TransitionStep state next)
    (stateWasPublished : state.phase = .published)
    (entry : TransitionJournal)
    (journalMatches : state.journal = some entry)
    (isOutbound : entry.kind = .outboundApplicationMessage)
    (isComplete : next.phase = .ready) :
    state.relayDeliveryAcknowledged = true := by
  cases step <;> simp_all [OutboundDeliveryReceiptRequired]

theorem group_invitation_completion_requires_delivery_receipt
    (state next : ProfileState)
    (step : TransitionStep state next)
    (stateWasPublished : state.phase = .published)
    (entry : TransitionJournal)
    (journalMatches : state.journal = some entry)
    (isGroupInvitation : entry.kind = .groupInvitationCreation)
    (isComplete : next.phase = .ready) :
    state.relayDeliveryAcknowledged = true := by
  cases step <;> simp_all [OutboundDeliveryReceiptRequired]

theorem credential_rotation_completion_requires_peer_acknowledgement
    (state next : ProfileState)
    (step : TransitionStep state next)
    (stateWasPublished : state.phase = .published)
    (entry : TransitionJournal)
    (journalMatches : state.journal = some entry)
    (isCredentialChange : entry.kind = .credentialOrProfileKeyChange)
    (isComplete : next.phase = .ready) :
    state.credentialUpdateAcknowledged = true := by
  cases step <;> simp_all [CredentialUpdateAcknowledgementRequired]

theorem matching_published_retry_returns_durable_result
    (state : ProfileState)
    (entry : TransitionJournal)
    (ledgerIsDurable : state.completedLedgerDurable = true)
    (ledgerIdsAreUnique : CompletedOperationIdsUnique state)
    (journalMatches : state.journal = some entry)
    (isPublished : state.phase = .published)
    (anchorIsAvailable : state.anchorAvailable = true)
    (databaseMatchesAnchor : state.databaseGeneration = state.anchorGeneration)
    (resultIsDurable : state.resultDurable = true)
    (applicationWasNotAcknowledged : state.applicationAcknowledged = false)
    (outboundDeliveryWasNotAcknowledged : state.relayDeliveryAcknowledged = false)
    (controlReviewWasNotDecided : state.controlReviewDecided = false)
    (credentialUpdateWasNotAcknowledged : state.credentialUpdateAcknowledged = false) :
    retryDisposition state entry.operationId entry.kind entry.requestCommitment =
      .returnPublishedResult := by
  have ledgerIdsAreUnique' :
      (state.completedOperations.map (fun operation => operation.operationId)).Nodup := by
    simpa [CompletedOperationIdsUnique] using ledgerIdsAreUnique
  simp [retryDisposition, CompletedOperationIdsUnique, ledgerIsDurable,
    ledgerIdsAreUnique', journalMatches, isPublished, anchorIsAvailable,
    databaseMatchesAnchor, resultIsDurable, applicationWasNotAcknowledged,
    outboundDeliveryWasNotAcknowledged, controlReviewWasNotDecided,
    credentialUpdateWasNotAcknowledged]

theorem acknowledged_inbound_retry_resumes_without_redelivery
    (state : ProfileState)
    (entry : TransitionJournal)
    (ledgerIsDurable : state.completedLedgerDurable = true)
    (ledgerIdsAreUnique : CompletedOperationIdsUnique state)
    (journalMatches : state.journal = some entry)
    (isInbound : entry.kind = .inboundApplicationMessage)
    (isPublished : state.phase = .published)
    (anchorIsAvailable : state.anchorAvailable = true)
    (databaseMatchesAnchor : state.databaseGeneration = state.anchorGeneration)
    (resultIsDurable : state.resultDurable = true)
    (applicationWasAcknowledged : state.applicationAcknowledged = true) :
    retryDisposition state entry.operationId entry.kind entry.requestCommitment =
      .resumePending := by
  have ledgerIdsAreUnique' :
      (state.completedOperations.map (fun operation => operation.operationId)).Nodup := by
    simpa [CompletedOperationIdsUnique] using ledgerIdsAreUnique
  simp [retryDisposition, CompletedOperationIdsUnique, ledgerIsDurable,
    ledgerIdsAreUnique', journalMatches, isInbound, isPublished,
    anchorIsAvailable, databaseMatchesAnchor, resultIsDurable,
    applicationWasAcknowledged]

theorem acknowledged_outbound_retry_resumes_without_redelivery
    (state : ProfileState)
    (entry : TransitionJournal)
    (ledgerIsDurable : state.completedLedgerDurable = true)
    (ledgerIdsAreUnique : CompletedOperationIdsUnique state)
    (journalMatches : state.journal = some entry)
    (isOutbound : entry.kind = .outboundApplicationMessage)
    (isPublished : state.phase = .published)
    (anchorIsAvailable : state.anchorAvailable = true)
    (databaseMatchesAnchor : state.databaseGeneration = state.anchorGeneration)
    (resultIsDurable : state.resultDurable = true)
    (deliveryWasAcknowledged : state.relayDeliveryAcknowledged = true) :
    retryDisposition state entry.operationId entry.kind entry.requestCommitment =
      .resumePending := by
  have ledgerIdsAreUnique' :
      (state.completedOperations.map (fun operation => operation.operationId)).Nodup := by
    simpa [CompletedOperationIdsUnique] using ledgerIdsAreUnique
  simp [retryDisposition, CompletedOperationIdsUnique, ledgerIsDurable,
    ledgerIdsAreUnique', journalMatches, isOutbound, isPublished,
    anchorIsAvailable, databaseMatchesAnchor, resultIsDurable,
    deliveryWasAcknowledged]


theorem acknowledged_group_invitation_retry_resumes_without_redelivery
    (state : ProfileState)
    (entry : TransitionJournal)
    (ledgerIsDurable : state.completedLedgerDurable = true)
    (ledgerIdsAreUnique : CompletedOperationIdsUnique state)
    (journalMatches : state.journal = some entry)
    (isGroupInvitation : entry.kind = .groupInvitationCreation)
    (isPublished : state.phase = .published)
    (anchorIsAvailable : state.anchorAvailable = true)
    (databaseMatchesAnchor : state.databaseGeneration = state.anchorGeneration)
    (resultIsDurable : state.resultDurable = true)
    (deliveryWasAcknowledged : state.relayDeliveryAcknowledged = true) :
    retryDisposition state entry.operationId entry.kind entry.requestCommitment =
      .resumePending := by
  have ledgerIdsAreUnique' :
      (state.completedOperations.map (fun operation => operation.operationId)).Nodup := by
    simpa [CompletedOperationIdsUnique] using ledgerIdsAreUnique
  simp [retryDisposition, CompletedOperationIdsUnique, ledgerIsDurable,
    ledgerIdsAreUnique', journalMatches, isGroupInvitation, isPublished,
    anchorIsAvailable, databaseMatchesAnchor, resultIsDurable,
    deliveryWasAcknowledged]

theorem transition_preserves_completed_operation_tombstones
    (state next : ProfileState)
    (step : TransitionStep state next)
    (operation : CompletedOperation)
    (wasRecorded : operation ∈ state.completedOperations) :
    operation ∈ next.completedOperations := by
  cases step <;> simp_all

theorem initialState_has_unique_completed_operation_ids (profileCommitment : Nat) :
    CompletedOperationIdsUnique (initialState profileCommitment) := by
  simp [CompletedOperationIdsUnique, initialState]

theorem transition_preserves_unique_completed_operation_ids
    (state next : ProfileState)
    (step : TransitionStep state next)
    (uniqueBefore : CompletedOperationIdsUnique state) :
    CompletedOperationIdsUnique next := by
  cases step <;> simp_all [CompletedOperationIdsUnique, List.nodup_cons]

theorem inbound_relay_acknowledgement_requires_application_ack
    (state next : ProfileState)
    (step : TransitionStep state next)
    (noPriorRelayAck : state.relayAcknowledged = false)
    (newRelayAck : next.relayAcknowledged = true) :
    state.applicationAcknowledged = true := by
  cases step <;> simp_all

theorem outbound_delivery_receipt_requires_result_release
    (state next : ProfileState)
    (step : TransitionStep state next)
    (noPriorReceipt : state.relayDeliveryAcknowledged = false)
    (newReceipt : next.relayDeliveryAcknowledged = true) :
    state.resultReleased = true := by
  cases step <;> simp_all

theorem matching_completed_retry_never_executes_again
    (state : ProfileState)
    (entry : CompletedOperation)
    (remaining : List CompletedOperation)
    (noJournal : state.journal = none)
    (isReady : state.phase = .ready)
    (ledgerIsDurable : state.completedLedgerDurable = true)
    (ledgerIdsAreUnique : CompletedOperationIdsUnique state)
    (ledgerStartsWithEntry : state.completedOperations = entry :: remaining) :
    retryDisposition state entry.operationId entry.kind entry.requestCommitment =
      .alreadyCompleted := by
  have ledgerIdsAreUnique' :
      (state.completedOperations.map (fun operation => operation.operationId)).Nodup := by
    simpa [CompletedOperationIdsUnique] using ledgerIdsAreUnique
  have ledgerIdsAreUniqueForEntry :
      (entry.operationId ::
        remaining.map (fun operation => operation.operationId)).Nodup := by
    simpa [ledgerStartsWithEntry] using ledgerIdsAreUnique'
  have entryNotInRemaining :
      entry.operationId ∉ remaining.map (fun operation => operation.operationId) :=
    (List.nodup_cons.mp ledgerIdsAreUniqueForEntry).1
  have remainingIdsAreUnique :
      (remaining.map (fun operation => operation.operationId)).Nodup :=
    (List.nodup_cons.mp ledgerIdsAreUniqueForEntry).2
  simp [retryDisposition, CompletedOperationIdsUnique, noJournal, isReady,
    ledgerIsDurable, ledgerIdsAreUniqueForEntry, entryNotInRemaining,
    remainingIdsAreUnique, ledgerStartsWithEntry, findCompletedOperation]

theorem matching_prepared_welcome_retry_resumes_same_journal
    (state : ProfileState)
    (entry : TransitionJournal)
    (ledgerIsDurable : state.completedLedgerDurable = true)
    (ledgerIdsAreUnique : CompletedOperationIdsUnique state)
    (journalMatches : state.journal = some entry)
    (isWelcomeAcceptance : entry.kind = .welcomeAcceptance)
    (isPrepared : state.phase = .prepared) :
    retryDisposition state entry.operationId entry.kind entry.requestCommitment =
      .resumePending := by
  have ledgerIdsAreUnique' :
      (state.completedOperations.map (fun operation => operation.operationId)).Nodup := by
    simpa [CompletedOperationIdsUnique] using ledgerIdsAreUnique
  simp [retryDisposition, CompletedOperationIdsUnique, ledgerIsDurable,
    ledgerIdsAreUnique', journalMatches, isWelcomeAcceptance, isPrepared]

theorem nonUniqueCompletedLedger_fails_closed
    (state : ProfileState)
    (operationId : Nat)
    (kind : OperationKind)
    (requestCommitment : Nat)
    (ledgerIsDurable : state.completedLedgerDurable = true)
    (ledgerIdsAreNotUnique : ¬ CompletedOperationIdsUnique state) :
    retryDisposition state operationId kind requestCommitment = .recoveryRequired := by
  have ledgerIdsAreNotUnique' :
      ¬ (state.completedOperations.map (fun operation => operation.operationId)).Nodup := by
    simpa [CompletedOperationIdsUnique] using ledgerIdsAreNotUnique
  simp [retryDisposition, CompletedOperationIdsUnique, ledgerIsDurable,
    ledgerIdsAreNotUnique']

end SecureCommunications.MlsTransitionLifecycle
