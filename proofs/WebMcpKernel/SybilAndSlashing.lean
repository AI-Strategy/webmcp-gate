import WebMcpKernel.Types

/-!
# `WebMcpKernel.SybilAndSlashing` — Rule #1 Gate-Verified KYA Reputation, Quotient Principal IDs,
# Anti-Reputation-Armor, Gate Slash Dominance, Dual-Signed Epoch Transfers & `k <= 6` Max-Flow Anti-Sybil

Pure Lean 4 (`v4.20.0`, `Init` + `WebMcpKernel.Types` only — zero external dependencies) executable
reputation & anti-Sybil reference monitor mirroring `src/verified_kernel.rs` and `src/reputation.rs`
in `webmcp-gate v0.4.0`:

1. **Rule #1 Gate-Signed Production Receipt & Cross-Company KYA Attestor (`RT-05`, `RT-30`, `RT-45`)**:
   `decideAttestationAdmission` rejects unsigned/forged receipts, sandbox `simulationReceipt`s,
   unregistered sockpuppets, same-company self-dealing, and counterparty `SecurityViolation*` tags.
2. **Strict Quotient `PrincipalId` Lookup (`RT-06`)**:
   `lookupCanonicalPrincipal` and `queryPrincipalSlashStatus` validate raw identifiers via
   `canonicalizePrincipalId` without `.trim()` or case-folding, eliminating `"seller-1 "` vs
   `"seller-1"` quarantine slash evasion.
3. **Anti-Reputation-Armor `min 100` Cap, Dinic Max-Flow Bound & Slash Dominance (`RT-29`, `SOTA-12`)**:
   `computeBoundedScore` clamps `min 100 (min prior 100 + min pos flowCap)` *before* subtracting
   `neg + pen`, bounds unanchored zero-flow clusters (`maxFlowCap = some 0`) to `0` positive gain,
   and unconditionally returns `{ score := 0, quarantined := true }` whenever `hasGateSlash = true`.
4. **Dual-Signed Epoch Transfer & Debt Preservation (`RT-29`)**:
   `applyOwnerEpochTransfer` blocks quarantined principals from transferring, enforces 1:1
   `verifyingKeyId` uniqueness and multi-index revocations, resets `kyaTier := .unverified`, and
   preserves `slashes`, `disputePenaltyPoints`, and `washFlagged` across epochs.
5. **Pairwise Dampening, `2 <= k <= 6` Flow-Conserving Wash Detection & Zero Wash Discount (`RT-29`, `RT-40`)**:
   `detectKHopWashAndFlow` flags flow-conserving cycles (`minFlow * 10_000 >= maxFlow * 7_500`),
   and `effectiveAutonomousDiscountBps` returns `0` for quarantined, wash-flagged, or revoked agents.
-/

namespace WebMcpKernel.SybilAndSlashing

open WebMcpKernel.Types

/-!
## 1. KYA Tiers, Tags, Trust Decisions & Quotient Principal Registry (`RT-06`, `RT-29`, `SOTA-12`)
-/

/-- Minimum settlement value (`$10.00` = `10_000_000` micro-USD) required to contribute positive
    reputation or Dinic trust-flow capacity (`src/reputation.rs::MIN_TRUST_SETTLEMENT_MICRO_USD`). -/
abbrev MIN_TRUST_SETTLEMENT_MICRO_USD : Nat := 10000000

/-- KYA cryptographic verification tier (`src/reputation.rs::KyaVerificationTier`). -/
inductive KyaTier where
  | unverified
  | domainVerifiedDidWeb
  | verifiedEnterpriseKyb
  | networkTokenizedTap
  deriving DecidableEq, Repr, Inhabited

/-- Numerical rank of a `KyaTier` (`0 <= 1 <= 2 <= 3`). -/
def KyaTier.toRank : KyaTier → Nat
  | .unverified            => 0
  | .domainVerifiedDidWeb  => 1
  | .verifiedEnterpriseKyb => 2
  | .networkTokenizedTap   => 3

/-- Base prior score in `0..100` (`src/reputation.rs:448-454`). -/
def KyaTier.basePriorScore : KyaTier → Nat
  | .unverified            => 35
  | .domainVerifiedDidWeb  => 50
  | .verifiedEnterpriseKyb => 60
  | .networkTokenizedTap   => 65

/-- Dinic super-source (`S -> anchor`) flow capacity in score points (`src/reputation.rs:466-473`, `SOTA-12`). -/
def KyaTier.anchorFlowCapPoints : KyaTier → Nat
  | .unverified            => 0
  | .domainVerifiedDidWeb  => 20
  | .verifiedEnterpriseKyb => 45
  | .networkTokenizedTap   => 65

/-- Structured reputation performance & security tags (`src/reputation.rs::ReputationTag`). -/
inductive ReputationTag where
  | onTimeDelivery
  | verifiedQuality
  | fastSettlement
  | slaBreach
  | disputeLost
  | washTradingSuspected
  | securityViolationQuarantine
  | securityViolationPromptInjection
  deriving DecidableEq, Repr, Inhabited

/-- Returns `true` iff `tag` is a gate-only security quarantine tag (`RT-29`). -/
def ReputationTag.isSecurityQuarantineTag : ReputationTag → Bool
  | .securityViolationQuarantine      => true
  | .securityViolationPromptInjection => true
  | _                                 => false

/-- JOSE `typ` classification for receipts submitted to `ReputationLedger` (`RT-30`, `RT-45`). -/
inductive ReceiptArtifactClass where
  | webMcpAuditReceipt
  | webMcpSimulationReceipt
  | otherArtifact
  deriving DecidableEq, Repr, Inhabited

/-- Commerce trust-gate verdict (`src/reputation.rs::TrustGateDecision`). -/
inductive TrustGateDecision where
  | allowed
  | requireHitl
  | hardBlocked
  deriving DecidableEq, Repr, Inhabited

/-- Registered KYA principal binding (`src/reputation.rs::AgentPrincipalBinding`). -/
structure PrincipalBinding where
  principalId : CanonicalPrincipalId
  companyId : CanonicalPrincipalId
  verifyingKeyId : String
  ownerEpoch : UInt64
  kyaTier : KyaTier
  revoked : Bool
  deriving DecidableEq, Repr, Inhabited

/-- Gate-signed security slash artifact (`webmcp-security-slash+jws`, `RT-29`). -/
structure GateSecuritySlash where
  slashId : String
  subject : CanonicalPrincipalId
  gateSignerKid : String
  tag : ReputationTag
  isSecuritySlashTyp : Bool
  gateSigValid : Bool
  deriving DecidableEq, Repr, Inhabited

/-- Gate-signed settlement receipt proof accompanying a counterparty attestation (`RT-05`, `RT-45`). -/
structure SettlementReceiptProof where
  gateSignerKid : String
  artifactClass : ReceiptArtifactClass
  gateSignatureValid : Bool
  canonicalPayloadDigestMatches : Bool
  admitted : Bool
  settlementMicroUsd : Nat
  issuedAtUnix : UInt64
  deriving DecidableEq, Repr, Inhabited

/-- Counterparty ERC-8004 reputation attestation (`erc8004-reputation+jws`, `RT-05`, `RT-29`). -/
structure CounterpartyAttestation where
  attestationId : String
  subjectId : CanonicalPrincipalId
  attestorId : CanonicalPrincipalId
  ratingBps : UInt16
  tags : List ReputationTag
  issuedAtUnix : UInt64
  isReputationTyp : Bool
  attestorSigValid : Bool
  deriving DecidableEq, Repr, Inhabited

/-- Persisted reputation ledger state (`src/reputation.rs::ReputationLedger`). -/
structure RepLedgerState where
  trustedGateKids : List String
  bindings : List PrincipalBinding
  revokedPrincipals : List CanonicalPrincipalId
  revokedKeys : List String
  revokedCompanies : List CanonicalPrincipalId
  slashes : List GateSecuritySlash
  attestations : List CounterpartyAttestation
  disputePenaltyPoints : List (CanonicalPrincipalId × Nat)
  washFlagged : List CanonicalPrincipalId
  deriving DecidableEq, Repr, Inhabited

/-- Checks whether a validated `GateSecuritySlash` is authentic and carries a quarantine tag. -/
def isAuthenticGateSlash (trustedGateKids : List String) (s : GateSecuritySlash) : Bool :=
  s.gateSigValid &&
  s.isSecuritySlashTyp &&
  s.tag.isSecurityQuarantineTag &&
  trustedGateKids.contains s.gateSignerKid

/-- Checks whether `subj` has an active gate-signed security quarantine slash in `led` (`RT-29`). -/
def isPrincipalQuarantined (led : RepLedgerState) (subj : CanonicalPrincipalId) : Bool :=
  led.slashes.any (fun s => s.subject == subj && isAuthenticGateSlash led.trustedGateKids s)

/-- Multi-index revocation check across `(principalId, verifyingKeyId, companyId)` (`RT-29`). -/
def isBindingRevoked (led : RepLedgerState) (b : PrincipalBinding) : Bool :=
  b.revoked ||
  led.revokedPrincipals.contains b.principalId ||
  led.revokedKeys.contains b.verifyingKeyId ||
  led.revokedCompanies.contains b.companyId

/-- Lookup a registered `PrincipalBinding` by already-canonicalized `CanonicalPrincipalId`. -/
def findBinding (led : RepLedgerState) (pid : CanonicalPrincipalId) : Option PrincipalBinding :=
  led.bindings.find? (fun b => b.principalId == pid)

/-- Fail-closed quotient principal lookup (`RT-06`): validates `rawId` via `canonicalizePrincipalId`
    (never trimming or lowercasing!), preventing `"seller-1 "` or `"Seller-1"` alias lookups. -/
def lookupCanonicalPrincipal
    (led : RepLedgerState) (rawId : String) : Except KernelErrorClass (Option PrincipalBinding) := do
  let pid ← canonicalizePrincipalId rawId
  .ok (findBinding led pid)

/-- Fail-closed quotient slash-status query (`RT-06`). -/
def queryPrincipalSlashStatus
    (led : RepLedgerState) (rawId : String) : Except KernelErrorClass Bool := do
  let pid ← canonicalizePrincipalId rawId
  .ok (isPrincipalQuarantined led pid)

/-- **Theorem 1 (`canonical_principal_no_whitespace_slash_evasion`, `RT-06`)**:
    Whitespace-padded (`"seller-1 "`, `" " ++ s`) and uppercase (`"Seller-1"`) aliases fail closed
    with `.canonicalIdInvalid` on both `lookupCanonicalPrincipal` and `queryPrincipalSlashStatus`,
    and every valid string resolves uniquely to its exact `CanonicalPrincipalId` slash record. -/
theorem canonical_principal_no_whitespace_slash_evasion
    (led : RepLedgerState) (s : String) (pid : CanonicalPrincipalId)
    (hValid : canonicalizePrincipalId s = .ok pid) :
    queryPrincipalSlashStatus led (s ++ " ") = .error .canonicalIdInvalid ∧
    queryPrincipalSlashStatus led (" " ++ s) = .error .canonicalIdInvalid ∧
    lookupCanonicalPrincipal led "Seller-1" = .error .canonicalIdInvalid ∧
    queryPrincipalSlashStatus led s = .ok (isPrincipalQuarantined led pid) := by
  have hTrail := canonicalizePrincipalId_rejects_trailing_space s
  have hLead := (canonicalizePrincipalId_rejects_empty_and_leading_space s).2
  refine ⟨?_, ?_, rfl, ?_⟩
  · unfold queryPrincipalSlashStatus
    simp [hTrail, Bind.bind, Except.bind]
  · unfold queryPrincipalSlashStatus
    simp [hLead, Bind.bind, Except.bind]
  · unfold queryPrincipalSlashStatus
    simp [hValid, Bind.bind, Except.bind]

/-!
## 2. Rule #1 Gate-Verified Receipt & Cross-Company Attestor Admission (`RT-05`, `RT-29`, `RT-45`)
-/

/-- Pure reference monitor for counterparty reputation attestation admission
    (`src/reputation.rs::record_receipt_backed_attestation`, `RT-05`, `RT-29`, `RT-30`, `RT-45`). -/
def decideAttestationAdmission
    (led : RepLedgerState)
    (att : CounterpartyAttestation)
    (rcpt : SettlementReceiptProof) : Except KernelErrorClass (PrincipalBinding × PrincipalBinding) :=
  if !rcpt.gateSignatureValid ||
     !rcpt.canonicalPayloadDigestMatches ||
     !rcpt.admitted ||
     rcpt.artifactClass != .webMcpAuditReceipt ||
     !led.trustedGateKids.contains rcpt.gateSignerKid ||
     decide (att.issuedAtUnix.toNat < rcpt.issuedAtUnix.toNat) then
    .error .unverifiedReceipt
  else if !att.attestorSigValid || !att.isReputationTyp ||
          decide (att.ratingBps.toNat > BPS_DENOMINATOR) then
    .error .invalidSignatureOrTyp
  else if att.tags.any ReputationTag.isSecurityQuarantineTag then
    -- RT-29: Rival quarantine DoS ban — counterparty attestations cannot carry SecurityViolation* tags!
    .error .invalidPolicy
  else if isPrincipalQuarantined led att.subjectId || isPrincipalQuarantined led att.attestorId then
    .error .quarantinedPrincipal
  else
    match findBinding led att.subjectId, findBinding led att.attestorId with
    | some subjB, some attB =>
      if isBindingRevoked led subjB || isBindingRevoked led attB then
        .error .invalidPolicy
      else if att.subjectId == att.attestorId || subjB.companyId == attB.companyId then
        .error .invalidPolicy
      else
        .ok (subjB, attB)
    | _, _ => .error .unverifiedReceipt

/-- Commits an admitted counterparty attestation into `RepLedgerState` (leaves `slashes` untouched). -/
def commitAdmittedAttestation
    (led : RepLedgerState)
    (att : CounterpartyAttestation)
    (rcpt : SettlementReceiptProof) : Except KernelErrorClass RepLedgerState := do
  let _ ← decideAttestationAdmission led att rcpt
  .ok { led with attestations := att :: led.attestations }

/-- Records a verified gate-signed security quarantine slash (`RT-29`). -/
def recordGateSlash
    (led : RepLedgerState) (slash : GateSecuritySlash) : Except KernelErrorClass RepLedgerState :=
  if isAuthenticGateSlash led.trustedGateKids slash then
    .ok { led with slashes := slash :: led.slashes }
  else
    .error .invalidSignatureOrTyp

/-- **Theorem 2 (`gate_verified_receipt_prerequisite`, `RT-05`)**:
    Rule #1: No counterparty attestation can be admitted unless backed by a gate-signed, admitted,
    payload-verified `webMcpAuditReceipt` whose `gateSignerKid` is in `led.trustedGateKids` and
    `att.issuedAtUnix >= rcpt.issuedAtUnix`. -/
theorem gate_verified_receipt_prerequisite
    (led : RepLedgerState) (att : CounterpartyAttestation) (rcpt : SettlementReceiptProof)
    (out : PrincipalBinding × PrincipalBinding)
    (hOk : decideAttestationAdmission led att rcpt = .ok out) :
    rcpt.gateSignatureValid = true ∧
    rcpt.canonicalPayloadDigestMatches = true ∧
    rcpt.admitted = true ∧
    rcpt.artifactClass = .webMcpAuditReceipt ∧
    led.trustedGateKids.contains rcpt.gateSignerKid = true ∧
    att.issuedAtUnix.toNat ≥ rcpt.issuedAtUnix.toNat := by
  unfold decideAttestationAdmission at hOk
  by_cases h1 : (!rcpt.gateSignatureValid || !rcpt.canonicalPayloadDigestMatches ||
      !rcpt.admitted || rcpt.artifactClass != .webMcpAuditReceipt ||
      !led.trustedGateKids.contains rcpt.gateSignerKid ||
      decide (att.issuedAtUnix.toNat < rcpt.issuedAtUnix.toNat)) = true
  · rw [if_pos h1] at hOk; cases hOk
  · have hSig : rcpt.gateSignatureValid = true := by
      cases hs : rcpt.gateSignatureValid
      · simp [hs] at h1
      · rfl
    have hDig : rcpt.canonicalPayloadDigestMatches = true := by
      cases hd : rcpt.canonicalPayloadDigestMatches
      · simp [hd] at h1
      · rfl
    have hAdm : rcpt.admitted = true := by
      cases ha : rcpt.admitted
      · simp [ha] at h1
      · rfl
    have hCls : rcpt.artifactClass = .webMcpAuditReceipt := by
      cases hc : (rcpt.artifactClass == .webMcpAuditReceipt)
      · simp [bne, hc] at h1
      · exact eq_of_beq hc
    have hKid : led.trustedGateKids.contains rcpt.gateSignerKid = true := by
      cases hk : led.trustedGateKids.contains rcpt.gateSignerKid
      · rw [hk] at h1; simp at h1
      · rfl
    have hTime : att.issuedAtUnix.toNat ≥ rcpt.issuedAtUnix.toNat := by
      by_cases hLt : att.issuedAtUnix.toNat < rcpt.issuedAtUnix.toNat
      · have hDec : decide (att.issuedAtUnix.toNat < rcpt.issuedAtUnix.toNat) = true :=
          decide_eq_true hLt
        rw [hDec] at h1
        simp at h1
      · omega
    exact ⟨hSig, hDig, hAdm, hCls, hKid, hTime⟩

/-- **Theorem 3 (`simulation_receipt_rejected_by_reputation`, `RT-45`)**:
    Sandbox `webMcpSimulationReceipt` artifacts are unconditionally rejected with `.unverifiedReceipt`
    and can never mint production reputation. -/
theorem simulation_receipt_rejected_by_reputation
    (led : RepLedgerState) (att : CounterpartyAttestation) (rcpt : SettlementReceiptProof)
    (hSim : rcpt.artifactClass = .webMcpSimulationReceipt) :
    decideAttestationAdmission led att rcpt = .error .unverifiedReceipt := by
  unfold decideAttestationAdmission
  rw [hSim]
  have hCond : (!rcpt.gateSignatureValid || !rcpt.canonicalPayloadDigestMatches ||
      !rcpt.admitted || (ReceiptArtifactClass.webMcpSimulationReceipt != .webMcpAuditReceipt) ||
      !led.trustedGateKids.contains rcpt.gateSignerKid ||
      decide (att.issuedAtUnix.toNat < rcpt.issuedAtUnix.toNat)) = true := by
    have hNe : (ReceiptArtifactClass.webMcpSimulationReceipt != .webMcpAuditReceipt) = true := rfl
    rw [hNe]
    cases (!rcpt.gateSignatureValid || !rcpt.canonicalPayloadDigestMatches || !rcpt.admitted) <;> rfl
  rw [if_pos hCond]

/-- **Theorem 4 (`cross_company_registered_attestor_required`, `RT-05`, `RT-29`)**:
    Every admitted counterparty attestation binds both `subjectId` and `attestorId` to registered,
    non-revoked KYA principals belonging to strictly distinct companies (`subjB.companyId ≠ attB.companyId`). -/
theorem cross_company_registered_attestor_required
    (led : RepLedgerState) (att : CounterpartyAttestation) (rcpt : SettlementReceiptProof)
    (subjB attB : PrincipalBinding)
    (hOk : decideAttestationAdmission led att rcpt = .ok (subjB, attB)) :
    findBinding led att.subjectId = some subjB ∧
    findBinding led att.attestorId = some attB ∧
    isBindingRevoked led subjB = false ∧
    isBindingRevoked led attB = false ∧
    att.subjectId ≠ att.attestorId ∧
    subjB.companyId ≠ attB.companyId := by
  unfold decideAttestationAdmission at hOk
  by_cases h1 : (!rcpt.gateSignatureValid || !rcpt.canonicalPayloadDigestMatches ||
      !rcpt.admitted || rcpt.artifactClass != .webMcpAuditReceipt ||
      !led.trustedGateKids.contains rcpt.gateSignerKid ||
      decide (att.issuedAtUnix.toNat < rcpt.issuedAtUnix.toNat)) = true
  · rw [if_pos h1] at hOk; cases hOk
  · rw [if_neg h1] at hOk
    by_cases h2 : (!att.attestorSigValid || !att.isReputationTyp ||
        decide (att.ratingBps.toNat > BPS_DENOMINATOR)) = true
    · rw [if_pos h2] at hOk; cases hOk
    · rw [if_neg h2] at hOk
      by_cases h3 : att.tags.any ReputationTag.isSecurityQuarantineTag = true
      · rw [if_pos h3] at hOk; cases hOk
      · rw [if_neg h3] at hOk
        by_cases h4 : (isPrincipalQuarantined led att.subjectId || isPrincipalQuarantined led att.attestorId) = true
        · rw [if_pos h4] at hOk; cases hOk
        · rw [if_neg h4] at hOk
          cases hSubj : findBinding led att.subjectId with
          | none => rw [hSubj] at hOk; cases hOk
          | some sb =>
            rw [hSubj] at hOk
            cases hAtt : findBinding led att.attestorId with
            | none => rw [hAtt] at hOk; cases hOk
            | some ab =>
              rw [hAtt] at hOk
              dsimp only at hOk
              by_cases hRev : (isBindingRevoked led sb || isBindingRevoked led ab) = true
              · rw [if_pos hRev] at hOk; cases hOk
              · rw [if_neg hRev] at hOk
                by_cases hSelf : (att.subjectId == att.attestorId || sb.companyId == ab.companyId) = true
                · rw [if_pos hSelf] at hOk; cases hOk
                · rw [if_neg hSelf] at hOk
                  injection hOk with hPair
                  have hSbEq := (Prod.mk.inj hPair).1
                  have hAbEq := (Prod.mk.inj hPair).2
                  subst hSbEq; subst hAbEq
                  have hRevS : isBindingRevoked led sb = false := by
                    cases hr : isBindingRevoked led sb
                    · rfl
                    · rw [hr] at hRev; simp at hRev
                  have hRevA : isBindingRevoked led ab = false := by
                    cases hr : isBindingRevoked led ab
                    · rfl
                    · rw [hr] at hRev; simp at hRev
                  have hNeId : att.subjectId ≠ att.attestorId := by
                    intro hEq
                    have hb : (att.subjectId == att.attestorId) = true := beq_iff_eq.mpr hEq
                    rw [hb] at hSelf; simp at hSelf
                  have hNeCo : sb.companyId ≠ ab.companyId := by
                    intro hEq
                    have hb : (sb.companyId == ab.companyId) = true := beq_iff_eq.mpr hEq
                    rw [hb] at hSelf; simp at hSelf
                  exact ⟨rfl, rfl, hRevS, hRevA, hNeId, hNeCo⟩

/-- **Theorem 5 (`counterparty_attestation_cannot_quarantine`, `RT-29`)**:
    Any counterparty attestation carrying a `SecurityViolation*` tag is rejected fail-closed, and
    committing an admitted counterparty attestation NEVER alters `isPrincipalQuarantined` for any
    principal in the ledger (defeating `$0.01` rival quarantine DoS). -/
theorem counterparty_attestation_cannot_quarantine
    (led : RepLedgerState) (att : CounterpartyAttestation) (rcpt : SettlementReceiptProof) :
    (att.tags.any ReputationTag.isSecurityQuarantineTag = true →
      ∀ out, decideAttestationAdmission led att rcpt ≠ .ok out) ∧
    (∀ led' subj,
      commitAdmittedAttestation led att rcpt = .ok led' →
      isPrincipalQuarantined led' subj = isPrincipalQuarantined led subj) := by
  constructor
  · intro hSec out hOk
    unfold decideAttestationAdmission at hOk
    by_cases h1 : (!rcpt.gateSignatureValid || !rcpt.canonicalPayloadDigestMatches ||
        !rcpt.admitted || rcpt.artifactClass != .webMcpAuditReceipt ||
        !led.trustedGateKids.contains rcpt.gateSignerKid ||
        decide (att.issuedAtUnix.toNat < rcpt.issuedAtUnix.toNat)) = true
    · rw [if_pos h1] at hOk; cases hOk
    · rw [if_neg h1] at hOk
      by_cases h2 : (!att.attestorSigValid || !att.isReputationTyp ||
          decide (att.ratingBps.toNat > BPS_DENOMINATOR)) = true
      · rw [if_pos h2] at hOk; cases hOk
      · rw [if_neg h2, if_pos hSec] at hOk; cases hOk
  · intro led' subj hCommit
    unfold commitAdmittedAttestation at hCommit
    cases hAdm : decideAttestationAdmission led att rcpt with
    | error e => simp [hAdm, Bind.bind, Except.bind] at hCommit
    | ok pair =>
      simp only [hAdm, Bind.bind, Except.bind] at hCommit
      injection hCommit with hLedEq
      rw [← hLedEq]
      rfl

/-!
## 3. Anti-Reputation-Armor `min 100` Cap, Dinic Max-Flow & Gate Slash Dominance (`RT-29`, `SOTA-12`)
-/

/-- Output of `computeBoundedScore` matching `src/verified_kernel.rs::KernelReputationScore`. -/
structure BoundedScoreResult where
  score : Nat
  effectivePositiveGain : Nat
  cappedPrePenaltyScore : Nat
  quarantined : Bool
  deriving DecidableEq, Repr, Inhabited

/-- Computes bounded reputation in `0..100` enforcing:
    1. **Gate Security Slash Dominance**: `hasGateSlash = true => { score := 0, quarantined := true }`.
    2. **Dinic Max-Flow Sybil Trust Cap (`SOTA-12`)**: `pos` bounded by `maxFlowCap` before addition.
    3. **Anti-Reputation-Armor (`RT-29`)**: `min 100 (min prior 100 + flowBoundedPos)` clamped to
       `100` **before** subtracting `neg + pen`. -/
def computeBoundedScore
    (prior : Nat)
    (pos : Nat)
    (neg : Nat)
    (pen : Nat)
    (hasGateSlash : Bool)
    (maxFlowCap : Option Nat) : BoundedScoreResult :=
  if hasGateSlash then
    { score := 0
      effectivePositiveGain := 0
      cappedPrePenaltyScore := 0
      quarantined := true }
  else
    let clampedPrior := Nat.min prior 100
    let flowBoundedPos :=
      match maxFlowCap with
      | some cap => Nat.min pos cap
      | none => pos
    let prePenalty := Nat.min 100 (clampedPrior + flowBoundedPos)
    let effectiveGain := prePenalty - clampedPrior
    let finalScore := prePenalty - (neg + pen)
    { score := finalScore
      effectivePositiveGain := effectiveGain
      cappedPrePenaltyScore := prePenalty
      quarantined := false }

/-- Evaluates the commerce trust gate over a `BoundedScoreResult` (`src/reputation.rs::TrustGateDecision`). -/
def evaluateTrustGate
    (res : BoundedScoreResult)
    (isWashFlagged : Bool)
    (isRevoked : Bool)
    (minAllowedScore : Nat)
    (minHitlScore : Nat) : TrustGateDecision :=
  if res.quarantined || isWashFlagged || isRevoked || decide (res.score < minHitlScore) then
    .hardBlocked
  else if decide (res.score < minAllowedScore) then
    .requireHitl
  else
    .allowed

/-- Computes the ledger score for `subj` at any epoch, enforcing gate-slash persistence across all epochs. -/
def scorePrincipalInLedger
    (led : RepLedgerState)
    (subj : CanonicalPrincipalId)
    (prior pos neg pen : Nat)
    (maxFlowCap : Option Nat) : BoundedScoreResult :=
  computeBoundedScore prior pos neg pen (isPrincipalQuarantined led subj) maxFlowCap

/-- **Theorem 6 (`anti_reputation_armor_cap_100`, `RT-29`)**:
    Pre-penalty score is always capped at `100` (`cappedPrePenaltyScore <= 100`), `score <= 100`,
    and whenever `neg + pen > 0` (`hasGateSlash = false`), `score <= 100 - (neg + pen) < 100`
    regardless of how large `pos` is (even `pos = 1,000,000` cannot build "Reputation Armor"
    absorbing dispute or wash penalties!). -/
theorem anti_reputation_armor_cap_100
    (prior pos neg pen : Nat) (hasGateSlash : Bool) (maxFlowCap : Option Nat) :
    let out := computeBoundedScore prior pos neg pen hasGateSlash maxFlowCap
    out.cappedPrePenaltyScore ≤ 100 ∧
    out.score ≤ 100 ∧
    (neg + pen > 0 → out.score ≤ 100 - (neg + pen) ∧ out.score < 100) := by
  dsimp only
  unfold computeBoundedScore
  cases hasGateSlash with
  | true =>
    simp only [↓reduceIte]
    refine ⟨by omega, by omega, ?_⟩
    intro _
    omega
  | false =>
    simp only [Bool.false_eq_true, ↓reduceIte]
    have hPreLe : Nat.min 100 (Nat.min prior 100 + match maxFlowCap with | some cap => Nat.min pos cap | none => pos) ≤ 100 :=
      Nat.min_le_left 100 _
    refine ⟨hPreLe, by omega, ?_⟩
    intro hPenPos
    omega

/-- **Theorem 7 (`anti_reputation_armor_cap`, `RT-29`)**:
    Alias matching Section 3.2 & Section 6 traceability table. -/
theorem anti_reputation_armor_cap
    (prior pos neg pen : Nat) (maxFlowCap : Option Nat) (hPen : neg + pen > 0) :
    (computeBoundedScore prior pos neg pen false maxFlowCap).score ≤ 100 - (neg + pen) ∧
    (computeBoundedScore prior pos neg pen false maxFlowCap).score < 100 :=
  (anti_reputation_armor_cap_100 prior pos neg pen false maxFlowCap).2.2 hPen

/-- **Theorem 8 (`gate_slash_unconditional_quarantine_dominance`, `RT-29`)**:
    Recording an authentic gate security slash against `subj` unconditionally forces
    `quarantined = true`, `score = 0`, and `evaluateTrustGate = .hardBlocked` across all priors,
    positive points, flow caps, and thresholds. -/
theorem gate_slash_unconditional_quarantine_dominance
    (led : RepLedgerState) (subj : CanonicalPrincipalId) (slash : GateSecuritySlash)
    (prior pos neg pen : Nat) (maxFlowCap : Option Nat)
    (wash rev : Bool) (minAllow minHitl : Nat)
    (hSubj : slash.subject = subj)
    (hAuth : isAuthenticGateSlash led.trustedGateKids slash = true) :
    ∃ led',
      recordGateSlash led slash = .ok led' ∧
      let res := scorePrincipalInLedger led' subj prior pos neg pen maxFlowCap
      res.quarantined = true ∧
      res.score = 0 ∧
      evaluateTrustGate res wash rev minAllow minHitl = .hardBlocked := by
  unfold recordGateSlash
  rw [if_pos hAuth]
  refine ⟨_, rfl, ?_⟩
  dsimp only
  have hQuar : isPrincipalQuarantined { led with slashes := slash :: led.slashes } subj = true := by
    unfold isPrincipalQuarantined
    rw [List.any_cons]
    have hEq : (slash.subject == subj) = true := beq_iff_eq.mpr hSubj
    rw [hEq, hAuth]
    rfl
  unfold scorePrincipalInLedger
  rw [hQuar]
  unfold computeBoundedScore evaluateTrustGate
  exact ⟨rfl, rfl, rfl⟩

/-- **Theorem 9 (`unanchored_zero_flow_zero_positive_gain`, `SOTA-12`)**:
    An unanchored Sybil cluster with zero Dinic max-flow from verified KYA anchors
    (`maxFlowCap = some 0`) earns **zero** `effectivePositiveGain` and can never exceed
    `Nat.min prior 100`, regardless of internal trade volume `pos`. -/
theorem unanchored_zero_flow_zero_positive_gain
    (prior pos neg pen : Nat) (hasGateSlash : Bool) :
    let out := computeBoundedScore prior pos neg pen hasGateSlash (some 0)
    out.effectivePositiveGain = 0 ∧ out.score ≤ Nat.min prior 100 := by
  dsimp only
  unfold computeBoundedScore
  cases hasGateSlash with
  | true =>
    dsimp only
    exact ⟨rfl, Nat.zero_le _⟩
  | false =>
    dsimp only
    have hMin0 : Nat.min pos 0 = 0 := Nat.min_eq_right (Nat.zero_le pos)
    rw [hMin0, Nat.add_zero]
    have hClampLe : Nat.min prior 100 ≤ 100 := Nat.min_le_right prior 100
    have hPreEq : Nat.min 100 (Nat.min prior 100) = Nat.min prior 100 :=
      Nat.min_eq_right hClampLe
    rw [hPreEq, Nat.sub_self]
    exact ⟨rfl, Nat.sub_le _ _⟩

/-- **Theorem 10 (`dinic_max_flow_cap_bounds_positive_gain`, `SOTA-12`)**:
    For any Dinic max-flow trust cap `cap`, `effectivePositiveGain <= cap`. -/
theorem dinic_max_flow_cap_bounds_positive_gain
    (prior pos neg pen cap : Nat) (hasGateSlash : Bool) :
    (computeBoundedScore prior pos neg pen hasGateSlash (some cap)).effectivePositiveGain ≤ cap := by
  unfold computeBoundedScore
  cases hasGateSlash with
  | true => exact Nat.zero_le cap
  | false =>
    simp only [Bool.false_eq_true, ↓reduceIte]
    have hPosLe : Nat.min pos cap ≤ cap := Nat.min_le_right pos cap
    have hPreLe : Nat.min 100 (Nat.min prior 100 + Nat.min pos cap) ≤
        Nat.min prior 100 + Nat.min pos cap :=
      Nat.min_le_right 100 _
    omega

/-- **Theorem 11 (`score_antitone_in_penalties`, `RT-29`)**:
    Increasing `neg` or `pen` deductions never increases `computeBoundedScore.score`. -/
theorem score_antitone_in_penalties
    (prior pos neg₁ neg₂ pen₁ pen₂ : Nat) (hasGateSlash : Bool) (maxFlowCap : Option Nat)
    (hNeg : neg₁ ≤ neg₂) (hPen : pen₁ ≤ pen₂) :
    (computeBoundedScore prior pos neg₂ pen₂ hasGateSlash maxFlowCap).score ≤
      (computeBoundedScore prior pos neg₁ pen₁ hasGateSlash maxFlowCap).score := by
  unfold computeBoundedScore
  cases hasGateSlash with
  | true => exact Nat.le_refl 0
  | false =>
    simp only [Bool.false_eq_true, ↓reduceIte]
    omega

/-!
## 4. Dual-Signed Owner Epoch Transfer & Bad-Debt Preservation (`RT-29`)
-/

/-- Dual-signed `OwnerEpochTransferProof` request (`erc8004-epoch-transfer+jws`, `RT-29`). -/
structure EpochTransferReq where
  principalId : CanonicalPrincipalId
  newCompanyId : CanonicalPrincipalId
  newVerifyingKeyId : String
  oldKeySigValid : Bool
  newKeySigValid : Bool
  isEpochTransferTyp : Bool
  deriving DecidableEq, Repr, Inhabited

/-- Applies a dual-signed ownership epoch transfer (`src/reputation.rs::transfer_principal_owner`, `RT-29`):
    - Rejects quarantined principals with `.quarantinedPrincipal`.
    - Enforces dual Ed25519 signatures (`oldKeySigValid && newKeySigValid`) and `erc8004-epoch-transfer+jws`.
    - Enforces multi-index non-revocation across old/new keys and companies, plus global 1:1
      `verifyingKeyId` uniqueness.
    - Resets `kyaTier := .unverified` and increments `ownerEpoch + 1` while preserving `slashes`,
      `disputePenaltyPoints`, and `washFlagged` untouched! -/
def applyOwnerEpochTransfer
    (led : RepLedgerState) (req : EpochTransferReq) : Except KernelErrorClass RepLedgerState := do
  if isPrincipalQuarantined led req.principalId then
    .error .quarantinedPrincipal
  else if !req.oldKeySigValid || !req.newKeySigValid || !req.isEpochTransferTyp then
    .error .invalidSignatureOrTyp
  else
    match findBinding led req.principalId with
    | none => .error .invalidPolicy
    | some oldB =>
      let keyAlreadyUsed := led.bindings.any (fun b => b.verifyingKeyId == req.newVerifyingKeyId)
      let newPartyRevoked :=
        led.revokedKeys.contains req.newVerifyingKeyId ||
        led.revokedCompanies.contains req.newCompanyId
      if req.newVerifyingKeyId.isEmpty ||
         isBindingRevoked led oldB ||
         newPartyRevoked ||
         keyAlreadyUsed then
        .error .invalidPolicy
      else
        let nextEpoch ← checkedAddU64 oldB.ownerEpoch 1
        let updatedB : PrincipalBinding := {
          oldB with
          companyId := req.newCompanyId
          verifyingKeyId := req.newVerifyingKeyId
          ownerEpoch := nextEpoch
          kyaTier := .unverified
        }
        let nextBindings :=
          led.bindings.map (fun b => if b.principalId == req.principalId then updatedB else b)
        .ok { led with bindings := nextBindings }

/-- Helper: replacing every entry matching `pid` with `upd` (where `upd.kyaTier = .unverified`)
    ensures any entry found for `pid` has `kyaTier = .unverified`. -/
theorem find_mapped_binding_unverified
    (bs : List PrincipalBinding) (pid : CanonicalPrincipalId)
    (upd b' : PrincipalBinding)
    (hTier : upd.kyaTier = .unverified)
    (hFind : (bs.map (fun b => if b.principalId == pid then upd else b)).find?
      (fun b => b.principalId == pid) = some b') :
    b'.kyaTier = .unverified := by
  induction bs with
  | nil => cases hFind
  | cons hd tl ih =>
    rw [List.map_cons] at hFind
    by_cases hEq : (hd.principalId == pid) = true
    · rw [if_pos hEq] at hFind
      unfold List.find? at hFind
      by_cases hUpd : (upd.principalId == pid) = true
      · rw [hUpd] at hFind
        injection hFind with hbEq
        rw [← hbEq, hTier]
      · rw [Bool.eq_false_iff.mpr hUpd] at hFind
        exact ih hFind
    · rw [if_neg hEq] at hFind
      unfold List.find? at hFind
      rw [Bool.eq_false_iff.mpr hEq] at hFind
      exact ih hFind

/-- **Theorem 12 (`epoch_transfer_cannot_escape_quarantine_or_retain_kyb`, `RT-29`)**:
    1. A quarantined principal cannot transfer ownership (`applyOwnerEpochTransfer` fails closed
       with `.quarantinedPrincipal`).
    2. Every admitted epoch transfer resets the principal's `kyaTier` to `.unverified` and preserves
       `slashes`, `disputePenaltyPoints`, and `washFlagged` identically across epochs. -/
theorem epoch_transfer_cannot_escape_quarantine_or_retain_kyb
    (led : RepLedgerState) (req : EpochTransferReq) :
    (isPrincipalQuarantined led req.principalId = true →
      applyOwnerEpochTransfer led req = .error .quarantinedPrincipal) ∧
    (∀ led', applyOwnerEpochTransfer led req = .ok led' →
      led'.slashes = led.slashes ∧
      led'.disputePenaltyPoints = led.disputePenaltyPoints ∧
      led'.washFlagged = led.washFlagged ∧
      ∀ b', findBinding led' req.principalId = some b' → b'.kyaTier = .unverified) := by
  constructor
  · intro hQuar
    unfold applyOwnerEpochTransfer
    rw [if_pos hQuar]
  · intro led' hOk
    unfold applyOwnerEpochTransfer at hOk
    by_cases hQuar : isPrincipalQuarantined led req.principalId = true
    · rw [if_pos hQuar] at hOk; cases hOk
    · rw [if_neg hQuar] at hOk
      by_cases hSig : (!req.oldKeySigValid || !req.newKeySigValid || !req.isEpochTransferTyp) = true
      · rw [if_pos hSig] at hOk; cases hOk
      · rw [if_neg hSig] at hOk
        cases hFind : findBinding led req.principalId with
        | none => rw [hFind] at hOk; cases hOk
        | some oldB =>
          rw [hFind] at hOk
          dsimp only at hOk
          by_cases hPol : (req.newVerifyingKeyId.isEmpty || isBindingRevoked led oldB ||
              (led.revokedKeys.contains req.newVerifyingKeyId || led.revokedCompanies.contains req.newCompanyId) ||
              led.bindings.any (fun b => b.verifyingKeyId == req.newVerifyingKeyId)) = true
          · rw [if_pos hPol] at hOk; cases hOk
          · rw [if_neg hPol] at hOk
            cases hEp : checkedAddU64 oldB.ownerEpoch 1 with
            | error e => simp [hEp, Bind.bind, Except.bind] at hOk
            | ok nextEpoch =>
              simp only [hEp, Bind.bind, Except.bind] at hOk
              injection hOk with hLedEq
              rw [← hLedEq]
              refine ⟨rfl, rfl, rfl, ?_⟩
              intro b' hFind'
              unfold findBinding at hFind'
              dsimp only at hFind'
              exact find_mapped_binding_unverified led.bindings req.principalId _ b' rfl hFind'

/-- **Theorem 13 (`epoch_transfer_requires_dual_sig_and_unique_vk`, `RT-29`)**:
    Every admitted epoch transfer requires both `oldKeySigValid = true` and `newKeySigValid = true`,
    explicit `erc8004-epoch-transfer+jws` `typ`, and global 1:1 `newVerifyingKeyId` uniqueness. -/
theorem epoch_transfer_requires_dual_sig_and_unique_vk
    (led : RepLedgerState) (req : EpochTransferReq) (led' : RepLedgerState)
    (hOk : applyOwnerEpochTransfer led req = .ok led') :
    req.oldKeySigValid = true ∧
    req.newKeySigValid = true ∧
    req.isEpochTransferTyp = true ∧
    led.bindings.any (fun b => b.verifyingKeyId == req.newVerifyingKeyId) = false := by
  unfold applyOwnerEpochTransfer at hOk
  by_cases hQuar : isPrincipalQuarantined led req.principalId = true
  · rw [if_pos hQuar] at hOk; cases hOk
  · rw [if_neg hQuar] at hOk
    by_cases hSig : (!req.oldKeySigValid || !req.newKeySigValid || !req.isEpochTransferTyp) = true
    · rw [if_pos hSig] at hOk; cases hOk
    · rw [if_neg hSig] at hOk
      cases hFind : findBinding led req.principalId with
      | none => rw [hFind] at hOk; cases hOk
      | some oldB =>
        rw [hFind] at hOk
        dsimp only at hOk
        by_cases hPol : (req.newVerifyingKeyId.isEmpty || isBindingRevoked led oldB ||
            (led.revokedKeys.contains req.newVerifyingKeyId || led.revokedCompanies.contains req.newCompanyId) ||
            led.bindings.any (fun b => b.verifyingKeyId == req.newVerifyingKeyId)) = true
        · rw [if_pos hPol] at hOk; cases hOk
        · have hOld : req.oldKeySigValid = true := by
            cases ho : req.oldKeySigValid
            · simp [ho] at hSig
            · rfl
          have hNew : req.newKeySigValid = true := by
            cases hn : req.newKeySigValid
            · simp [hn] at hSig
            · rfl
          have hTyp : req.isEpochTransferTyp = true := by
            cases ht : req.isEpochTransferTyp
            · simp [ht] at hSig
            · rfl
          have hUniq : led.bindings.any (fun b => b.verifyingKeyId == req.newVerifyingKeyId) = false := by
            cases hu : led.bindings.any (fun b => b.verifyingKeyId == req.newVerifyingKeyId)
            · rfl
            · rw [hu] at hPol; simp at hPol
          exact ⟨hOld, hNew, hTyp, hUniq⟩

/-- **Theorem 14 (`multi_index_revocation_blocks_attestation_and_transfer`, `RT-29`)**:
    Revoking a verifying key (`revokedKeys`) or company (`revokedCompanies`) sets `isBindingRevoked = true`
    even if `b.revoked = false`, blocking both attestation admission and epoch transfers. -/
theorem multi_index_revocation_blocks_attestation_and_transfer
    (led : RepLedgerState) (b : PrincipalBinding) (req : EpochTransferReq) :
    (led.revokedKeys.contains b.verifyingKeyId = true → isBindingRevoked led b = true) ∧
    (led.revokedCompanies.contains b.companyId = true → isBindingRevoked led b = true) ∧
    (led.revokedKeys.contains req.newVerifyingKeyId = true →
      ∀ led', applyOwnerEpochTransfer led req ≠ .ok led') := by
  refine ⟨?_, ?_, ?_⟩
  · intro hKey
    unfold isBindingRevoked
    rw [hKey]
    cases (b.revoked || led.revokedPrincipals.contains b.principalId) <;> rfl
  · intro hCo
    unfold isBindingRevoked
    rw [hCo, Bool.or_true]
  · intro hRevKey led' hOk
    unfold applyOwnerEpochTransfer at hOk
    split at hOk
    · cases hOk
    · split at hOk
      · cases hOk
      · cases hFind : findBinding led req.principalId with
        | none => rw [hFind] at hOk; cases hOk
        | some oldB =>
          rw [hFind] at hOk
          dsimp only at hOk
          have hPol : (req.newVerifyingKeyId.isEmpty || isBindingRevoked led oldB ||
              (led.revokedKeys.contains req.newVerifyingKeyId || led.revokedCompanies.contains req.newCompanyId) ||
              led.bindings.any (fun b => b.verifyingKeyId == req.newVerifyingKeyId)) = true := by
            rw [hRevKey]
            simp
          rw [if_pos hPol] at hOk
          cases hOk

/-!
## 5. Pairwise Dampening, `2 <= k <= 6` Flow Wash Rings & Zero Wash Discount (`RT-29`, `RT-40`, `SOTA-12`)
-/

/-- Pairwise diminishing reputation weight schedule (`100, 50, 25, 10, 0, ...`, `src/reputation.rs:322`). -/
def pairwiseDampeningWeightPct : Nat → Nat
  | 0 => 0
  | 1 => 100
  | 2 => 50
  | 3 => 25
  | 4 => 10
  | _ + 5 => 0

/-- Cumulative pairwise weight across `n` trades between the same `(attestorCompany, subject)` pair. -/
def cumPairwiseWeight : Nat → Nat
  | 0 => 0
  | n + 1 => cumPairwiseWeight n + pairwiseDampeningWeightPct (n + 1)

/-- Edge flow contribution in micro-USD enforcing the `$10.00` (`10_000_000` micro-USD) minimum
    trust settlement floor (`RT-29`, `SOTA-12`). -/
def effectiveEdgeFlowMicroUsd (settlementMicroUsd : Nat) : Nat :=
  if decide (settlementMicroUsd < MIN_TRUST_SETTLEMENT_MICRO_USD) then 0 else settlementMicroUsd

/-- 25% flow-conservation predicate `minFlow * 10_000 >= maxFlow * 7_500` (`src/reputation.rs:349`, `RT-29`). -/
def flowsWithinConservationTolerance (minEdgeFlow maxEdgeFlow : Nat) : Bool :=
  decide (minEdgeFlow > 0 ∧ minEdgeFlow ≤ maxEdgeFlow ∧ minEdgeFlow * 10000 ≥ maxEdgeFlow * 7500)

/-- Evaluates a candidate simple cycle of length `cycleLen` with `(minEdgeFlow, maxEdgeFlow)`
    against `2 <= k <= 6` flow-conserving wash-ring detection, zeroing Dinic flow cap on hit (`RT-29`, `SOTA-12`). -/
def detectKHopWashAndFlow
    (cycleLen : Nat) (minEdgeFlow maxEdgeFlow : Nat) (anchorMaxFlowCap : Nat) : Bool × Nat :=
  let isWash :=
    decide (2 ≤ cycleLen ∧ cycleLen ≤ 6) &&
    flowsWithinConservationTolerance minEdgeFlow maxEdgeFlow
  if isWash then
    (true, 0)
  else
    (false, anchorMaxFlowCap)

/-- Computes effective maximum autonomous discount bps (`src/reputation.rs::effective_max_autonomous_discount_bps`, `RT-40`):
    returns `0` whenever the principal is quarantined, wash-flagged, revoked, or below `minAllowedScore`. -/
def effectiveAutonomousDiscountBps
    (baseMaxAutoDiscountBps : UInt16)
    (res : BoundedScoreResult)
    (isWashFlagged : Bool)
    (isRevoked : Bool)
    (minAllowedScore : Nat) : UInt16 :=
  if res.quarantined || isWashFlagged || isRevoked || decide (res.score < minAllowedScore) then
    0
  else
    baseMaxAutoDiscountBps

/-- Helper: `cumPairwiseWeight n = 185` for every `n >= 4`. -/
theorem cumPairwiseWeight_eq_185_of_ge_4 (n : Nat) (h : n ≥ 4) :
    cumPairwiseWeight n = 185 := by
  induction n with
  | zero => omega
  | succ k ih =>
    by_cases hk : k ≥ 4
    · have hPrev := ih hk
      have hZero : pairwiseDampeningWeightPct (k + 1) = 0 := by
        match k with
        | 0 | 1 | 2 | 3 => omega
        | m + 4 => rfl
      unfold cumPairwiseWeight
      omega
    · have hk3 : k = 3 := by omega
      subst hk3
      rfl

/-- **Theorem 15 (`pairwise_sybil_dampening_bounded_185`, `RT-29`)**:
    Cumulative pairwise weight between any `(attestorCompany, subject)` pair never exceeds `185`
    across arbitrarily many trades `n`, with `0` marginal gain for every trade beyond the 4th. -/
theorem pairwise_sybil_dampening_bounded_185 (n : Nat) :
    cumPairwiseWeight n ≤ 185 ∧
    (n ≥ 4 → cumPairwiseWeight (n + 1) = cumPairwiseWeight n) := by
  constructor
  · match n with
    | 0 | 1 | 2 | 3 => decide
    | m + 4 =>
      rw [cumPairwiseWeight_eq_185_of_ge_4 (m + 4) (by omega)]
      exact Nat.le_refl 185
  · intro hGe4
    rw [cumPairwiseWeight_eq_185_of_ge_4 (n + 1) (by omega),
        cumPairwiseWeight_eq_185_of_ge_4 n hGe4]

/-- **Theorem 16 (`sub_floor_dust_settlement_zero_flow_capacity`, `RT-29`, `SOTA-12`)**:
    Dust settlements strictly below `$10.00` (`10_000_000` micro-USD) yield `0` Dinic trust-flow capacity. -/
theorem sub_floor_dust_settlement_zero_flow_capacity (microUsd : Nat)
    (hDust : microUsd < MIN_TRUST_SETTLEMENT_MICRO_USD) :
    effectiveEdgeFlowMicroUsd microUsd = 0 := by
  unfold effectiveEdgeFlowMicroUsd
  rw [if_pos (decide_eq_true hDust)]

/-- **Theorem 17 (`khop_wash_cycle_2_to_6_detected_and_zeroes_flow`, `RT-29`)**:
    Every `2 <= k <= 6` simple cycle conserving flow within 25% (`minFlow * 10_000 >= maxFlow * 7_500`)
    is flagged as wash trading (`isWash = true`) and immediately reduces trust-flow cap to `0`. -/
theorem khop_wash_cycle_2_to_6_detected_and_zeroes_flow
    (k minF maxF anchorCap : Nat)
    (hLen : 2 ≤ k ∧ k ≤ 6)
    (hPos : minF > 0)
    (hOrder : minF ≤ maxF)
    (hConserve : minF * 10000 ≥ maxF * 7500) :
    detectKHopWashAndFlow k minF maxF anchorCap = (true, 0) := by
  unfold detectKHopWashAndFlow flowsWithinConservationTolerance
  have h1 : decide (2 ≤ k ∧ k ≤ 6) = true := decide_eq_true hLen
  have h2 : decide (minF > 0 ∧ minF ≤ maxF ∧ minF * 10000 ≥ maxF * 7500) = true :=
    decide_eq_true ⟨hPos, hOrder, hConserve⟩
  rw [h1, h2]
  rfl

/-- **Theorem 18 (`wash_or_blocked_zero_autonomous_discount`, `RT-40`)**:
    Any principal that is wash-flagged, security-quarantined, revoked, or below `minAllowedScore`
    receives `effectiveAutonomousDiscountBps = 0` (zero autonomous commercial discount authority). -/
theorem wash_or_blocked_zero_autonomous_discount
    (baseMax : UInt16) (res : BoundedScoreResult)
    (isWash isRevoked : Bool) (minAllow : Nat)
    (hBlocked : res.quarantined = true ∨ isWash = true ∨ isRevoked = true ∨ res.score < minAllow) :
    effectiveAutonomousDiscountBps baseMax res isWash isRevoked minAllow = 0 := by
  unfold effectiveAutonomousDiscountBps
  have hCond : (res.quarantined || isWash || isRevoked || decide (res.score < minAllow)) = true := by
    rcases hBlocked with hQ | hW | hR | hS
    · rw [hQ]; rfl
    · rw [hW]; cases res.quarantined <;> rfl
    · rw [hR]; cases (res.quarantined || isWash) <;> rfl
    · rw [decide_eq_true hS, Bool.or_true]
  rw [if_pos hCond]

/-- **Theorem 19 (`khop_wash_ring_zero_trust_and_zero_discount`, `RT-29`, `RT-40`, `SOTA-12`)**:
    End-to-end 2..6-hop wash-ring interception: a flow-conserving cycle (`2 <= k <= 6`) triggers
    `isWash = true`, `flowCap = 0`, `evaluateTrustGate = .hardBlocked`, and
    `effectiveAutonomousDiscountBps = 0`. -/
theorem khop_wash_ring_zero_trust_and_zero_discount
    (k minF maxF anchorCap : Nat)
    (prior pos neg pen minAllow minHitl : Nat)
    (hasSlash isRevoked : Bool) (baseMax : UInt16)
    (hLen : 2 ≤ k ∧ k ≤ 6)
    (hPos : minF > 0)
    (hOrder : minF ≤ maxF)
    (hConserve : minF * 10000 ≥ maxF * 7500) :
    let (isWash, flowCap) := detectKHopWashAndFlow k minF maxF anchorCap
    let res := computeBoundedScore prior pos neg pen hasSlash (some flowCap)
    isWash = true ∧
    flowCap = 0 ∧
    res.effectivePositiveGain = 0 ∧
    evaluateTrustGate res isWash isRevoked minAllow minHitl = .hardBlocked ∧
    effectiveAutonomousDiscountBps baseMax res isWash isRevoked minAllow = 0 := by
  have hDet := khop_wash_cycle_2_to_6_detected_and_zeroes_flow k minF maxF anchorCap hLen hPos hOrder hConserve
  rw [hDet]
  dsimp only
  have hZeroGain := (unanchored_zero_flow_zero_positive_gain prior pos neg pen hasSlash).1
  have hGate : evaluateTrustGate (computeBoundedScore prior pos neg pen hasSlash (some 0))
      true isRevoked minAllow minHitl = .hardBlocked := by
    unfold evaluateTrustGate
    cases (computeBoundedScore prior pos neg pen hasSlash (some 0)).quarantined <;> rfl
  have hDisc := wash_or_blocked_zero_autonomous_discount baseMax
    (computeBoundedScore prior pos neg pen hasSlash (some 0)) true isRevoked minAllow (Or.inr (Or.inl rfl))
  exact ⟨rfl, rfl, hZeroGain, hGate, hDisc⟩

/-- **Theorem 20 (`kya_tier_prior_and_anchor_flow_monotone`, `SOTA-12`)**:
    Higher KYA verification tiers carry monotonically higher base prior scores and monotonically
    higher Dinic super-source trust-flow capacities (with `.unverified` contributing `0` anchor flow). -/
theorem kya_tier_prior_and_anchor_flow_monotone (t₁ t₂ : KyaTier)
    (hLe : t₁.toRank ≤ t₂.toRank) :
    KyaTier.unverified.anchorFlowCapPoints = 0 ∧
    t₁.basePriorScore ≤ t₂.basePriorScore ∧
    t₁.anchorFlowCapPoints ≤ t₂.anchorFlowCapPoints := by
  refine ⟨rfl, ?_, ?_⟩
  · cases t₁ <;> cases t₂ <;> simp [KyaTier.toRank, KyaTier.basePriorScore] at hLe ⊢
  · cases t₁ <;> cases t₂ <;> simp [KyaTier.toRank, KyaTier.anchorFlowCapPoints] at hLe ⊢

/-!
## 7. Dinic `(S, T)` Min-Cut Certificate & Tarjan SCC Wash-Ring Soundness (`RT2-30`, `RT2-51`)
-/

/-- Directed capacitated edge in a Dinic trust-flow network carrying an edge flow `flow ≤ cap`. -/
structure FlowEdge where
  src : Nat
  dst : Nat
  cap : Nat
  flow : Nat
  deriving DecidableEq, Repr, Inhabited

/-- Every edge flow in `edges` respects its capacity (`e.flow ≤ e.cap`). -/
def isCapacityValidFlow (edges : List FlowEdge) : Prop :=
  ∀ e ∈ edges, e.flow ≤ e.cap

/-- Sum of capacities of all forward edges crossing a `(S, T)` partition (`inS e.src ∧ ¬ inS e.dst`). -/
def cutCapacity (inS : Nat → Bool) : List FlowEdge → Nat
  | [] => 0
  | e :: rest =>
    (if inS e.src && !inS e.dst then e.cap else 0) + cutCapacity inS rest

/-- Sum of edge flows crossing a `(S, T)` partition (`inS e.src ∧ ¬ inS e.dst`). -/
def cutFlow (inS : Nat → Bool) : List FlowEdge → Nat
  | [] => 0
  | e :: rest =>
    (if inS e.src && !inS e.dst then e.flow else 0) + cutFlow inS rest

/-- $O(E)$ verifier for a Dinic `(S, T)` source-sink partition certificate (`RT2-51`). -/
def verifyDinicMinCutCertificate
    (inS : Nat → Bool) (s t : Nat) (edges : List FlowEdge) (claimedCap : Nat) : Bool :=
  inS s && !inS t && (cutCapacity inS edges == claimedCap)

/-- Tarjan SCC cross-currency micro-USD wash-ring certificate (`k ≥ 2` cycle conserving flow
    within 25% tolerance across unified micro-USD edges, `RT2-30`, `RT2-51`). -/
structure SccWashRingCertificate where
  cycleLen : Nat
  minEdgeMicroUsd : Nat
  maxEdgeMicroUsd : Nat
  deriving DecidableEq, Repr, Inhabited

/-- Verifies a $k \ge 2$ SCC flow-conservation wash-ring certificate. -/
def verifySccWashRingCertificate (cert : SccWashRingCertificate) : Bool :=
  decide (2 ≤ cert.cycleLen ∧ cert.minEdgeMicroUsd > 0 ∧
          cert.minEdgeMicroUsd ≤ cert.maxEdgeMicroUsd ∧
          cert.minEdgeMicroUsd * 10000 ≥ cert.maxEdgeMicroUsd * 7500)

/-- Evaluates a verified SCC wash-ring certificate into `(isWash, flowCap)`. -/
def applySccWashCertificate (cert : SccWashRingCertificate) (anchorCap : Nat) : Bool × Nat :=
  if verifySccWashRingCertificate cert then (true, 0) else (false, anchorCap)

private theorem cutFlow_le_cutCapacity (inS : Nat → Bool) :
    ∀ (edges : List FlowEdge),
      isCapacityValidFlow edges → cutFlow inS edges ≤ cutCapacity inS edges := by
  intro edges
  induction edges with
  | nil =>
    intro _
    exact Nat.le_refl 0
  | cons e rest ih =>
    intro hValid
    have hE : e.flow ≤ e.cap := hValid e List.mem_cons_self
    have hRest : cutFlow inS rest ≤ cutCapacity inS rest :=
      ih (fun x hx => hValid x (List.mem_cons_of_mem e hx))
    unfold cutFlow cutCapacity
    cases (inS e.src && !inS e.dst) <;> simp only [↓reduceIte, Bool.false_eq_true] <;> omega

/-- **Theorem 21 (`dinic_min_cut_certificate_and_scc_flow_soundness`, `RT2-30`, `RT2-51`)**:
    1. **Weak Max-Flow / Min-Cut Duality:** For ANY capacity-valid flow over `edges` and ANY
       verified `(S, T)` partition certificate (`verifyDinicMinCutCertificate inS s t edges claimedCap = true`),
       the total flow crossing `(S, T)` is upper-bounded by `claimedCap` (`cutFlow inS edges ≤ claimedCap`),
       eliminating procedural Dinic BFS/DFS loops from the formal TCB.
    2. **SCC Wash-Ring Certificate Soundness:** Any verified $k \ge 2$ cross-currency micro-USD SCC
       wash-ring certificate forces `isWash = true`, `flowCap = 0`, `effectivePositiveGain = 0`,
       and `effectiveAutonomousDiscountBps = 0`. -/
theorem dinic_min_cut_certificate_and_scc_flow_soundness :
    (∀ (inS : Nat → Bool) (s t : Nat) (edges : List FlowEdge) (claimedCap : Nat),
      isCapacityValidFlow edges →
      verifyDinicMinCutCertificate inS s t edges claimedCap = true →
      inS s = true ∧ inS t = false ∧ cutFlow inS edges ≤ claimedCap) ∧
    (∀ (cert : SccWashRingCertificate) (anchorCap prior pos neg pen minAllow : Nat)
       (hasSlash isRevoked : Bool) (baseMax : UInt16),
      verifySccWashRingCertificate cert = true →
      let (isWash, flowCap) := applySccWashCertificate cert anchorCap
      let res := computeBoundedScore prior pos neg pen hasSlash (some flowCap)
      isWash = true ∧ flowCap = 0 ∧ res.effectivePositiveGain = 0 ∧
      effectiveAutonomousDiscountBps baseMax res isWash isRevoked minAllow = 0) := by
  refine ⟨?_, ?_⟩
  · intro inS s t edges claimedCap hValid hCert
    unfold verifyDinicMinCutCertificate at hCert
    have ⟨hLeft, hCapEq⟩ := Bool.and_eq_true_iff.mp hCert
    have ⟨hS, hNotT⟩ := Bool.and_eq_true_iff.mp hLeft
    have hT : inS t = false := by
      cases ht : inS t
      · rfl
      · simp [ht] at hNotT
    have hCap : cutCapacity inS edges = claimedCap := eq_of_beq hCapEq
    have hLe := cutFlow_le_cutCapacity inS edges hValid
    exact ⟨hS, hT, by omega⟩
  · intro cert anchorCap prior pos neg pen minAllow hasSlash isRevoked baseMax hCert
    unfold applySccWashCertificate
    rw [if_pos hCert]
    dsimp only
    have hZero := (unanchored_zero_flow_zero_positive_gain prior pos neg pen hasSlash).1
    have hDisc := wash_or_blocked_zero_autonomous_discount baseMax
      (computeBoundedScore prior pos neg pen hasSlash (some 0)) true isRevoked minAllow (Or.inr (Or.inl rfl))
    exact ⟨rfl, rfl, hZero, hDisc⟩

/-- Pure zero-glue reputation mutation kernel monitor mirroring `decide_reputation_mutation` +
    `compute_bounded_reputation_score` 1-to-1 for `OracleMain` execution (`RT2-38`). -/
def decideReputationMutationOracleKernel
    (subjectRaw subjectCoRaw : String)
    (attestorOptRaw : Option (String × String))
    (hasVerifiedReceipt hasQuarantineTag anyRevoked subjectAlreadyQuarantined : Bool)
    (basePrior : UInt8)
    (posPts negPts penPts : UInt32)
    (hasGateSlash : Bool)
    (maxFlowOpt : Option UInt32) : Except KernelErrorClass BoundedScoreResult := do
  let subjPid ← canonicalizePrincipalId subjectRaw
  let subjCid ← canonicalizePrincipalId subjectCoRaw
  let parsedAttestor ←
    match attestorOptRaw with
    | none => .ok none
    | some (aid, aco) => do
      let apid ← canonicalizePrincipalId aid
      let acid ← canonicalizePrincipalId aco
      .ok (some (apid, acid))
  if !hasVerifiedReceipt then
    .error .unverifiedReceipt
  else if anyRevoked then
    .error .invalidPolicy
  else
    let _ ←
      match parsedAttestor with
      | some (attPid, attCid) =>
        if subjectAlreadyQuarantined then
          .error .quarantinedPrincipal
        else if hasQuarantineTag then
          .error .invalidPolicy
        else if subjPid == attPid || subjCid == attCid then
          .error .invalidPolicy
        else
          .ok ()
      | none =>
        if !hasQuarantineTag then
          .error .invalidPolicy
        else
          .ok ()
    .ok (computeBoundedScore
      basePrior.toNat posPts.toNat negPts.toNat penPts.toNat
      hasGateSlash (maxFlowOpt.map UInt32.toNat))

end WebMcpKernel.SybilAndSlashing
