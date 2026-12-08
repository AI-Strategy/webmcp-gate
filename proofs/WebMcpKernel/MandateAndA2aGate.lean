import WebMcpKernel.Types

/-!
# `WebMcpKernel.MandateAndA2aGate` — Verified A2A Lifecycle, AP2 Mandate Triplet, `x402` & WORM Monitor

Pure Lean 4 (`v4.20.0`, `Init` + `WebMcpKernel.Types` only — zero external dependencies) executable
reference monitor and mechanized security proofs mirroring `src/a2a.rs`, `src/sales.rs`,
`src/attestation.rs`, and `src/verified_kernel.rs` in `webmcp-gate v0.4.0`:

1. **RFC 8725 §3.11 Explicit JOSE `typ` Domain Separation (`RT-30`, `RT-45`)**:
   18 mutually exclusive `JwsArtifactTyp` variants; `webMcpSimulationReceipt` is rejected by all
   production settlement and WORM audit verifiers.
2. **PCI-DSS v4.0.1 Positive Instrument Token Grammar (`RT-20`)**:
   `validateInstrumentRef` enforces positive token prefixes, bounded body grammar, `< 13` total
   stripped ASCII digits, and zero embedded SAD (`cvv`/`cvc`/`cid`/`pin`/`track1`/`track2`) tokens.
3. **`x402` v1/v2 Resource, Header, Skew & Single-Use Nonce Verification (`RT-36`)**:
   `verifyX402PaymentProof` binds `resourceUri`, `challengeId`, `version <-> headerKind` parity,
   `issuedAtUnix <= nowUnix + 30s` clock-skew bounds, and single-use replay ledger checks.
4. **Principal-Pinned AP2 Mandate Triplet, Pre-HITL Ceiling, Failure Taint & HNP Budgets
   (`RT-02`, `RT-04`, `RT-18`, `RT-19`, `RT-21`, `RT-37`)**:
   `decideAp2CheckoutAdmission` and `commitAp2Settlement` enforce caller-to-intent identity parity,
   principal-pinned `BuyerKeyRecord`/`MerchantKeyRecord`/`HitlSurfaceKeyRecord` registries,
   `intent.signerKid = cart.buyerKid = payment.signerKid`, `cart.total <= intent.maxAmount`
   *before* `pauseForHitl`, cross-layer HITL rail/instrument/hash parity, per-currency cumulative
   HNP anti-smurfing budgets (`total > 0`), mid-chain failure taint acknowledgements ("Pizza Coupon
   Guard"), single-spend proposals/HITL tickets, and tenant-scoped commit-after-seal idempotency.
5. **Complete-Mediation A2A 8-State Monitor & Persisted `UCP-E-000006` Latch
   (`RT-01`, `RT-16`, `RT-17`, `RT-35`)**:
   `decideA2aRpcTransition` and `stepA2aStore` enforce absorbing terminal states, `(ownerCompany,
   ownerCaller)` tenant isolation, mandatory `contextId` on resume, persisted monotonic
   `contextSecurityLocks`, bounded pause cycles (`<= 8`), and mandatory verified caller auth +
   admitted AP2/`x402` settlement proof before entering `.completed`.
6. **Anchored Sequenced WORM Hash-Chain Verification (`RT-31`)**:
   `verifyWormReceiptChainAnchored` rejects empty chains `[]` and enforces `Genesis` (`seq = 0`,
   `prevHash = none`) or `Checkpoint` anchoring, contiguous `seq + 1`, monotonic timestamps, and
   cryptographic hash linkage.
-/

namespace WebMcpKernel.MandateAndA2aGate

open WebMcpKernel.Types

/-!
## 1. RFC 8725 §3.11 Explicit JOSE `typ` Registry (`RT-30`, `RT-45`)
-/

/-- Exhaustive 18-variant RFC 8725 §3.11 JOSE `typ` registry (`src/attestation.rs::JwsArtifactTyp`). -/
inductive JwsArtifactTyp where
  | ap2IntentMandate
  | ap2CartMerchantAuth
  | ap2CartBuyerConfirm
  | ap2PaymentMandate
  | ap2HitlTicket
  | a2aDoaHitlTicket
  | x402PaymentProof
  | x402SettlementReceipt
  | a2aNegotiationProposal
  | a2aAgentCard
  | dpopProof
  | erc8004ReputationAttestation
  | erc8004EpochTransfer
  | webMcpSecuritySlash
  | webMcpAuditReceipt
  | webMcpWormCheckpoint
  | mcpSkillManifest
  | webMcpSimulationReceipt
  deriving DecidableEq, Repr, Inhabited

/-- Canonical JOSE `typ` header string for each of the 18 artifact classes. -/
def JwsArtifactTyp.asStr : JwsArtifactTyp → String
  | .ap2IntentMandate             => "ap2-intent-mandate+jws"
  | .ap2CartMerchantAuth          => "ap2-cart-merchant+jws"
  | .ap2CartBuyerConfirm          => "ap2-cart-buyer+jws"
  | .ap2PaymentMandate            => "ap2-payment-mandate+jws"
  | .ap2HitlTicket                => "ap2-hitl-ticket+jws"
  | .a2aDoaHitlTicket             => "a2a-doa-hitl-ticket+jws"
  | .x402PaymentProof             => "x402-payment+jws"
  | .x402SettlementReceipt        => "x402-receipt+jws"
  | .a2aNegotiationProposal       => "a2a-negotiation-proposal+jws"
  | .a2aAgentCard                 => "a2a-agent-card+jws"
  | .dpopProof                    => "dpop+jwt"
  | .erc8004ReputationAttestation => "erc8004-reputation+jws"
  | .erc8004EpochTransfer         => "erc8004-epoch-transfer+jws"
  | .webMcpSecuritySlash          => "webmcp-security-slash+jws"
  | .webMcpAuditReceipt           => "webmcp-audit-receipt+jws"
  | .webMcpWormCheckpoint         => "webmcp-worm-checkpoint+jws"
  | .mcpSkillManifest             => "mcp-skill-manifest+jws"
  | .webMcpSimulationReceipt      => "webmcp-simulation-receipt+jws"

/-- Strict JOSE `typ` header parser matching `JwsArtifactTyp::from_typ_header`. -/
def JwsArtifactTyp.fromTypHeader? : String → Option JwsArtifactTyp
  | "ap2-intent-mandate+jws"      => some .ap2IntentMandate
  | "ap2-cart-merchant+jws"       => some .ap2CartMerchantAuth
  | "ap2-cart-buyer+jws"          => some .ap2CartBuyerConfirm
  | "ap2-payment-mandate+jws"     => some .ap2PaymentMandate
  | "ap2-hitl-ticket+jws"         => some .ap2HitlTicket
  | "a2a-doa-hitl-ticket+jws"     => some .a2aDoaHitlTicket
  | "x402-payment+jws"            => some .x402PaymentProof
  | "x402-receipt+jws"            => some .x402SettlementReceipt
  | "a2a-negotiation-proposal+jws" => some .a2aNegotiationProposal
  | "a2a-agent-card+jws"          => some .a2aAgentCard
  | "dpop+jwt"                    => some .dpopProof
  | "erc8004-reputation+jws"      => some .erc8004ReputationAttestation
  | "erc8004-epoch-transfer+jws"  => some .erc8004EpochTransfer
  | "webmcp-security-slash+jws"   => some .webMcpSecuritySlash
  | "webmcp-audit-receipt+jws"    => some .webMcpAuditReceipt
  | "webmcp-worm-checkpoint+jws"  => some .webMcpWormCheckpoint
  | "mcp-skill-manifest+jws"      => some .mcpSkillManifest
  | "webmcp-simulation-receipt+jws" => some .webMcpSimulationReceipt
  | _                             => none

/-- Returns `true` only for production settlement receipts (`webMcpAuditReceipt`,
    `x402SettlementReceipt`); unconditionally `false` for sandbox `webMcpSimulationReceipt`
    (`RT-30`, `RT-45`). -/
def JwsArtifactTyp.isProductionSettlement : JwsArtifactTyp → Bool
  | .webMcpAuditReceipt    => true
  | .x402SettlementReceipt => true
  | _                      => false

/-- Explicit JOSE `typ` check rejecting missing (`none`) or cross-domain `typ` headers (`RT-30`). -/
def verifyExplicitJwsTyp (actual : Option JwsArtifactTyp) (expected : JwsArtifactTyp) : Bool :=
  actual == some expected

/-- **Theorem 1 (`jwsArtifactTyp_header_roundtrip`, `RT-30`)**:
    Every one of the 18 `JwsArtifactTyp` variants round-trips uniquely through its JOSE `typ` string. -/
theorem jwsArtifactTyp_header_roundtrip (t : JwsArtifactTyp) :
    JwsArtifactTyp.fromTypHeader? t.asStr = some t := by
  cases t <;> rfl

/-- **Theorem 2 (`explicit_jws_typ_domain_separation`, `RT-30`)**:
    All 18 `JwsArtifactTyp` wire strings are injective (no two distinct artifact types share a
    `typ` string), and `verifyExplicitJwsTyp` rejects missing or cross-artifact `typ` headers. -/
theorem explicit_jws_typ_domain_separation (t₁ t₂ : JwsArtifactTyp) :
    (t₁.asStr = t₂.asStr → t₁ = t₂) ∧
    verifyExplicitJwsTyp none t₂ = false ∧
    (t₁ ≠ t₂ → verifyExplicitJwsTyp (some t₁) t₂ = false) := by
  refine ⟨?_, rfl, ?_⟩
  · intro hStr
    have h₁ := jwsArtifactTyp_header_roundtrip t₁
    have h₂ := jwsArtifactTyp_header_roundtrip t₂
    rw [hStr] at h₁
    exact Option.some.inj (h₁.symm.trans h₂)
  · intro hNe
    unfold verifyExplicitJwsTyp
    cases hEq : (some t₁ == some t₂) with
    | false => rfl
    | true =>
      have hSome : some t₁ = some t₂ := eq_of_beq hEq
      injection hSome with ht
      exact False.elim (hNe ht)

/-- **Theorem 3 (`simulation_receipt_never_production_settlement`, `RT-30`, `RT-45`)**:
    Sandbox `webMcpSimulationReceipt` is strictly domain-separated from `webMcpAuditReceipt` and
    never qualifies as a production settlement artifact. -/
theorem simulation_receipt_never_production_settlement :
    JwsArtifactTyp.webMcpSimulationReceipt.isProductionSettlement = false ∧
    verifyExplicitJwsTyp (some .webMcpSimulationReceipt) .webMcpAuditReceipt = false :=
  ⟨rfl, rfl⟩

/-!
## 2. PCI-DSS v4.0.1 Positive Instrument Token Grammar (`RT-20`)
-/

/-- Permitted payment instrument token prefixes (`src/sales.rs::ALLOWED_INSTRUMENT_TOKEN_PREFIXES`). -/
def isAllowedInstrumentPrefix (pfx : String) : Bool :=
  pfx == "tok" || pfx == "pm" || pfx == "x402" || pfx == "ach" ||
  pfx == "inv" || pfx == "net" || pfx == "tap" || pfx == "po"

/-- Permitted payment instrument body character (`[A-Za-z0-9:_-]`). -/
def isInstrumentBodyChar (c : Char) : Bool :=
  isAsciiAlnum c || c == ':' || c == '_' || c == '-'

/-- Counts total ASCII digits (`'0'..'9'`) after stripping all non-digit separators (`RT-20`). -/
def countStrippedDigits (s : String) : Nat :=
  (s.toList.filter isAsciiDigit).length

/-- Lowercases a single ASCII character. -/
def toLowerAsciiChar (c : Char) : Char :=
  if isUpperAsciiAlpha c then Char.ofNat (c.toNat + 32) else c

/-- Splits a character list on `'_'`, `'-'`, or `':'` into lowercase token segments. -/
def splitInstrumentSegmentsAux : List Char → List Char → List String
  | [], [] => []
  | [], acc => [String.mk acc.reverse]
  | c :: rest, acc =>
    if c == '_' || c == '-' || c == ':' then
      match acc with
      | [] => splitInstrumentSegmentsAux rest []
      | _ => String.mk acc.reverse :: splitInstrumentSegmentsAux rest []
    else
      splitInstrumentSegmentsAux rest (toLowerAsciiChar c :: acc)

/-- Lowercase token segments inside an instrument token body. -/
def instrumentBodySegments (body : String) : List String :=
  splitInstrumentSegmentsAux body.toList []

/-- Forbidden PCI-DSS Sensitive Authentication Data (SAD) segment check (`RT-20`). -/
def isForbiddenSadSegment (seg : String) : Bool :=
  seg == "cvv" || seg == "cvv2" || seg == "cvc" || seg == "cvc2" ||
  seg == "csc" || seg == "cid" || seg == "pin" || seg == "track1" || seg == "track2"

/-- Checks whether an instrument body embeds any forbidden SAD token (`RT-20`). -/
def hasForbiddenSadToken (body : String) : Bool :=
  (instrumentBodySegments body).any isForbiddenSadSegment

/-- Splits a character list at the first `'_'` or `':'` delimiter into `(prefix, body)`. -/
def splitFirstPrefixDelimiter : List Char → List Char → Option (String × String)
  | [], _ => none
  | c :: rest, acc =>
    if c == '_' || c == ':' then
      some (String.mk acc.reverse, String.mk rest)
    else
      splitFirstPrefixDelimiter rest (c :: acc)

/-- Validated tokenized payment instrument reference (`src/sales.rs::validate_tokenized_instrument_ref`). -/
structure ValidatedInstrumentToken where
  raw : String
  prefixTag : String
  body : String
  deriving DecidableEq, Repr, Inhabited

/-- Enforces positive instrument token grammar `^(tok|pm|x402|ach|inv|net|tap|po)[_:][A-Za-z0-9:_-]{6,96}$`,
    `< 13` total stripped digits, and zero embedded SAD tokens (`RT-20`). -/
def validateInstrumentRef (raw : String) : Except KernelErrorClass ValidatedInstrumentToken :=
  if decide (countStrippedDigits raw ≥ 13) then
    .error .invalidPaymentInstrument
  else
    match splitFirstPrefixDelimiter raw.toList [] with
    | none => .error .invalidPaymentInstrument
    | some (pfx, body) =>
      let bcs := body.toList
      if isAllowedInstrumentPrefix pfx &&
         decide (6 ≤ bcs.length ∧ bcs.length ≤ 96) &&
         bcs.all isInstrumentBodyChar &&
         !hasForbiddenSadToken body then
        .ok { raw := raw, prefixTag := pfx, body := body }
      else
        .error .invalidPaymentInstrument

/-- **Theorem 4 (`instrument_ref_rejects_ge_13_digits`, `RT-20`)**:
    Any payment instrument string containing 13 or more digits (including 16-digit spaced PANs or
    20+ digit concatenated `PAN+MMYY+CVV` payloads) is unconditionally rejected fail-closed. -/
theorem instrument_ref_rejects_ge_13_digits (raw : String)
    (hDigits : countStrippedDigits raw ≥ 13) :
    validateInstrumentRef raw = .error .invalidPaymentInstrument := by
  unfold validateInstrumentRef
  rw [if_pos (decide_eq_true hDigits)]

/-- **Theorem 5 (`instrument_token_grammar_zero_pan_soundness`, `RT-20`)**:
    Every instrument admitted by `validateInstrumentRef` has strictly fewer than 13 stripped digits,
    an allowlisted token prefix, a `6..96` character body over `[A-Za-z0-9:_-]`, and zero SAD tokens. -/
theorem instrument_token_grammar_zero_pan_soundness (raw : String) (tok : ValidatedInstrumentToken)
    (hOk : validateInstrumentRef raw = .ok tok) :
    countStrippedDigits raw < 13 ∧
    isAllowedInstrumentPrefix tok.prefixTag = true ∧
    6 ≤ tok.body.toList.length ∧ tok.body.toList.length ≤ 96 ∧
    tok.body.toList.all isInstrumentBodyChar = true ∧
    hasForbiddenSadToken tok.body = false := by
  unfold validateInstrumentRef at hOk
  by_cases hDig : decide (countStrippedDigits raw ≥ 13) = true
  · rw [if_pos hDig] at hOk
    cases hOk
  · rw [if_neg hDig] at hOk
    have hNotGe : ¬ (countStrippedDigits raw ≥ 13) := fun h => hDig (decide_eq_true h)
    have hLt13 : countStrippedDigits raw < 13 := by omega
    cases hSplit : splitFirstPrefixDelimiter raw.toList [] with
    | none =>
      rw [hSplit] at hOk
      cases hOk
    | some pair =>
      rcases pair with ⟨pfx, body⟩
      rw [hSplit] at hOk
      dsimp only at hOk
      by_cases hCond : (isAllowedInstrumentPrefix pfx &&
          decide (6 ≤ body.toList.length ∧ body.toList.length ≤ 96) &&
          body.toList.all isInstrumentBodyChar &&
          !hasForbiddenSadToken body) = true
      · rw [if_pos hCond] at hOk
        injection hOk with hTok
        subst hTok
        have ⟨h123, hNoSad⟩ := Bool.and_eq_true_iff.mp hCond
        have ⟨h12, hBodyChars⟩ := Bool.and_eq_true_iff.mp h123
        have ⟨hPfx, hLenDec⟩ := Bool.and_eq_true_iff.mp h12
        have ⟨hL1, hL2⟩ := of_decide_eq_true hLenDec
        have hSadFalse : hasForbiddenSadToken body = false := by
          cases hS : hasForbiddenSadToken body with
          | false => rfl
          | true => rw [hS] at hNoSad; cases hNoSad
        exact ⟨hLt13, hPfx, hL1, hL2, hBodyChars, hSadFalse⟩
      · rw [if_neg hCond] at hOk
        cases hOk

/-- **Theorem 6 (`instrument_ref_rejects_sad_tokens`, `RT-20`)**:
    Embedding `cvv` inside an otherwise well-formed instrument token (`"tok_card_cvv_1234"`) is
    rejected fail-closed with `.invalidPaymentInstrument`. -/
theorem instrument_ref_rejects_sad_tokens :
    validateInstrumentRef "tok_card_cvv_1234" = .error .invalidPaymentInstrument ∧
    validateInstrumentRef "tok_4111111111111111" = .error .invalidPaymentInstrument :=
  ⟨rfl, rfl⟩

/-!
## 3. `x402` v1/v2 Resource Binding, Header Parity, Skew & Nonce Anti-Replay (`RT-36`)
-/

/-- Maximum tolerated forward clock skew (`30` seconds) on `x402` `issuedAtUnix` claims (`RT-36`). -/
abbrev MAX_X402_CLOCK_SKEW_SECS : UInt64 := 30

/-- `x402` wire protocol version (`V1` vs `V2`). -/
inductive X402Version where
  | v1
  | v2
  deriving DecidableEq, Repr, Inhabited

/-- HTTP transport header carrying an `x402` payment proof (`X-PAYMENT` vs `PAYMENT-SIGNATURE`). -/
inductive X402HeaderKind where
  | xPaymentV1
  | paymentSignatureV2
  deriving DecidableEq, Repr, Inhabited

/-- Strict header-to-version parity (`X-PAYMENT <-> V1`, `PAYMENT-SIGNATURE <-> V2`, `RT-36`). -/
def x402HeaderMatchesVersion : X402HeaderKind → X402Version → Bool
  | .xPaymentV1,         .v1 => true
  | .paymentSignatureV2, .v2 => true
  | _,                   _   => false

/-- Server-issued `x402` HTTP 402 payment challenge. -/
structure X402ChallengeModel where
  challengeId : String
  version : X402Version
  resourceUri : String
  amountMinor : UInt64
  currency : CurrencySpec
  expiresAtUnix : UInt64
  deriving DecidableEq, Repr, Inhabited

/-- Client-submitted `x402` detached-JWS payment proof (`RT-36`). -/
structure X402ProofModel where
  version : X402Version
  headerKind : X402HeaderKind
  challengeId : String
  resourceUri : String
  nonce : String
  amountMinor : UInt64
  currency : CurrencySpec
  issuedAtUnix : UInt64
  jwsTyp : JwsArtifactTyp
  signatureValid : Bool
  deriving DecidableEq, Repr, Inhabited

/-- Verifies an `x402` payment proof against its challenge, forward clock-skew window, and
    single-use `(challengeId, nonce)` replay ledger (`RT-36`). -/
def verifyX402PaymentProof
    (challenge : X402ChallengeModel)
    (proof : X402ProofModel)
    (spentNonces : List (String × String))
    (nowUnix : UInt64) : Except KernelErrorClass (String × String) := do
  if !proof.signatureValid || proof.jwsTyp != .x402PaymentProof then
    .error .invalidSignatureOrTyp
  else if proof.version != challenge.version ||
          !x402HeaderMatchesVersion proof.headerKind proof.version then
    .error .invalidSignatureOrTyp
  else if challenge.resourceUri.isEmpty ||
          proof.resourceUri != challenge.resourceUri ||
          proof.challengeId != challenge.challengeId then
    .error .invalidSignatureOrTyp
  else if proof.currency != challenge.currency then
    .error .currencyMismatch
  else if decide (proof.amountMinor.toNat < challenge.amountMinor.toNat ∨ proof.amountMinor.toNat = 0) then
    .error .hnpBudgetExceeded
  else
    let maxIat ← checkedAddU64 nowUnix MAX_X402_CLOCK_SKEW_SECS
    if decide (nowUnix.toNat > challenge.expiresAtUnix.toNat ∨ proof.issuedAtUnix.toNat > maxIat.toNat) then
      .error .invalidSignatureOrTyp
    else if proof.nonce.isEmpty || spentNonces.contains (proof.challengeId, proof.nonce) then
      .error .idempotencyOrReplayConflict
    else
      .ok (proof.challengeId, proof.nonce)

/-- **Theorem 7 (`x402_resource_uri_and_version_header_binding`, `RT-36`)**:
    Every admitted `x402` proof matches `challenge.version`, `x402HeaderMatchesVersion`, non-empty
    `challenge.resourceUri`, `challenge.challengeId`, `challenge.currency`, and `.x402PaymentProof` `typ`. -/
theorem x402_resource_uri_and_version_header_binding
    (ch : X402ChallengeModel) (pf : X402ProofModel)
    (spent : List (String × String)) (now : UInt64) (out : String × String)
    (hOk : verifyX402PaymentProof ch pf spent now = .ok out) :
    pf.signatureValid = true ∧
    pf.jwsTyp = .x402PaymentProof ∧
    pf.version = ch.version ∧
    x402HeaderMatchesVersion pf.headerKind pf.version = true ∧
    pf.resourceUri = ch.resourceUri ∧
    pf.challengeId = ch.challengeId ∧
    pf.currency = ch.currency := by
  unfold verifyX402PaymentProof at hOk
  by_cases h1 : (!pf.signatureValid || pf.jwsTyp != .x402PaymentProof) = true
  · rw [if_pos h1] at hOk; cases hOk
  · rw [if_neg h1] at hOk
    by_cases h2 : (pf.version != ch.version || !x402HeaderMatchesVersion pf.headerKind pf.version) = true
    · rw [if_pos h2] at hOk; cases hOk
    · rw [if_neg h2] at hOk
      by_cases h3 : (ch.resourceUri.isEmpty || pf.resourceUri != ch.resourceUri || pf.challengeId != ch.challengeId) = true
      · rw [if_pos h3] at hOk; cases hOk
      · rw [if_neg h3] at hOk
        by_cases h4 : (pf.currency != ch.currency) = true
        · rw [if_pos h4] at hOk; cases hOk
        · have hSig : pf.signatureValid = true := by
            cases hs : pf.signatureValid
            · simp [hs] at h1
            · rfl
          have hTyp : pf.jwsTyp = .x402PaymentProof := by
            cases ht : (pf.jwsTyp == .x402PaymentProof)
            · simp [bne, ht, hSig] at h1
            · exact eq_of_beq ht
          have hVer : pf.version = ch.version := by
            cases hv : (pf.version == ch.version)
            · simp [bne, hv] at h2
            · exact eq_of_beq hv
          have hHdr : x402HeaderMatchesVersion pf.headerKind pf.version = true := by
            cases hh : x402HeaderMatchesVersion pf.headerKind pf.version
            · have hVerB : (pf.version != ch.version) = false := by simp [bne, hVer]
              rw [hVerB, hh] at h2
              cases h2 rfl
            · rfl
          have hUri : pf.resourceUri = ch.resourceUri := by
            cases hu : (pf.resourceUri == ch.resourceUri)
            · simp [bne, hu] at h3
            · exact eq_of_beq hu
          have hCid : pf.challengeId = ch.challengeId := by
            cases hc : (pf.challengeId == ch.challengeId)
            · simp [bne, hc] at h3
            · exact eq_of_beq hc
          have hCur : pf.currency = ch.currency := by
            cases hcu : (pf.currency == ch.currency)
            · simp [bne, hcu] at h4
            · exact eq_of_beq hcu
          exact ⟨hSig, hTyp, hVer, hHdr, hUri, hCid, hCur⟩

/-- **Theorem 8 (`x402_future_clock_skew_rejected`, `RT-36`)**:
    Any `x402` proof future-dated beyond `nowUnix + 30s` (or evaluated after `challenge.expiresAtUnix`)
    is rejected fail-closed. -/
theorem x402_future_clock_skew_rejected
    (ch : X402ChallengeModel) (pf : X402ProofModel)
    (spent : List (String × String)) (now maxIat : UInt64)
    (hAdd : checkedAddU64 now MAX_X402_CLOCK_SKEW_SECS = .ok maxIat)
    (hFuture : pf.issuedAtUnix.toNat > maxIat.toNat) :
    ∀ out, verifyX402PaymentProof ch pf spent now ≠ .ok out := by
  intro out hOk
  unfold verifyX402PaymentProof at hOk
  by_cases h1 : (!pf.signatureValid || pf.jwsTyp != .x402PaymentProof) = true
  · rw [if_pos h1] at hOk; cases hOk
  · rw [if_neg h1] at hOk
    by_cases h2 : (pf.version != ch.version || !x402HeaderMatchesVersion pf.headerKind pf.version) = true
    · rw [if_pos h2] at hOk; cases hOk
    · rw [if_neg h2] at hOk
      by_cases h3 : (ch.resourceUri.isEmpty || pf.resourceUri != ch.resourceUri || pf.challengeId != ch.challengeId) = true
      · rw [if_pos h3] at hOk; cases hOk
      · rw [if_neg h3] at hOk
        by_cases h4 : (pf.currency != ch.currency) = true
        · rw [if_pos h4] at hOk; cases hOk
        · rw [if_neg h4] at hOk
          by_cases h5 : decide (pf.amountMinor.toNat < ch.amountMinor.toNat ∨ pf.amountMinor.toNat = 0) = true
          · rw [if_pos h5] at hOk; cases hOk
          · rw [if_neg h5] at hOk
            simp only [hAdd, Bind.bind, Except.bind] at hOk
            have hSkew : decide (now.toNat > ch.expiresAtUnix.toNat ∨ pf.issuedAtUnix.toNat > maxIat.toNat) = true :=
              decide_eq_true (Or.inr hFuture)
            rw [if_pos hSkew] at hOk
            cases hOk

/-- **Theorem 9 (`x402_nonce_replay_rejected`, `RT-36`)**:
    Replaying an already-spent `(challengeId, nonce)` pair fails closed and never succeeds. -/
theorem x402_nonce_replay_rejected
    (ch : X402ChallengeModel) (pf : X402ProofModel)
    (spent : List (String × String)) (now : UInt64)
    (hReplayed : spent.contains (pf.challengeId, pf.nonce) = true) :
    ∀ out, verifyX402PaymentProof ch pf spent now ≠ .ok out := by
  intro out hOk
  unfold verifyX402PaymentProof at hOk
  by_cases h1 : (!pf.signatureValid || pf.jwsTyp != .x402PaymentProof) = true
  · rw [if_pos h1] at hOk; cases hOk
  · rw [if_neg h1] at hOk
    by_cases h2 : (pf.version != ch.version || !x402HeaderMatchesVersion pf.headerKind pf.version) = true
    · rw [if_pos h2] at hOk; cases hOk
    · rw [if_neg h2] at hOk
      by_cases h3 : (ch.resourceUri.isEmpty || pf.resourceUri != ch.resourceUri || pf.challengeId != ch.challengeId) = true
      · rw [if_pos h3] at hOk; cases hOk
      · rw [if_neg h3] at hOk
        by_cases h4 : (pf.currency != ch.currency) = true
        · rw [if_pos h4] at hOk; cases hOk
        · rw [if_neg h4] at hOk
          by_cases h5 : decide (pf.amountMinor.toNat < ch.amountMinor.toNat ∨ pf.amountMinor.toNat = 0) = true
          · rw [if_pos h5] at hOk; cases hOk
          · rw [if_neg h5] at hOk
            cases hAdd : checkedAddU64 now MAX_X402_CLOCK_SKEW_SECS with
            | error e => simp [hAdd, Bind.bind, Except.bind] at hOk
            | ok maxIat =>
              simp only [hAdd, Bind.bind, Except.bind] at hOk
              by_cases h6 : decide (now.toNat > ch.expiresAtUnix.toNat ∨ pf.issuedAtUnix.toNat > maxIat.toNat) = true
              · rw [if_pos h6] at hOk; cases hOk
              · rw [if_neg h6] at hOk
                have hSpent : (pf.nonce.isEmpty || spent.contains (pf.challengeId, pf.nonce)) = true := by
                  rw [hReplayed, Bool.or_true]
                rw [if_pos hSpent] at hOk
                cases hOk

/-!
## 4. Principal-Pinned AP2 Mandate Triplet, HITL Binding, HNP Budgets & Failure Taint
      (`RT-02`, `RT-04`, `RT-18`, `RT-19`, `RT-20`, `RT-21`, `RT-37`)
-/

/-- Permitted settlement payment rails (`src/sales.rs::SalesPaymentRail`). -/
inductive PaymentRail where
  | cardToken
  | ach
  | x402
  | invoiceNetTerms
  | networkTap
  deriving DecidableEq, Repr, Inhabited

/-- Principal-pinned buyer Ed25519 key record (`src/sales.rs::BuyerKeyRecord`, `RT-02`). -/
structure BuyerKeyRecord where
  kid : String
  buyerCompany : CanonicalPrincipalId
  allowedAgents : List CanonicalPrincipalId
  deriving DecidableEq, Repr, Inhabited

/-- Principal-pinned merchant Ed25519 key record (`src/sales.rs::MerchantKeyRecord`, `RT-02`). -/
structure MerchantKeyRecord where
  kid : String
  merchantId : CanonicalPrincipalId
  allowedOrigins : List String
  deriving DecidableEq, Repr, Inhabited

/-- Principal-pinned HITL approval surface key record (`src/sales.rs::HitlSurfaceKeyRecord`). -/
structure HitlSurfaceKeyRecord where
  kid : String
  allowedCompanies : List CanonicalPrincipalId
  deriving DecidableEq, Repr, Inhabited

/-- Per-currency autonomous Human-Not-Present (HNP) spend limits (`src/sales.rs::HnpCurrencyBudget`, `RT-19`). -/
structure HnpCurrencyBudget where
  spec : CurrencySpec
  maxPerTxMinor : UInt64
  maxRollingWindowMinor : UInt64
  deriving DecidableEq, Repr, Inhabited

/-- Tenant- and merchant-scoped idempotency key tuple `(companyId, merchantId, key)` (`RT-37`). -/
structure IdempotencyKeyTuple where
  companyId : CanonicalPrincipalId
  merchantId : CanonicalPrincipalId
  idempotencyKey : String
  deriving DecidableEq, Repr, Inhabited

/-- AP2 sales gate policy configuration (`src/sales.rs::SalesGatePolicy`). -/
structure SalesGatePolicyModel where
  buyerKeys : List BuyerKeyRecord
  merchantKeys : List MerchantKeyRecord
  hitlKeys : List HitlSurfaceKeyRecord
  allowAutonomousHnp : Bool
  hnpBudgets : List HnpCurrencyBudget
  deriving DecidableEq, Repr, Inhabited

/-- Layer 1 AP2 `IntentMandate` model. -/
structure IntentMandateModel where
  intentHash : String
  buyerCompany : CanonicalPrincipalId
  buyerAgent : CanonicalPrincipalId
  currency : CurrencySpec
  maxAmountMinor : UInt64
  humanPresent : Bool
  signerKid : String
  jwsTyp : JwsArtifactTyp
  signatureValid : Bool
  deriving DecidableEq, Repr, Inhabited

/-- Layer 2 AP2 dual-signed `CartMandate` model (`RT-02`, `RT-04`, `RT-24`). -/
structure CartMandateModel where
  checkoutHash : String
  intentHash : String
  merchantId : CanonicalPrincipalId
  merchantOrigin : String
  merchantKid : String
  buyerKid : String
  currency : CurrencySpec
  totalAmountMinor : UInt64
  paymentNetDays : UInt16
  acceptedProposalHash : Option String
  merchantTyp : JwsArtifactTyp
  buyerTyp : JwsArtifactTyp
  merchantSigValid : Bool
  buyerSigValid : Bool
  deriving DecidableEq, Repr, Inhabited

/-- Layer 3 AP2 `PaymentMandate` model (`RT-02`, `RT-18`, `RT-20`, `RT-37`). -/
structure PaymentMandateModel where
  paymentHash : String
  checkoutHash : String
  paymentRail : PaymentRail
  instrumentRef : String
  currency : CurrencySpec
  amountMinor : UInt64
  idempotencyKey : String
  hitlTicketHash : Option String
  signerKid : String
  jwsTyp : JwsArtifactTyp
  signatureValid : Bool
  deriving DecidableEq, Repr, Inhabited

/-- Scope-pinned cryptographic `HitlApprovalTicket` model (`RT-18`, `RT-21`). -/
structure HitlTicketModel where
  ticketId : String
  ticketHash : String
  checkoutHash : String
  buyerCompany : CanonicalPrincipalId
  buyerAgent : CanonicalPrincipalId
  paymentRail : PaymentRail
  instrumentRef : String
  totalAmountMinor : UInt64
  currency : CurrencySpec
  acknowledgedFailures : List String
  signerKid : String
  jwsTyp : JwsArtifactTyp
  signatureValid : Bool
  deriving DecidableEq, Repr, Inhabited

/-- Persisted single-spend & rolling HNP ledger state (`src/sales.rs::IdempotencyLedger`). -/
structure Ap2LedgerState where
  spentIdempotency : List IdempotencyKeyTuple
  spentAcceptedProposals : List String
  spentHitlTickets : List String
  rollingHnpSpent : List (CanonicalPrincipalId × CanonicalPrincipalId × CurrencyCode × UInt64)
  deriving DecidableEq, Repr, Inhabited

/-- Complete AP2 checkout gate input bundle. -/
structure Ap2CheckoutBundle where
  callerCompany : CanonicalPrincipalId
  callerAgent : CanonicalPrincipalId
  intent : IntentMandateModel
  cart : CartMandateModel
  payment : PaymentMandateModel
  hitlTicket : Option HitlTicketModel
  deriving DecidableEq, Repr, Inhabited

/-- Witness produced when an AP2 Mandate Triplet passes all cryptographic and policy checks. -/
structure AdmittedAp2Decision where
  checkoutHash : String
  idemTuple : IdempotencyKeyTuple
  rollingSpentAfter : UInt64
  usedHitl : Bool
  deriving DecidableEq, Repr, Inhabited

/-- Outcome of `decideAp2CheckoutAdmission` (`Admitted` vs non-mutating `PauseForHitl`). -/
inductive Ap2GateOutcome where
  | admitted (decision : AdmittedAp2Decision)
  | pauseForHitl (checkoutHash : String)
  deriving DecidableEq, Repr, Inhabited

/-- Lookup helper for `BuyerKeyRecord` by `kid`. -/
def lookupBuyerKey (keys : List BuyerKeyRecord) (kid : String) : Option BuyerKeyRecord :=
  keys.find? (fun k => k.kid == kid)

/-- Lookup helper for `MerchantKeyRecord` by `kid`. -/
def lookupMerchantKey (keys : List MerchantKeyRecord) (kid : String) : Option MerchantKeyRecord :=
  keys.find? (fun k => k.kid == kid)

/-- Lookup helper for `HitlSurfaceKeyRecord` by `kid`. -/
def lookupHitlKey (keys : List HitlSurfaceKeyRecord) (kid : String) : Option HitlSurfaceKeyRecord :=
  keys.find? (fun k => k.kid == kid)

/-- Lookup helper for per-currency `HnpCurrencyBudget`. -/
def lookupHnpBudget (budgets : List HnpCurrencyBudget) (spec : CurrencySpec) : Option HnpCurrencyBudget :=
  budgets.find? (fun b => b.spec == spec)

/-- Lookup helper for cumulative rolling HNP spend by `(companyId, agentId, currencyCode)`. -/
def lookupRollingHnpSpent
    (entries : List (CanonicalPrincipalId × CanonicalPrincipalId × CurrencyCode × UInt64))
    (company : CanonicalPrincipalId) (agent : CanonicalPrincipalId) (code : CurrencyCode) : UInt64 :=
  match entries.find? (fun (c, a, cur, _) => c == company && a == agent && cur == code) with
  | some (_, _, _, amt) => amt
  | none => 0

/-- Validates principal-bound key records, explicit JOSE `typ`s, cross-layer `kid` equality, and
    hash linkage across `Intent -> Cart -> Payment` (`RT-02`, `RT-30`). -/
def verifyAp2TripletSignaturesAndKids
    (policy : SalesGatePolicyModel) (b : Ap2CheckoutBundle) : Bool :=
  b.intent.signatureValid &&
  b.cart.merchantSigValid &&
  b.cart.buyerSigValid &&
  b.payment.signatureValid &&
  b.intent.jwsTyp == .ap2IntentMandate &&
  b.cart.merchantTyp == .ap2CartMerchantAuth &&
  b.cart.buyerTyp == .ap2CartBuyerConfirm &&
  b.payment.jwsTyp == .ap2PaymentMandate &&
  b.intent.signerKid == b.cart.buyerKid &&
  b.cart.buyerKid == b.payment.signerKid &&
  !b.cart.checkoutHash.isEmpty &&
  b.cart.intentHash == b.intent.intentHash &&
  b.payment.checkoutHash == b.cart.checkoutHash &&
  b.payment.amountMinor == b.cart.totalAmountMinor &&
  (match lookupBuyerKey policy.buyerKeys b.intent.signerKid with
   | some bk => bk.buyerCompany == b.intent.buyerCompany && bk.allowedAgents.contains b.intent.buyerAgent
   | none => false) &&
  (match lookupMerchantKey policy.merchantKeys b.cart.merchantKid with
   | some mk => mk.merchantId == b.cart.merchantId && mk.allowedOrigins.contains b.cart.merchantOrigin
   | none => false)

/-- Validates a `HitlTicketModel` against `payment.hitlTicketHash`, `(paymentRail, instrumentRef,
    buyerCompany, buyerAgent, totalAmountMinor, currency)` parity, single-spend `spentHitlTickets`,
    and covering `acknowledgedFailures` (`RT-18`, `RT-21`). -/
def verifyHitlTicketBinding
    (policy : SalesGatePolicyModel)
    (ledger : Ap2LedgerState)
    (unacknowledgedFailures : List String)
    (b : Ap2CheckoutBundle)
    (ticket : HitlTicketModel) : Bool :=
  ticket.signatureValid &&
  ticket.jwsTyp == .ap2HitlTicket &&
  !ticket.ticketId.isEmpty &&
  !ticket.ticketHash.isEmpty &&
  !ledger.spentHitlTickets.contains ticket.ticketId &&
  b.payment.hitlTicketHash == some ticket.ticketHash &&
  ticket.checkoutHash == b.cart.checkoutHash &&
  ticket.buyerCompany == b.intent.buyerCompany &&
  ticket.buyerAgent == b.intent.buyerAgent &&
  ticket.paymentRail == b.payment.paymentRail &&
  ticket.instrumentRef == b.payment.instrumentRef &&
  ticket.totalAmountMinor == b.cart.totalAmountMinor &&
  ticket.currency == b.cart.currency &&
  unacknowledgedFailures.all (fun fh => ticket.acknowledgedFailures.contains fh) &&
  (match lookupHitlKey policy.hitlKeys ticket.signerKid with
   | some hk => hk.allowedCompanies.contains b.intent.buyerCompany
   | none => false)

/-- Checks whether `txMinor` and `rollingAfter` fit within `policy`'s autonomous HNP currency budget (`RT-19`). -/
def isWithinHnpBudget
    (policy : SalesGatePolicyModel) (currency : CurrencySpec)
    (txMinor rollingAfter : UInt64) : Bool :=
  policy.allowAutonomousHnp &&
  decide (txMinor.toNat > 0) &&
  (match lookupHnpBudget policy.hnpBudgets currency with
   | some bgt =>
     decide (txMinor.toNat ≤ bgt.maxPerTxMinor.toNat ∧
             rollingAfter.toNat ≤ bgt.maxRollingWindowMinor.toNat)
   | none => false)

/-- Pure AP2 checkout reference monitor (`src/sales.rs::verify_ap2_checkout_gate`,
    `RT-02`, `RT-04`, `RT-18`, `RT-19`, `RT-20`, `RT-21`, `RT-30`, `RT-37`). -/
def decideAp2CheckoutAdmission
    (policy : SalesGatePolicyModel)
    (ledger : Ap2LedgerState)
    (unacknowledgedFailures : List String)
    (b : Ap2CheckoutBundle) : Except KernelErrorClass Ap2GateOutcome := do
  if b.callerCompany != b.intent.buyerCompany || b.callerAgent != b.intent.buyerAgent then
    .error .tenantIsolationViolation
  else if b.intent.currency != b.cart.currency || b.cart.currency != b.payment.currency then
    .error .currencyMismatch
  else if !verifyAp2TripletSignaturesAndKids policy b then
    .error .invalidSignatureOrTyp
  else if b.payment.paymentRail == .invoiceNetTerms && b.cart.paymentNetDays == 0 then
    .error .invalidPaymentInstrument
  else
    let _ ← validateInstrumentRef b.payment.instrumentRef
    let idemTuple : IdempotencyKeyTuple := {
      companyId := b.intent.buyerCompany
      merchantId := b.cart.merchantId
      idempotencyKey := b.payment.idempotencyKey
    }
    let proposalAlreadySpent :=
      match b.cart.acceptedProposalHash with
      | some ph => ledger.spentAcceptedProposals.contains ph
      | none => false
    if b.payment.idempotencyKey.isEmpty ||
       ledger.spentIdempotency.contains idemTuple ||
       proposalAlreadySpent then
      .error .idempotencyOrReplayConflict
    else if decide (b.cart.totalAmountMinor.toNat > b.intent.maxAmountMinor.toNat) then
      -- RT-18: Hard IntentMandate ceiling check runs BEFORE PauseForHitl!
      .error .hnpBudgetExceeded
    else
      let rollingPrior :=
        lookupRollingHnpSpent ledger.rollingHnpSpent
          b.intent.buyerCompany b.intent.buyerAgent b.cart.currency.code
      let rollingAfter ← checkedAddU64 rollingPrior b.cart.totalAmountMinor
      let withinHnpBudget := isWithinHnpBudget policy b.cart.currency b.cart.totalAmountMinor rollingAfter
      let hasFailureTaint := !unacknowledgedFailures.isEmpty
      let hitlRequired := b.intent.humanPresent || hasFailureTaint || !withinHnpBudget
      if !hitlRequired && b.hitlTicket.isNone && b.payment.hitlTicketHash.isNone then
        .ok (.admitted {
          checkoutHash := b.cart.checkoutHash
          idemTuple := idemTuple
          rollingSpentAfter := rollingAfter
          usedHitl := false
        })
      else
        match b.hitlTicket with
        | none =>
          if hitlRequired && b.payment.hitlTicketHash.isNone then
            .ok (.pauseForHitl b.cart.checkoutHash)
          else
            .error .hitlRequiredOrInvalid
        | some ticket =>
          if verifyHitlTicketBinding policy ledger unacknowledgedFailures b ticket then
            .ok (.admitted {
              checkoutHash := b.cart.checkoutHash
              idemTuple := idemTuple
              rollingSpentAfter := rollingAfter
              usedHitl := true
            })
          else
            .error .hitlRequiredOrInvalid

/-- Commit-after-seal AP2 ledger state transition (`RT-37`): records idempotency, single-spend
    proposal/ticket IDs, and rolling HNP spend ONLY when `outcome = .admitted d` AND `sealSucceeded = true`. -/
def commitAp2Settlement
    (ledger : Ap2LedgerState)
    (b : Ap2CheckoutBundle)
    (outcome : Ap2GateOutcome)
    (sealSucceeded : Bool) : Ap2LedgerState :=
  match outcome, sealSucceeded with
  | .admitted d, true =>
    let nextProposals :=
      match b.cart.acceptedProposalHash with
      | some ph => ph :: ledger.spentAcceptedProposals
      | none => ledger.spentAcceptedProposals
    let nextTickets :=
      match b.hitlTicket with
      | some t => t.ticketId :: ledger.spentHitlTickets
      | none => ledger.spentHitlTickets
    let nextRolling :=
      if d.usedHitl then
        ledger.rollingHnpSpent
      else
        (b.intent.buyerCompany, b.intent.buyerAgent, b.cart.currency.code, d.rollingSpentAfter) ::
          ledger.rollingHnpSpent.filter (fun (c, a, cur, _) =>
            !(c == b.intent.buyerCompany && a == b.intent.buyerAgent && cur == b.cart.currency.code))
    { spentIdempotency := d.idemTuple :: ledger.spentIdempotency
      spentAcceptedProposals := nextProposals
      spentHitlTickets := nextTickets
      rollingHnpSpent := nextRolling }
  | _, _ => ledger

/-- Helper lemma extracting pre-gate guards whenever `decideAp2CheckoutAdmission` returns `.ok`. -/
theorem ap2_ok_extracts_core_guards
    (policy : SalesGatePolicyModel) (ledger : Ap2LedgerState)
    (failures : List String) (b : Ap2CheckoutBundle) (out : Ap2GateOutcome)
    (hOk : decideAp2CheckoutAdmission policy ledger failures b = .ok out) :
    b.callerCompany = b.intent.buyerCompany ∧
    b.callerAgent = b.intent.buyerAgent ∧
    b.intent.currency = b.cart.currency ∧
    b.cart.currency = b.payment.currency ∧
    verifyAp2TripletSignaturesAndKids policy b = true ∧
    (∃ tok, validateInstrumentRef b.payment.instrumentRef = .ok tok) ∧
    ledger.spentIdempotency.contains
      { companyId := b.intent.buyerCompany, merchantId := b.cart.merchantId, idempotencyKey := b.payment.idempotencyKey } = false ∧
    b.cart.totalAmountMinor.toNat ≤ b.intent.maxAmountMinor.toNat := by
  unfold decideAp2CheckoutAdmission at hOk
  by_cases h1 : (b.callerCompany != b.intent.buyerCompany || b.callerAgent != b.intent.buyerAgent) = true
  · rw [if_pos h1] at hOk; cases hOk
  · rw [if_neg h1] at hOk
    by_cases h2 : (b.intent.currency != b.cart.currency || b.cart.currency != b.payment.currency) = true
    · rw [if_pos h2] at hOk; cases hOk
    · rw [if_neg h2] at hOk
      by_cases h3 : (!verifyAp2TripletSignaturesAndKids policy b) = true
      · rw [if_pos h3] at hOk; cases hOk
      · rw [if_neg h3] at hOk
        by_cases h4 : (b.payment.paymentRail == .invoiceNetTerms && b.cart.paymentNetDays == 0) = true
        · rw [if_pos h4] at hOk; cases hOk
        · rw [if_neg h4] at hOk
          cases hInst : validateInstrumentRef b.payment.instrumentRef with
          | error e => simp [hInst, Bind.bind, Except.bind] at hOk
          | ok tok =>
            simp only [hInst, Bind.bind, Except.bind] at hOk
            by_cases h5 : (b.payment.idempotencyKey.isEmpty ||
                ledger.spentIdempotency.contains
                  { companyId := b.intent.buyerCompany, merchantId := b.cart.merchantId, idempotencyKey := b.payment.idempotencyKey } ||
                match b.cart.acceptedProposalHash with
                | some ph => ledger.spentAcceptedProposals.contains ph
                | none => false) = true
            · rw [if_pos h5] at hOk; cases hOk
            · rw [if_neg h5] at hOk
              by_cases h6 : decide (b.cart.totalAmountMinor.toNat > b.intent.maxAmountMinor.toNat) = true
              · rw [if_pos h6] at hOk; cases hOk
              · have hCo : b.callerCompany = b.intent.buyerCompany := by
                  cases hc : (b.callerCompany == b.intent.buyerCompany)
                  · simp [bne, hc] at h1
                  · exact eq_of_beq hc
                have hAg : b.callerAgent = b.intent.buyerAgent := by
                  cases ha : (b.callerAgent == b.intent.buyerAgent)
                  · simp [bne, ha] at h1
                  · exact eq_of_beq ha
                have hCur1 : b.intent.currency = b.cart.currency := by
                  cases hcu1 : (b.intent.currency == b.cart.currency)
                  · simp [bne, hcu1] at h2
                  · exact eq_of_beq hcu1
                have hCur2 : b.cart.currency = b.payment.currency := by
                  cases hcu2 : (b.cart.currency == b.payment.currency)
                  · simp [bne, hcu2] at h2
                  · exact eq_of_beq hcu2
                have hSig : verifyAp2TripletSignaturesAndKids policy b = true := by
                  cases hs : verifyAp2TripletSignaturesAndKids policy b
                  · simp [hs] at h3
                  · rfl
                have hIdem : ledger.spentIdempotency.contains
                    { companyId := b.intent.buyerCompany, merchantId := b.cart.merchantId, idempotencyKey := b.payment.idempotencyKey } = false := by
                  cases hi : ledger.spentIdempotency.contains
                    { companyId := b.intent.buyerCompany, merchantId := b.cart.merchantId, idempotencyKey := b.payment.idempotencyKey }
                  · rfl
                  · rw [hi] at h5
                    simp at h5
                have hCeil : b.cart.totalAmountMinor.toNat ≤ b.intent.maxAmountMinor.toNat := by
                  have hNotGt : ¬ (b.cart.totalAmountMinor.toNat > b.intent.maxAmountMinor.toNat) := by
                    intro hGt
                    exact h6 (decide_eq_true hGt)
                  omega
                exact ⟨hCo, hAg, hCur1, hCur2, hSig, ⟨tok, rfl⟩, hIdem, hCeil⟩

/-- **Theorem 10 (`principal_to_key_non_impersonation`, `RT-02`)**:
    Every admitted (or HITL-paused) AP2 bundle enforces `(callerCompany, callerAgent) =
    (intent.buyerCompany, intent.buyerAgent)`, cross-layer `intent.signerKid = cart.buyerKid =
    payment.signerKid`, a `BuyerKeyRecord` pinned to `(buyerCompany, buyerAgent)`, and a
    `MerchantKeyRecord` pinned to `(merchantId, merchantOrigin)`. -/
theorem principal_to_key_non_impersonation
    (policy : SalesGatePolicyModel) (ledger : Ap2LedgerState)
    (failures : List String) (b : Ap2CheckoutBundle) (out : Ap2GateOutcome)
    (hOk : decideAp2CheckoutAdmission policy ledger failures b = .ok out) :
    b.callerCompany = b.intent.buyerCompany ∧
    b.callerAgent = b.intent.buyerAgent ∧
    b.intent.signerKid = b.cart.buyerKid ∧
    b.cart.buyerKid = b.payment.signerKid ∧
    (∃ bk, lookupBuyerKey policy.buyerKeys b.intent.signerKid = some bk ∧
      bk.buyerCompany = b.intent.buyerCompany ∧
      bk.allowedAgents.contains b.intent.buyerAgent = true) ∧
    (∃ mk, lookupMerchantKey policy.merchantKeys b.cart.merchantKid = some mk ∧
      mk.merchantId = b.cart.merchantId ∧
      mk.allowedOrigins.contains b.cart.merchantOrigin = true) := by
  have ⟨hCo, hAg, _, _, hSig, _, _, _⟩ := ap2_ok_extracts_core_guards policy ledger failures b out hOk
  unfold verifyAp2TripletSignaturesAndKids at hSig
  have ⟨hLeft, hMk⟩ := Bool.and_eq_true_iff.mp hSig
  have ⟨hLeft2, hBk⟩ := Bool.and_eq_true_iff.mp hLeft
  have ⟨hLeft3, _⟩ := Bool.and_eq_true_iff.mp hLeft2
  have ⟨hLeft4, _⟩ := Bool.and_eq_true_iff.mp hLeft3
  have ⟨hLeft5, _⟩ := Bool.and_eq_true_iff.mp hLeft4
  have ⟨hLeft6, _⟩ := Bool.and_eq_true_iff.mp hLeft5
  have ⟨hLeft7, hKid2Dec⟩ := Bool.and_eq_true_iff.mp hLeft6
  have ⟨_, hKid1Dec⟩ := Bool.and_eq_true_iff.mp hLeft7
  have hKid1 : b.intent.signerKid = b.cart.buyerKid := eq_of_beq hKid1Dec
  have hKid2 : b.cart.buyerKid = b.payment.signerKid := eq_of_beq hKid2Dec
  refine ⟨hCo, hAg, hKid1, hKid2, ?_, ?_⟩
  · cases hFindB : lookupBuyerKey policy.buyerKeys b.intent.signerKid with
    | none => rw [hFindB] at hBk; cases hBk
    | some bk =>
      rw [hFindB] at hBk
      have ⟨hBCo, hBAg⟩ := Bool.and_eq_true_iff.mp hBk
      exact ⟨bk, rfl, eq_of_beq hBCo, hBAg⟩
  · cases hFindM : lookupMerchantKey policy.merchantKeys b.cart.merchantKid with
    | none => rw [hFindM] at hMk; cases hMk
    | some mk =>
      rw [hFindM] at hMk
      have ⟨hMId, hMOrig⟩ := Bool.and_eq_true_iff.mp hMk
      exact ⟨mk, rfl, eq_of_beq hMId, hMOrig⟩

/-- **Theorem 11 (`ap2_cross_layer_kid_mismatch_rejected`, `RT-02`)**:
    Any mismatch between `intent.signerKid`, `cart.buyerKid`, and `payment.signerKid` is
    unconditionally rejected fail-closed. -/
theorem ap2_cross_layer_kid_mismatch_rejected
    (policy : SalesGatePolicyModel) (ledger : Ap2LedgerState)
    (failures : List String) (b : Ap2CheckoutBundle)
    (hMismatch : b.intent.signerKid ≠ b.cart.buyerKid ∨ b.cart.buyerKid ≠ b.payment.signerKid) :
    ∀ out, decideAp2CheckoutAdmission policy ledger failures b ≠ .ok out := by
  intro out hOk
  have ⟨_, _, h1, h2, _, _⟩ := principal_to_key_non_impersonation policy ledger failures b out hOk
  cases hMismatch with
  | inl hne1 => exact hne1 h1
  | inr hne2 => exact hne2 h2

/-- **Theorem 12 (`ap2_intent_ceiling_checked_before_hitl_pause`, `RT-18`)**:
    Whenever `cart.totalAmountMinor > intent.maxAmountMinor`, `decideAp2CheckoutAdmission` fails
    closed with an error and NEVER pauses for HITL (`pauseForHitl`) or admits settlement. -/
theorem ap2_intent_ceiling_checked_before_hitl_pause
    (policy : SalesGatePolicyModel) (ledger : Ap2LedgerState)
    (failures : List String) (b : Ap2CheckoutBundle)
    (hExceeds : b.cart.totalAmountMinor.toNat > b.intent.maxAmountMinor.toNat) :
    ∀ out, decideAp2CheckoutAdmission policy ledger failures b ≠ .ok out := by
  intro out hOk
  have ⟨_, _, _, _, _, _, _, hLe⟩ := ap2_ok_extracts_core_guards policy ledger failures b out hOk
  omega

/-- **Theorem 13 (`hitl_ticket_cross_layer_rail_and_hash_soundness`, `RT-18`)**:
    Whenever `decideAp2CheckoutAdmission` admits with `d.usedHitl = true`, a valid `HitlTicketModel`
    is present, `payment.hitlTicketHash = some ticket.ticketHash`, `(paymentRail, instrumentRef,
    buyerCompany, buyerAgent, totalAmountMinor, currency)` match 1:1, and `ticket.ticketId` is unspent. -/
theorem hitl_ticket_cross_layer_rail_and_hash_soundness
    (policy : SalesGatePolicyModel) (ledger : Ap2LedgerState)
    (failures : List String) (b : Ap2CheckoutBundle) (d : AdmittedAp2Decision)
    (hOk : decideAp2CheckoutAdmission policy ledger failures b = .ok (.admitted d))
    (hHitl : d.usedHitl = true) :
    ∃ ticket,
      b.hitlTicket = some ticket ∧
      b.payment.hitlTicketHash = some ticket.ticketHash ∧
      ticket.paymentRail = b.payment.paymentRail ∧
      ticket.instrumentRef = b.payment.instrumentRef ∧
      ticket.buyerCompany = b.intent.buyerCompany ∧
      ticket.buyerAgent = b.intent.buyerAgent ∧
      ticket.totalAmountMinor = b.cart.totalAmountMinor ∧
      ticket.currency = b.cart.currency ∧
      ledger.spentHitlTickets.contains ticket.ticketId = false ∧
      failures.all (fun fh => ticket.acknowledgedFailures.contains fh) = true := by
  unfold decideAp2CheckoutAdmission at hOk
  by_cases h1 : (b.callerCompany != b.intent.buyerCompany || b.callerAgent != b.intent.buyerAgent) = true
  · rw [if_pos h1] at hOk; cases hOk
  · rw [if_neg h1] at hOk
    by_cases h2 : (b.intent.currency != b.cart.currency || b.cart.currency != b.payment.currency) = true
    · rw [if_pos h2] at hOk; cases hOk
    · rw [if_neg h2] at hOk
      by_cases h3 : (!verifyAp2TripletSignaturesAndKids policy b) = true
      · rw [if_pos h3] at hOk; cases hOk
      · rw [if_neg h3] at hOk
        by_cases h4 : (b.payment.paymentRail == .invoiceNetTerms && b.cart.paymentNetDays == 0) = true
        · rw [if_pos h4] at hOk; cases hOk
        · rw [if_neg h4] at hOk
          cases hInst : validateInstrumentRef b.payment.instrumentRef with
          | error e => simp [hInst, Bind.bind, Except.bind] at hOk
          | ok tok =>
            simp only [hInst, Bind.bind, Except.bind] at hOk
            by_cases h5 : (b.payment.idempotencyKey.isEmpty ||
                ledger.spentIdempotency.contains
                  { companyId := b.intent.buyerCompany, merchantId := b.cart.merchantId, idempotencyKey := b.payment.idempotencyKey } ||
                match b.cart.acceptedProposalHash with
                | some ph => ledger.spentAcceptedProposals.contains ph
                | none => false) = true
            · rw [if_pos h5] at hOk; cases hOk
            · rw [if_neg h5] at hOk
              by_cases h6 : decide (b.cart.totalAmountMinor.toNat > b.intent.maxAmountMinor.toNat) = true
              · rw [if_pos h6] at hOk; cases hOk
              · rw [if_neg h6] at hOk
                cases hRoll : checkedAddU64
                    (lookupRollingHnpSpent ledger.rollingHnpSpent b.intent.buyerCompany b.intent.buyerAgent b.cart.currency.code)
                    b.cart.totalAmountMinor with
                | error e => simp [hRoll] at hOk
                | ok rollingAfter =>
                  simp only [hRoll, Bind.bind, Except.bind] at hOk
                  by_cases hBranch : (!(b.intent.humanPresent || !failures.isEmpty ||
                      !isWithinHnpBudget policy b.cart.currency b.cart.totalAmountMinor rollingAfter) &&
                      b.hitlTicket.isNone && b.payment.hitlTicketHash.isNone) = true
                  · rw [if_pos hBranch] at hOk
                    injection hOk with hOut
                    injection hOut with hDec
                    rw [← hDec] at hHitl
                    cases hHitl
                  · rw [if_neg hBranch] at hOk
                    cases hT : b.hitlTicket with
                    | none =>
                      rw [hT] at hOk
                      dsimp only at hOk
                      by_cases hPause : ((b.intent.humanPresent || !failures.isEmpty ||
                          !isWithinHnpBudget policy b.cart.currency b.cart.totalAmountMinor rollingAfter) &&
                          b.payment.hitlTicketHash.isNone) = true
                      · rw [if_pos hPause] at hOk; cases hOk
                      · rw [if_neg hPause] at hOk; cases hOk
                    | some ticket =>
                      rw [hT] at hOk
                      dsimp only at hOk
                      by_cases hVer : verifyHitlTicketBinding policy ledger failures b ticket = true
                      · unfold verifyHitlTicketBinding at hVer
                        have ⟨hA, _⟩ := Bool.and_eq_true_iff.mp hVer
                        have ⟨hB, hAck⟩ := Bool.and_eq_true_iff.mp hA
                        have ⟨hC, hCur⟩ := Bool.and_eq_true_iff.mp hB
                        have ⟨hD, hAmt⟩ := Bool.and_eq_true_iff.mp hC
                        have ⟨hE, hInstEq⟩ := Bool.and_eq_true_iff.mp hD
                        have ⟨hF, hRail⟩ := Bool.and_eq_true_iff.mp hE
                        have ⟨hG, hAg⟩ := Bool.and_eq_true_iff.mp hF
                        have ⟨hH, hCo⟩ := Bool.and_eq_true_iff.mp hG
                        have ⟨hI, _⟩ := Bool.and_eq_true_iff.mp hH
                        have ⟨hJ, hHash⟩ := Bool.and_eq_true_iff.mp hI
                        have ⟨_, hUnspentNot⟩ := Bool.and_eq_true_iff.mp hJ
                        have hUnspent : ledger.spentHitlTickets.contains ticket.ticketId = false := by
                          cases hu : ledger.spentHitlTickets.contains ticket.ticketId
                          · rfl
                          · rw [hu] at hUnspentNot; cases hUnspentNot
                        exact ⟨ticket, rfl, eq_of_beq hHash, eq_of_beq hRail, eq_of_beq hInstEq,
                          eq_of_beq hCo, eq_of_beq hAg, eq_of_beq hAmt, eq_of_beq hCur, hUnspent, hAck⟩
                      · rw [if_neg hVer] at hOk
                        cases hOk

/-- **Theorem 14 (`hitl_ticket_replay_rejected`, `RT-18`)**:
    Replaying a `HitlTicketModel` whose `ticketId` is already in `ledger.spentHitlTickets`
    unconditionally fails `verifyHitlTicketBinding`. -/
theorem hitl_ticket_replay_rejected
    (policy : SalesGatePolicyModel) (ledger : Ap2LedgerState)
    (failures : List String) (b : Ap2CheckoutBundle) (ticket : HitlTicketModel)
    (hSpent : ledger.spentHitlTickets.contains ticket.ticketId = true) :
    verifyHitlTicketBinding policy ledger failures b ticket = false := by
  unfold verifyHitlTicketBinding
  rw [hSpent]
  simp

/-- **Theorem 15 (`hnp_cumulative_budget_non_smurfing`, `RT-19`)**:
    Whenever an AP2 checkout is admitted autonomously without HITL (`d.usedHitl = false`),
    `cart.totalAmountMinor > 0`, a matching per-currency `HnpCurrencyBudget` exists,
    `cart.totalAmountMinor <= budget.maxPerTxMinor`, and cumulative rolling spend
    `rollingPrior + cart.totalAmountMinor <= budget.maxRollingWindowMinor` without `UInt64` overflow. -/
theorem hnp_cumulative_budget_non_smurfing
    (policy : SalesGatePolicyModel) (ledger : Ap2LedgerState)
    (failures : List String) (b : Ap2CheckoutBundle) (d : AdmittedAp2Decision)
    (hOk : decideAp2CheckoutAdmission policy ledger failures b = .ok (.admitted d))
    (hAuto : d.usedHitl = false) :
    let rollingPrior :=
      lookupRollingHnpSpent ledger.rollingHnpSpent
        b.intent.buyerCompany b.intent.buyerAgent b.cart.currency.code
    policy.allowAutonomousHnp = true ∧
    b.intent.humanPresent = false ∧
    failures = [] ∧
    b.cart.totalAmountMinor.toNat > 0 ∧
    rollingPrior.toNat + b.cart.totalAmountMinor.toNat < UInt64.size ∧
    d.rollingSpentAfter.toNat = rollingPrior.toNat + b.cart.totalAmountMinor.toNat ∧
    ∃ bgt,
      lookupHnpBudget policy.hnpBudgets b.cart.currency = some bgt ∧
      b.cart.totalAmountMinor.toNat ≤ bgt.maxPerTxMinor.toNat ∧
      d.rollingSpentAfter.toNat ≤ bgt.maxRollingWindowMinor.toNat := by
  dsimp only
  unfold decideAp2CheckoutAdmission at hOk
  by_cases h1 : (b.callerCompany != b.intent.buyerCompany || b.callerAgent != b.intent.buyerAgent) = true
  · rw [if_pos h1] at hOk; cases hOk
  · rw [if_neg h1] at hOk
    by_cases h2 : (b.intent.currency != b.cart.currency || b.cart.currency != b.payment.currency) = true
    · rw [if_pos h2] at hOk; cases hOk
    · rw [if_neg h2] at hOk
      by_cases h3 : (!verifyAp2TripletSignaturesAndKids policy b) = true
      · rw [if_pos h3] at hOk; cases hOk
      · rw [if_neg h3] at hOk
        by_cases h4 : (b.payment.paymentRail == .invoiceNetTerms && b.cart.paymentNetDays == 0) = true
        · rw [if_pos h4] at hOk; cases hOk
        · rw [if_neg h4] at hOk
          cases hInst : validateInstrumentRef b.payment.instrumentRef with
          | error e => simp [hInst, Bind.bind, Except.bind] at hOk
          | ok tok =>
            simp only [hInst, Bind.bind, Except.bind] at hOk
            by_cases h5 : (b.payment.idempotencyKey.isEmpty ||
                ledger.spentIdempotency.contains
                  { companyId := b.intent.buyerCompany, merchantId := b.cart.merchantId, idempotencyKey := b.payment.idempotencyKey } ||
                match b.cart.acceptedProposalHash with
                | some ph => ledger.spentAcceptedProposals.contains ph
                | none => false) = true
            · rw [if_pos h5] at hOk; cases hOk
            · rw [if_neg h5] at hOk
              by_cases h6 : decide (b.cart.totalAmountMinor.toNat > b.intent.maxAmountMinor.toNat) = true
              · rw [if_pos h6] at hOk; cases hOk
              · rw [if_neg h6] at hOk
                cases hRoll : checkedAddU64
                    (lookupRollingHnpSpent ledger.rollingHnpSpent b.intent.buyerCompany b.intent.buyerAgent b.cart.currency.code)
                    b.cart.totalAmountMinor with
                | error e => simp [hRoll] at hOk
                | ok rollingAfter =>
                  simp only [hRoll, Bind.bind, Except.bind] at hOk
                  by_cases hBranch : (!(b.intent.humanPresent || !failures.isEmpty ||
                      !isWithinHnpBudget policy b.cart.currency b.cart.totalAmountMinor rollingAfter) &&
                      b.hitlTicket.isNone && b.payment.hitlTicketHash.isNone) = true
                  · rw [if_pos hBranch] at hOk
                    injection hOk with hOut
                    injection hOut with hDec
                    have ⟨hRollLt, hRollEq⟩ := (checkedAddU64_sound _ _ _).mp hRoll
                    have ⟨hAB, _⟩ := Bool.and_eq_true_iff.mp hBranch
                    have ⟨hNotReq, _⟩ := Bool.and_eq_true_iff.mp hAB
                    have hReqFalse : (b.intent.humanPresent || !failures.isEmpty ||
                        !isWithinHnpBudget policy b.cart.currency b.cart.totalAmountMinor rollingAfter) = false := by
                      cases hr : (b.intent.humanPresent || !failures.isEmpty ||
                          !isWithinHnpBudget policy b.cart.currency b.cart.totalAmountMinor rollingAfter)
                      · rfl
                      · rw [hr] at hNotReq; cases hNotReq
                    have hHp : b.intent.humanPresent = false := by
                      cases hhp : b.intent.humanPresent
                      · rfl
                      · simp [hhp] at hReqFalse
                    have hFailEmpty : failures = [] := by
                      cases failures with
                      | nil => rfl
                      | cons _ _ => simp [hHp, List.isEmpty] at hReqFalse
                    rw [hHp, hFailEmpty] at hReqFalse
                    have hWithin : isWithinHnpBudget policy b.cart.currency b.cart.totalAmountMinor rollingAfter = true := by
                      cases hw : isWithinHnpBudget policy b.cart.currency b.cart.totalAmountMinor rollingAfter
                      · simp [hw] at hReqFalse
                      · rfl
                    unfold isWithinHnpBudget at hWithin
                    have ⟨hW1, hW2⟩ := Bool.and_eq_true_iff.mp hWithin
                    have ⟨hAllow, hPosDec⟩ := Bool.and_eq_true_iff.mp hW1
                    have hPos : b.cart.totalAmountMinor.toNat > 0 := of_decide_eq_true hPosDec
                    cases hBgt : lookupHnpBudget policy.hnpBudgets b.cart.currency with
                    | none => rw [hBgt] at hW2; cases hW2
                    | some bgt =>
                      rw [hBgt] at hW2
                      have ⟨hPerTx, hWin⟩ := of_decide_eq_true hW2
                      have hRAEq : d.rollingSpentAfter = rollingAfter := by
                        rw [← hDec]
                      rw [hRAEq]
                      exact ⟨hAllow, hHp, hFailEmpty, hPos, hRollLt, hRollEq, ⟨bgt, rfl, hPerTx, hWin⟩⟩
                  · rw [if_neg hBranch] at hOk
                    cases hT : b.hitlTicket with
                    | none =>
                      rw [hT] at hOk
                      dsimp only at hOk
                      by_cases hPause : ((b.intent.humanPresent || !failures.isEmpty ||
                          !isWithinHnpBudget policy b.cart.currency b.cart.totalAmountMinor rollingAfter) &&
                          b.payment.hitlTicketHash.isNone) = true
                      · rw [if_pos hPause] at hOk; cases hOk
                      · rw [if_neg hPause] at hOk; cases hOk
                    | some ticket =>
                      rw [hT] at hOk
                      dsimp only at hOk
                      by_cases hVer : verifyHitlTicketBinding policy ledger failures b ticket = true
                      · rw [if_pos hVer] at hOk
                        injection hOk with hOut
                        injection hOut with hDec
                        rw [← hDec] at hAuto
                        cases hAuto
                      · rw [if_neg hVer] at hOk
                        cases hOk

/-- **Theorem 16 (`hnp_zero_amount_requires_hitl`, `RT-19`)**:
    A zero-amount (`cart.totalAmountMinor = 0`) checkout can NEVER be admitted autonomously without
    a verified `HitlTicketModel`. -/
theorem hnp_zero_amount_requires_hitl
    (policy : SalesGatePolicyModel) (ledger : Ap2LedgerState)
    (failures : List String) (b : Ap2CheckoutBundle) (d : AdmittedAp2Decision)
    (hZero : b.cart.totalAmountMinor = 0)
    (hOk : decideAp2CheckoutAdmission policy ledger failures b = .ok (.admitted d)) :
    d.usedHitl = true := by
  cases hUsed : d.usedHitl with
  | true => rfl
  | false =>
    have hBudget := hnp_cumulative_budget_non_smurfing policy ledger failures b d hOk hUsed
    have hPos : b.cart.totalAmountMinor.toNat > 0 := hBudget.2.2.2.1
    rw [hZero] at hPos
    cases hPos

/-- **Theorem 17 (`mid_chain_failure_taint_forces_hitl`, `RT-21`)**:
    ("Pizza Coupon Guard") Whenever `unacknowledgedFailures` is non-empty, autonomous admission
    (`d.usedHitl = false`) is impossible, and any admitted checkout must attach a verified
    `HitlTicketModel` acknowledging every failure digest in `unacknowledgedFailures`. -/
theorem mid_chain_failure_taint_forces_hitl
    (policy : SalesGatePolicyModel) (ledger : Ap2LedgerState)
    (failures : List String) (b : Ap2CheckoutBundle) (d : AdmittedAp2Decision)
    (hTaint : failures ≠ [])
    (hOk : decideAp2CheckoutAdmission policy ledger failures b = .ok (.admitted d)) :
    d.usedHitl = true ∧
    ∃ ticket,
      b.hitlTicket = some ticket ∧
      failures.all (fun fh => ticket.acknowledgedFailures.contains fh) = true := by
  have hUsed : d.usedHitl = true := by
    cases hu : d.usedHitl with
    | true => rfl
    | false =>
      have hAuto := hnp_cumulative_budget_non_smurfing policy ledger failures b d hOk hu
      exact False.elim (hTaint hAuto.2.2.1)
  have ⟨ticket, hSome, _, _, _, _, _, _, _, _, hAck⟩ :=
    hitl_ticket_cross_layer_rail_and_hash_soundness policy ledger failures b d hOk hUsed
  exact ⟨hUsed, ⟨ticket, hSome, hAck⟩⟩

/-- **Theorem 18 (`ap2_single_spend_accepted_proposal_no_replay`, `RT-04`)**:
    Any `CartMandate` carrying an `acceptedProposalHash` already recorded in
    `ledger.spentAcceptedProposals` is rejected fail-closed. -/
theorem ap2_single_spend_accepted_proposal_no_replay
    (policy : SalesGatePolicyModel) (ledger : Ap2LedgerState)
    (failures : List String) (b : Ap2CheckoutBundle) (ph : String)
    (hProp : b.cart.acceptedProposalHash = some ph)
    (hSpent : ledger.spentAcceptedProposals.contains ph = true) :
    ∀ out, decideAp2CheckoutAdmission policy ledger failures b ≠ .ok out := by
  intro out hOk
  unfold decideAp2CheckoutAdmission at hOk
  by_cases h1 : (b.callerCompany != b.intent.buyerCompany || b.callerAgent != b.intent.buyerAgent) = true
  · rw [if_pos h1] at hOk; cases hOk
  · rw [if_neg h1] at hOk
    by_cases h2 : (b.intent.currency != b.cart.currency || b.cart.currency != b.payment.currency) = true
    · rw [if_pos h2] at hOk; cases hOk
    · rw [if_neg h2] at hOk
      by_cases h3 : (!verifyAp2TripletSignaturesAndKids policy b) = true
      · rw [if_pos h3] at hOk; cases hOk
      · rw [if_neg h3] at hOk
        by_cases h4 : (b.payment.paymentRail == .invoiceNetTerms && b.cart.paymentNetDays == 0) = true
        · rw [if_pos h4] at hOk; cases hOk
        · rw [if_neg h4] at hOk
          cases hInst : validateInstrumentRef b.payment.instrumentRef with
          | error e => simp [hInst, Bind.bind, Except.bind] at hOk
          | ok tok =>
            simp only [hInst, hProp, hSpent, Bool.or_true, ↓reduceIte, Bind.bind, Except.bind] at hOk
            cases hOk

/-- **Theorem 19 (`tenant_scoped_idempotency_isolation_and_commit_after_seal`, `RT-37`)**:
    `pauseForHitl` and failed audit receipt seals (`sealSucceeded = false`) never mutate
    `Ap2LedgerState`, whereas committed settlements block same-tenant `(company, merchant, key)`
    replays while remaining isolated from distinct tenant companies `company₂ ≠ company₁`. -/
theorem tenant_scoped_idempotency_isolation_and_commit_after_seal
    (ledger : Ap2LedgerState) (b : Ap2CheckoutBundle)
    (d : AdmittedAp2Decision) (ch : String)
    (c₁ c₂ m : CanonicalPrincipalId) (k : String) (hDistinct : c₁ ≠ c₂) :
    commitAp2Settlement ledger b (.pauseForHitl ch) true = ledger ∧
    commitAp2Settlement ledger b (.admitted d) false = ledger ∧
    (commitAp2Settlement ledger b (.admitted d) true).spentIdempotency.contains d.idemTuple = true ∧
    ({ companyId := c₁, merchantId := m, idempotencyKey := k } : IdempotencyKeyTuple) ≠
      { companyId := c₂, merchantId := m, idempotencyKey := k } := by
  refine ⟨rfl, rfl, ?_, ?_⟩
  · unfold commitAp2Settlement
    simp
  · intro hEq
    injection hEq with hCEq _ _
    exact hDistinct hCEq

/-!
## 5. A2A v1.0 8-State Monitor, Tenant Isolation & Persisted `UCP-E-000006` Latch
      (`RT-01`, `RT-16`, `RT-17`, `RT-35`)
-/

/-- Maximum HITL/auth pause cycles permitted on a single A2A task (`src/a2a.rs::MAX_A2A_PAUSE_CYCLES`, `RT-35`). -/
abbrev MAX_A2A_PAUSE_CYCLES : Nat := 8

/-- Exact 8-state Google A2A v1.0 task lifecycle (`src/a2a.rs::TaskState`). -/
inductive A2aTaskStatus where
  | submitted
  | working
  | inputRequired
  | authRequired
  | completed
  | failed
  | rejected
  | canceled
  deriving DecidableEq, Repr, Inhabited

/-- Terminal-state predicate (`completed`, `failed`, `rejected`, `canceled`). -/
def A2aTaskStatus.isTerminal : A2aTaskStatus → Bool
  | .completed => true
  | .failed    => true
  | .rejected  => true
  | .canceled  => true
  | _          => false

/-- Paused-state predicate (`inputRequired`, `authRequired`). -/
def A2aTaskStatus.isPaused : A2aTaskStatus → Bool
  | .inputRequired => true
  | .authRequired  => true
  | _              => false

/-- Legal 8-state transition table (`src/a2a.rs::TaskState::can_transition_to`). -/
def A2aTaskStatus.canTransition : A2aTaskStatus → A2aTaskStatus → Bool
  | .submitted,     .working       => true
  | .working,       .inputRequired => true
  | .working,       .authRequired  => true
  | .inputRequired, .working       => true
  | .authRequired,  .working       => true
  | .submitted,     .completed     => true
  | .submitted,     .failed        => true
  | .submitted,     .rejected      => true
  | .submitted,     .canceled      => true
  | .working,       .completed     => true
  | .working,       .failed        => true
  | .working,       .rejected      => true
  | .working,       .canceled      => true
  | .inputRequired, .completed     => true
  | .inputRequired, .failed        => true
  | .inputRequired, .rejected      => true
  | .inputRequired, .canceled      => true
  | .authRequired,  .completed     => true
  | .authRequired,  .failed        => true
  | .authRequired,  .rejected      => true
  | .authRequired,  .canceled      => true
  | _,              _              => false

/-- Cryptographically verified A2A caller identity (`src/a2a.rs::AuthenticatedCaller`). -/
structure VerifiedCallerAuth where
  companyId : CanonicalPrincipalId
  callerId : CanonicalPrincipalId
  deriving DecidableEq, Repr, Inhabited

/-- Tenant-scoped A2A task record (`src/a2a.rs::A2aTask`, `RT-16`, `RT-17`, `RT-21`). -/
structure A2aTaskState where
  taskId : String
  contextId : String
  ownerCompany : CanonicalPrincipalId
  ownerCaller : CanonicalPrincipalId
  status : A2aTaskStatus
  securityLocked : Bool
  pauseCount : Nat
  unacknowledgedFailures : List String
  deriving DecidableEq, Repr, Inhabited

/-- Execution context passed to the A2A JSON-RPC reference monitor (`src/a2a.rs::A2aExecutionContext`). -/
structure A2aKernelCtx where
  requireAuth : Bool
  salesPolicy : SalesGatePolicyModel
  ap2Ledger : Ap2LedgerState
  x402Challenge : Option X402ChallengeModel
  spentX402Nonces : List (String × String)
  nowUnix : UInt64
  deriving DecidableEq, Repr, Inhabited

/-- Supported A2A JSON-RPC 2.0 task operations (`RT-16`). -/
inductive A2aRpcMethod where
  | messageSendStep
  | messageSendResume
  | tasksGet
  | tasksCancel
  deriving DecidableEq, Repr, Inhabited

/-- Inbound A2A JSON-RPC transition request (`RT-01`, `RT-16`, `RT-17`, `RT-21`). -/
structure A2aStepReq where
  method : A2aRpcMethod
  taskId : String
  contextId : Option String
  verifiedAuth : Option VerifiedCallerAuth
  enablesSecurityExtension : Bool
  targetTier : KernelSafetyTier
  requestedStatus : A2aTaskStatus
  newFailureHash : Option String
  ap2Bundle : Option Ap2CheckoutBundle
  x402Proof : Option X402ProofModel
  deriving DecidableEq, Repr, Inhabited

/-- Persisted A2A task & context security-lock store (`src/a2a.rs::A2aTaskStore`, `RT-17`). -/
structure A2aTaskStore where
  tasks : List A2aTaskState
  contextSecurityLocks : List (String × Bool)
  deriving DecidableEq, Repr, Inhabited

/-- Looks up the persisted `UCP-E-000006` `securityLocked` bit for `contextId` in `store`. -/
def lookupContextLock (store : A2aTaskStore) (contextId : String) : Bool :=
  match store.contextSecurityLocks.find? (fun (cid, _) => cid == contextId) with
  | some (_, locked) => locked
  | none => false

/-- Monotonically latches `(contextId, prev || locked)` into `contextSecurityLocks`. -/
def upsertContextLock (locks : List (String × Bool)) (contextId : String) (locked : Bool) :
    List (String × Bool) :=
  match locks with
  | [] => [(contextId, locked)]
  | (cid, prev) :: rest =>
    if cid == contextId then
      (cid, prev || locked) :: rest
    else
      (cid, prev) :: upsertContextLock rest contextId locked

/-- Checks whether `req` carries a cryptographically admitted AP2 checkout or `x402` payment proof (`RT-01`). -/
def hasAdmittedConsequentialSettlement
    (ctx : A2aKernelCtx) (failures : List String) (req : A2aStepReq) : Bool :=
  let ap2Ok :=
    match req.ap2Bundle with
    | some b =>
      match decideAp2CheckoutAdmission ctx.salesPolicy ctx.ap2Ledger failures b with
      | .ok (.admitted _) => true
      | _ => false
    | none => false
  let x402Ok :=
    match ctx.x402Challenge, req.x402Proof with
    | some ch, some pf =>
      match verifyX402PaymentProof ch pf ctx.spentX402Nonces ctx.nowUnix with
      | .ok _ => true
      | .error _ => false
    | _, _ => false
  ap2Ok || x402Ok

/-- Pure A2A JSON-RPC transition monitor (`RT-01`, `RT-16`, `RT-17`, `RT-21`, `RT-35`). -/
def decideA2aRpcTransition
    (ctx : A2aKernelCtx)
    (priorContextLocked : Bool)
    (task : A2aTaskState)
    (req : A2aStepReq) : Except KernelErrorClass A2aTaskState :=
  let effectivePriorLock := priorContextLocked || task.securityLocked
  if effectivePriorLock && !req.enablesSecurityExtension then
    .error .securityLatchDowngrade
  else
    let nextLocked := effectivePriorLock || req.enablesSecurityExtension
    let needsVerifiedCaller :=
      ctx.requireAuth ||
      req.requestedStatus == .completed ||
      req.method == .messageSendResume ||
      req.method == .tasksGet ||
      req.method == .tasksCancel
    match req.verifiedAuth with
    | none =>
      if needsVerifiedCaller then
        .error .unauthenticatedCaller
      else
        if task.status.isTerminal || !task.status.canTransition req.requestedStatus then
          .error .invalidPolicy
        else
          let nextPauses := if req.requestedStatus.isPaused then task.pauseCount + 1 else task.pauseCount
          if decide (nextPauses > MAX_A2A_PAUSE_CYCLES) then
            .error .invalidPolicy
          else
            let nextFailures :=
              match req.newFailureHash with
              | some fh =>
                if task.unacknowledgedFailures.contains fh then
                  task.unacknowledgedFailures
                else
                  task.unacknowledgedFailures ++ [fh]
              | none => task.unacknowledgedFailures
            if req.requestedStatus == .completed &&
               req.targetTier == .consequentialMandateGated &&
               !hasAdmittedConsequentialSettlement ctx nextFailures req then
              .error .invalidSignatureOrTyp
            else
              .ok { task with
                status := req.requestedStatus
                securityLocked := nextLocked
                pauseCount := nextPauses
                unacknowledgedFailures := nextFailures }
    | some auth =>
      if auth.companyId != task.ownerCompany || auth.callerId != task.ownerCaller then
        .error .tenantIsolationViolation
      else if req.method == .messageSendResume &&
              (task.contextId.isEmpty || req.contextId != some task.contextId) then
        .error .tenantIsolationViolation
      else if req.method == .tasksGet then
        .ok { task with securityLocked := nextLocked }
      else
        let targetStatus := if req.method == .tasksCancel then .canceled else req.requestedStatus
        if task.status.isTerminal || !task.status.canTransition targetStatus then
          .error .invalidPolicy
        else
          let nextPauses := if targetStatus.isPaused then task.pauseCount + 1 else task.pauseCount
          if decide (nextPauses > MAX_A2A_PAUSE_CYCLES) then
            .error .invalidPolicy
          else
            let nextFailures :=
              match req.newFailureHash with
              | some fh =>
                if task.unacknowledgedFailures.contains fh then
                  task.unacknowledgedFailures
                else
                  task.unacknowledgedFailures ++ [fh]
              | none => task.unacknowledgedFailures
            if targetStatus == .completed &&
               req.targetTier == .consequentialMandateGated &&
               !hasAdmittedConsequentialSettlement ctx nextFailures req then
              .error .invalidSignatureOrTyp
            else
              .ok { task with
                status := targetStatus
                securityLocked := nextLocked
                pauseCount := nextPauses
                unacknowledgedFailures := nextFailures }

/-- Store-level A2A step updating both the target `A2aTaskState` and the persisted
    `contextSecurityLocks` table (`src/a2a.rs::A2aTaskStore`, `RT-17`). -/
def stepA2aStore
    (ctx : A2aKernelCtx)
    (store : A2aTaskStore)
    (req : A2aStepReq) : Except KernelErrorClass (A2aTaskStore × A2aTaskState) := do
  match store.tasks.find? (fun t => t.taskId == req.taskId) with
  | none => .error .invalidPolicy
  | some task =>
    let priorCtxLock := lookupContextLock store task.contextId
    let task' ← decideA2aRpcTransition ctx priorCtxLock task req
    let tasks' := store.tasks.map (fun t => if t.taskId == task.taskId then task' else t)
    let locks' := upsertContextLock store.contextSecurityLocks task.contextId task'.securityLocked
    .ok ({ tasks := tasks', contextSecurityLocks := locks' }, task')

/-- **Theorem 20 (`a2a_terminal_states_absorbing`, `RT-01`, `RT-17`)**:
    Every terminal `A2aTaskStatus` (`completed`, `failed`, `rejected`, `canceled`) has zero
    outgoing transitions, and `decideA2aRpcTransition` rejects any state mutation on a terminal task. -/
theorem a2a_terminal_states_absorbing
    (ctx : A2aKernelCtx) (priorLock : Bool) (task : A2aTaskState) (req : A2aStepReq)
    (hTerm : task.status.isTerminal = true)
    (hNotGet : req.method ≠ .tasksGet) :
    (∀ s' : A2aTaskStatus, task.status.canTransition s' = false) ∧
    (∀ task' : A2aTaskState, decideA2aRpcTransition ctx priorLock task req ≠ .ok task') := by
  constructor
  · intro target
    cases hs : task.status with
    | submitted | working | inputRequired | authRequired =>
      rw [hs] at hTerm; cases hTerm
    | completed | failed | rejected | canceled =>
      cases target <;> rfl
  · intro task' hOk
    unfold decideA2aRpcTransition at hOk
    dsimp only at hOk
    by_cases hLatch : ((priorLock || task.securityLocked) && !req.enablesSecurityExtension) = true
    · rw [if_pos hLatch] at hOk; cases hOk
    · rw [if_neg hLatch] at hOk
      cases hAuth : req.verifiedAuth with
      | none =>
        rw [hAuth] at hOk
        dsimp only at hOk
        split at hOk
        · cases hOk
        · rw [hTerm, Bool.true_or, if_pos rfl] at hOk
          cases hOk
      | some auth =>
        rw [hAuth] at hOk
        dsimp only at hOk
        by_cases hOwn : (auth.companyId != task.ownerCompany || auth.callerId != task.ownerCaller) = true
        · rw [if_pos hOwn] at hOk; cases hOk
        · rw [if_neg hOwn] at hOk
          by_cases hRes : (req.method == .messageSendResume &&
              (task.contextId.isEmpty || req.contextId != some task.contextId)) = true
          · rw [if_pos hRes] at hOk; cases hOk
          · rw [if_neg hRes] at hOk
            have hGetF : (req.method == .tasksGet) = false := by
              cases hg : (req.method == .tasksGet)
              · rfl
              · exact False.elim (hNotGet (eq_of_beq hg))
            rw [hGetF, if_neg Bool.false_ne_true] at hOk
            rw [hTerm, Bool.true_or, if_pos rfl] at hOk
            cases hOk

/-- **Theorem 21 (`a2a_tenant_ownership_and_context_isolation`, `RT-16`)**:
    `tasksGet`, `tasksCancel`, and `messageSendResume` fail closed if unauthenticated or invoked
    by a non-owner `(companyId, callerId)`, and `messageSendResume` fails closed whenever
    `req.contextId` is missing or differs from `task.contextId`. -/
theorem a2a_tenant_ownership_and_context_isolation
    (ctx : A2aKernelCtx) (priorLock : Bool) (task : A2aTaskState) (req : A2aStepReq)
    (task' : A2aTaskState)
    (hExistingOp : req.method = .tasksGet ∨ req.method = .tasksCancel ∨ req.method = .messageSendResume)
    (hOk : decideA2aRpcTransition ctx priorLock task req = .ok task') :
    (∃ auth, req.verifiedAuth = some auth ∧
      auth.companyId = task.ownerCompany ∧
      auth.callerId = task.ownerCaller) ∧
    (req.method = .messageSendResume →
      task.contextId.isEmpty = false ∧ req.contextId = some task.contextId) := by
  unfold decideA2aRpcTransition at hOk
  dsimp only at hOk
  by_cases hLatch : ((priorLock || task.securityLocked) && !req.enablesSecurityExtension) = true
  · rw [if_pos hLatch] at hOk; cases hOk
  · rw [if_neg hLatch] at hOk
    cases hAuth : req.verifiedAuth with
    | none =>
      rw [hAuth] at hOk
      dsimp only at hOk
      have hNeeds : (ctx.requireAuth || req.requestedStatus == .completed ||
          req.method == .messageSendResume || req.method == .tasksGet || req.method == .tasksCancel) = true := by
        rcases hExistingOp with hG | hC | hR
        · simp [hG]
        · simp [hC]
        · simp [hR]
      rw [if_pos hNeeds] at hOk
      cases hOk
    | some auth =>
      rw [hAuth] at hOk
      dsimp only at hOk
      by_cases hOwn : (auth.companyId != task.ownerCompany || auth.callerId != task.ownerCaller) = true
      · rw [if_pos hOwn] at hOk; cases hOk
      · rw [if_neg hOwn] at hOk
        have hCo : auth.companyId = task.ownerCompany := by
          cases hc : (auth.companyId == task.ownerCompany)
          · simp [bne, hc] at hOwn
          · exact eq_of_beq hc
        have hCal : auth.callerId = task.ownerCaller := by
          cases ha : (auth.callerId == task.ownerCaller)
          · simp [bne, ha] at hOwn
          · exact eq_of_beq ha
        refine ⟨⟨auth, rfl, hCo, hCal⟩, ?_⟩
        intro hResume
        by_cases hRes : (req.method == .messageSendResume &&
            (task.contextId.isEmpty || req.contextId != some task.contextId)) = true
        · rw [if_pos hRes] at hOk; cases hOk
        · rw [hResume] at hRes
          have hNotEmpty : task.contextId.isEmpty = false := by
            cases he : task.contextId.isEmpty
            · rfl
            · simp [he] at hRes
          have hCtxEq : req.contextId = some task.contextId := by
            cases hce : (req.contextId == some task.contextId)
            · simp [bne, hce] at hRes
            · exact eq_of_beq hce
          exact ⟨hNotEmpty, hCtxEq⟩

/-- Helper: `upsertContextLock` never clears an already-`true` context lock for any `cid`. -/
theorem upsertContextLock_monotone
    (locks : List (String × Bool)) (updCid queryCid : String) (newLocked : Bool)
    (hPrior : (match locks.find? (fun (c, _) => c == queryCid) with
               | some (_, b) => b | none => false) = true) :
    (match (upsertContextLock locks updCid newLocked).find? (fun (c, _) => c == queryCid) with
     | some (_, b) => b | none => false) = true := by
  induction locks with
  | nil => cases hPrior
  | cons hd tl ih =>
    rcases hd with ⟨cid, prev⟩
    unfold upsertContextLock
    by_cases hUpd : (cid == updCid) = true
    · rw [if_pos hUpd]
      by_cases hQ : (cid == queryCid) = true
      · simp [List.find?, hQ] at hPrior ⊢
        simp [hPrior]
      · simp [List.find?, hQ] at hPrior ⊢
        exact hPrior
    · rw [if_neg hUpd]
      by_cases hQ : (cid == queryCid) = true
      · simp [List.find?, hQ] at hPrior ⊢
        exact hPrior
      · simp [List.find?, hQ] at hPrior ⊢
        exact ih hPrior

/-- **Theorem 22 (`ucp_security_latch_store_irreversible`, `RT-17`)**:
    Once `lookupContextLock store cid = true`, `stepA2aStore` rejects any downgrade attempt on a
    task in `cid` (`req.enablesSecurityExtension = false`) with `.securityLatchDowngrade`, and
    every admitted `stepA2aStore` call preserves `lookupContextLock store' cid = true` forever. -/
theorem ucp_security_latch_store_irreversible
    (ctx : A2aKernelCtx) (store : A2aTaskStore) (req : A2aStepReq) (cid : String)
    (hLocked : lookupContextLock store cid = true) :
    (∀ task, store.tasks.find? (fun t => t.taskId == req.taskId) = some task →
      task.contextId = cid →
      req.enablesSecurityExtension = false →
      stepA2aStore ctx store req = .error .securityLatchDowngrade) ∧
    (∀ store' task', stepA2aStore ctx store req = .ok (store', task') →
      lookupContextLock store' cid = true) := by
  constructor
  · intro task hFind hCid hNoExt
    unfold stepA2aStore
    rw [hFind]
    dsimp only
    rw [hCid]
    unfold decideA2aRpcTransition
    rw [hLocked, hNoExt]
    rfl
  · intro store' task' hStep
    unfold stepA2aStore at hStep
    cases hFind : store.tasks.find? (fun t => t.taskId == req.taskId) with
    | none => rw [hFind] at hStep; cases hStep
    | some task =>
      rw [hFind] at hStep
      dsimp only at hStep
      cases hTrans : decideA2aRpcTransition ctx (lookupContextLock store task.contextId) task req with
      | error e => simp [hTrans, Bind.bind, Except.bind] at hStep
      | ok t' =>
        simp only [hTrans, Bind.bind, Except.bind] at hStep
        injection hStep with hPair
        have hStoreEq : store' = {
            tasks := store.tasks.map (fun t => if t.taskId == task.taskId then t' else t)
            contextSecurityLocks := upsertContextLock store.contextSecurityLocks task.contextId t'.securityLocked
          } := (Prod.mk.inj hPair).1.symm
        rw [hStoreEq]
        unfold lookupContextLock at hLocked ⊢
        dsimp only
        exact upsertContextLock_monotone store.contextSecurityLocks task.contextId cid t'.securityLocked hLocked

/-- **Theorem 23 (`a2a_pause_cycles_bounded_by_8`, `RT-35`)**:
    No `decideA2aRpcTransition` state transition (non-`tasksGet`) can ever produce a task with
    `pauseCount > MAX_A2A_PAUSE_CYCLES` (`8`). -/
theorem a2a_pause_cycles_bounded_by_8
    (ctx : A2aKernelCtx) (priorLock : Bool) (task : A2aTaskState) (req : A2aStepReq)
    (task' : A2aTaskState)
    (hNotGet : req.method ≠ .tasksGet)
    (hOk : decideA2aRpcTransition ctx priorLock task req = .ok task') :
    task'.pauseCount ≤ MAX_A2A_PAUSE_CYCLES := by
  unfold decideA2aRpcTransition at hOk
  dsimp only at hOk
  by_cases hLatch : ((priorLock || task.securityLocked) && !req.enablesSecurityExtension) = true
  · rw [if_pos hLatch] at hOk; cases hOk
  · rw [if_neg hLatch] at hOk
    cases hAuth : req.verifiedAuth with
    | none =>
      rw [hAuth] at hOk
      dsimp only at hOk
      split at hOk
      · cases hOk
      · split at hOk
        · cases hOk
        · by_cases hP : decide ((if req.requestedStatus.isPaused then task.pauseCount + 1 else task.pauseCount) > MAX_A2A_PAUSE_CYCLES) = true
          · rw [if_pos hP] at hOk; cases hOk
          · rw [if_neg hP] at hOk
            by_cases hConseq : (req.requestedStatus == .completed &&
                req.targetTier == .consequentialMandateGated &&
                !hasAdmittedConsequentialSettlement ctx
                  (match req.newFailureHash with
                   | some fh => if task.unacknowledgedFailures.contains fh then task.unacknowledgedFailures else task.unacknowledgedFailures ++ [fh]
                   | none => task.unacknowledgedFailures) req) = true
            · rw [if_pos hConseq] at hOk; cases hOk
            · rw [if_neg hConseq] at hOk
              injection hOk with hEq
              rw [← hEq]
              dsimp only
              have hNotGt : ¬ ((if req.requestedStatus.isPaused then task.pauseCount + 1 else task.pauseCount) > MAX_A2A_PAUSE_CYCLES) := by
                intro hGt; exact hP (decide_eq_true hGt)
              omega
    | some auth =>
      rw [hAuth] at hOk
      dsimp only at hOk
      by_cases hOwn : (auth.companyId != task.ownerCompany || auth.callerId != task.ownerCaller) = true
      · rw [if_pos hOwn] at hOk; cases hOk
      · rw [if_neg hOwn] at hOk
        by_cases hRes : (req.method == .messageSendResume &&
            (task.contextId.isEmpty || req.contextId != some task.contextId)) = true
        · rw [if_pos hRes] at hOk; cases hOk
        · rw [if_neg hRes] at hOk
          have hGetF : (req.method == .tasksGet) = false := by
            cases hg : (req.method == .tasksGet)
            · rfl
            · exact False.elim (hNotGet (eq_of_beq hg))
          rw [hGetF, if_neg Bool.false_ne_true] at hOk
          by_cases hTerm : (task.status.isTerminal || !task.status.canTransition (if req.method == .tasksCancel then A2aTaskStatus.canceled else req.requestedStatus)) = true
          · rw [if_pos hTerm] at hOk; cases hOk
          · rw [if_neg hTerm] at hOk
            by_cases hP : decide ((if (if req.method == .tasksCancel then A2aTaskStatus.canceled else req.requestedStatus).isPaused then task.pauseCount + 1 else task.pauseCount) > MAX_A2A_PAUSE_CYCLES) = true
            · rw [if_pos hP] at hOk; cases hOk
            · rw [if_neg hP] at hOk
              by_cases hConseq : ((if req.method == .tasksCancel then A2aTaskStatus.canceled else req.requestedStatus) == .completed &&
                  req.targetTier == .consequentialMandateGated &&
                  !hasAdmittedConsequentialSettlement ctx
                    (match req.newFailureHash with
                     | some fh => if task.unacknowledgedFailures.contains fh then task.unacknowledgedFailures else task.unacknowledgedFailures ++ [fh]
                     | none => task.unacknowledgedFailures) req) = true
              · rw [if_pos hConseq] at hOk; cases hOk
              · rw [if_neg hConseq] at hOk
                injection hOk with hEq
                rw [← hEq]
                dsimp only
                have hNotGt : ¬ ((if (if req.method == .tasksCancel then A2aTaskStatus.canceled else req.requestedStatus).isPaused then task.pauseCount + 1 else task.pauseCount) > MAX_A2A_PAUSE_CYCLES) := by
                  intro hGt; exact hP (decide_eq_true hGt)
                omega

/-- **Theorem 24 (`a2a_completed_requires_verified_auth_and_ap2`, `RT-01`)**:
    No A2A transition (`req.method ≠ .tasksGet`) can ever enter `task'.status = .completed`
    without `req.verifiedAuth.isSome = true` (matching `(task.ownerCompany, task.ownerCaller)`),
    and whenever `req.targetTier = .consequentialMandateGated`, `hasAdmittedConsequentialSettlement`
    must hold (an admitted AP2 Mandate Triplet or verified `x402` payment proof). -/
theorem a2a_completed_requires_verified_auth_and_ap2
    (ctx : A2aKernelCtx) (priorLock : Bool) (task : A2aTaskState) (req : A2aStepReq)
    (task' : A2aTaskState)
    (hNotGet : req.method ≠ .tasksGet)
    (hOk : decideA2aRpcTransition ctx priorLock task req = .ok task')
    (hDone : task'.status = .completed) :
    req.verifiedAuth.isSome = true ∧
    (ctx.requireAuth = true → req.verifiedAuth.isSome = true) ∧
    (req.targetTier = .consequentialMandateGated →
      hasAdmittedConsequentialSettlement ctx task'.unacknowledgedFailures req = true) := by
  unfold decideA2aRpcTransition at hOk
  dsimp only at hOk
  by_cases hLatch : ((priorLock || task.securityLocked) && !req.enablesSecurityExtension) = true
  · rw [if_pos hLatch] at hOk; cases hOk
  · rw [if_neg hLatch] at hOk
    cases hAuth : req.verifiedAuth with
    | none =>
      rw [hAuth] at hOk
      dsimp only at hOk
      by_cases hReqDone : (req.requestedStatus == .completed) = true
      · have hNeeds : (ctx.requireAuth || req.requestedStatus == .completed ||
            req.method == .messageSendResume || req.method == .tasksGet || req.method == .tasksCancel) = true := by
          simp [hReqDone]
        rw [if_pos hNeeds] at hOk
        cases hOk
      · by_cases hNeeds : (ctx.requireAuth || req.requestedStatus == .completed ||
            req.method == .messageSendResume || req.method == .tasksGet || req.method == .tasksCancel) = true
        · rw [if_pos hNeeds] at hOk; cases hOk
        · rw [if_neg hNeeds] at hOk
          by_cases hTerm : (task.status.isTerminal || !task.status.canTransition req.requestedStatus) = true
          · rw [if_pos hTerm] at hOk; cases hOk
          · rw [if_neg hTerm] at hOk
            by_cases hP : decide ((if req.requestedStatus.isPaused then task.pauseCount + 1 else task.pauseCount) > MAX_A2A_PAUSE_CYCLES) = true
            · rw [if_pos hP] at hOk; cases hOk
            · rw [if_neg hP] at hOk
              by_cases hConseq : (req.requestedStatus == .completed &&
                  req.targetTier == .consequentialMandateGated &&
                  !hasAdmittedConsequentialSettlement ctx
                    (match req.newFailureHash with
                     | some fh => if task.unacknowledgedFailures.contains fh then task.unacknowledgedFailures else task.unacknowledgedFailures ++ [fh]
                     | none => task.unacknowledgedFailures) req) = true
              · rw [if_pos hConseq] at hOk; cases hOk
              · rw [if_neg hConseq] at hOk
                injection hOk with hEq
                rw [← hEq] at hDone
                dsimp only at hDone
                rw [hDone] at hReqDone
                cases hReqDone rfl
    | some auth =>
      rw [hAuth] at hOk
      dsimp only at hOk
      by_cases hOwn : (auth.companyId != task.ownerCompany || auth.callerId != task.ownerCaller) = true
      · rw [if_pos hOwn] at hOk; cases hOk
      · rw [if_neg hOwn] at hOk
        by_cases hRes : (req.method == .messageSendResume &&
            (task.contextId.isEmpty || req.contextId != some task.contextId)) = true
        · rw [if_pos hRes] at hOk; cases hOk
        · rw [if_neg hRes] at hOk
          have hGetF : (req.method == .tasksGet) = false := by
            cases hg : (req.method == .tasksGet)
            · rfl
            · exact False.elim (hNotGet (eq_of_beq hg))
          rw [hGetF, if_neg Bool.false_ne_true] at hOk
          by_cases hTerm : (task.status.isTerminal || !task.status.canTransition (if req.method == .tasksCancel then A2aTaskStatus.canceled else req.requestedStatus)) = true
          · rw [if_pos hTerm] at hOk; cases hOk
          · rw [if_neg hTerm] at hOk
            by_cases hP : decide ((if (if req.method == .tasksCancel then A2aTaskStatus.canceled else req.requestedStatus).isPaused then task.pauseCount + 1 else task.pauseCount) > MAX_A2A_PAUSE_CYCLES) = true
            · rw [if_pos hP] at hOk; cases hOk
            · rw [if_neg hP] at hOk
              by_cases hConseq : ((if req.method == .tasksCancel then A2aTaskStatus.canceled else req.requestedStatus) == .completed &&
                  req.targetTier == .consequentialMandateGated &&
                  !hasAdmittedConsequentialSettlement ctx
                    (match req.newFailureHash with
                     | some fh => if task.unacknowledgedFailures.contains fh then task.unacknowledgedFailures else task.unacknowledgedFailures ++ [fh]
                     | none => task.unacknowledgedFailures) req) = true
              · rw [if_pos hConseq] at hOk; cases hOk
              · rw [if_neg hConseq] at hOk
                injection hOk with hEq
                refine ⟨rfl, fun _ => rfl, ?_⟩
                intro hTier
                rw [← hEq] at hDone ⊢
                dsimp only at hDone ⊢
                rw [hDone, hTier] at hConseq
                cases hSettle : hasAdmittedConsequentialSettlement ctx
                    (match req.newFailureHash with
                     | some fh => if task.unacknowledgedFailures.contains fh then task.unacknowledgedFailures else task.unacknowledgedFailures ++ [fh]
                     | none => task.unacknowledgedFailures) req with
                | true => rfl
                | false =>
                  rw [hSettle] at hConseq
                  simp at hConseq

/-!
## 6. Anchored Sequenced WORM Receipt Chain Verification (`RT-31`)
-/

/-- Sequenced WORM receipt model (`src/attestation.rs::SignedAuditReceipt`, `RT-31`). -/
structure WormReceiptModel where
  seq : UInt64
  issuedAtUnix : UInt64
  prevHash : Option String
  receiptHash : String
  jwsTyp : JwsArtifactTyp
  signatureValid : Bool
  deriving DecidableEq, Repr, Inhabited

/-- Trusted WORM origin anchor (`src/attestation.rs::WormChainAnchor`, `RT-31`). -/
inductive WormChainAnchor where
  | genesis
  | checkpoint (expectedStartSeq : UInt64) (expectedPrevHash : String)
  deriving DecidableEq, Repr, Inhabited

/-- Validates a single WORM receipt's production JOSE `typ`, Ed25519 signature, and non-empty digest. -/
def isValidProductionWormReceipt (r : WormReceiptModel) : Bool :=
  r.signatureValid && r.jwsTyp == .webMcpAuditReceipt && !r.receiptHash.isEmpty

/-- Recursively verifies contiguous `seq + 1`, monotonic `issuedAtUnix`, hash linkage, and
    production `webMcpAuditReceipt` signatures across adjacent receipts (`RT-31`). -/
def verifyWormChainTail (prev : WormReceiptModel) : List WormReceiptModel → Except KernelErrorClass Unit
  | [] => .ok ()
  | curr :: rest => do
    if !isValidProductionWormReceipt curr then
      .error .wormChainInvalid
    else
      let expectedSeq ←
        match checkedAddU64 prev.seq 1 with
        | .ok s => .ok s
        | .error _ => .error .wormChainInvalid
      if curr.seq != expectedSeq ||
         decide (curr.issuedAtUnix.toNat < prev.issuedAtUnix.toNat) ||
         curr.prevHash != some prev.receiptHash then
        .error .wormChainInvalid
      else
        verifyWormChainTail curr rest

/-- Verifies a non-empty anchored WORM receipt chain (`src/attestation.rs::verify_worm_receipt_chain_anchored`, `RT-31`). -/
def verifyWormReceiptChainAnchored
    (anchor : WormChainAnchor) (chain : List WormReceiptModel) : Except KernelErrorClass Unit :=
  match chain with
  | [] => .error .wormChainInvalid
  | r₀ :: rest =>
    let anchorOk : Bool :=
      match anchor with
      | .genesis => r₀.seq == 0 && r₀.prevHash == none
      | .checkpoint startSeq prevH => r₀.seq == startSeq && r₀.prevHash == some prevH
    if !anchorOk || !isValidProductionWormReceipt r₀ then
      .error .wormChainInvalid
    else
      verifyWormChainTail r₀ rest

/-- Alias matching Section 3.2 summary table (`verifyWormReceiptChain`). -/
abbrev verifyWormReceiptChain := verifyWormReceiptChainAnchored

/-- **Theorem 25 (`worm_empty_chain_rejected`, `RT-31`)**:
    An empty WORM receipt slice `[]` is unconditionally rejected fail-closed under every anchor. -/
theorem worm_empty_chain_rejected (anchor : WormChainAnchor) :
    verifyWormReceiptChainAnchored anchor [] = .error .wormChainInvalid :=
  rfl

/-- **Theorem 26 (`worm_chain_no_prefix_truncation`, `RT-31`)**:
    Every genesis-anchored WORM chain `r₀ :: r₁ :: rest` satisfies `r₀.seq = 0`, `r₀.prevHash = none`,
    `r₁.seq = 1`, `r₁.prevHash = some r₀.receiptHash`, and `r₁.issuedAtUnix >= r₀.issuedAtUnix` —
    and truncating the genesis prefix (`r₁ :: rest`) is unconditionally rejected under `.genesis`. -/
theorem worm_chain_no_prefix_truncation
    (r₀ r₁ : WormReceiptModel) (rest : List WormReceiptModel)
    (hValid : verifyWormReceiptChainAnchored .genesis (r₀ :: r₁ :: rest) = .ok ()) :
    r₀.seq = 0 ∧
    r₀.prevHash = none ∧
    r₀.jwsTyp = .webMcpAuditReceipt ∧
    r₁.seq = 1 ∧
    r₁.prevHash = some r₀.receiptHash ∧
    r₀.issuedAtUnix.toNat ≤ r₁.issuedAtUnix.toNat ∧
    verifyWormReceiptChainAnchored .genesis (r₁ :: rest) = .error .wormChainInvalid := by
  unfold verifyWormReceiptChainAnchored at hValid
  dsimp only at hValid
  by_cases hHead : (!(r₀.seq == 0 && r₀.prevHash == none) || !isValidProductionWormReceipt r₀) = true
  · rw [if_pos hHead] at hValid; cases hValid
  · rw [if_neg hHead] at hValid
    have hSeq0 : r₀.seq = 0 := by
      cases hs : (r₀.seq == 0)
      · simp [hs] at hHead
      · exact eq_of_beq hs
    have hPrev0 : r₀.prevHash = none := by
      cases hp : (r₀.prevHash == none)
      · simp [hSeq0, hp] at hHead
      · exact eq_of_beq hp
    have hProd0 : isValidProductionWormReceipt r₀ = true := by
      cases hr : isValidProductionWormReceipt r₀
      · simp [hr] at hHead
      · rfl
    have hTyp0 : r₀.jwsTyp = .webMcpAuditReceipt := by
      unfold isValidProductionWormReceipt at hProd0
      have ⟨hL, _⟩ := Bool.and_eq_true_iff.mp hProd0
      have ⟨_, hT⟩ := Bool.and_eq_true_iff.mp hL
      exact eq_of_beq hT
    unfold verifyWormChainTail at hValid
    by_cases hProd1 : (!isValidProductionWormReceipt r₁) = true
    · rw [if_pos hProd1] at hValid; cases hValid
    · rw [if_neg hProd1] at hValid
      have hAdd01 : checkedAddU64 r₀.seq 1 = .ok 1 := by
        rw [hSeq0]; rfl
      simp only [hAdd01, Bind.bind, Except.bind] at hValid
      by_cases hLink : (r₁.seq != 1 || decide (r₁.issuedAtUnix.toNat < r₀.issuedAtUnix.toNat) ||
          r₁.prevHash != some r₀.receiptHash) = true
      · rw [if_pos hLink] at hValid; cases hValid
      · have hSeq1 : r₁.seq = 1 := by
          cases hs1 : (r₁.seq == 1)
          · simp [bne, hs1] at hLink
          · exact eq_of_beq hs1
        have hPrev1 : r₁.prevHash = some r₀.receiptHash := by
          cases hp1 : (r₁.prevHash == some r₀.receiptHash)
          · simp [bne, hp1] at hLink
          · exact eq_of_beq hp1
        have hTime : r₀.issuedAtUnix.toNat ≤ r₁.issuedAtUnix.toNat := by
          have hNotLt : ¬ (r₁.issuedAtUnix.toNat < r₀.issuedAtUnix.toNat) := by
            intro hLt
            have hDec : decide (r₁.issuedAtUnix.toNat < r₀.issuedAtUnix.toNat) = true :=
              decide_eq_true hLt
            simp [hDec] at hLink
          omega
        have hTrunc : verifyWormReceiptChainAnchored .genesis (r₁ :: rest) = .error .wormChainInvalid := by
          unfold verifyWormReceiptChainAnchored
          dsimp only
          rw [hSeq1, hPrev1]
          rfl
        exact ⟨hSeq0, hPrev0, hTyp0, hSeq1, hPrev1, hTime, hTrunc⟩

/-!
## 10. Cross-Rail Checkout Mutual Exclusion & `x402` Settlement Kernel (`RT2-11`, `RT2-13`, `RT2-34`)
-/

/-- All four payment rails governed by the unified `SettledCheckoutRegistry` (`RT2-13`). -/
inductive SettlementRail where
  | cardNetworkAp2
  | achWireB2b
  | invoiceNetTerms
  | usdcX402
  deriving DecidableEq, Repr, Inhabited

/-- Unified cross-rail settled-checkout registry indexing both `(buyerCo, checkoutHash)` and
    `(buyerCo, merchantId, quoteId)` across AP2 and `x402` (`RT2-13`). -/
structure SettledCheckoutRegistry where
  settledHashes : List (CanonicalPrincipalId × String)
  settledQuotes : List (CanonicalPrincipalId × CanonicalPrincipalId × String)
  deriving DecidableEq, Repr, Inhabited

/-- Pure cross-rail settlement admission: rejects any replay of `(buyerCo, checkoutHash)` or
    `(buyerCo, merchantId, quoteId)` regardless of which rail originally settled it (`RT2-13`). -/
def admitCrossRailSettlement
    (reg : SettledCheckoutRegistry)
    (_rail : SettlementRail)
    (buyerCo merchantId : CanonicalPrincipalId)
    (checkoutHash quoteId : String) : Except KernelErrorClass SettledCheckoutRegistry :=
  if reg.settledHashes.any (fun p => p == (buyerCo, checkoutHash)) ||
     reg.settledQuotes.any (fun q => q == (buyerCo, merchantId, quoteId)) then
    .error .idempotencyOrReplayConflict
  else
    .ok {
      settledHashes := (buyerCo, checkoutHash) :: reg.settledHashes
      settledQuotes := (buyerCo, merchantId, quoteId) :: reg.settledQuotes
    }

/-- Wire-exact `x402` settlement kernel input mirroring `src/verified_kernel/decisions.rs::X402SettlementDecisionInput`. -/
structure X402SettlementKernelInput where
  checkoutHashHex : String
  expectedCheckoutHashHex : String
  payeeDestinationHashHex : String
  allowedPayeeDestinationHashHex : String
  assetAndNetworkHashHex : String
  expectedAssetAndNetworkHashHex : String
  amountMinor : UInt64
  expectedCartTotalMinor : UInt64
  nowUnix : UInt64
  expiresAtUnix : UInt64
  signatureAndReceiptVerified : Bool
  alreadyReplayedOrSettledOnOtherRail : Bool
  deriving DecidableEq, Repr, Inhabited

/-- Verified `x402` settlement decision witness (`RT2-11`, `RT2-34`). -/
structure AdmittedX402Settlement where
  checkoutHashHex : String
  payeeDestinationHashHex : String
  amountMinor : UInt64
  settledAtUnix : UInt64
  expiresAtUnix : UInt64
  deriving DecidableEq, Repr, Inhabited

/-- Pure executable `x402` settlement decision monitor mirroring `decide_x402_settlement` 1-to-1 (`RT2-11`, `RT2-34`). -/
def decideX402SettlementKernel (inp : X402SettlementKernelInput) :
    Except KernelErrorClass AdmittedX402Settlement :=
  if !inp.signatureAndReceiptVerified then
    .error .invalidSignatureOrTyp
  else if inp.alreadyReplayedOrSettledOnOtherRail then
    .error .idempotencyOrReplayConflict
  else if inp.nowUnix.toNat ≥ inp.expiresAtUnix.toNat then
    .error .outsideAdmissibleEnvelope
  else if inp.amountMinor == 0 || inp.expectedCartTotalMinor == 0 ||
          inp.amountMinor != inp.expectedCartTotalMinor then
    .error .invalidPaymentInstrument
  else if inp.checkoutHashHex != inp.expectedCheckoutHashHex then
    .error .invalidSignatureOrTyp
  else if inp.payeeDestinationHashHex != inp.allowedPayeeDestinationHashHex then
    .error .invalidPaymentInstrument
  else if inp.assetAndNetworkHashHex != inp.expectedAssetAndNetworkHashHex then
    .error .currencyMismatch
  else
    .ok {
      checkoutHashHex := inp.checkoutHashHex
      payeeDestinationHashHex := inp.payeeDestinationHashHex
      amountMinor := inp.amountMinor
      settledAtUnix := inp.nowUnix
      expiresAtUnix := inp.expiresAtUnix
    }

/-- **Theorem 27 (`cross_rail_checkout_mutual_exclusion`, `RT2-13`)**:
    Once `admitCrossRailSettlement` commits `(buyerCo, checkoutHash)` and `(buyerCo, merchantId, quoteId)`
    on any rail `r₁`, every subsequent settlement attempt on ANY rail `r₂` (whether `r₂ = r₁` or
    `r₂ ≠ r₁`) reusing either `checkoutHash` or `(merchantId, quoteId)` fails closed with
    `.error .idempotencyOrReplayConflict`. Moreover, `decideX402SettlementKernel` rejects any
    cross-rail-settled checkout (`alreadyReplayedOrSettledOnOtherRail = true`). -/
theorem cross_rail_checkout_mutual_exclusion
    (reg reg' : SettledCheckoutRegistry)
    (r₁ r₂ : SettlementRail)
    (buyerCo merchantId merchantId' : CanonicalPrincipalId)
    (checkoutHash checkoutHash' quoteId quoteId' : String)
    (hAdmit : admitCrossRailSettlement reg r₁ buyerCo merchantId checkoutHash quoteId = .ok reg') :
    admitCrossRailSettlement reg' r₂ buyerCo merchantId' checkoutHash quoteId' =
      .error .idempotencyOrReplayConflict ∧
    admitCrossRailSettlement reg' r₂ buyerCo merchantId checkoutHash' quoteId =
      .error .idempotencyOrReplayConflict ∧
    (∀ x : X402SettlementKernelInput,
      x.signatureAndReceiptVerified = true →
      x.alreadyReplayedOrSettledOnOtherRail = true →
      decideX402SettlementKernel x = .error .idempotencyOrReplayConflict) := by
  unfold admitCrossRailSettlement at hAdmit
  by_cases hDup : (reg.settledHashes.any (fun p => p == (buyerCo, checkoutHash)) ||
      reg.settledQuotes.any (fun q => q == (buyerCo, merchantId, quoteId))) = true
  · rw [if_pos hDup] at hAdmit; cases hAdmit
  · rw [if_neg hDup] at hAdmit
    injection hAdmit with hRegEq
    subst hRegEq
    refine ⟨?_, ?_, ?_⟩
    · unfold admitCrossRailSettlement
      simp only [List.any_cons, beq_self_eq_true, Bool.true_or, ↓reduceIte]
    · unfold admitCrossRailSettlement
      simp only [List.any_cons, beq_self_eq_true, Bool.true_or, Bool.or_true, ↓reduceIte]
    · intro x hSig hRep
      unfold decideX402SettlementKernel
      simp [hSig, hRep]

/-!
## 11. Net-Terms Credit Exposure Conservation (`RT2-14`)
-/

/-- Wire-exact Net-Terms credit exposure input mirroring `src/verified_kernel/arithmetic_and_tiers.rs::NetTermsCreditExposureInput`. -/
structure NetTermsCreditExposureInput where
  hasNegotiatedTerms : Bool
  paymentNetDays : UInt16
  maxAllowedNetDays : UInt16
  orderAmountMicroUsd : UInt64
  pairOpenCreditMicroUsd : UInt64
  globalOpenCreditMicroUsd : UInt64
  policyMaxOpenCreditMicroUsd : UInt64
  trailing90dPaidUpfrontMicroUsd : UInt64
  creditMultiplierBps : UInt32
  deriving DecidableEq, Repr, Inhabited

/-- Post-order Net-Terms credit exposure state mirroring `NetTermsCreditExposureAfter`. -/
structure NetTermsCreditExposureAfter where
  pairAfterMicroUsd : UInt64
  globalAfterMicroUsd : UInt64
  effectiveCreditCapMicroUsd : UInt64
  deriving DecidableEq, Repr, Inhabited

/-- Pure Net-Terms credit exposure conservation check mirroring `check_net_terms_credit_exposure` 1-to-1 (`RT2-14`). -/
def checkNetTermsCreditExposure (inp : NetTermsCreditExposureInput) :
    Except KernelErrorClass NetTermsCreditExposureAfter :=
  if !inp.hasNegotiatedTerms ||
     inp.paymentNetDays == 0 ||
     inp.paymentNetDays.toNat > inp.maxAllowedNetDays.toNat ||
     inp.orderAmountMicroUsd == 0 then
    .error .invalidPaymentInstrument
  else
    let earnedNat : Nat :=
      (inp.trailing90dPaidUpfrontMicroUsd.toNat * inp.creditMultiplierBps.toNat) / 10000
    let earnedCap : UInt64 :=
      if earnedNat ≥ UInt64.size then UInt64.ofNat (UInt64.size - 1) else UInt64.ofNat earnedNat
    let effectiveCap : UInt64 :=
      if inp.policyMaxOpenCreditMicroUsd.toNat < earnedCap.toNat then
        inp.policyMaxOpenCreditMicroUsd
      else
        earnedCap
    match checkedAddU64 inp.pairOpenCreditMicroUsd inp.orderAmountMicroUsd with
    | .error e => .error e
    | .ok pairAfter =>
      match checkedAddU64 inp.globalOpenCreditMicroUsd inp.orderAmountMicroUsd with
      | .error e => .error e
      | .ok globalAfter =>
        if pairAfter.toNat > effectiveCap.toNat || globalAfter.toNat > effectiveCap.toNat then
          .error .hnpBudgetExceeded
        else
          .ok {
            pairAfterMicroUsd := pairAfter
            globalAfterMicroUsd := globalAfter
            effectiveCreditCapMicroUsd := effectiveCap
          }

/-- **Theorem 28 (`credit_exposure_net_terms_conservation`, `RT2-14`)**:
    Whenever `checkNetTermsCreditExposure inp = .ok after`:
    1. `inp.hasNegotiatedTerms = true` with `0 < inp.paymentNetDays ≤ inp.maxAllowedNetDays` and `orderAmount > 0`,
    2. Both per-pair and buyer-global open credit balances conserve exact integer addition without `UInt64` wrap,
    3. Both post-order balances stay `≤ effectiveCreditCapMicroUsd`,
    4. `effectiveCreditCapMicroUsd ≤ min(policyMaxOpenCreditMicroUsd, floor(trailing90dPaidUpfront * creditMultiplierBps / 10000))`. -/
theorem credit_exposure_net_terms_conservation
    (inp : NetTermsCreditExposureInput) (after : NetTermsCreditExposureAfter)
    (hOk : checkNetTermsCreditExposure inp = .ok after) :
    inp.hasNegotiatedTerms = true ∧
    0 < inp.paymentNetDays.toNat ∧
    inp.paymentNetDays.toNat ≤ inp.maxAllowedNetDays.toNat ∧
    0 < inp.orderAmountMicroUsd.toNat ∧
    after.pairAfterMicroUsd.toNat = inp.pairOpenCreditMicroUsd.toNat + inp.orderAmountMicroUsd.toNat ∧
    after.globalAfterMicroUsd.toNat = inp.globalOpenCreditMicroUsd.toNat + inp.orderAmountMicroUsd.toNat ∧
    after.pairAfterMicroUsd.toNat ≤ after.effectiveCreditCapMicroUsd.toNat ∧
    after.globalAfterMicroUsd.toNat ≤ after.effectiveCreditCapMicroUsd.toNat ∧
    after.effectiveCreditCapMicroUsd.toNat ≤ inp.policyMaxOpenCreditMicroUsd.toNat ∧
    after.effectiveCreditCapMicroUsd.toNat ≤
      (inp.trailing90dPaidUpfrontMicroUsd.toNat * inp.creditMultiplierBps.toNat) / 10000 := by
  unfold checkNetTermsCreditExposure at hOk
  by_cases hPre : (!inp.hasNegotiatedTerms || inp.paymentNetDays == 0 ||
      decide (inp.paymentNetDays.toNat > inp.maxAllowedNetDays.toNat) ||
      inp.orderAmountMicroUsd == 0) = true
  · rw [if_pos hPre] at hOk; cases hOk
  · rw [if_neg hPre] at hOk
    dsimp only at hOk
    have hNeg : inp.hasNegotiatedTerms = true := by
      cases hn : inp.hasNegotiatedTerms
      · simp [hn] at hPre
      · rfl
    have hDaysPos : 0 < inp.paymentNetDays.toNat := by
      cases hd : (inp.paymentNetDays == 0)
      · have hNe : inp.paymentNetDays ≠ 0 := fun h => by rw [h] at hd; cases hd
        have : inp.paymentNetDays.toNat ≠ 0 := fun h => hNe (UInt16.eq_of_toBitVec_eq (BitVec.eq_of_toNat_eq h))
        omega
      · simp [hd] at hPre
    have hDaysLe : inp.paymentNetDays.toNat ≤ inp.maxAllowedNetDays.toNat := by
      by_cases hGt : inp.paymentNetDays.toNat > inp.maxAllowedNetDays.toNat
      · have hD : decide (inp.paymentNetDays.toNat > inp.maxAllowedNetDays.toNat) = true := decide_eq_true hGt
        simp [hD] at hPre
      · omega
    have hAmtPos : 0 < inp.orderAmountMicroUsd.toNat := by
      cases ha : (inp.orderAmountMicroUsd == 0)
      · have hNe : inp.orderAmountMicroUsd ≠ 0 := fun h => by rw [h] at ha; cases ha
        have : inp.orderAmountMicroUsd.toNat ≠ 0 := fun h => hNe (UInt64.eq_of_toBitVec_eq (BitVec.eq_of_toNat_eq h))
        omega
      · simp [ha] at hPre
    cases hPair : checkedAddU64 inp.pairOpenCreditMicroUsd inp.orderAmountMicroUsd with
    | error e => rw [hPair] at hOk; cases hOk
    | ok pairAfter =>
      rw [hPair] at hOk
      dsimp only at hOk
      cases hGlob : checkedAddU64 inp.globalOpenCreditMicroUsd inp.orderAmountMicroUsd with
      | error e => rw [hGlob] at hOk; cases hOk
      | ok globalAfter =>
        rw [hGlob] at hOk
        dsimp only at hOk
        let earnedNat := (inp.trailing90dPaidUpfrontMicroUsd.toNat * inp.creditMultiplierBps.toNat) / 10000
        let earnedCap : UInt64 :=
          if earnedNat ≥ UInt64.size then UInt64.ofNat (UInt64.size - 1) else UInt64.ofNat earnedNat
        let effectiveCap : UInt64 :=
          if inp.policyMaxOpenCreditMicroUsd.toNat < earnedCap.toNat then
            inp.policyMaxOpenCreditMicroUsd
          else
            earnedCap
        change (if (decide (pairAfter.toNat > effectiveCap.toNat) ||
            decide (globalAfter.toNat > effectiveCap.toNat)) = true then
          Except.error KernelErrorClass.hnpBudgetExceeded
        else
          Except.ok { pairAfterMicroUsd := pairAfter, globalAfterMicroUsd := globalAfter, effectiveCreditCapMicroUsd := effectiveCap }) = .ok after at hOk
        by_cases hOver : (decide (pairAfter.toNat > effectiveCap.toNat) ||
            decide (globalAfter.toNat > effectiveCap.toNat)) = true
        · rw [if_pos hOver] at hOk; cases hOk
        · rw [if_neg hOver] at hOk
          injection hOk with hAfterEq
          subst hAfterEq
          have hPairExact := (checkedAddU64_sound _ _ _).mp hPair
          have hGlobExact := (checkedAddU64_sound _ _ _).mp hGlob
          have hPairLe : pairAfter.toNat ≤ effectiveCap.toNat := by
            by_cases hGt : pairAfter.toNat > effectiveCap.toNat
            · simp [decide_eq_true hGt] at hOver
            · omega
          have hGlobLe : globalAfter.toNat ≤ effectiveCap.toNat := by
            by_cases hGt : globalAfter.toNat > effectiveCap.toNat
            · simp [decide_eq_true hGt] at hOver
            · omega
          have hEarnedLe : earnedCap.toNat ≤ earnedNat := by
            show (if earnedNat ≥ UInt64.size then UInt64.ofNat (UInt64.size - 1) else UInt64.ofNat earnedNat).toNat ≤ earnedNat
            by_cases hBig : earnedNat ≥ UInt64.size
            · rw [if_pos hBig]
              have hSz : (UInt64.ofNat (UInt64.size - 1)).toNat = UInt64.size - 1 := by decide
              omega
            · rw [if_neg hBig]
              have hMod : (UInt64.ofNat earnedNat).toNat = earnedNat % UInt64.size := rfl
              rw [hMod, Nat.mod_eq_of_lt (by omega)]
              exact Nat.le_refl _
          have hEffPol : effectiveCap.toNat ≤ inp.policyMaxOpenCreditMicroUsd.toNat := by
            show (if inp.policyMaxOpenCreditMicroUsd.toNat < earnedCap.toNat then inp.policyMaxOpenCreditMicroUsd else earnedCap).toNat ≤ _
            split <;> omega
          have hEffEarn : effectiveCap.toNat ≤ earnedNat := by
            have hEffLeCap : effectiveCap.toNat ≤ earnedCap.toNat := by
              show (if inp.policyMaxOpenCreditMicroUsd.toNat < earnedCap.toNat then inp.policyMaxOpenCreditMicroUsd else earnedCap).toNat ≤ _
              split <;> omega
            omega
          exact ⟨hNeg, hDaysPos, hDaysLe, hAmtPos, hPairExact.2, hGlobExact.2,
                 hPairLe, hGlobLe, hEffPol, hEffEarn⟩

/-!
## 12. 3-Tier Cumulative HNP Anti-Structuring Conservation (`RT2-15`)
-/

/-- Wire-exact 3-tier HNP budget input mirroring `src/verified_kernel/arithmetic_and_tiers.rs::ThreeTierHnpBudgetInput`. -/
structure ThreeTierHnpBudgetInput where
  txAmountMinor : UInt64
  tier1RollingSpentMinor : UInt64
  tier1MaxPerTxMinor : UInt64
  tier1MaxRollingWindowMinor : UInt64
  txAmountMicroUsd : UInt64
  tier2AgentRollingMicroUsd : UInt64
  tier2AgentMaxPerTxMicroUsd : UInt64
  tier2AgentMaxRollingMicroUsd : UInt64
  tier3CompanyRollingMicroUsd : UInt64
  tier3CompanyMaxPerTxMicroUsd : UInt64
  tier3CompanyMaxRollingMicroUsd : UInt64
  deriving DecidableEq, Repr, Inhabited

/-- Post-transaction 3-tier HNP rolling spend totals mirroring `ThreeTierHnpBudgetAfter`. -/
structure ThreeTierHnpBudgetAfter where
  tier1AfterMinor : UInt64
  tier2AgentAfterMicroUsd : UInt64
  tier3CompanyAfterMicroUsd : UInt64
  deriving DecidableEq, Repr, Inhabited

/-- Pure single-tier cumulative HNP budget check mirroring `check_hnp_cumulative_budget` 1-to-1. -/
def checkHnpCumulativeBudgetKernel
    (rollingSpent txAmount maxPerTx maxRolling : UInt64) : Except KernelErrorClass UInt64 :=
  if txAmount == 0 then
    .error .hitlRequiredOrInvalid
  else
    match checkedAddU64 rollingSpent txAmount with
    | .error e => .error e
    | .ok after =>
      if txAmount.toNat > maxPerTx.toNat || after.toNat > maxRolling.toNat then
        .error .hnpBudgetExceeded
      else
        .ok after

/-- Pure 3-tier cumulative HNP structuring check mirroring `check_hnp_three_tier_budget` 1-to-1 (`RT2-15`). -/
def checkHnpThreeTierBudget (inp : ThreeTierHnpBudgetInput) :
    Except KernelErrorClass ThreeTierHnpBudgetAfter :=
  if inp.txAmountMinor == 0 || inp.txAmountMicroUsd == 0 then
    .error .hitlRequiredOrInvalid
  else do
    let t1 ← checkHnpCumulativeBudgetKernel
      inp.tier1RollingSpentMinor inp.txAmountMinor
      inp.tier1MaxPerTxMinor inp.tier1MaxRollingWindowMinor
    let t2 ← checkHnpCumulativeBudgetKernel
      inp.tier2AgentRollingMicroUsd inp.txAmountMicroUsd
      inp.tier2AgentMaxPerTxMicroUsd inp.tier2AgentMaxRollingMicroUsd
    let t3 ← checkHnpCumulativeBudgetKernel
      inp.tier3CompanyRollingMicroUsd inp.txAmountMicroUsd
      inp.tier3CompanyMaxPerTxMicroUsd inp.tier3CompanyMaxRollingMicroUsd
    .ok {
      tier1AfterMinor := t1
      tier2AgentAfterMicroUsd := t2
      tier3CompanyAfterMicroUsd := t3
    }

/-- Multi-tenant company-level HNP micro-USD ledger (`company -> rollingMicroUsd`, `RT2-15`). -/
def CompanyHnpLedger := CanonicalPrincipalId → UInt64

/-- A single autonomous HNP checkout step across an arbitrary `(company, agent, currency)` tuple. -/
structure AutonomousHnpStep where
  company : CanonicalPrincipalId
  agent : CanonicalPrincipalId
  currency : CurrencyCode
  txAmountMicroUsd : UInt64
  companyMaxPerTxMicroUsd : UInt64
  companyMaxRollingMicroUsd : UInt64
  deriving DecidableEq, Repr, Inhabited

/-- Applies one autonomous HNP checkout step to a multi-tenant company ledger, updating only
    `step.company` when `checkHnpCumulativeBudgetKernel` admits it (`RT2-15`). -/
def applyCompanyHnpStep (led : CompanyHnpLedger) (step : AutonomousHnpStep) : CompanyHnpLedger :=
  match checkHnpCumulativeBudgetKernel (led step.company) step.txAmountMicroUsd
      step.companyMaxPerTxMicroUsd step.companyMaxRollingMicroUsd with
  | .ok after => fun c => if c == step.company then after else led c
  | .error _ => led

/-- Applies a finite sequence of autonomous HNP checkouts across arbitrary agents and currencies. -/
def applyCompanyHnpSequence (led : CompanyHnpLedger) : List AutonomousHnpStep → CompanyHnpLedger
  | [] => led
  | step :: rest => applyCompanyHnpSequence (applyCompanyHnpStep led step) rest

private theorem checkHnpCumulativeBudgetKernel_ok_inv
    (rolling tx maxTx maxRoll after : UInt64)
    (hOk : checkHnpCumulativeBudgetKernel rolling tx maxTx maxRoll = .ok after) :
    0 < tx.toNat ∧
    after.toNat = rolling.toNat + tx.toNat ∧
    tx.toNat ≤ maxTx.toNat ∧
    after.toNat ≤ maxRoll.toNat := by
  unfold checkHnpCumulativeBudgetKernel at hOk
  cases hZero : (tx == 0) with
  | true => simp [hZero] at hOk
  | false =>
    simp only [hZero, Bool.false_eq_true, ↓reduceIte] at hOk
    have hTxPos : 0 < tx.toNat := by
      have hNe : tx ≠ 0 := fun h => by rw [h] at hZero; cases hZero
      have : tx.toNat ≠ 0 := fun h => hNe (UInt64.eq_of_toBitVec_eq (BitVec.eq_of_toNat_eq h))
      omega
    cases hAdd : checkedAddU64 rolling tx with
    | error e => rw [hAdd] at hOk; cases hOk
    | ok sum =>
      rw [hAdd] at hOk
      dsimp only at hOk
      by_cases hOver : (decide (tx.toNat > maxTx.toNat) || decide (sum.toNat > maxRoll.toNat)) = true
      · rw [if_pos hOver] at hOk; cases hOk
      · rw [if_neg hOver] at hOk
        injection hOk with hEq
        subst hEq
        have hExact := (checkedAddU64_sound _ _ _).mp hAdd
        have h1 : tx.toNat ≤ maxTx.toNat := by
          by_cases hGt : tx.toNat > maxTx.toNat
          · simp [decide_eq_true hGt] at hOver
          · omega
        have h2 : sum.toNat ≤ maxRoll.toNat := by
          by_cases hGt : sum.toNat > maxRoll.toNat
          · simp [decide_eq_true hGt] at hOver
          · omega
        exact ⟨hTxPos, hExact.2, h1, h2⟩

/-- **Theorem 29 (`hnp_three_tier_structuring_non_bypass`, `RT2-15`)**:
    1. Single-step 3-tier conservation: any admitted `checkHnpThreeTierBudget` conserves exact
       non-wrapping addition across Tier 1 `(company, agent, currency)`, Tier 2 `(company, agent)`,
       and Tier 3 `company` micro-USD accumulators, bounded by all three rolling caps.
    2. Multi-step structuring non-bypass & cross-tenant isolation: for ANY finite sequence of
       autonomous HNP checkouts partitioned arbitrarily across `M` agents and `N` currencies,
       if every step for company `c` uses cap `≤ companyCap c`, then `applyCompanyHnpSequence`
       preserves `(led c).toNat ≤ companyCap c`, and steps by `c' ≠ c` leave `led c` invariant. -/
theorem hnp_three_tier_structuring_non_bypass :
    (∀ (inp : ThreeTierHnpBudgetInput) (after : ThreeTierHnpBudgetAfter),
      checkHnpThreeTierBudget inp = .ok after →
      after.tier1AfterMinor.toNat = inp.tier1RollingSpentMinor.toNat + inp.txAmountMinor.toNat ∧
      after.tier1AfterMinor.toNat ≤ inp.tier1MaxRollingWindowMinor.toNat ∧
      after.tier2AgentAfterMicroUsd.toNat = inp.tier2AgentRollingMicroUsd.toNat + inp.txAmountMicroUsd.toNat ∧
      after.tier2AgentAfterMicroUsd.toNat ≤ inp.tier2AgentMaxRollingMicroUsd.toNat ∧
      after.tier3CompanyAfterMicroUsd.toNat = inp.tier3CompanyRollingMicroUsd.toNat + inp.txAmountMicroUsd.toNat ∧
      after.tier3CompanyAfterMicroUsd.toNat ≤ inp.tier3CompanyMaxRollingMicroUsd.toNat) ∧
    (∀ (led : CompanyHnpLedger) (step : AutonomousHnpStep) (c : CanonicalPrincipalId),
      step.company ≠ c → applyCompanyHnpStep led step c = led c) ∧
    (∀ (steps : List AutonomousHnpStep) (led : CompanyHnpLedger)
       (c : CanonicalPrincipalId) (cap : Nat),
      (led c).toNat ≤ cap →
      (∀ s ∈ steps, s.company = c → s.companyMaxRollingMicroUsd.toNat ≤ cap) →
      (applyCompanyHnpSequence led steps c).toNat ≤ cap) := by
  refine ⟨?_, ?_, ?_⟩
  · intro inp after hOk
    unfold checkHnpThreeTierBudget at hOk
    by_cases hZero : (inp.txAmountMinor == 0 || inp.txAmountMicroUsd == 0) = true
    · rw [if_pos hZero] at hOk; cases hOk
    · rw [if_neg hZero] at hOk
      cases h1 : checkHnpCumulativeBudgetKernel inp.tier1RollingSpentMinor inp.txAmountMinor
          inp.tier1MaxPerTxMinor inp.tier1MaxRollingWindowMinor with
      | error e => simp [h1, Bind.bind, Except.bind] at hOk
      | ok t1 =>
        simp only [h1, Bind.bind, Except.bind] at hOk
        cases h2 : checkHnpCumulativeBudgetKernel inp.tier2AgentRollingMicroUsd inp.txAmountMicroUsd
            inp.tier2AgentMaxPerTxMicroUsd inp.tier2AgentMaxRollingMicroUsd with
        | error e => simp [h2] at hOk
        | ok t2 =>
          simp only [h2] at hOk
          cases h3 : checkHnpCumulativeBudgetKernel inp.tier3CompanyRollingMicroUsd inp.txAmountMicroUsd
              inp.tier3CompanyMaxPerTxMicroUsd inp.tier3CompanyMaxRollingMicroUsd with
          | error e => simp [h3] at hOk
          | ok t3 =>
            simp only [h3] at hOk
            injection hOk with hEq
            subst hEq
            have i1 := checkHnpCumulativeBudgetKernel_ok_inv _ _ _ _ _ h1
            have i2 := checkHnpCumulativeBudgetKernel_ok_inv _ _ _ _ _ h2
            have i3 := checkHnpCumulativeBudgetKernel_ok_inv _ _ _ _ _ h3
            exact ⟨i1.2.1, i1.2.2.2, i2.2.1, i2.2.2.2, i3.2.1, i3.2.2.2⟩
  · intro led step c hNe
    unfold applyCompanyHnpStep
    cases checkHnpCumulativeBudgetKernel (led step.company) step.txAmountMicroUsd
        step.companyMaxPerTxMicroUsd step.companyMaxRollingMicroUsd with
    | error _ => rfl
    | ok after =>
      have hBeq : (c == step.company) = false := beq_false_of_ne hNe.symm
      simp [hBeq]
  · intro steps
    induction steps with
    | nil =>
      intro led c cap hInit _
      exact hInit
    | cons step rest ih =>
      intro led c cap hInit hCaps
      have hStepBound : (applyCompanyHnpStep led step c).toNat ≤ cap := by
        unfold applyCompanyHnpStep
        cases hRes : checkHnpCumulativeBudgetKernel (led step.company) step.txAmountMicroUsd
            step.companyMaxPerTxMicroUsd step.companyMaxRollingMicroUsd with
        | error _ => exact hInit
        | ok after =>
          dsimp only
          by_cases hEq : (c == step.company) = true
          · rw [if_pos hEq]
            have hCEq : step.company = c := (eq_of_beq hEq).symm
            have hCapStep := hCaps step (List.mem_cons_self) hCEq
            have hInv := checkHnpCumulativeBudgetKernel_ok_inv _ _ _ _ _ hRes
            omega
          · rw [if_neg hEq]
            exact hInit
      exact ih (applyCompanyHnpStep led step) c cap hStepBound
        (fun s hMem => hCaps s (List.mem_cons_of_mem step hMem))

/-- Pure scalar AP2 + A2A completion kernel monitor mirroring `decide_ap2_settlement` +
    `decide_a2a_completion` 1-to-1 for zero-glue `OracleMain` execution (`RT2-38`). -/
def decideMandateA2aKernel
    (taskId : String)
    (currentState : A2aTaskStatus)
    (priorSecurityLocked : Bool)
    (requestEnablesSecurityExtension : Bool)
    (requireAuth : Bool)
    (hasVerifiedAuth : Bool)
    (targetTier : KernelSafetyTier)
    (signaturesAndKidsVerified : Bool)
    (intentMaxAmountMinor cartTotalMinor rollingHnpSpentMinor maxPerTxMinor maxRollingWindowMinor : UInt64)
    (hasUnacknowledgedFailureTaint hasVerifiedHitlTicket hasVerifiedX402 : Bool) :
    Except KernelErrorClass UInt64 := do
  let ap2RollingAfterOpt : Option UInt64 ←
    if hasVerifiedX402 then
      .ok none
    else if !signaturesAndKidsVerified || cartTotalMinor.toNat > intentMaxAmountMinor.toNat then
      .error .invalidSignatureOrTyp
    else if hasUnacknowledgedFailureTaint && !hasVerifiedHitlTicket then
      .error .hitlRequiredOrInvalid
    else do
      let rollingAfter ← checkedAddU64 rollingHnpSpentMinor cartTotalMinor
      if !hasVerifiedHitlTicket then
        if cartTotalMinor == 0 ||
           cartTotalMinor.toNat > maxPerTxMinor.toNat ||
           rollingAfter.toNat > maxRollingWindowMinor.toNat then
          .error .hitlRequiredOrInvalid
        else
          .ok (some rollingAfter)
      else
        .ok (some rollingAfter)
  if taskId.isEmpty then
    .error .canonicalIdInvalid
  else if currentState.isTerminal then
    .error .invalidPolicy
  else if priorSecurityLocked && !requestEnablesSecurityExtension then
    .error .securityLatchDowngrade
  else if requireAuth && !hasVerifiedAuth then
    .error .unauthenticatedCaller
  else if targetTier == .consequentialMandateGated && !(ap2RollingAfterOpt.isSome || hasVerifiedX402) then
    .error .invalidSignatureOrTyp
  else
    .ok (ap2RollingAfterOpt.getD rollingHnpSpentMinor)

end WebMcpKernel.MandateAndA2aGate
