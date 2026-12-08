/-!
# `WebMcpKernel.Types` — Machine-Integer, Quotient Identifier & Currency Foundations

Foundational Lean 4 (`v4.20.0`, `Init` only — zero external dependencies) definitions and
mechanized invariants mirroring `src/types.rs` and `src/verified_kernel.rs` in `webmcp-gate v0.4.0`:

1. **`KernelErrorClass` & Tier Lattices**: Exhaustive wire-compatible rejection taxonomy across all
   five verified kernel domains (`tool_guard`, `sanitizer`, `mandate_a2a`, `negotiation`,
   `reputation`).
2. **Checked Fixed-Width Machine Arithmetic (`UInt64` & `BitVec 128`)**:
   `checkedAddU64`, `checkedSubU64`, `checkedMulU64`, `checkedMulU64ToU128`, `ceilDivU128ToU64`,
   `u128Anchor70Pct` (`RT-41`), and `grossDealMinorChecked` (`RT-28`, `RT-41`).
3. **Strict Quotient Identifier Canonicalization (`RT-06`, `RT-33`, `RT-34`)**:
   Fail-closed `canonicalizePrincipalId` (rejecting empty, `> 128`, leading/trailing/internal
   whitespace, uppercase, and non-ASCII) and `canonicalizeCallerId` (`canonicalAsciiId`, folding
   ASCII uppercase to lowercase and `'-' | '.' | ':' -> '_'`).
4. **Authoritative Currency Registry (`RT-07`, `RT-19`)**:
   `CurrencyCode` & `CurrencySpec` (`USD -> 2`, `EUR -> 2`, `GBP -> 2`, `JPY -> 0`, `KWD -> 3`,
   `USDC -> 6`) preventing 10,000x decimal-confusion attacks.
-/

namespace WebMcpKernel.Types

/-- Basis-point denominator (`10_000` bps = `100.00%`). -/
abbrev BPS_DENOMINATOR : Nat := 10000

/-- Modulus of `UInt64` (`2^64 = 18_446_744_073_709_551_616`). -/
abbrev U64_MODULUS : Nat := UInt64.size

/-- Maximum representable `UInt64` natural value (`2^64 - 1`). -/
abbrev U64_MAX_NAT : Nat := UInt64.size - 1

/-- Modulus of `BitVec 128` (`2^128`). -/
abbrev U128_MODULUS : Nat := 2 ^ 128

/-- Maximum representable `BitVec 128` natural value (`2^128 - 1`). -/
abbrev U128_MAX_NAT : Nat := 2 ^ 128 - 1

/-- Maximum byte/character length for canonical security identifiers (`128`). -/
abbrev MAX_CANONICAL_ID_LEN : Nat := 128

/-- Fixed-width 128-bit unsigned machine integer (`u128`). -/
abbrev U128 : Type := BitVec 128

/-!
## 1. Kernel Rejection Taxonomy & Escalation Tiers
-/

/-- Canonical rejection classes emitted by `src/verified_kernel.rs` and `webmcp-spec-oracle`. -/
inductive KernelErrorClass where
  | arithmeticOverflow
  | invalidPolicy
  | canonicalIdInvalid
  | originInvalid
  | callerForbidden
  | rugPullDetected
  | safetyTierBlocked
  | cdpEndpointInvalid
  | sanitizerByteCapExceeded
  | sanitizerDepthExceeded
  | invalidJson
  | secretOrInjectionBlocked
  | unauthenticatedCaller
  | tenantIsolationViolation
  | securityLatchDowngrade
  | invalidSignatureOrTyp
  | hitlRequiredOrInvalid
  | hnpBudgetExceeded
  | invalidPaymentInstrument
  | idempotencyOrReplayConflict
  | wormChainInvalid
  | outsideAdmissibleEnvelope
  | invalidTurnOrAccept
  | unverifiedReceipt
  | quarantinedPrincipal
  | washTradingDetected
  | reputationInsufficient
  | currencyMismatch
  deriving DecidableEq, Repr, Inhabited

/-- Kernel result monad returning either an admitted witness `α` or a `KernelErrorClass`. -/
abbrev KernelResult (α : Type) : Type := Except KernelErrorClass α

/-- Stable `snake_case` wire representation matching Rust `#[serde(rename_all = "snake_case")]`. -/
def KernelErrorClass.toWireCode : KernelErrorClass → String
  | .arithmeticOverflow          => "arithmetic_overflow"
  | .invalidPolicy               => "invalid_policy"
  | .canonicalIdInvalid          => "canonical_id_invalid"
  | .originInvalid               => "origin_invalid"
  | .callerForbidden             => "caller_forbidden"
  | .rugPullDetected             => "rug_pull_detected"
  | .safetyTierBlocked           => "safety_tier_blocked"
  | .cdpEndpointInvalid          => "cdp_endpoint_invalid"
  | .sanitizerByteCapExceeded    => "sanitizer_byte_cap_exceeded"
  | .sanitizerDepthExceeded      => "sanitizer_depth_exceeded"
  | .invalidJson                 => "invalid_json"
  | .secretOrInjectionBlocked    => "secret_or_injection_blocked"
  | .unauthenticatedCaller       => "unauthenticated_caller"
  | .tenantIsolationViolation    => "tenant_isolation_violation"
  | .securityLatchDowngrade      => "security_latch_downgrade"
  | .invalidSignatureOrTyp       => "invalid_signature_or_typ"
  | .hitlRequiredOrInvalid       => "hitl_required_or_invalid"
  | .hnpBudgetExceeded           => "hnp_budget_exceeded"
  | .invalidPaymentInstrument    => "invalid_payment_instrument"
  | .idempotencyOrReplayConflict => "idempotency_or_replay_conflict"
  | .wormChainInvalid            => "worm_chain_invalid"
  | .outsideAdmissibleEnvelope   => "outside_admissible_envelope"
  | .invalidTurnOrAccept         => "invalid_turn_or_accept"
  | .unverifiedReceipt           => "unverified_receipt"
  | .quarantinedPrincipal        => "quarantined_principal"
  | .washTradingDetected         => "wash_trading_detected"
  | .reputationInsufficient      => "reputation_insufficient"
  | .currencyMismatch            => "currency_mismatch"

/-- Inverse wire decoder for `KernelErrorClass`. -/
def KernelErrorClass.fromWireCode? : String → Option KernelErrorClass
  | "arithmetic_overflow"            => some .arithmeticOverflow
  | "invalid_policy"                 => some .invalidPolicy
  | "canonical_id_invalid"           => some .canonicalIdInvalid
  | "origin_invalid"                 => some .originInvalid
  | "caller_forbidden"               => some .callerForbidden
  | "rug_pull_detected"              => some .rugPullDetected
  | "safety_tier_blocked"            => some .safetyTierBlocked
  | "cdp_endpoint_invalid"           => some .cdpEndpointInvalid
  | "sanitizer_byte_cap_exceeded"    => some .sanitizerByteCapExceeded
  | "sanitizer_depth_exceeded"       => some .sanitizerDepthExceeded
  | "invalid_json"                   => some .invalidJson
  | "secret_or_injection_blocked"    => some .secretOrInjectionBlocked
  | "unauthenticated_caller"         => some .unauthenticatedCaller
  | "tenant_isolation_violation"     => some .tenantIsolationViolation
  | "security_latch_downgrade"       => some .securityLatchDowngrade
  | "invalid_signature_or_typ"       => some .invalidSignatureOrTyp
  | "hitl_required_or_invalid"       => some .hitlRequiredOrInvalid
  | "hnp_budget_exceeded"            => some .hnpBudgetExceeded
  | "invalid_payment_instrument"     => some .invalidPaymentInstrument
  | "idempotency_or_replay_conflict" => some .idempotencyOrReplayConflict
  | "worm_chain_invalid"             => some .wormChainInvalid
  | "outside_admissible_envelope"    => some .outsideAdmissibleEnvelope
  | "invalid_turn_or_accept"         => some .invalidTurnOrAccept
  | "unverified_receipt"             => some .unverifiedReceipt
  | "quarantined_principal"          => some .quarantinedPrincipal
  | "wash_trading_detected"          => some .washTradingDetected
  | "reputation_insufficient"        => some .reputationInsufficient
  | "currency_mismatch"              => some .currencyMismatch
  | _                                => none

/-- **Theorem 1 (`kernelErrorClass_wireCode_roundtrip`)**:
    Every `KernelErrorClass` variant round-trips losslessly through its JSONL wire code. -/
theorem kernelErrorClass_wireCode_roundtrip (e : KernelErrorClass) :
    KernelErrorClass.fromWireCode? e.toWireCode = some e := by
  cases e <;> rfl

/-- Three-level WebMCP tool safety classification lattice. -/
inductive KernelSafetyTier where
  | readOnly
  | humanStagedForm
  | consequentialMandateGated
  deriving DecidableEq, Repr, Inhabited

/-- Monotone numerical rank of a `KernelSafetyTier` (`0 ≤ 1 ≤ 2`). -/
def KernelSafetyTier.toRank : KernelSafetyTier → Nat
  | .readOnly                  => 0
  | .humanStagedForm           => 1
  | .consequentialMandateGated => 2

/-- Five-level Delegation-of-Authority (DoA) commercial governance lattice (`RT-28`). -/
inductive KernelDoaTier where
  | autonomous
  | salesManager
  | director
  | cfoOrVpFinance
  | rejectedExceedsCap
  deriving DecidableEq, Repr, Inhabited

/-- Monotone numerical rank of a `KernelDoaTier` (`0 ≤ 1 ≤ 2 ≤ 3 ≤ 4`). -/
def KernelDoaTier.toRank : KernelDoaTier → Nat
  | .autonomous         => 0
  | .salesManager       => 1
  | .director           => 2
  | .cfoOrVpFinance     => 3
  | .rejectedExceedsCap => 4

/-!
## 2. Fixed-Width Machine-Integer Checked Arithmetic (`UInt64` & `BitVec 128`)
-/

/-- Helper: converting `n < UInt64.size` via `UInt64.ofNat` preserves `.toNat` exactly. -/
theorem uint64_toNat_ofNat_of_lt (n : Nat) (h : n < UInt64.size) :
    (UInt64.ofNat n).toNat = n := by
  change (BitVec.ofNat 64 n).toNat = n
  rw [BitVec.toNat_ofNat]
  exact Nat.mod_eq_of_lt h

/-- Helper: `UInt64` extensionality via `.toNat`. -/
theorem uint64_eq_of_toNat_eq (x y : UInt64) (h : x.toNat = y.toNat) : x = y :=
  UInt64.eq_of_toBitVec_eq (BitVec.eq_of_toNat_eq h)

/-- Checked `u64 + u64` failing closed with `.arithmeticOverflow` when `a + b ≥ 2^64`. -/
def checkedAddU64 (a b : UInt64) : Except KernelErrorClass UInt64 :=
  let s := a.toNat + b.toNat
  if s < UInt64.size then
    .ok (UInt64.ofNat s)
  else
    .error .arithmeticOverflow

/-- Checked `u64 - u64` failing closed with `.arithmeticOverflow` when `b > a`. -/
def checkedSubU64 (a b : UInt64) : Except KernelErrorClass UInt64 :=
  if b.toNat ≤ a.toNat then
    .ok (UInt64.ofNat (a.toNat - b.toNat))
  else
    .error .arithmeticOverflow

/-- Checked `u64 * u64` failing closed with `.arithmeticOverflow` when `a * b ≥ 2^64`. -/
def checkedMulU64 (a b : UInt64) : Except KernelErrorClass UInt64 :=
  let p := a.toNat * b.toNat
  if p < UInt64.size then
    .ok (UInt64.ofNat p)
  else
    .error .arithmeticOverflow

/-- Widening `u64 * u64 -> u128` (`BitVec 128`) multiplication. Never overflows `2^128`. -/
def checkedMulU64ToU128 (a b : UInt64) : BitVec 128 :=
  (BitVec.ofNat 128 a.toNat) * (BitVec.ofNat 128 b.toNat)

/-- Checked `u128` ceiling division `ceil(num / denom)` narrowed to `UInt64`.
    Fails closed with `.arithmeticOverflow` if `denom = 0`, if `num + (denom - 1)` would
    overflow `BitVec 128`, or if the resulting ceiling quotient exceeds `2^64 - 1`. -/
def ceilDivU128ToU64 (num denom : BitVec 128) : Except KernelErrorClass UInt64 :=
  let n := num.toNat
  let d := denom.toNat
  if d = 0 then
    .error .arithmeticOverflow
  else
    let sum := n + (d - 1)
    if sum ≥ U128_MODULUS then
      .error .arithmeticOverflow
    else
      let q := sum / d
      if q < UInt64.size then
        .ok (UInt64.ofNat q)
      else
        .error .arithmeticOverflow

/-- Widened 128-bit 70% negotiation anchor `(u128::from(list) * 7) / 10` (`RT-41`).
    Eliminates intermediate `u64` multiplication overflow when `list > u64::MAX / 7`. -/
def u128Anchor70Pct (listUnit : UInt64) : UInt64 :=
  let wide : BitVec 128 := BitVec.ofNat 128 listUnit.toNat
  let scaled : BitVec 128 := wide * BitVec.ofNat 128 7
  let anchored : BitVec 128 := scaled / BitVec.ofNat 128 10
  UInt64.ofNat anchored.toNat

/-- Checked gross-list deal value `list_unit.checked_mul(qty)?.checked_add(tax)?` (`RT-28`, `RT-41`). -/
def grossDealMinorChecked (listUnit qty tax : UInt64) : Except KernelErrorClass UInt64 := do
  let subtotal ← checkedMulU64 listUnit qty
  checkedAddU64 subtotal tax

/-- **Theorem 2 (`checkedAddU64_sound`)**:
    `checkedAddU64 a b` succeeds with `r` iff the exact sum fits in `UInt64` and `r.toNat = a.toNat + b.toNat`. -/
theorem checkedAddU64_sound (a b r : UInt64) :
    checkedAddU64 a b = .ok r ↔
      a.toNat + b.toNat < UInt64.size ∧ r.toNat = a.toNat + b.toNat := by
  unfold checkedAddU64
  dsimp only
  by_cases hlt : a.toNat + b.toNat < UInt64.size
  · rw [if_pos hlt]
    constructor
    · intro hok
      injection hok with heq
      subst heq
      exact ⟨hlt, uint64_toNat_ofNat_of_lt (a.toNat + b.toNat) hlt⟩
    · intro ⟨_, hr⟩
      congr 1
      apply uint64_eq_of_toNat_eq
      rw [uint64_toNat_ofNat_of_lt (a.toNat + b.toNat) hlt]
      exact hr.symm
  · rw [if_neg hlt]
    constructor
    · intro h; cases h
    · intro ⟨h, _⟩; exact False.elim (hlt h)

/-- **Theorem 3 (`checkedSubU64_sound`)**:
    `checkedSubU64 a b` succeeds with `r` iff `b ≤ a` (zero underflow) and `r.toNat = a.toNat - b.toNat`. -/
theorem checkedSubU64_sound (a b r : UInt64) :
    checkedSubU64 a b = .ok r ↔
      b.toNat ≤ a.toNat ∧ r.toNat = a.toNat - b.toNat := by
  unfold checkedSubU64
  by_cases hle : b.toNat ≤ a.toNat
  · rw [if_pos hle]
    have hlt : a.toNat - b.toNat < UInt64.size :=
      Nat.lt_of_le_of_lt (Nat.sub_le a.toNat b.toNat) a.toBitVec.isLt
    constructor
    · intro hok
      injection hok with heq
      subst heq
      exact ⟨hle, uint64_toNat_ofNat_of_lt (a.toNat - b.toNat) hlt⟩
    · intro ⟨_, hr⟩
      congr 1
      apply uint64_eq_of_toNat_eq
      rw [uint64_toNat_ofNat_of_lt (a.toNat - b.toNat) hlt]
      exact hr.symm
  · rw [if_neg hle]
    constructor
    · intro h; cases h
    · intro ⟨h, _⟩; exact False.elim (hle h)

/-- **Theorem 4 (`checkedMulU64_sound`)**:
    `checkedMulU64 a b` succeeds with `r` iff `a * b < 2^64` and `r.toNat = a.toNat * b.toNat`. -/
theorem checkedMulU64_sound (a b r : UInt64) :
    checkedMulU64 a b = .ok r ↔
      a.toNat * b.toNat < UInt64.size ∧ r.toNat = a.toNat * b.toNat := by
  unfold checkedMulU64
  dsimp only
  by_cases hlt : a.toNat * b.toNat < UInt64.size
  · rw [if_pos hlt]
    constructor
    · intro hok
      injection hok with heq
      subst heq
      exact ⟨hlt, uint64_toNat_ofNat_of_lt (a.toNat * b.toNat) hlt⟩
    · intro ⟨_, hr⟩
      congr 1
      apply uint64_eq_of_toNat_eq
      rw [uint64_toNat_ofNat_of_lt (a.toNat * b.toNat) hlt]
      exact hr.symm
  · rw [if_neg hlt]
    constructor
    · intro h; cases h
    · intro ⟨h, _⟩; exact False.elim (hlt h)

/-- **Theorem 5 (`checkedMulU64ToU128_exact`)**:
    Widening `UInt64 × UInt64` to `BitVec 128` never overflows `2^128` and computes `a.toNat * b.toNat` exactly. -/
theorem checkedMulU64ToU128_exact (a b : UInt64) :
    (checkedMulU64ToU128 a b).toNat = a.toNat * b.toNat ∧
      a.toNat * b.toNat < U128_MODULUS := by
  have ha64 : a.toNat < 2 ^ 64 := a.toBitVec.isLt
  have hb64 : b.toNat < 2 ^ 64 := b.toBitVec.isLt
  have ha128 : a.toNat < 2 ^ 128 := by omega
  have hb128 : b.toNat < 2 ^ 128 := by omega
  have hprod : a.toNat * b.toNat < 2 ^ 128 := by
    have h1 : a.toNat * b.toNat ≤ (2 ^ 64 - 1) * (2 ^ 64 - 1) :=
      Nat.mul_le_mul (by omega) (by omega)
    omega
  unfold checkedMulU64ToU128 U128_MODULUS
  rw [BitVec.toNat_mul, BitVec.toNat_ofNat, BitVec.toNat_ofNat]
  rw [Nat.mod_eq_of_lt ha128, Nat.mod_eq_of_lt hb128, Nat.mod_eq_of_lt hprod]
  exact ⟨rfl, hprod⟩

/-- **Theorem 6 (`ceilDiv_nat_iff`)**:
    Universal integer ceiling-division soundness & minimality for any positive divisor `d > 0`. -/
theorem ceilDiv_nat_iff (n d p : Nat) (hd : d > 0) :
    p ≥ (n + (d - 1)) / d ↔ p * d ≥ n := by
  constructor
  · intro hp
    have hmod : (n + (d - 1)) % d < d := Nat.mod_lt (n + (d - 1)) hd
    have hdiv : d * ((n + (d - 1)) / d) + (n + (d - 1)) % d = n + (d - 1) :=
      Nat.div_add_mod (n + (d - 1)) d
    have hmul1 : ((n + (d - 1)) / d) * d ≤ p * d := Nat.mul_le_mul_right d hp
    have hcomm : d * ((n + (d - 1)) / d) = ((n + (d - 1)) / d) * d := Nat.mul_comm d _
    omega
  · intro hpd
    have hle : n + (d - 1) ≤ p * d + (d - 1) := by omega
    have hmono : (n + (d - 1)) / d ≤ (p * d + (d - 1)) / d := Nat.div_le_div_right hle
    have hlt : d - 1 < d := by omega
    have hsmall : (d - 1) / d = 0 := Nat.div_eq_zero_iff.mpr (Or.inr hlt)
    have hsplit : (d - 1 + p * d) / d = (d - 1) / d + p := Nat.add_mul_div_right (d - 1) p hd
    have hcomm : p * d + (d - 1) = d - 1 + p * d := Nat.add_comm _ _
    rw [hcomm, hsplit, hsmall] at hmono
    omega

/-- **Theorem 7 (`ceilDivU128_sound_iff`)**:
    Whenever `ceilDivU128ToU64 num denom = .ok q`, `denom > 0`, `num + (denom - 1) < 2^128`,
    and for every `price : UInt64`, `price ≥ q` iff `price * denom ≥ num` (zero rounding undercut
    and zero over-rejection). -/
theorem ceilDivU128_sound_iff (num denom : BitVec 128) (q : UInt64)
    (hOk : ceilDivU128ToU64 num denom = .ok q) :
    denom.toNat > 0 ∧
    num.toNat + (denom.toNat - 1) < U128_MODULUS ∧
    q.toNat = (num.toNat + (denom.toNat - 1)) / denom.toNat ∧
    (∀ price : UInt64, price.toNat ≥ q.toNat ↔ price.toNat * denom.toNat ≥ num.toNat) := by
  unfold ceilDivU128ToU64 at hOk
  dsimp only at hOk
  by_cases hd0 : denom.toNat = 0
  · rw [if_pos hd0] at hOk; cases hOk
  · rw [if_neg hd0] at hOk
    have hdPos : denom.toNat > 0 := Nat.pos_of_ne_zero hd0
    by_cases hsum : num.toNat + (denom.toNat - 1) ≥ U128_MODULUS
    · rw [if_pos hsum] at hOk; cases hOk
    · rw [if_neg hsum] at hOk
      have hsumLt : num.toNat + (denom.toNat - 1) < U128_MODULUS := by omega
      by_cases hq : (num.toNat + (denom.toNat - 1)) / denom.toNat < UInt64.size
      · rw [if_pos hq] at hOk
        injection hOk with hqEq
        subst hqEq
        have hqNat :
            (UInt64.ofNat ((num.toNat + (denom.toNat - 1)) / denom.toNat)).toNat =
              (num.toNat + (denom.toNat - 1)) / denom.toNat :=
          uint64_toNat_ofNat_of_lt _ hq
        refine ⟨hdPos, hsumLt, hqNat, ?_⟩
        intro price
        rw [hqNat]
        exact ceilDiv_nat_iff num.toNat denom.toNat price.toNat hdPos
      · rw [if_neg hq] at hOk; cases hOk

/-- **Theorem 8 (`u128_anchor_no_u64_overflow`, `RT-41`)**:
    For every `listUnit : UInt64` (including `u64::MAX`), `u128Anchor70Pct` neither overflows
    `BitVec 128` on `* 7` nor overflows `UInt64` on `/ 10`, equals `(listUnit * 7) / 10`
    exactly, and never exceeds `listUnit`. -/
theorem u128_anchor_no_u64_overflow (listUnit : UInt64) :
    listUnit.toNat * 7 < U128_MODULUS ∧
    (listUnit.toNat * 7) / 10 < UInt64.size ∧
    (u128Anchor70Pct listUnit).toNat = (listUnit.toNat * 7) / 10 ∧
    (u128Anchor70Pct listUnit).toNat ≤ listUnit.toNat := by
  have h64 : listUnit.toNat < UInt64.size := listUnit.toBitVec.isLt
  have hSize : UInt64.size = 2 ^ 64 := rfl
  have h128 : listUnit.toNat < 2 ^ 128 := by omega
  have hMul128 : listUnit.toNat * 7 < 2 ^ 128 := by omega
  have hDivLe : (listUnit.toNat * 7) / 10 ≤ listUnit.toNat := by omega
  have hDiv64 : (listUnit.toNat * 7) / 10 < UInt64.size := by omega
  unfold u128Anchor70Pct U128_MODULUS
  dsimp only
  have hAnchored :
      (((BitVec.ofNat 128 listUnit.toNat) * BitVec.ofNat 128 7) / BitVec.ofNat 128 10).toNat =
        (listUnit.toNat * 7) / 10 := by
    rw [BitVec.toNat_udiv, BitVec.toNat_mul, BitVec.toNat_ofNat, BitVec.toNat_ofNat, BitVec.toNat_ofNat]
    have h7 : (7 : Nat) % 2 ^ 128 = 7 := by decide
    have h10 : (10 : Nat) % 2 ^ 128 = 10 := by decide
    rw [Nat.mod_eq_of_lt h128, h7, h10, Nat.mod_eq_of_lt hMul128]
  have hToNat :
      (UInt64.ofNat (((BitVec.ofNat 128 listUnit.toNat) * BitVec.ofNat 128 7) / BitVec.ofNat 128 10).toNat).toNat =
        (listUnit.toNat * 7) / 10 := by
    rw [hAnchored]
    exact uint64_toNat_ofNat_of_lt _ hDiv64
  refine ⟨hMul128, hDiv64, hToNat, ?_⟩
  rw [hToNat]
  exact hDivLe

/-- **Theorem 9 (`u128_anchor_and_doa_no_overflow`, `RT-28`, `RT-41`)**:
    Combines 128-bit anchor overflow freedom with gross-list deal value checked arithmetic
    soundness: `grossDealMinorChecked listUnit qty tax = .ok g` iff
    `listUnit * qty + tax < 2^64` and `g = listUnit * qty + tax`. -/
theorem u128_anchor_and_doa_no_overflow (listUnit qty tax g : UInt64) :
    (u128Anchor70Pct listUnit).toNat = (listUnit.toNat * 7) / 10 ∧
    (grossDealMinorChecked listUnit qty tax = .ok g ↔
      listUnit.toNat * qty.toNat + tax.toNat < UInt64.size ∧
      g.toNat = listUnit.toNat * qty.toNat + tax.toNat) := by
  refine ⟨(u128_anchor_no_u64_overflow listUnit).2.2.1, ?_⟩
  unfold grossDealMinorChecked
  simp only [Bind.bind, Except.bind]
  by_cases hMul : listUnit.toNat * qty.toNat < UInt64.size
  · have hSubOk : checkedMulU64 listUnit qty = .ok (UInt64.ofNat (listUnit.toNat * qty.toNat)) := by
      unfold checkedMulU64
      dsimp only
      rw [if_pos hMul]
    rw [hSubOk]
    dsimp only
    rw [checkedAddU64_sound]
    rw [uint64_toNat_ofNat_of_lt _ hMul]
  · have hSubErr : checkedMulU64 listUnit qty = .error .arithmeticOverflow := by
      unfold checkedMulU64
      dsimp only
      rw [if_neg hMul]
    rw [hSubErr]
    dsimp only
    constructor
    · intro h; cases h
    · intro ⟨hSum, _⟩
      have hLe : listUnit.toNat * qty.toNat ≤ listUnit.toNat * qty.toNat + tax.toNat :=
        Nat.le_add_right _ _
      exact False.elim (hMul (Nat.lt_of_le_of_lt hLe hSum))

/-!
## 3. Quotient Identifier Canonicalization (`RT-06`, `RT-33`, `RT-34`)
-/

/-- Lowercase ASCII letter check (`'a'..'z'`, codepoints `97..122`). -/
def isLowerAsciiAlpha (c : Char) : Bool :=
  decide (97 ≤ c.toNat ∧ c.toNat ≤ 122)

/-- Uppercase ASCII letter check (`'A'..'Z'`, codepoints `65..90`). -/
def isUpperAsciiAlpha (c : Char) : Bool :=
  decide (65 ≤ c.toNat ∧ c.toNat ≤ 90)

/-- ASCII decimal digit check (`'0'..'9'`, codepoints `48..57`). -/
def isAsciiDigit (c : Char) : Bool :=
  decide (48 ≤ c.toNat ∧ c.toNat ≤ 57)

/-- Lowercase ASCII alphanumeric check (`[a-z0-9]`). -/
def isLowerAsciiAlnum (c : Char) : Bool :=
  isLowerAsciiAlpha c || isAsciiDigit c

/-- Case-insensitive ASCII alphanumeric check (`[A-Za-z0-9]`). -/
def isAsciiAlnum (c : Char) : Bool :=
  isLowerAsciiAlpha c || isUpperAsciiAlpha c || isAsciiDigit c

/-- Permitted identifier punctuation separator (`'.' | '_' | ':' | '-'`). -/
def isPrincipalSeparator (c : Char) : Bool :=
  c == '.' || c == '_' || c == ':' || c == '-'

/-- Permitted tail character for `PrincipalId` / `CompanyId` (`[a-z0-9._:-]`). -/
def isPrincipalTailChar (c : Char) : Bool :=
  isLowerAsciiAlnum c || isPrincipalSeparator c

/-- Permitted tail character for `CanonicalCallerId` (`[A-Za-z0-9._:-]`). -/
def isCallerTailChar (c : Char) : Bool :=
  isAsciiAlnum c || isPrincipalSeparator c

/-- Character-list grammar `^[a-z0-9][a-z0-9._:-]*$` for `PrincipalId` / `CompanyId` (`RT-06`). -/
def isValidPrincipalIdChars : List Char → Bool
  | [] => false
  | c₀ :: rest => isLowerAsciiAlnum c₀ && rest.all isPrincipalTailChar

/-- Validated canonical principal/company identifier newtype (`src/types.rs::PrincipalId`). -/
structure CanonicalPrincipalId where
  val : String
  deriving DecidableEq, Repr, Inhabited

/-- Fail-closed `PrincipalId` parser (`RT-06`): never trims; rejects empty, `> 128` chars,
    leading/trailing/internal whitespace, uppercase ASCII, control/invisible chars, and non-ASCII. -/
def canonicalizePrincipalId (raw : String) : Except KernelErrorClass CanonicalPrincipalId :=
  let cs := raw.toList
  if cs.length ≤ MAX_CANONICAL_ID_LEN && isValidPrincipalIdChars cs then
    .ok ⟨raw⟩
  else
    .error .canonicalIdInvalid

/-- Character-list grammar `^[A-Za-z0-9][A-Za-z0-9_.:-]*$` for `CanonicalCallerId` (`RT-34`). -/
def isValidCallerIdChars : List Char → Bool
  | [] => false
  | c₀ :: rest => isAsciiAlnum c₀ && rest.all isCallerTailChar

/-- Single-character quotient folding for `CanonicalCallerId` (`RT-34`):
    folds ASCII `'A'..'Z'` to `'a'..'z'` and collapses `'-' | '.' | ':' -> '_'`. -/
def foldCallerChar (c : Char) : Char :=
  if isUpperAsciiAlpha c then
    Char.ofNat (c.toNat + 32)
  else if c == '-' || c == '.' || c == ':' then
    '_'
  else
    c

/-- Validated quotient caller identifier newtype (`src/types.rs::CanonicalCallerId`). -/
structure CanonicalCallerId where
  val : String
  deriving DecidableEq, Repr, Inhabited

/-- Fail-closed `CanonicalCallerId` parser & quotient canonicalizer (`RT-34`). -/
def canonicalizeCallerId (raw : String) : Except KernelErrorClass CanonicalCallerId :=
  let cs := raw.toList
  if cs.length ≤ MAX_CANONICAL_ID_LEN && isValidCallerIdChars cs then
    .ok ⟨String.mk (cs.map foldCallerChar)⟩
  else
    .error .canonicalIdInvalid

/-- Alias matching Section 3.2 summary table (`canonicalAsciiId`). -/
abbrev canonicalAsciiId (raw : String) : Except KernelErrorClass CanonicalCallerId :=
  canonicalizeCallerId raw

/-- Helper: `(Char.ofNat n).toNat = n` for every ASCII codepoint `n < 128`. -/
theorem char_toNat_ofNat_ascii (n : Nat) (h : n < 128) : (Char.ofNat n).toNat = n := by
  have hvalid : n.isValidChar := Or.inl (by omega)
  simp [Char.ofNat, Char.ofNatAux, Char.toNat, hvalid]

/-- **Theorem 10 (`canonicalizePrincipalId_rejects_empty_and_leading_space`, `RT-06`)**:
    Empty strings and strings with a leading space are unconditionally rejected fail-closed. -/
theorem canonicalizePrincipalId_rejects_empty_and_leading_space (s : String) :
    canonicalizePrincipalId "" = .error .canonicalIdInvalid ∧
    canonicalizePrincipalId (" " ++ s) = .error .canonicalIdInvalid := by
  constructor
  · rfl
  · rcases s with ⟨cs⟩
    unfold canonicalizePrincipalId
    have hList : (" " ++ String.mk cs).toList = ' ' :: cs := rfl
    rw [hList]
    have hHead : isLowerAsciiAlnum ' ' = false := by decide
    simp [isValidPrincipalIdChars, hHead]

/-- **Theorem 11 (`canonicalizePrincipalId_rejects_trailing_space`, `RT-06`)**:
    Appending a trailing space (`"seller-1 "`) is unconditionally rejected fail-closed
    and never silently trimmed into `"seller-1"`. -/
theorem canonicalizePrincipalId_rejects_trailing_space (s : String) :
    canonicalizePrincipalId (s ++ " ") = .error .canonicalIdInvalid := by
  rcases s with ⟨cs⟩
  unfold canonicalizePrincipalId
  have hList : (String.mk cs ++ " ").toList = cs ++ [' '] := rfl
  rw [hList]
  cases cs with
  | nil =>
    have hHead : isLowerAsciiAlnum ' ' = false := by decide
    simp [isValidPrincipalIdChars, hHead]
  | cons c₀ rest =>
    have hSpace : isPrincipalTailChar ' ' = false := by decide
    have hAll : (rest ++ [' ']).all isPrincipalTailChar = false := by
      rw [List.all_append]
      simp [hSpace]
    simp [isValidPrincipalIdChars, hAll]

/-- Helper: no uppercase ASCII character satisfies `isLowerAsciiAlnum` or `isPrincipalTailChar`. -/
theorem upper_not_valid_principal_char (c : Char) (hu : isUpperAsciiAlpha c = true) :
    isLowerAsciiAlnum c = false ∧ isPrincipalTailChar c = false := by
  have hb : 65 ≤ c.toNat ∧ c.toNat ≤ 90 := of_decide_eq_true hu
  have hLow : isLowerAsciiAlpha c = false := by
    unfold isLowerAsciiAlpha
    exact decide_eq_false (by omega)
  have hDig : isAsciiDigit c = false := by
    unfold isAsciiDigit
    exact decide_eq_false (by omega)
  have hSep : isPrincipalSeparator c = false := by
    unfold isPrincipalSeparator
    cases h1 : (c == '.')
    · cases h2 : (c == '_')
      · cases h3 : (c == ':')
        · cases h4 : (c == '-')
          · rfl
          · have := congrArg Char.toNat (eq_of_beq h4); change c.toNat = 45 at this; omega
        · have := congrArg Char.toNat (eq_of_beq h3); change c.toNat = 58 at this; omega
      · have := congrArg Char.toNat (eq_of_beq h2); change c.toNat = 95 at this; omega
    · have := congrArg Char.toNat (eq_of_beq h1); change c.toNat = 46 at this; omega
  unfold isPrincipalTailChar isLowerAsciiAlnum
  simp [hLow, hDig, hSep]

/-- **Theorem 12 (`canonicalizePrincipalId_rejects_uppercase`, `RT-06`)**:
    Any identifier containing an ASCII uppercase character (`"Seller-1"`) is rejected fail-closed. -/
theorem canonicalizePrincipalId_rejects_uppercase (s : String)
    (hUpper : s.toList.any isUpperAsciiAlpha = true) :
    canonicalizePrincipalId s = .error .canonicalIdInvalid := by
  unfold canonicalizePrincipalId
  dsimp only
  have hInv : isValidPrincipalIdChars s.toList = false := by
    cases hcs : s.toList with
    | nil => rfl
    | cons c₀ rest =>
      rw [hcs, List.any_cons] at hUpper
      by_cases hu0 : isUpperAsciiAlpha c₀ = true
      · have h0 := (upper_not_valid_principal_char c₀ hu0).1
        simp [isValidPrincipalIdChars, h0]
      · have hu0f : isUpperAsciiAlpha c₀ = false := Bool.eq_false_iff.mpr hu0
        rw [hu0f, Bool.false_or] at hUpper
        have ⟨c, hMem, huc⟩ := List.any_eq_true.mp hUpper
        have hTailFalse : rest.all isPrincipalTailChar = false := by
          apply Bool.eq_false_iff.mpr
          intro hAll
          have hcOk := List.all_eq_true.mp hAll c hMem
          rw [(upper_not_valid_principal_char c huc).2] at hcOk
          cases hcOk
        simp [isValidPrincipalIdChars, hTailFalse]
  rw [hInv, Bool.and_false]
  rfl

/-- **Theorem 13 (`canonicalizePrincipalId_idempotent`, `RT-06`)**:
    `canonicalizePrincipalId` is an exact, idempotent identity on admitted strings. -/
theorem canonicalizePrincipalId_idempotent (raw : String) (pid : CanonicalPrincipalId)
    (hOk : canonicalizePrincipalId raw = .ok pid) :
    pid.val = raw ∧ canonicalizePrincipalId pid.val = .ok pid := by
  unfold canonicalizePrincipalId at hOk ⊢
  dsimp only at hOk
  by_cases hCond : (raw.toList.length ≤ MAX_CANONICAL_ID_LEN && isValidPrincipalIdChars raw.toList) = true
  · rw [if_pos hCond] at hOk
    injection hOk with hEq
    subst hEq
    exact ⟨rfl, if_pos hCond⟩
  · rw [if_neg hCond] at hOk
    cases hOk

/-- **Theorem 14 (`foldCallerChar_idempotent`, `RT-34`)**:
    `foldCallerChar` is idempotent on every Unicode scalar value (`fold(fold(c)) = fold(c)`). -/
theorem foldCallerChar_idempotent (c : Char) :
    foldCallerChar (foldCallerChar c) = foldCallerChar c := by
  unfold foldCallerChar
  by_cases hu : isUpperAsciiAlpha c = true
  · simp only [hu, ↓reduceIte]
    have hbounds : 65 ≤ c.toNat ∧ c.toNat ≤ 90 := of_decide_eq_true hu
    have htn : (Char.ofNat (c.toNat + 32)).toNat = c.toNat + 32 :=
      char_toNat_ofNat_ascii (c.toNat + 32) (by omega)
    have hnu : isUpperAsciiAlpha (Char.ofNat (c.toNat + 32)) = false := by
      unfold isUpperAsciiAlpha
      rw [htn]
      exact decide_eq_false (by omega)
    have hns : ((Char.ofNat (c.toNat + 32) == '-') || (Char.ofNat (c.toNat + 32) == '.') ||
        (Char.ofNat (c.toNat + 32) == ':')) = false := by
      cases h1 : (Char.ofNat (c.toNat + 32) == '-')
      · cases h2 : (Char.ofNat (c.toNat + 32) == '.')
        · cases h3 : (Char.ofNat (c.toNat + 32) == ':')
          · rfl
          · have := congrArg Char.toNat (eq_of_beq h3); rw [htn] at this; change c.toNat + 32 = 58 at this; omega
        · have := congrArg Char.toNat (eq_of_beq h2); rw [htn] at this; change c.toNat + 32 = 46 at this; omega
      · have := congrArg Char.toNat (eq_of_beq h1); rw [htn] at this; change c.toNat + 32 = 45 at this; omega
    simp [hnu, hns]
  · have huf : isUpperAsciiAlpha c = false := Bool.eq_false_iff.mpr hu
    simp only [huf, Bool.false_eq_true, ↓reduceIte]
    by_cases hs : (c == '-' || c == '.' || c == ':') = true
    · simp only [hs, ↓reduceIte]
      decide
    · have hsf : (c == '-' || c == '.' || c == ':') = false := Bool.eq_false_iff.mpr hs
      simp [hsf, huf]

/-- Helper: `foldCallerChar` preserves `isAsciiAlnum`. -/
theorem foldCallerChar_preserves_alnum (c : Char) (h : isAsciiAlnum c = true) :
    isAsciiAlnum (foldCallerChar c) = true := by
  unfold foldCallerChar
  by_cases hu : isUpperAsciiAlpha c = true
  · simp only [hu, ↓reduceIte]
    have hb : 65 ≤ c.toNat ∧ c.toNat ≤ 90 := of_decide_eq_true hu
    have htn : (Char.ofNat (c.toNat + 32)).toNat = c.toNat + 32 :=
      char_toNat_ofNat_ascii (c.toNat + 32) (by omega)
    have hLow : isLowerAsciiAlpha (Char.ofNat (c.toNat + 32)) = true := by
      unfold isLowerAsciiAlpha
      rw [htn]
      exact decide_eq_true (by omega)
    unfold isAsciiAlnum
    simp [hLow]
  · have huf : isUpperAsciiAlpha c = false := Bool.eq_false_iff.mpr hu
    simp only [huf, Bool.false_eq_true, ↓reduceIte]
    unfold isAsciiAlnum at h
    rw [huf] at h
    have hns : (c == '-' || c == '.' || c == ':') = false := by
      cases hLow : isLowerAsciiAlpha c
      · rw [hLow] at h
        have hDig : isAsciiDigit c = true := by simpa using h
        have hb : 48 ≤ c.toNat ∧ c.toNat ≤ 57 := of_decide_eq_true hDig
        cases h1 : (c == '-')
        · cases h2 : (c == '.')
          · cases h3 : (c == ':')
            · rfl
            · have := congrArg Char.toNat (eq_of_beq h3); change c.toNat = 58 at this; omega
          · have := congrArg Char.toNat (eq_of_beq h2); change c.toNat = 46 at this; omega
        · have := congrArg Char.toNat (eq_of_beq h1); change c.toNat = 45 at this; omega
      · have hb : 97 ≤ c.toNat ∧ c.toNat ≤ 122 := of_decide_eq_true hLow
        cases h1 : (c == '-')
        · cases h2 : (c == '.')
          · cases h3 : (c == ':')
            · rfl
            · have := congrArg Char.toNat (eq_of_beq h3); change c.toNat = 58 at this; omega
          · have := congrArg Char.toNat (eq_of_beq h2); change c.toNat = 46 at this; omega
        · have := congrArg Char.toNat (eq_of_beq h1); change c.toNat = 45 at this; omega
    simp only [hns, Bool.false_eq_true, ↓reduceIte]
    unfold isAsciiAlnum
    rw [huf]
    exact h

/-- Helper: `foldCallerChar` preserves `isCallerTailChar`. -/
theorem foldCallerChar_preserves_tail (c : Char) (h : isCallerTailChar c = true) :
    isCallerTailChar (foldCallerChar c) = true := by
  unfold isCallerTailChar at h
  cases hAlnum : isAsciiAlnum c with
  | true =>
    unfold isCallerTailChar
    rw [foldCallerChar_preserves_alnum c hAlnum]
    rfl
  | false =>
    rw [hAlnum, Bool.false_or] at h
    unfold foldCallerChar
    by_cases hu : isUpperAsciiAlpha c = true
    · unfold isAsciiAlnum at hAlnum
      rw [hu] at hAlnum
      simp at hAlnum
    · have huf : isUpperAsciiAlpha c = false := Bool.eq_false_iff.mpr hu
      simp only [huf, Bool.false_eq_true, ↓reduceIte]
      by_cases hs : (c == '-' || c == '.' || c == ':') = true
      · simp only [hs, ↓reduceIte]
        decide
      · have hsf : (c == '-' || c == '.' || c == ':') = false := Bool.eq_false_iff.mpr hs
        simp [hsf, isCallerTailChar, h]

/-- Helper: `List.map foldCallerChar` preserves `isValidCallerIdChars`. -/
theorem foldCallerChars_preserves_valid (cs : List Char)
    (hValid : isValidCallerIdChars cs = true) :
    isValidCallerIdChars (cs.map foldCallerChar) = true := by
  cases cs with
  | nil => cases hValid
  | cons c₀ rest =>
    unfold isValidCallerIdChars at hValid ⊢
    rw [List.map_cons]
    have ⟨hHead, hTail⟩ := Bool.and_eq_true_iff.mp hValid
    apply Bool.and_eq_true_iff.mpr
    refine ⟨foldCallerChar_preserves_alnum c₀ hHead, ?_⟩
    apply List.all_eq_true.mpr
    intro y hy
    rcases List.mem_map.mp hy with ⟨x, hxMem, rfl⟩
    exact foldCallerChar_preserves_tail x (List.all_eq_true.mp hTail x hxMem)

/-- **Theorem 15 (`canonicalizeCallerId_idempotent` / `canonicalAsciiId_idempotent`, `RT-34`)**:
    Re-canonicalizing any admitted `CanonicalCallerId` succeeds and yields the identical value. -/
theorem canonicalizeCallerId_idempotent (raw : String) (cid : CanonicalCallerId)
    (hOk : canonicalizeCallerId raw = .ok cid) :
    canonicalizeCallerId cid.val = .ok cid := by
  unfold canonicalizeCallerId at hOk ⊢
  dsimp only at hOk ⊢
  by_cases hCond : (raw.toList.length ≤ MAX_CANONICAL_ID_LEN && isValidCallerIdChars raw.toList) = true
  · rw [if_pos hCond] at hOk
    injection hOk with hEq
    subst hEq
    dsimp only
    have ⟨hLenDec, hVal⟩ := Bool.and_eq_true_iff.mp hCond
    have hLen : raw.toList.length ≤ MAX_CANONICAL_ID_LEN := of_decide_eq_true hLenDec
    have hToList : (String.mk (raw.toList.map foldCallerChar)).toList = raw.toList.map foldCallerChar := rfl
    rw [hToList]
    have hLen2 : (raw.toList.map foldCallerChar).length ≤ MAX_CANONICAL_ID_LEN := by
      simpa [List.length_map] using hLen
    have hVal2 : isValidCallerIdChars (raw.toList.map foldCallerChar) = true :=
      foldCallerChars_preserves_valid raw.toList hVal
    have hCond2 : (decide ((raw.toList.map foldCallerChar).length ≤ MAX_CANONICAL_ID_LEN) &&
        isValidCallerIdChars (raw.toList.map foldCallerChar)) = true :=
      Bool.and_eq_true_iff.mpr ⟨decide_eq_true hLen2, hVal2⟩
    rw [if_pos hCond2]
    have hMapIdem : (raw.toList.map foldCallerChar).map foldCallerChar = raw.toList.map foldCallerChar := by
      rw [List.map_map]
      have hFun : (foldCallerChar ∘ foldCallerChar) = foldCallerChar := by
        funext x
        exact foldCallerChar_idempotent x
      rw [hFun]
    rw [hMapIdem]
  · rw [if_neg hCond] at hOk
    cases hOk

/-- Alias theorem matching Section 3.2 summary table (`canonicalAsciiId_idempotent`). -/
theorem canonicalAsciiId_idempotent (raw : String) (cid : CanonicalCallerId)
    (hOk : canonicalAsciiId raw = .ok cid) :
    canonicalAsciiId cid.val = .ok cid :=
  canonicalizeCallerId_idempotent raw cid hOk

/-- **Theorem 16 (`canonicalizeCallerId_separator_quotient`, `RT-34`)**:
    `'-'`, `'.'`, `':'`, and `'_'` collapse to the same quotient separator `'_'`, any two valid
    caller strings with equal `foldCallerChar` images canonicalize identically, and mixed
    case/separator variants like `"System-1.Agent:Alpha"` and `"system_1_agent_alpha"` map to
    the exact same `CanonicalCallerId`. -/
theorem canonicalizeCallerId_separator_quotient :
    (foldCallerChar '-' = '_' ∧ foldCallerChar '.' = '_' ∧
      foldCallerChar ':' = '_' ∧ foldCallerChar '_' = '_') ∧
    (∀ s₁ s₂ : String,
      s₁.toList.length ≤ MAX_CANONICAL_ID_LEN →
      isValidCallerIdChars s₁.toList = true →
      isValidCallerIdChars s₂.toList = true →
      s₁.toList.map foldCallerChar = s₂.toList.map foldCallerChar →
      canonicalizeCallerId s₁ = canonicalizeCallerId s₂) ∧
    canonicalizeCallerId "System-1.Agent:Alpha" = canonicalizeCallerId "system_1_agent_alpha" := by
  refine ⟨by decide, ?_, rfl⟩
  intro s₁ s₂ hLen₁ hVal₁ hVal₂ hEqMap
  have hLenEq : s₂.toList.length = s₁.toList.length := by
    have := congrArg List.length hEqMap
    simpa [List.length_map] using this.symm
  have hLen₂ : s₂.toList.length ≤ MAX_CANONICAL_ID_LEN := by omega
  unfold canonicalizeCallerId
  dsimp only
  have hC₁ : (decide (s₁.toList.length ≤ MAX_CANONICAL_ID_LEN) && isValidCallerIdChars s₁.toList) = true :=
    Bool.and_eq_true_iff.mpr ⟨decide_eq_true hLen₁, hVal₁⟩
  have hC₂ : (decide (s₂.toList.length ≤ MAX_CANONICAL_ID_LEN) && isValidCallerIdChars s₂.toList) = true :=
    Bool.and_eq_true_iff.mpr ⟨decide_eq_true hLen₂, hVal₂⟩
  rw [if_pos hC₁, if_pos hC₂, hEqMap]

/-!
## 4. Authoritative ISO-4217 & Settlement Asset Currency Registry (`RT-07`, `RT-19`)
-/

/-- Permitted settlement currency codes enforced by `src/types.rs::CurrencyCode`. -/
inductive CurrencyCode where
  | USD
  | EUR
  | GBP
  | JPY
  | KWD
  | USDC
  deriving DecidableEq, Repr, Inhabited

/-- Authoritative minor-unit decimal places for each `CurrencyCode` (`RT-07`, `RT-19`). -/
def CurrencyCode.minorDecimals : CurrencyCode → UInt8
  | .USD  => 2
  | .EUR  => 2
  | .GBP  => 2
  | .JPY  => 0
  | .KWD  => 3
  | .USDC => 6

/-- Canonical wire ticker string for `CurrencyCode`. -/
def CurrencyCode.asStr : CurrencyCode → String
  | .USD  => "USD"
  | .EUR  => "EUR"
  | .GBP  => "GBP"
  | .JPY  => "JPY"
  | .KWD  => "KWD"
  | .USDC => "USDC"

/-- Strict uppercase currency code parser failing closed with `.currencyMismatch`. -/
def CurrencyCode.parse : String → Except KernelErrorClass CurrencyCode
  | "USD"  => .ok .USD
  | "EUR"  => .ok .EUR
  | "GBP"  => .ok .GBP
  | "JPY"  => .ok .JPY
  | "KWD"  => .ok .KWD
  | "USDC" => .ok .USDC
  | _      => .error .currencyMismatch

/-- Validated currency specification pairing code and authoritative minor decimals (`src/types.rs::CurrencySpec`). -/
structure CurrencySpec where
  code : CurrencyCode
  minorDecimals : UInt8
  deriving DecidableEq, Repr, Inhabited

/-- Construct canonical `CurrencySpec` from a known `CurrencyCode`. -/
def CurrencySpec.fromCode (c : CurrencyCode) : CurrencySpec :=
  { code := c, minorDecimals := c.minorDecimals }

/-- Parse `CurrencySpec` from the authoritative registry, optionally asserting caller-supplied
    `expectedDecimals` matches the registry (`RT-07`, `RT-19`). -/
def CurrencySpec.fromRegistry (rawCode : String) (expectedDecimals : Option UInt8 := none) :
    Except KernelErrorClass CurrencySpec := do
  let c ← CurrencyCode.parse rawCode
  let canonical := c.minorDecimals
  match expectedDecimals with
  | none => .ok { code := c, minorDecimals := canonical }
  | some d =>
    if d == canonical then
      .ok { code := c, minorDecimals := canonical }
    else
      .error .currencyMismatch

/-- **Theorem 17 (`currencySpec_usd_vs_usdc_decimals_distinct`, `RT-07`)**:
    `USD` (`2` decimals) and `USDC` (`6` decimals) have distinct minor-unit scales, and any
    attempt to register `USDC` with `2` decimals fails closed with `.currencyMismatch`. -/
theorem currencySpec_usd_vs_usdc_decimals_distinct :
    (CurrencySpec.fromCode .USD).minorDecimals = 2 ∧
    (CurrencySpec.fromCode .USDC).minorDecimals = 6 ∧
    (CurrencySpec.fromCode .USD).minorDecimals ≠ (CurrencySpec.fromCode .USDC).minorDecimals ∧
    CurrencySpec.fromRegistry "USDC" (some 2) = .error .currencyMismatch :=
  ⟨rfl, rfl, by decide, rfl⟩

/-- **Theorem 18 (`currencySpec_registry_decimals_canonical`, `RT-07`, `RT-19`)**:
    Every `CurrencySpec` admitted by `CurrencySpec.fromRegistry` carries the exact authoritative
    registry minor-unit decimals for its `CurrencyCode`. -/
theorem currencySpec_registry_decimals_canonical
    (raw : String) (expected : Option UInt8) (spec : CurrencySpec)
    (hOk : CurrencySpec.fromRegistry raw expected = .ok spec) :
    spec.minorDecimals = spec.code.minorDecimals := by
  unfold CurrencySpec.fromRegistry at hOk
  cases hc : CurrencyCode.parse raw with
  | error e =>
    simp [hc, Bind.bind, Except.bind] at hOk
  | ok c =>
    simp only [hc, Bind.bind, Except.bind] at hOk
    cases expected with
    | none =>
      dsimp only at hOk
      injection hOk with hEq
      subst hEq
      rfl
    | some d =>
      dsimp only at hOk
      by_cases hd : (d == c.minorDecimals) = true
      · rw [if_pos hd] at hOk
        injection hOk with hEq
        subst hEq
        rfl
      · rw [if_neg hd] at hOk
        cases hOk

/-!
## 6. RFC 7493 Strict I-JSON Float-Safe Integer Closure (`±(2^53 - 1)`, `RT2-25`)
-/

/-- Maximum IEEE-754 binary64 / RFC 7493 I-JSON exact safe integer (`2^53 - 1`). -/
def MAX_IJSON_SAFE_INT : Nat := 9007199254740991

/-- Minimum IEEE-754 binary64 / RFC 7493 I-JSON exact safe integer (`-(2^53 - 1)`). -/
def MIN_IJSON_SAFE_INT : Int := -9007199254740991

/-- Predicate checking whether an arbitrary-precision `Int` lies inside `±(2^53 - 1)`. -/
def isStrictIJsonSafeInt (n : Int) : Bool :=
  decide (MIN_IJSON_SAFE_INT ≤ n ∧ n ≤ (MAX_IJSON_SAFE_INT : Int))

/-- Converts a single decimal digit `0..9` to its ASCII `'0'..'9'` character. -/
def digitToAsciiChar (d : Nat) : Char :=
  Char.ofNat (48 + d)

/-- Converts an ASCII decimal digit `'0'..'9'` to `0..9`. -/
def asciiCharToDigit? (c : Char) : Option Nat :=
  let v := c.toNat
  if 48 ≤ v && v ≤ 57 then some (v - 48) else none

/-- Canonical base-10 digit list for `n > 0` (most-significant digit first, no leading `'0'`). -/
def posNatToDigitsAux : Nat → Nat → List Char → List Char
  | 0, _, acc => acc
  | _ + 1, 0, acc => acc
  | fuel + 1, n, acc => posNatToDigitsAux fuel (n / 10) (digitToAsciiChar (n % 10) :: acc)

/-- Canonical RFC 8785 JCS decimal formatting for `Nat` (`0` -> `"0"`, `n > 0` -> no leading zeros). -/
def formatJcsNat (n : Nat) : String :=
  if n == 0 then "0"
  else String.mk (posNatToDigitsAux (n + 1) n [])

/-- Canonical RFC 8785 JCS decimal formatting for `Int` (never emits `"-0"`). -/
def formatJcsInt (n : Int) : String :=
  if n < 0 then "-" ++ formatJcsNat n.natAbs
  else formatJcsNat n.natAbs

/-- Parses a non-empty list of ASCII decimal digits into `Nat`. -/
def parseDigitsLoop (acc : Nat) : List Char → Option Nat
  | [] => some acc
  | c :: rest =>
    match asciiCharToDigit? c with
    | some d => parseDigitsLoop (acc * 10 + d) rest
    | none => none

/-- Parses canonical unsigned decimal digits (no leading zeros except `"0"` itself). -/
def parseCanonicalNatChars : List Char → Option Nat
  | [] => none
  | c :: rest =>
    if c == '0' then
      if rest.isEmpty then some 0 else none
    else
      match asciiCharToDigit? c with
      | some d => parseDigitsLoop d rest
      | none => none

/-- Lexical RFC 7493 Strict I-JSON integer parser over `[-(2^53 - 1), +(2^53 - 1)]` (`RT2-25`). -/
def parseStrictIJsonInt (s : String) : Except KernelErrorClass Int :=
  match s.toList with
  | [] => .error .invalidJson
  | c :: rest =>
    if c == '-' then
      match parseCanonicalNatChars rest with
      | none => .error .invalidJson
      | some mag =>
        if mag == 0 || mag > MAX_IJSON_SAFE_INT then
          .error .invalidJson
        else
          .ok (-(Int.ofNat mag))
    else
      match parseCanonicalNatChars (c :: rest) with
      | none => .error .invalidJson
      | some mag =>
        if mag > MAX_IJSON_SAFE_INT then
          .error .invalidJson
        else
          .ok (Int.ofNat mag)

private theorem asciiCharToDigit_digitToAsciiChar (d : Nat) (h : d < 10) :
    asciiCharToDigit? (digitToAsciiChar d) = some d := by
  have hCases : d = 0 ∨ d = 1 ∨ d = 2 ∨ d = 3 ∨ d = 4 ∨
                d = 5 ∨ d = 6 ∨ d = 7 ∨ d = 8 ∨ d = 9 := by omega
  rcases hCases with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl <;> decide

private theorem parseDigitsLoop_posNatToDigitsAux :
    ∀ (fuel n acc : Nat) (tail : List Char),
      n < fuel →
      parseDigitsLoop acc (posNatToDigitsAux fuel n tail) =
        parseDigitsLoop (acc * (10 ^ (posNatToDigitsAux fuel n []).length) + n) tail := by
  intro fuel
  induction fuel with
  | zero =>
    intro n acc tail hLt
    omega
  | succ f ih =>
    intro n acc tail hLt
    cases n with
    | zero =>
      simp [posNatToDigitsAux]
    | succ m =>
      have hDivLt : (m + 1) / 10 < f := by omega
      have hStep : posNatToDigitsAux (f + 1) (m + 1) tail =
          posNatToDigitsAux f ((m + 1) / 10) (digitToAsciiChar ((m + 1) % 10) :: tail) := rfl
      have hStepEmpty : posNatToDigitsAux (f + 1) (m + 1) [] =
          posNatToDigitsAux f ((m + 1) / 10) [digitToAsciiChar ((m + 1) % 10)] := rfl
      rw [hStep, hStepEmpty]
      have hLenAux : ∀ (k x : Nat) (xs : List Char),
          (posNatToDigitsAux k x xs).length = (posNatToDigitsAux k x []).length + xs.length := by
        intro k
        induction k with
        | zero => intro x xs; simp [posNatToDigitsAux]
        | succ k' ihk =>
          intro x xs
          cases x with
          | zero => simp [posNatToDigitsAux]
          | succ x' =>
            simp only [posNatToDigitsAux]
            rw [ihk ((x' + 1) / 10) (digitToAsciiChar ((x' + 1) % 10) :: xs)]
            rw [ihk ((x' + 1) / 10) [digitToAsciiChar ((x' + 1) % 10)]]
            simp only [List.length_cons, List.length_nil]
            omega
      rw [hLenAux f ((m + 1) / 10) [digitToAsciiChar ((m + 1) % 10)]]
      simp only [List.length_singleton]
      rw [ih ((m + 1) / 10) acc (digitToAsciiChar ((m + 1) % 10) :: tail) hDivLt]
      simp only [parseDigitsLoop, asciiCharToDigit_digitToAsciiChar ((m + 1) % 10) (Nat.mod_lt _ (by decide))]
      have hArith :
          (acc * 10 ^ (posNatToDigitsAux f ((m + 1) / 10) []).length + (m + 1) / 10) * 10 + (m + 1) % 10 =
          acc * 10 ^ ((posNatToDigitsAux f ((m + 1) / 10) []).length + 1) + (m + 1) := by
        rw [Nat.pow_succ, Nat.add_mul, Nat.mul_assoc, Nat.add_assoc, Nat.div_add_mod' (m + 1) 10]
      rw [hArith]

private theorem posNatToDigitsAux_head_ne_zero :
    ∀ (fuel n : Nat) (tail : List Char),
      0 < n → n < fuel →
      ∃ c rest, posNatToDigitsAux fuel n tail = c :: rest ∧ c ≠ '0' ∧ c ≠ '-' := by
  intro fuel
  induction fuel with
  | zero => intro n tail hPos hLt; omega
  | succ f ih =>
    intro n tail hPos hLt
    cases n with
    | zero => omega
    | succ m =>
      change ∃ c rest, posNatToDigitsAux f ((m + 1) / 10) (digitToAsciiChar ((m + 1) % 10) :: tail) = c :: rest ∧ c ≠ '0' ∧ c ≠ '-'
      by_cases hDiv : (m + 1) / 10 = 0
      · have hModPos : 0 < (m + 1) % 10 := by omega
        have hModLt : (m + 1) % 10 < 10 := Nat.mod_lt _ (by decide)
        rw [hDiv]
        cases f with
        | zero =>
          refine ⟨digitToAsciiChar ((m + 1) % 10), tail, rfl, ?_, ?_⟩
          · intro hEq
            have hDig := congrArg asciiCharToDigit? hEq
            rw [asciiCharToDigit_digitToAsciiChar _ hModLt] at hDig
            have hZero : asciiCharToDigit? '0' = some 0 := by decide
            rw [hZero] at hDig
            injection hDig with h0; omega
          · intro hEq
            have hDig := congrArg asciiCharToDigit? hEq
            rw [asciiCharToDigit_digitToAsciiChar _ hModLt] at hDig
            have hDash : asciiCharToDigit? '-' = none := by decide
            rw [hDash] at hDig
            cases hDig
        | succ f' =>
          refine ⟨digitToAsciiChar ((m + 1) % 10), tail, rfl, ?_, ?_⟩
          · intro hEq
            have hDig := congrArg asciiCharToDigit? hEq
            rw [asciiCharToDigit_digitToAsciiChar _ hModLt] at hDig
            have hZero : asciiCharToDigit? '0' = some 0 := by decide
            rw [hZero] at hDig
            injection hDig with h0; omega
          · intro hEq
            have hDig := congrArg asciiCharToDigit? hEq
            rw [asciiCharToDigit_digitToAsciiChar _ hModLt] at hDig
            have hDash : asciiCharToDigit? '-' = none := by decide
            rw [hDash] at hDig
            cases hDig
      · exact ih ((m + 1) / 10) (digitToAsciiChar ((m + 1) % 10) :: tail) (by omega) (by omega)

private theorem str_toList_append (a b : String) : (a ++ b).toList = a.toList ++ b.toList := by
  cases a; cases b; rfl

private theorem parseCanonicalNatChars_formatJcsNat (n : Nat) :
    parseCanonicalNatChars (formatJcsNat n).toList = some n := by
  unfold formatJcsNat
  cases n with
  | zero => decide
  | succ m =>
    have hNe : (m + 1 == 0) = false := beq_false_of_ne (by omega)
    simp only [hNe, Bool.false_eq_true, ↓reduceIte]
    change parseCanonicalNatChars (posNatToDigitsAux (m + 2) (m + 1) []) = some (m + 1)
    rcases posNatToDigitsAux_head_ne_zero (m + 2) (m + 1) [] (by omega) (by omega) with ⟨c, rest, hEq, hNe0, _⟩
    have hLoop := parseDigitsLoop_posNatToDigitsAux (m + 2) (m + 1) 0 [] (by omega)
    simp only [Nat.zero_mul, Nat.zero_add] at hLoop
    rw [hEq] at hLoop ⊢
    unfold parseCanonicalNatChars
    have hc0 : (c == '0') = false := beq_false_of_ne hNe0
    simp only [hc0, Bool.false_eq_true, ↓reduceIte]
    change (match asciiCharToDigit? c with | some d => parseDigitsLoop (0 * 10 + d) rest | none => none) = some (m + 1) at hLoop
    cases hd : asciiCharToDigit? c with
    | none => rw [hd] at hLoop; cases hLoop
    | some d =>
      rw [hd] at hLoop
      dsimp only at hLoop ⊢
      simp only [Nat.zero_mul, Nat.zero_add] at hLoop
      exact hLoop

/-- **Theorem 19 (`strict_ijson_float_safe_roundtrip_idempotent`, `RT2-25`)**:
    RFC 7493 Strict I-JSON float-safe integer closure over `[-(2^53 - 1), +(2^53 - 1)]`:
    1. Every integer `n` admitted by `parseStrictIJsonInt` lies strictly within
       `[-(2^53 - 1), +(2^53 - 1)]`.
    2. For every integer `n` within `[-(2^53 - 1), +(2^53 - 1)]`,
       `parseStrictIJsonInt (formatJcsInt n) = .ok n` (exact round-trip closure).
    3. `formatJcsInt` is injective on `Int`: `n₁ ≠ n₂ → formatJcsInt n₁ ≠ formatJcsInt n₂`
       (zero precision-loss digest collision). -/
theorem strict_ijson_float_safe_roundtrip_idempotent :
    (∀ s n, parseStrictIJsonInt s = .ok n →
      MIN_IJSON_SAFE_INT ≤ n ∧ n ≤ (MAX_IJSON_SAFE_INT : Int)) ∧
    (∀ n : Int, MIN_IJSON_SAFE_INT ≤ n → n ≤ (MAX_IJSON_SAFE_INT : Int) →
      parseStrictIJsonInt (formatJcsInt n) = .ok n) ∧
    (∀ n₁ n₂ : Int, n₁ ≠ n₂ → formatJcsInt n₁ ≠ formatJcsInt n₂) := by
  refine ⟨?_, ?_, ?_⟩
  · intro s n hOk
    unfold parseStrictIJsonInt at hOk
    cases hChars : s.toList with
    | nil => rw [hChars] at hOk; cases hOk
    | cons c rest =>
      rw [hChars] at hOk
      dsimp only at hOk
      by_cases hDash : (c == '-') = true
      · rw [if_pos hDash] at hOk
        cases hp : parseCanonicalNatChars rest with
        | none => rw [hp] at hOk; cases hOk
        | some mag =>
          rw [hp] at hOk
          dsimp only at hOk
          by_cases hBad : (mag == 0 || decide (mag > MAX_IJSON_SAFE_INT)) = true
          · rw [if_pos hBad] at hOk; cases hOk
          · rw [if_neg hBad] at hOk
            injection hOk with hEq
            subst hEq
            have hLe : mag ≤ MAX_IJSON_SAFE_INT := by
              by_cases hGt : mag > MAX_IJSON_SAFE_INT
              · have hD : decide (mag > MAX_IJSON_SAFE_INT) = true := decide_eq_true hGt
                simp [hD] at hBad
              · omega
            unfold MIN_IJSON_SAFE_INT MAX_IJSON_SAFE_INT at *
            simp only [Int.ofNat_eq_coe]
            omega
      · rw [if_neg hDash] at hOk
        cases hp : parseCanonicalNatChars (c :: rest) with
        | none => rw [hp] at hOk; cases hOk
        | some mag =>
          rw [hp] at hOk
          dsimp only at hOk
          by_cases hGt : mag > MAX_IJSON_SAFE_INT
          · rw [if_pos hGt] at hOk; cases hOk
          · rw [if_neg hGt] at hOk
            injection hOk with hEq
            subst hEq
            unfold MIN_IJSON_SAFE_INT MAX_IJSON_SAFE_INT at *
            simp only [Int.ofNat_eq_coe]
            omega
  · intro n hMin hMax
    unfold formatJcsInt parseStrictIJsonInt
    by_cases hNeg : n < 0
    · rw [if_pos hNeg]
      have hMagPos : 0 < n.natAbs := by omega
      have hMagLe : n.natAbs ≤ MAX_IJSON_SAFE_INT := by
        unfold MIN_IJSON_SAFE_INT MAX_IJSON_SAFE_INT at *
        omega
      have hList : ("-" ++ formatJcsNat n.natAbs).toList = '-' :: (formatJcsNat n.natAbs).toList := by
        rw [str_toList_append]; rfl
      rw [hList]
      dsimp only
      rw [if_pos (by decide : ('-' == '-') = true)]
      rw [parseCanonicalNatChars_formatJcsNat n.natAbs]
      dsimp only
      have hCond : (n.natAbs == 0 || decide (n.natAbs > MAX_IJSON_SAFE_INT)) = false := by
        have h1 : (n.natAbs == 0) = false := beq_false_of_ne (by omega)
        have h2 : decide (n.natAbs > MAX_IJSON_SAFE_INT) = false := decide_eq_false (by omega)
        simp [h1, h2]
      rw [if_neg (by simp [hCond])]
      congr 1
      simp only [Int.ofNat_eq_coe]
      omega
    · rw [if_neg hNeg]
      have hMagLe : n.natAbs ≤ MAX_IJSON_SAFE_INT := by
        unfold MAX_IJSON_SAFE_INT at *
        omega
      have hParsed := parseCanonicalNatChars_formatJcsNat n.natAbs
      have hNotNilAndNotDash : ∃ c cs, (formatJcsNat n.natAbs).toList = c :: cs ∧ c ≠ '-' := by
        cases hN : n.natAbs with
        | zero => exact ⟨'0', [], rfl, by decide⟩
        | succ m =>
          unfold formatJcsNat
          have hNe : (m + 1 == 0) = false := beq_false_of_ne (by omega)
          simp only [hNe, Bool.false_eq_true, ↓reduceIte]
          rcases posNatToDigitsAux_head_ne_zero (m + 2) (m + 1) [] (by omega) (by omega) with ⟨c, rest, hEq, _, hNeDash⟩
          exact ⟨c, rest, hEq, hNeDash⟩
      rcases hNotNilAndNotDash with ⟨c, cs, hFmt, hNeDash⟩
      rw [hFmt] at hParsed ⊢
      dsimp only
      have hNotDash : (c == '-') = false := beq_false_of_ne hNeDash
      rw [if_neg (by simp [hNotDash]), hParsed]
      dsimp only
      rw [if_neg (by omega)]
      congr 1
      simp only [Int.ofNat_eq_coe]
      omega
  · intro n₁ n₂ hNe hEq
    have hNatInj : ∀ a b : Nat, formatJcsNat a = formatJcsNat b → a = b := by
      intro a b hF
      have hp : parseCanonicalNatChars (formatJcsNat a).toList = parseCanonicalNatChars (formatJcsNat b).toList :=
        congrArg (fun s => parseCanonicalNatChars s.toList) hF
      rw [parseCanonicalNatChars_formatJcsNat a, parseCanonicalNatChars_formatJcsNat b] at hp
      injection hp
    have hNoDash : ∀ a : Nat, ∀ rest, (formatJcsNat a).toList ≠ '-' :: rest := by
      intro a rest hF
      cases a with
      | zero =>
        change ['0'] = '-' :: rest at hF
        cases hF
      | succ m =>
        unfold formatJcsNat at hF
        have hNe0 : (m + 1 == 0) = false := beq_false_of_ne (by omega)
        simp only [hNe0, Bool.false_eq_true, ↓reduceIte] at hF
        rcases posNatToDigitsAux_head_ne_zero (m + 2) (m + 1) [] (by omega) (by omega) with ⟨c, r, hEqC, _, hNeD⟩
        change posNatToDigitsAux (m + 2) (m + 1) [] = '-' :: rest at hF
        rw [hEqC] at hF
        exact hNeD (List.cons.inj hF).1
    unfold formatJcsInt at hEq
    by_cases h1 : n₁ < 0 <;> by_cases h2 : n₂ < 0
    · rw [if_pos h1, if_pos h2] at hEq
      have hL := congrArg String.toList hEq
      simp only [str_toList_append] at hL
      have hTail : (formatJcsNat n₁.natAbs).toList = (formatJcsNat n₂.natAbs).toList :=
        (List.cons.inj hL).2
      have hStr : formatJcsNat n₁.natAbs = formatJcsNat n₂.natAbs := by
        cases hf1 : formatJcsNat n₁.natAbs
        cases hf2 : formatJcsNat n₂.natAbs
        simp [hf1, hf2] at hTail
        rw [hTail]
      have hAbs := hNatInj n₁.natAbs n₂.natAbs hStr
      omega
    · rw [if_pos h1, if_neg h2] at hEq
      have hL := congrArg String.toList hEq
      simp only [str_toList_append] at hL
      exact hNoDash n₂.natAbs (formatJcsNat n₁.natAbs).toList hL.symm
    · rw [if_neg h1, if_pos h2] at hEq
      have hL := congrArg String.toList hEq
      simp only [str_toList_append] at hL
      exact hNoDash n₁.natAbs (formatJcsNat n₂.natAbs).toList hL
    · rw [if_neg h1, if_neg h2] at hEq
      have hAbs := hNatInj n₁.natAbs n₂.natAbs hEq
      omega

end WebMcpKernel.Types
