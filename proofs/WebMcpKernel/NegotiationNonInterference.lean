import WebMcpKernel.Types

/-!
# `WebMcpKernel.NegotiationNonInterference` — GAAP Gross Margin, Gross-List DoA Monotonicity,
# 1-Indexed Concession Decay, BATNA Zero-Oracle Non-Interference & Single-Spend Deal Compilation

Pure Lean 4 (`v4.20.0`, `Init` + `WebMcpKernel.Types` only — zero external dependencies) executable
commercial governance & Two-Brain negotiation reference monitor mirroring `src/verified_kernel.rs`
and `src/negotiation.rs` in `webmcp-gate v0.4.0`:

1. **True GAAP Gross-Margin Ceiling & Zero-Cost Guard (`RT-23`)**:
   `minAllowedNetUnitPriceGaap` enforces `minMarginBps < 10_000`, returns `1` for `cost = 0 ∧ m > 0`
   (`0` for `cost = 0 ∧ m = 0`), and computes exact `u128` ceiling
   `ceil((cost * 10_000) / (10_000 - minMarginBps))`.
2. **Full 4-Tier + Rejected Gross-List DoA Lattice (`RT-28`, `RT-41`)**:
   `classifyProposalDoaGross` classifies over `(discountBps, grossListDealMinor)` where
   `grossListDealMinor = listUnit * qty + tax`, proving unconditional 2D monotonicity so increasing
   a discount can **never** downgrade human Delegation-of-Authority (DoA) approval.
3. **1-Indexed `(10_000 - decayBps)` Concession Schedule (`RT-28`)**:
   `concessionCapForRound1Indexed` enforces `round >= 1`, performs `round - 1` decay steps with
   short-circuiting at `0`, and matches `(1000, 2000, r=2) = 800`.
4. **Zero-Oracle Stateful Two-Brain Arbiter & Goguen-Meseguer Non-Interference
   (`RT-03`, `RT-07`, `RT-24`, `RT-25`, `RT-26`, `RT-41`, `SOTA-08`)**:
   `decideAdvisorMoveStateful` enforces non-zero `ReservationLimit` (`unconfigured`/`0` fails closed),
   pinned `(sku, currencySpec)` invariance, `[minTaxBps, maxTaxBps]` corridor, strict
   `round = currentRound + 1` & `Buyer <-> Seller` alternation, non-unilateral/non-expired/matching
   `Accept`, conjunctive `AllOf` Give-Get & Seller `<= maxWarranty`, `roundRetryCount <= 3` lockout,
   and uniform opaque `.outsideAdmissibleEnvelope` rejections leaking **0 bits** of secret BATNA.
5. **Split-Key Bilateral Deal & `CartMandate` Compilation (`RT-04`, `RT-24`)**:
   `compileCounterSignedDeal` verifies opposite signed roles, distinct signer `kid`s,
   `accept.parentHash = some offer.proposalHash`, `accept.params = offer.params`, non-expiry,
   single-spend `!spentDeals.contains accept.proposalHash`, and `NegotiatedCommercialTerms` binding.
-/

namespace WebMcpKernel.NegotiationNonInterference

open WebMcpKernel.Types

/-!
## 1. True GAAP Gross-Margin Ceiling & Realized Margin (`RT-23`)
-/

/-- Minimal net unit price satisfying true GAAP gross margin
    `(net - cost) / net >= minMarginBps / 10_000` (`src/verified_kernel.rs::min_allowed_net_unit_price_gaap`, `RT-23`). -/
def minAllowedNetUnitPriceGaap (cost : UInt64) (minMarginBps : UInt16) :
    Except KernelErrorClass UInt64 :=
  if decide (minMarginBps.toNat ≥ BPS_DENOMINATOR) then
    .error .invalidPolicy
  else if cost == 0 then
    .ok (if decide (minMarginBps.toNat > 0) then 1 else 0)
  else
    let num := checkedMulU64ToU128 cost (UInt64.ofNat BPS_DENOMINATOR)
    let denom := BitVec.ofNat 128 (BPS_DENOMINATOR - minMarginBps.toNat)
    ceilDivU128ToU64 num denom

/-- Realized GAAP gross margin `floor((netUnit - cost) * 10_000 / netUnit)` in basis points
    (`src/verified_kernel.rs::realized_gaap_margin_bps`, `RT-23`). -/
def realizedGaapMarginBps (cost netUnit : UInt64) : Except KernelErrorClass UInt16 :=
  if decide (netUnit.toNat < cost.toNat) then
    .error .outsideAdmissibleEnvelope
  else if netUnit == 0 then
    .ok 0
  else
    let profit := UInt64.ofNat (netUnit.toNat - cost.toNat)
    let scaled := checkedMulU64ToU128 profit (UInt64.ofNat BPS_DENOMINATOR)
    .ok (UInt16.ofNat (scaled.toNat / netUnit.toNat))

/-- **Theorem 1 (`gaap_gross_margin_rejects_ge_10000`, `RT-23`)**:
    Any `minMarginBps >= 10_000` (`>= 100%` GAAP gross margin) is rejected fail-closed with `.invalidPolicy`. -/
theorem gaap_gross_margin_rejects_ge_10000 (cost : UInt64) (m : UInt16)
    (hGe : m.toNat ≥ BPS_DENOMINATOR) :
    minAllowedNetUnitPriceGaap cost m = .error .invalidPolicy := by
  unfold minAllowedNetUnitPriceGaap
  rw [if_pos (decide_eq_true hGe)]

/-- **Theorem 2 (`gaap_gross_margin_zero_cost_guard`, `RT-23`)**:
    When `cost = 0` and `m < 10_000`, `minAllowedNetUnitPriceGaap` returns `1` for any positive
    margin `m > 0` (blocking `$0` giveaways that yield `0` realized margin) and `0` when `m = 0`. -/
theorem gaap_gross_margin_zero_cost_guard (m : UInt16) (hM : m.toNat < BPS_DENOMINATOR) :
    minAllowedNetUnitPriceGaap 0 m = .ok (if decide (m.toNat > 0) then 1 else 0) := by
  unfold minAllowedNetUnitPriceGaap
  have hNotGe : decide (m.toNat ≥ BPS_DENOMINATOR) = false :=
    decide_eq_false (Nat.not_le_of_gt hM)
  rw [hNotGe]
  rfl

/-- **Theorem 3 (`gaap_gross_margin_concrete_vectors`, `RT-23`)**:
    Verifies exact GAAP ceiling benchmarks against `v0.3.0` cost-plus drift:
    - `cost = 100, m = 2000 (20%) -> 125` (not cost-plus `120`),
    - `cost = 100, m = 2500 (25%) -> 134` (since `1000000 / 7500 = 133.33 -> 134`). -/
theorem gaap_gross_margin_concrete_vectors :
    minAllowedNetUnitPriceGaap 100 2000 = .ok 125 ∧
    minAllowedNetUnitPriceGaap 100 2500 = .ok 134 ∧
    realizedGaapMarginBps 100 133 = .ok 2481 ∧
    realizedGaapMarginBps 100 134 = .ok 2537 :=
  ⟨rfl, rfl, rfl, rfl⟩

/-- **Theorem 4 (`gaap_gross_margin_sound_and_minimal`, `RT-23`)**:
    Whenever `m < 10_000` and `minAllowedNetUnitPriceGaap cost m = .ok minPrice`, a candidate
    `netUnit : UInt64` satisfies `netUnit >= minPrice` if and only if it satisfies the exact
    GAAP gross-margin inequality `netUnit * (10_000 - m) >= cost * 10_000` and zero-cost positivity
    `m > 0 -> netUnit > 0` (zero rounding undercut and zero over-rejection). -/
theorem gaap_gross_margin_sound_and_minimal
    (cost netUnit : UInt64) (m : UInt16)
    (hM : m.toNat < BPS_DENOMINATOR) (minPrice : UInt64)
    (hCeil : minAllowedNetUnitPriceGaap cost m = .ok minPrice) :
    netUnit.toNat ≥ minPrice.toNat ↔
      (netUnit.toNat * (BPS_DENOMINATOR - m.toNat) ≥ cost.toNat * BPS_DENOMINATOR ∧
       (m.toNat > 0 → netUnit.toNat > 0)) := by
  unfold minAllowedNetUnitPriceGaap at hCeil
  have hNotGe : ¬ (m.toNat ≥ BPS_DENOMINATOR) := Nat.not_le_of_gt hM
  have hDecF : decide (m.toNat ≥ BPS_DENOMINATOR) = false := decide_eq_false hNotGe
  rw [hDecF, if_neg Bool.false_ne_true] at hCeil
  cases Decidable.em ((cost == 0) = true) with
  | inl hCost0 =>
    rw [if_pos hCost0] at hCeil
    have hCostEq : cost = 0 := eq_of_beq hCost0
    have hCostNat : cost.toNat = 0 := by rw [hCostEq]; rfl
    injection hCeil with hMinEq
    rw [← hMinEq, hCostNat]
    cases Decidable.em (m.toNat > 0) with
    | inl hmPos =>
      rw [if_pos (decide_eq_true hmPos)]
      have hOne : (1 : UInt64).toNat = 1 := rfl
      rw [hOne]
      constructor
      · intro hGe1
        exact ⟨by omega, fun _ => by omega⟩
      · intro ⟨_, hPosImp⟩
        have hPos := hPosImp hmPos
        omega
    | inr hmPos =>
      rw [if_neg (fun h => hmPos (of_decide_eq_true h))]
      have hZero : (0 : UInt64).toNat = 0 := rfl
      rw [hZero]
      constructor
      · intro _
        exact ⟨by omega, fun h => False.elim (hmPos h)⟩
      · intro _
        omega
  | inr hCost0 =>
    rw [if_neg hCost0] at hCeil
    have hCostPos : cost.toNat > 0 := by
      cases hc : cost.toNat with
      | zero =>
        have hEq0 : cost = 0 := uint64_eq_of_toNat_eq cost 0 hc
        exact False.elim (hCost0 (beq_iff_eq.mpr hEq0))
      | succ _ => omega
    have hNumNat : (checkedMulU64ToU128 cost (UInt64.ofNat BPS_DENOMINATOR)).toNat =
        cost.toNat * BPS_DENOMINATOR := by
      rw [(checkedMulU64ToU128_exact cost (UInt64.ofNat BPS_DENOMINATOR)).1]
      have h10k : (UInt64.ofNat BPS_DENOMINATOR).toNat = BPS_DENOMINATOR := by decide
      rw [h10k]
    have hDenomLt : BPS_DENOMINATOR - m.toNat < 2 ^ 128 := by
      unfold BPS_DENOMINATOR at *; omega
    have hDenomNat : (BitVec.ofNat 128 (BPS_DENOMINATOR - m.toNat)).toNat =
        BPS_DENOMINATOR - m.toNat := by
      rw [BitVec.toNat_ofNat, Nat.mod_eq_of_lt hDenomLt]
    unfold ceilDivU128ToU64 at hCeil
    dsimp only at hCeil
    cases Decidable.em ((BitVec.ofNat 128 (BPS_DENOMINATOR - m.toNat)).toNat = 0) with
    | inl hd0 =>
      rw [if_pos hd0] at hCeil; cases hCeil
    | inr hd0 =>
      rw [if_neg hd0] at hCeil
      have hdPos : (BitVec.ofNat 128 (BPS_DENOMINATOR - m.toNat)).toNat > 0 :=
        Nat.pos_of_ne_zero hd0
      cases Decidable.em
          ((checkedMulU64ToU128 cost (UInt64.ofNat BPS_DENOMINATOR)).toNat +
            ((BitVec.ofNat 128 (BPS_DENOMINATOR - m.toNat)).toNat - 1) ≥ U128_MODULUS) with
      | inl hSum =>
        rw [if_pos hSum] at hCeil; cases hCeil
      | inr hSum =>
        rw [if_neg hSum] at hCeil
        cases Decidable.em
            (((checkedMulU64ToU128 cost (UInt64.ofNat BPS_DENOMINATOR)).toNat +
              ((BitVec.ofNat 128 (BPS_DENOMINATOR - m.toNat)).toNat - 1)) /
              (BitVec.ofNat 128 (BPS_DENOMINATOR - m.toNat)).toNat < UInt64.size) with
        | inr hQ =>
          rw [if_neg hQ] at hCeil; cases hCeil
        | inl hQ =>
          rw [if_pos hQ] at hCeil
          injection hCeil with hMinEq
          have hMinNat :
              minPrice.toNat =
                ((checkedMulU64ToU128 cost (UInt64.ofNat BPS_DENOMINATOR)).toNat +
                  ((BitVec.ofNat 128 (BPS_DENOMINATOR - m.toNat)).toNat - 1)) /
                  (BitVec.ofNat 128 (BPS_DENOMINATOR - m.toNat)).toNat := by
            rw [← hMinEq]
            exact uint64_toNat_ofNat_of_lt _ hQ
          have hIff :=
            ceilDiv_nat_iff
              (checkedMulU64ToU128 cost (UInt64.ofNat BPS_DENOMINATOR)).toNat
              (BitVec.ofNat 128 (BPS_DENOMINATOR - m.toNat)).toNat
              netUnit.toNat
              hdPos
          rw [← hMinNat, hNumNat, hDenomNat] at hIff
          constructor
          · intro hGe
            have hMulGe := hIff.mp hGe
            refine ⟨hMulGe, ?_⟩
            intro _
            cases hn : netUnit.toNat with
            | zero =>
              rw [hn, Nat.zero_mul] at hMulGe
              unfold BPS_DENOMINATOR at hMulGe
              omega
            | succ _ => omega
          · intro ⟨hMulGe, _⟩
            exact hIff.mpr hMulGe

/-- **Theorem 5 (`realized_gaap_margin_meets_floor`, `RT-23`)**:
    Whenever `netUnit >= minPrice` (from `minAllowedNetUnitPriceGaap cost m = .ok minPrice` with
    `m < 10_000`), `realizedGaapMarginBps cost netUnit` succeeds and returns `bps >= m`. -/
theorem realized_gaap_margin_meets_floor
    (cost netUnit : UInt64) (m : UInt16)
    (hM : m.toNat < BPS_DENOMINATOR) (minPrice : UInt64)
    (hCeil : minAllowedNetUnitPriceGaap cost m = .ok minPrice)
    (hAdmitted : netUnit.toNat ≥ minPrice.toNat) :
    ∃ bps, realizedGaapMarginBps cost netUnit = .ok bps ∧ bps.toNat ≥ m.toNat := by
  have ⟨hGaapIneq, hPosImp⟩ :=
    (gaap_gross_margin_sound_and_minimal cost netUnit m hM minPrice hCeil).mp hAdmitted
  have hCostLeNet : cost.toNat ≤ netUnit.toNat := by
    have hSubLe : BPS_DENOMINATOR - m.toNat ≤ BPS_DENOMINATOR := Nat.sub_le _ _
    have h1 : netUnit.toNat * (BPS_DENOMINATOR - m.toNat) ≤ netUnit.toNat * BPS_DENOMINATOR :=
      Nat.mul_le_mul_left netUnit.toNat hSubLe
    have h2 : cost.toNat * BPS_DENOMINATOR ≤ netUnit.toNat * BPS_DENOMINATOR :=
      Nat.le_trans hGaapIneq h1
    exact Nat.le_of_mul_le_mul_right h2 (by decide : 0 < BPS_DENOMINATOR)
  unfold realizedGaapMarginBps
  have hNotLt : decide (netUnit.toNat < cost.toNat) = false :=
    decide_eq_false (Nat.not_lt_of_ge hCostLeNet)
  rw [hNotLt, if_neg Bool.false_ne_true]
  cases Decidable.em ((netUnit == 0) = true) with
  | inl hNet0 =>
    rw [if_pos hNet0]
    have hNetNat0 : netUnit.toNat = 0 := by rw [eq_of_beq hNet0]; rfl
    have hm0 : m.toNat = 0 := by
      cases hm : m.toNat with
      | zero => rfl
      | succ k =>
        have hPos : netUnit.toNat > 0 := hPosImp (by rw [hm]; exact Nat.zero_lt_succ k)
        rw [hNetNat0] at hPos
        cases hPos
    refine ⟨0, rfl, ?_⟩
    rw [hm0]
    exact Nat.le_refl 0
  | inr hNet0 =>
    rw [if_neg hNet0]
    have hNetPos : netUnit.toNat > 0 := by
      cases hn : netUnit.toNat with
      | zero =>
        have hEq0 : netUnit = 0 := uint64_eq_of_toNat_eq netUnit 0 hn
        exact False.elim (hNet0 (beq_iff_eq.mpr hEq0))
      | succ k => exact Nat.zero_lt_succ k
    have hProfLt : netUnit.toNat - cost.toNat < UInt64.size :=
      Nat.lt_of_le_of_lt (Nat.sub_le _ _) netUnit.toBitVec.isLt
    have hProfNat : (UInt64.ofNat (netUnit.toNat - cost.toNat)).toNat = netUnit.toNat - cost.toNat :=
      uint64_toNat_ofNat_of_lt _ hProfLt
    have hScaledNat :
        (checkedMulU64ToU128 (UInt64.ofNat (netUnit.toNat - cost.toNat)) (UInt64.ofNat BPS_DENOMINATOR)).toNat =
          (netUnit.toNat - cost.toNat) * BPS_DENOMINATOR := by
      rw [(checkedMulU64ToU128_exact _ _).1, hProfNat]
      have h10k : (UInt64.ofNat BPS_DENOMINATOR).toNat = BPS_DENOMINATOR := by decide
      rw [h10k]
    have hQuotLe : ((netUnit.toNat - cost.toNat) * BPS_DENOMINATOR) / netUnit.toNat ≤ BPS_DENOMINATOR := by
      have hNumLe : (netUnit.toNat - cost.toNat) * BPS_DENOMINATOR ≤ BPS_DENOMINATOR * netUnit.toNat := by
        rw [Nat.mul_comm BPS_DENOMINATOR netUnit.toNat]
        exact Nat.mul_le_mul_right BPS_DENOMINATOR (Nat.sub_le _ _)
      have hDivLe := Nat.div_le_div_right (c := netUnit.toNat) hNumLe
      rw [Nat.mul_div_cancel _ hNetPos] at hDivLe
      exact hDivLe
    have hQuotLt16 : ((netUnit.toNat - cost.toNat) * BPS_DENOMINATOR) / netUnit.toNat < UInt16.size :=
      Nat.lt_of_le_of_lt hQuotLe (by decide : BPS_DENOMINATOR < UInt16.size)
    have hU16ToNat :
        (UInt16.ofNat (((checkedMulU64ToU128 (UInt64.ofNat (netUnit.toNat - cost.toNat)) (UInt64.ofNat BPS_DENOMINATOR)).toNat) / netUnit.toNat)).toNat =
          ((netUnit.toNat - cost.toNat) * BPS_DENOMINATOR) / netUnit.toNat := by
      rw [hScaledNat]
      change (BitVec.ofNat 16 (((netUnit.toNat - cost.toNat) * BPS_DENOMINATOR) / netUnit.toNat)).toNat = _
      rw [BitVec.toNat_ofNat]
      exact Nat.mod_eq_of_lt hQuotLt16
    refine ⟨_, rfl, ?_⟩
    rw [hU16ToNat]
    have hProdIneq : m.toNat * netUnit.toNat ≤ (netUnit.toNat - cost.toNat) * BPS_DENOMINATOR := by
      have hSubMul : (netUnit.toNat - cost.toNat) * BPS_DENOMINATOR =
          netUnit.toNat * BPS_DENOMINATOR - cost.toNat * BPS_DENOMINATOR :=
        Nat.sub_mul netUnit.toNat cost.toNat BPS_DENOMINATOR
      have hMulSub : netUnit.toNat * (BPS_DENOMINATOR - m.toNat) =
          netUnit.toNat * BPS_DENOMINATOR - netUnit.toNat * m.toNat :=
        Nat.mul_sub_left_distrib netUnit.toNat BPS_DENOMINATOR m.toNat
      rw [hMulSub] at hGaapIneq
      have hNetLe : netUnit.toNat * m.toNat ≤ netUnit.toNat * BPS_DENOMINATOR :=
        Nat.mul_le_mul_left netUnit.toNat (Nat.le_of_lt hM)
      have hSumLe : cost.toNat * BPS_DENOMINATOR + netUnit.toNat * m.toNat ≤ netUnit.toNat * BPS_DENOMINATOR := by
        have hAdd := Nat.add_le_add_right hGaapIneq (netUnit.toNat * m.toNat)
        rw [Nat.sub_add_cancel hNetLe] at hAdd
        exact hAdd
      have hSubLe2 : (netUnit.toNat * m.toNat + cost.toNat * BPS_DENOMINATOR) - cost.toNat * BPS_DENOMINATOR ≤
          netUnit.toNat * BPS_DENOMINATOR - cost.toNat * BPS_DENOMINATOR := by
        rw [Nat.add_comm (netUnit.toNat * m.toNat) (cost.toNat * BPS_DENOMINATOR)]
        exact Nat.sub_le_sub_right hSumLe (cost.toNat * BPS_DENOMINATOR)
      rw [Nat.add_sub_cancel] at hSubLe2
      rw [Nat.mul_comm m.toNat netUnit.toNat, hSubMul]
      exact hSubLe2
    have hDivMono := Nat.div_le_div_right (c := netUnit.toNat) hProdIneq
    rw [Nat.mul_div_cancel _ hNetPos] at hDivMono
    exact hDivMono

/-!
## 2. Full 4-Tier + Rejected Gross-List DoA Lattice (`RT-28`, `RT-41`)
-/

/-- Gross-list Delegation-of-Authority (DoA) policy thresholds (`src/verified_kernel.rs::KernelDoaPolicy`). -/
structure GrossDoaPolicy where
  maxAutonomousDiscountBps : UInt16
  maxSalesManagerDiscountBps : UInt16
  maxDirectorDiscountBps : UInt16
  maxCfoDiscountBps : UInt16
  maxAutonomousDealMinor : UInt64
  maxSalesManagerDealMinor : UInt64
  maxDirectorDealMinor : UInt64
  maxCfoDealMinor : UInt64
  deriving DecidableEq, Repr, Inhabited

/-- Validates non-decreasing tier ceilings (`autonomous <= manager <= director <= cfo <= 10_000`). -/
def GrossDoaPolicy.validate (p : GrossDoaPolicy) : Except KernelErrorClass Unit :=
  if decide (p.maxAutonomousDiscountBps.toNat > p.maxSalesManagerDiscountBps.toNat ∨
             p.maxSalesManagerDiscountBps.toNat > p.maxDirectorDiscountBps.toNat ∨
             p.maxDirectorDiscountBps.toNat > p.maxCfoDiscountBps.toNat ∨
             p.maxCfoDiscountBps.toNat > BPS_DENOMINATOR ∨
             p.maxAutonomousDealMinor.toNat > p.maxSalesManagerDealMinor.toNat ∨
             p.maxSalesManagerDealMinor.toNat > p.maxDirectorDealMinor.toNat ∨
             p.maxDirectorDealMinor.toNat > p.maxCfoDealMinor.toNat) then
    .error .invalidPolicy
  else
    .ok ()

/-- Classifies discount basis points into the 5-level `KernelDoaTier` lattice using nested prefix
    bounds (`src/verified_kernel.rs:575-591`). -/
def classifyDiscountTier (discountBps : UInt16) (p : GrossDoaPolicy) : KernelDoaTier :=
  let d := discountBps.toNat
  if decide (d > BPS_DENOMINATOR ∨ d > p.maxCfoDiscountBps.toNat) then
    .rejectedExceedsCap
  else if decide (d ≤ p.maxAutonomousDiscountBps.toNat ∧
                  d ≤ p.maxSalesManagerDiscountBps.toNat ∧
                  d ≤ p.maxDirectorDiscountBps.toNat) then
    .autonomous
  else if decide (d ≤ p.maxSalesManagerDiscountBps.toNat ∧
                  d ≤ p.maxDirectorDiscountBps.toNat) then
    .salesManager
  else if decide (d ≤ p.maxDirectorDiscountBps.toNat) then
    .director
  else
    .cfoOrVpFinance

/-- Classifies gross-list deal value (`listUnit * qty + tax`) into the 5-level `KernelDoaTier`
    lattice using nested prefix bounds (`src/verified_kernel.rs:593-608`). -/
def classifyGrossDealTier (grossListDealMinor : UInt64) (p : GrossDoaPolicy) : KernelDoaTier :=
  let g := grossListDealMinor.toNat
  if decide (g > p.maxCfoDealMinor.toNat) then
    .rejectedExceedsCap
  else if decide (g ≤ p.maxAutonomousDealMinor.toNat ∧
                  g ≤ p.maxSalesManagerDealMinor.toNat ∧
                  g ≤ p.maxDirectorDealMinor.toNat) then
    .autonomous
  else if decide (g ≤ p.maxSalesManagerDealMinor.toNat ∧
                  g ≤ p.maxDirectorDealMinor.toNat) then
    .salesManager
  else if decide (g ≤ p.maxDirectorDealMinor.toNat) then
    .director
  else
    .cfoOrVpFinance

/-- Lattice join (`max`) over `KernelDoaTier`. -/
def maxDoaTier (a b : KernelDoaTier) : KernelDoaTier :=
  if decide (a.toRank ≥ b.toRank) then a else b

/-- Classifies a commercial proposal over `(discountBps, grossListDealMinor)` into the full
    4-tier + rejected DoA lattice (`src/verified_kernel.rs::classify_gross_doa_tier`, `RT-28`, `RT-41`). -/
def classifyProposalDoaGross
    (discountBps : UInt16) (grossListDealMinor : UInt64) (p : GrossDoaPolicy) : KernelDoaTier :=
  maxDoaTier (classifyDiscountTier discountBps p) (classifyGrossDealTier grossListDealMinor p)

/-- Helper: every `KernelDoaTier.toRank` is bounded by `4`. -/
theorem kernelDoaTier_toRank_le_4 (t : KernelDoaTier) : t.toRank ≤ 4 := by
  cases t <;> decide

/-- Helper: `maxDoaTier` is jointly monotonic in `.toRank`. -/
theorem maxDoaTier_monotone (a₁ a₂ b₁ b₂ : KernelDoaTier)
    (ha : a₁.toRank ≤ a₂.toRank) (hb : b₁.toRank ≤ b₂.toRank) :
    (maxDoaTier a₁ b₁).toRank ≤ (maxDoaTier a₂ b₂).toRank := by
  unfold maxDoaTier
  cases Decidable.em (a₁.toRank ≥ b₁.toRank) with
  | inl h1 =>
    rw [if_pos (decide_eq_true h1)]
    cases Decidable.em (a₂.toRank ≥ b₂.toRank) with
    | inl h2 =>
      rw [if_pos (decide_eq_true h2)]
      exact ha
    | inr h2 =>
      rw [if_neg (fun hd => h2 (of_decide_eq_true hd))]
      exact Nat.le_trans ha (Nat.le_of_lt (Nat.lt_of_not_le h2))
  | inr h1 =>
    rw [if_neg (fun hd => h1 (of_decide_eq_true hd))]
    cases Decidable.em (a₂.toRank ≥ b₂.toRank) with
    | inl h2 =>
      rw [if_pos (decide_eq_true h2)]
      exact Nat.le_trans hb h2
    | inr h2 =>
      rw [if_neg (fun hd => h2 (of_decide_eq_true hd))]
      exact hb

/-- **Theorem 6 (`classify_discount_tier_monotone`, `RT-28`)**:
    `classifyDiscountTier` is unconditionally monotonic in `discountBps` for ANY `GrossDoaPolicy`
    (even before policy validation, thanks to nested prefix bounds). -/
theorem classify_discount_tier_monotone
    (d₁ d₂ : UInt16) (p : GrossDoaPolicy) (hLe : d₁.toNat ≤ d₂.toNat) :
    (classifyDiscountTier d₁ p).toRank ≤ (classifyDiscountTier d₂ p).toRank := by
  unfold classifyDiscountTier
  dsimp only
  cases Decidable.em (d₁.toNat > BPS_DENOMINATOR ∨ d₁.toNat > p.maxCfoDiscountBps.toNat) with
  | inl hRej1 =>
    have hRej2 : d₂.toNat > BPS_DENOMINATOR ∨ d₂.toNat > p.maxCfoDiscountBps.toNat :=
      match hRej1 with
      | Or.inl h => Or.inl (Nat.lt_of_lt_of_le h hLe)
      | Or.inr h => Or.inr (Nat.lt_of_lt_of_le h hLe)
    rw [if_pos (decide_eq_true hRej1), if_pos (decide_eq_true hRej2)]
    exact Nat.le_refl _
  | inr hRej1 =>
    rw [if_neg (fun hd => hRej1 (of_decide_eq_true hd))]
    cases Decidable.em (d₂.toNat > BPS_DENOMINATOR ∨ d₂.toNat > p.maxCfoDiscountBps.toNat) with
    | inl hRej2 =>
      rw [if_pos (decide_eq_true hRej2)]
      exact kernelDoaTier_toRank_le_4 _
    | inr hRej2 =>
      rw [if_neg (fun hd => hRej2 (of_decide_eq_true hd))]
      cases Decidable.em (d₂.toNat ≤ p.maxAutonomousDiscountBps.toNat ∧
          d₂.toNat ≤ p.maxSalesManagerDiscountBps.toNat ∧
          d₂.toNat ≤ p.maxDirectorDiscountBps.toNat) with
      | inl hAuto2 =>
        have hAuto1 : d₁.toNat ≤ p.maxAutonomousDiscountBps.toNat ∧
            d₁.toNat ≤ p.maxSalesManagerDiscountBps.toNat ∧
            d₁.toNat ≤ p.maxDirectorDiscountBps.toNat :=
          ⟨Nat.le_trans hLe hAuto2.1, Nat.le_trans hLe hAuto2.2.1, Nat.le_trans hLe hAuto2.2.2⟩
        rw [if_pos (decide_eq_true hAuto1), if_pos (decide_eq_true hAuto2)]
        exact Nat.le_refl _
      | inr hAuto2 =>
        rw [if_neg (fun hd => hAuto2 (of_decide_eq_true hd))]
        cases Decidable.em (d₁.toNat ≤ p.maxAutonomousDiscountBps.toNat ∧
            d₁.toNat ≤ p.maxSalesManagerDiscountBps.toNat ∧
            d₁.toNat ≤ p.maxDirectorDiscountBps.toNat) with
        | inl hAuto1 =>
          rw [if_pos (decide_eq_true hAuto1)]
          exact Nat.zero_le _
        | inr hAuto1 =>
          rw [if_neg (fun hd => hAuto1 (of_decide_eq_true hd))]
          cases Decidable.em (d₂.toNat ≤ p.maxSalesManagerDiscountBps.toNat ∧
              d₂.toNat ≤ p.maxDirectorDiscountBps.toNat) with
          | inl hMgr2 =>
            have hMgr1 : d₁.toNat ≤ p.maxSalesManagerDiscountBps.toNat ∧
                d₁.toNat ≤ p.maxDirectorDiscountBps.toNat :=
              ⟨Nat.le_trans hLe hMgr2.1, Nat.le_trans hLe hMgr2.2⟩
            rw [if_pos (decide_eq_true hMgr1), if_pos (decide_eq_true hMgr2)]
            exact Nat.le_refl _
          | inr hMgr2 =>
            rw [if_neg (fun hd => hMgr2 (of_decide_eq_true hd))]
            cases Decidable.em (d₁.toNat ≤ p.maxSalesManagerDiscountBps.toNat ∧
                d₁.toNat ≤ p.maxDirectorDiscountBps.toNat) with
            | inl hMgr1 =>
              rw [if_pos (decide_eq_true hMgr1)]
              cases Decidable.em (d₂.toNat ≤ p.maxDirectorDiscountBps.toNat) with
              | inl hDir2 => rw [if_pos (decide_eq_true hDir2)]; decide
              | inr hDir2 => rw [if_neg (fun hd => hDir2 (of_decide_eq_true hd))]; decide
            | inr hMgr1 =>
              rw [if_neg (fun hd => hMgr1 (of_decide_eq_true hd))]
              cases Decidable.em (d₂.toNat ≤ p.maxDirectorDiscountBps.toNat) with
              | inl hDir2 =>
                have hDir1 : d₁.toNat ≤ p.maxDirectorDiscountBps.toNat := Nat.le_trans hLe hDir2
                rw [if_pos (decide_eq_true hDir1), if_pos (decide_eq_true hDir2)]
                exact Nat.le_refl _
              | inr hDir2 =>
                rw [if_neg (fun hd => hDir2 (of_decide_eq_true hd))]
                cases Decidable.em (d₁.toNat ≤ p.maxDirectorDiscountBps.toNat) with
                | inl hDir1 => rw [if_pos (decide_eq_true hDir1)]; decide
                | inr hDir1 => rw [if_neg (fun hd => hDir1 (of_decide_eq_true hd))]; decide

/-- **Theorem 7 (`classify_gross_deal_tier_monotone`, `RT-28`)**:
    `classifyGrossDealTier` is unconditionally monotonic in `grossListDealMinor` for ANY `GrossDoaPolicy`. -/
theorem classify_gross_deal_tier_monotone
    (g₁ g₂ : UInt64) (p : GrossDoaPolicy) (hLe : g₁.toNat ≤ g₂.toNat) :
    (classifyGrossDealTier g₁ p).toRank ≤ (classifyGrossDealTier g₂ p).toRank := by
  unfold classifyGrossDealTier
  dsimp only
  cases Decidable.em (g₁.toNat > p.maxCfoDealMinor.toNat) with
  | inl hRej1 =>
    have hRej2 : g₂.toNat > p.maxCfoDealMinor.toNat := Nat.lt_of_lt_of_le hRej1 hLe
    rw [if_pos (decide_eq_true hRej1), if_pos (decide_eq_true hRej2)]
    exact Nat.le_refl _
  | inr hRej1 =>
    rw [if_neg (fun hd => hRej1 (of_decide_eq_true hd))]
    cases Decidable.em (g₂.toNat > p.maxCfoDealMinor.toNat) with
    | inl hRej2 =>
      rw [if_pos (decide_eq_true hRej2)]
      exact kernelDoaTier_toRank_le_4 _
    | inr hRej2 =>
      rw [if_neg (fun hd => hRej2 (of_decide_eq_true hd))]
      cases Decidable.em (g₂.toNat ≤ p.maxAutonomousDealMinor.toNat ∧
          g₂.toNat ≤ p.maxSalesManagerDealMinor.toNat ∧
          g₂.toNat ≤ p.maxDirectorDealMinor.toNat) with
      | inl hAuto2 =>
        have hAuto1 : g₁.toNat ≤ p.maxAutonomousDealMinor.toNat ∧
            g₁.toNat ≤ p.maxSalesManagerDealMinor.toNat ∧
            g₁.toNat ≤ p.maxDirectorDealMinor.toNat :=
          ⟨Nat.le_trans hLe hAuto2.1, Nat.le_trans hLe hAuto2.2.1, Nat.le_trans hLe hAuto2.2.2⟩
        rw [if_pos (decide_eq_true hAuto1), if_pos (decide_eq_true hAuto2)]
        exact Nat.le_refl _
      | inr hAuto2 =>
        rw [if_neg (fun hd => hAuto2 (of_decide_eq_true hd))]
        cases Decidable.em (g₁.toNat ≤ p.maxAutonomousDealMinor.toNat ∧
            g₁.toNat ≤ p.maxSalesManagerDealMinor.toNat ∧
            g₁.toNat ≤ p.maxDirectorDealMinor.toNat) with
        | inl hAuto1 =>
          rw [if_pos (decide_eq_true hAuto1)]
          exact Nat.zero_le _
        | inr hAuto1 =>
          rw [if_neg (fun hd => hAuto1 (of_decide_eq_true hd))]
          cases Decidable.em (g₂.toNat ≤ p.maxSalesManagerDealMinor.toNat ∧
              g₂.toNat ≤ p.maxDirectorDealMinor.toNat) with
          | inl hMgr2 =>
            have hMgr1 : g₁.toNat ≤ p.maxSalesManagerDealMinor.toNat ∧
                g₁.toNat ≤ p.maxDirectorDealMinor.toNat :=
              ⟨Nat.le_trans hLe hMgr2.1, Nat.le_trans hLe hMgr2.2⟩
            rw [if_pos (decide_eq_true hMgr1), if_pos (decide_eq_true hMgr2)]
            exact Nat.le_refl _
          | inr hMgr2 =>
            rw [if_neg (fun hd => hMgr2 (of_decide_eq_true hd))]
            cases Decidable.em (g₁.toNat ≤ p.maxSalesManagerDealMinor.toNat ∧
                g₁.toNat ≤ p.maxDirectorDealMinor.toNat) with
            | inl hMgr1 =>
              rw [if_pos (decide_eq_true hMgr1)]
              cases Decidable.em (g₂.toNat ≤ p.maxDirectorDealMinor.toNat) with
              | inl hDir2 => rw [if_pos (decide_eq_true hDir2)]; decide
              | inr hDir2 => rw [if_neg (fun hd => hDir2 (of_decide_eq_true hd))]; decide
            | inr hMgr1 =>
              rw [if_neg (fun hd => hMgr1 (of_decide_eq_true hd))]
              cases Decidable.em (g₂.toNat ≤ p.maxDirectorDealMinor.toNat) with
              | inl hDir2 =>
                have hDir1 : g₁.toNat ≤ p.maxDirectorDealMinor.toNat := Nat.le_trans hLe hDir2
                rw [if_pos (decide_eq_true hDir1), if_pos (decide_eq_true hDir2)]
                exact Nat.le_refl _
              | inr hDir2 =>
                rw [if_neg (fun hd => hDir2 (of_decide_eq_true hd))]
                cases Decidable.em (g₁.toNat ≤ p.maxDirectorDealMinor.toNat) with
                | inl hDir1 => rw [if_pos (decide_eq_true hDir1)]; decide
                | inr hDir1 => rw [if_neg (fun hd => hDir1 (of_decide_eq_true hd))]; decide

/-- **Theorem 8 (`gross_deal_doa_full_4tier_monotone`, `RT-28`, `RT-41`)**:
    Across the complete 5-level `KernelDoaTier` lattice (`autonomous < salesManager < director <
    cfoOrVpFinance < rejectedExceedsCap`), `classifyProposalDoaGross` is jointly monotonic in both
    `discountBps` and `grossListDealMinor`: increasing a discount or gross deal size can NEVER
    downgrade a required HITL approval tier! -/
theorem gross_deal_doa_full_4tier_monotone
    (d₁ d₂ : UInt16) (g₁ g₂ : UInt64) (p : GrossDoaPolicy)
    (hDisc : d₁.toNat ≤ d₂.toNat) (hGross : g₁.toNat ≤ g₂.toNat) :
    (classifyProposalDoaGross d₁ g₁ p).toRank ≤ (classifyProposalDoaGross d₂ g₂ p).toRank :=
  maxDoaTier_monotone _ _ _ _
    (classify_discount_tier_monotone d₁ d₂ p hDisc)
    (classify_gross_deal_tier_monotone g₁ g₂ p hGross)

/-- **Theorem 9 (`discount_never_downgrades_fixed_list_deal_rt28`, `RT-28`)**:
    Because `grossListDealMinor = listUnit * qty + tax` is invariant under `discountBps`, granting a
    larger discount `d₂ >= d₁` on a `$550.00` (`55_000` cent) list deal (`> 50_000` autonomous cap)
    NEVER downgrades `.salesManager` back to `.autonomous` (closing the `v0.3.0` post-discount
    `$495.00` DoA downgrade bypass!). -/
theorem discount_never_downgrades_fixed_list_deal_rt28
    (listUnit qty tax gross : UInt64) (d₁ d₂ : UInt16) (p : GrossDoaPolicy)
    (_hGross : grossDealMinorChecked listUnit qty tax = .ok gross)
    (hDisc : d₁.toNat ≤ d₂.toNat) :
    (classifyProposalDoaGross d₁ gross p).toRank ≤ (classifyProposalDoaGross d₂ gross p).toRank ∧
    let samplePol : GrossDoaPolicy := {
      maxAutonomousDiscountBps := 500
      maxSalesManagerDiscountBps := 1500
      maxDirectorDiscountBps := 2500
      maxCfoDiscountBps := 4000
      maxAutonomousDealMinor := 50000
      maxSalesManagerDealMinor := 200000
      maxDirectorDealMinor := 800000
      maxCfoDealMinor := 5000000
    }
    classifyProposalDoaGross 0 55000 samplePol = .salesManager ∧
    classifyProposalDoaGross 1000 55000 samplePol = .salesManager := by
  refine ⟨gross_deal_doa_full_4tier_monotone d₁ d₂ gross gross p hDisc (Nat.le_refl _), rfl, rfl⟩

/-!
## 3. 1-Indexed `(10_000 - decayBps)` Concession Cap Schedule (`RT-28`)
-/

/-- Single-step integer retention `(cap * retain) / 10_000`. -/
def decayStepOnce (retain cap : Nat) : Nat :=
  (cap * retain) / BPS_DENOMINATOR

/-- Iterated concession-decay loop with early `cap == 0` termination (`<= 10_000` active steps
    even for `UInt32.MAX`, matching `src/verified_kernel.rs::concession_cap_for_round_1indexed`). -/
def decayConcessionSteps (retain : Nat) (steps : Nat) (cap : Nat) : Nat :=
  match steps with
  | .zero => cap
  | .succ rem =>
    if cap == 0 then 0 else decayConcessionSteps retain rem (decayStepOnce retain cap)

/-- 1-indexed monotonically non-increasing concession cap schedule (`RT-28`):
    - Rejects `round == 0`, `initialCapBps > 10_000`, or `decayBps > 10_000` with `.invalidPolicy`.
    - Returns `initialCapBps` at `round == 1`, and applies `round - 1` steps of
      `(cap * (10_000 - decayBps)) / 10_000` for `round >= 2`. -/
def concessionCapForRound1Indexed
    (initialCapBps decayBps : UInt16) (round : UInt32) : Except KernelErrorClass UInt16 :=
  if round == 0 || decide (initialCapBps.toNat > BPS_DENOMINATOR) ||
     decide (decayBps.toNat > BPS_DENOMINATOR) then
    .error .invalidPolicy
  else
    let steps := round.toNat - 1
    if steps == 0 || decayBps == 0 || initialCapBps == 0 then
      .ok initialCapBps
    else if decayBps.toNat == BPS_DENOMINATOR then
      .ok 0
    else
      let retain := BPS_DENOMINATOR - decayBps.toNat
      .ok (UInt16.ofNat (decayConcessionSteps retain steps initialCapBps.toNat))

/-- Helper: `decayConcessionSteps` from `0` stays `0` for all `steps`. -/
theorem decayConcessionSteps_zero (retain steps : Nat) :
    decayConcessionSteps retain steps 0 = 0 := by
  induction steps with
  | zero => rfl
  | succ _ _ => rfl

/-- Helper: `decayConcessionSteps retain (steps + 1) cap = decayStepOnce retain (decayConcessionSteps retain steps cap)`. -/
theorem decayConcessionSteps_tail (retain steps cap : Nat) :
    decayConcessionSteps retain (steps + 1) cap =
      decayStepOnce retain (decayConcessionSteps retain steps cap) := by
  induction steps generalizing cap with
  | zero =>
    cases cap with
    | zero =>
      change 0 = (0 * retain) / BPS_DENOMINATOR
      rw [Nat.zero_mul]
      rfl
    | succ c => rfl
  | succ s ih =>
    cases cap with
    | zero =>
      change 0 = (0 * retain) / BPS_DENOMINATOR
      rw [Nat.zero_mul]
      rfl
    | succ c =>
      exact ih (decayStepOnce retain (c + 1))

/-- Helper: when `retain <= 10_000`, `decayStepOnce retain x <= x`. -/
theorem decayStepOnce_le (retain x : Nat) (hRet : retain ≤ BPS_DENOMINATOR) :
    decayStepOnce retain x ≤ x := by
  unfold decayStepOnce
  have hMul : x * retain ≤ x * BPS_DENOMINATOR := Nat.mul_le_mul_left x hRet
  have hDiv : (x * retain) / BPS_DENOMINATOR ≤ (x * BPS_DENOMINATOR) / BPS_DENOMINATOR :=
    Nat.div_le_div_right hMul
  rw [Nat.mul_div_cancel x (by decide : 0 < BPS_DENOMINATOR)] at hDiv
  exact hDiv

/-- Helper: `decayConcessionSteps` is monotonically non-increasing in `steps` when `retain <= 10_000`. -/
theorem decayConcessionSteps_monotone
    (retain s₁ s₂ cap : Nat) (hRet : retain ≤ BPS_DENOMINATOR) (hLe : s₁ ≤ s₂) :
    decayConcessionSteps retain s₂ cap ≤ decayConcessionSteps retain s₁ cap := by
  induction s₂ with
  | zero =>
    have hs1 : s₁ = 0 := Nat.eq_zero_of_le_zero hLe
    rw [hs1]
    exact Nat.le_refl _
  | succ k ih =>
    cases Nat.eq_or_lt_of_le hLe with
    | inl hEq =>
      rw [hEq]
      exact Nat.le_refl _
    | inr hLt =>
      have hLeK : s₁ ≤ k := Nat.le_of_lt_succ hLt
      rw [decayConcessionSteps_tail]
      exact Nat.le_trans
        (decayStepOnce_le retain (decayConcessionSteps retain k cap) hRet)
        (ih hLeK)

/-- Helper: when `retain = 10_000`, `decayConcessionSteps 10_000 steps cap = cap`. -/
theorem decayConcessionSteps_retain_full (steps cap : Nat) :
    decayConcessionSteps BPS_DENOMINATOR steps cap = cap := by
  induction steps with
  | zero => rfl
  | succ k ih =>
    rw [decayConcessionSteps_tail, ih]
    unfold decayStepOnce
    exact Nat.mul_div_cancel cap (by decide : 0 < BPS_DENOMINATOR)

/-- Helper: when `retain = 0` and `steps >= 1`, `decayConcessionSteps 0 steps cap = 0`. -/
theorem decayConcessionSteps_retain_zero (steps cap : Nat) (hPos : steps ≥ 1) :
    decayConcessionSteps 0 steps cap = 0 := by
  cases steps with
  | zero => cases hPos
  | succ k =>
    unfold decayConcessionSteps
    cases Decidable.em ((cap == 0) = true) with
    | inl hc => rw [if_pos hc]
    | inr hc =>
      rw [if_neg hc]
      have hStep0 : decayStepOnce 0 cap = 0 := by
        unfold decayStepOnce
        rw [Nat.mul_zero, Nat.zero_div]
      rw [hStep0]
      exact decayConcessionSteps_zero 0 k

/-- Helper: `Bool.or` case decomposition without `Quot.sound`. -/
theorem bool_or_true {a b : Bool} (h : (a || b) = true) : a = true ∨ b = true := by
  cases a with
  | true => exact Or.inl rfl
  | false => exact Or.inr h

/-- Helper: for valid inputs (`1 <= round`, `cap <= 10_000`, `decay <= 10_000`),
    `concessionCapForRound1Indexed` always succeeds with exact value
    `decayConcessionSteps (10_000 - decay) (round - 1) cap`. -/
theorem concessionCapForRound1Indexed_eval
    (cap decay : UInt16) (round : UInt32)
    (hRound : round.toNat ≥ 1)
    (hCap : cap.toNat ≤ BPS_DENOMINATOR)
    (hDecay : decay.toNat ≤ BPS_DENOMINATOR) :
    ∃ out : UInt16,
      concessionCapForRound1Indexed cap decay round = .ok out ∧
      out.toNat = decayConcessionSteps (BPS_DENOMINATOR - decay.toNat) (round.toNat - 1) cap.toNat := by
  dsimp only [concessionCapForRound1Indexed]
  have hC : decide (cap.toNat > BPS_DENOMINATOR) = false :=
    decide_eq_false (Nat.not_lt_of_ge hCap)
  have hD : decide (decay.toNat > BPS_DENOMINATOR) = false :=
    decide_eq_false (Nat.not_lt_of_ge hDecay)
  have hNotGuard :
      ¬ ((round == 0 || decide (cap.toNat > BPS_DENOMINATOR) ||
          decide (decay.toNat > BPS_DENOMINATOR)) = true) := by
    change ¬ ((decide (round = 0) || decide (cap.toNat > BPS_DENOMINATOR) ||
        decide (decay.toNat > BPS_DENOMINATOR)) = true)
    intro hG
    cases bool_or_true hG with
    | inl hLeft =>
      cases bool_or_true hLeft with
      | inl h1 =>
        have hEq : round = 0 := of_decide_eq_true h1
        rw [hEq] at hRound
        cases hRound
      | inr h2 => rw [hC] at h2; cases h2
    | inr h3 => rw [hD] at h3; cases h3
  rw [if_neg hNotGuard]
  cases Decidable.em ((round.toNat - 1 == 0 || decay == 0 || cap == 0) = true) with
  | inl hFast =>
    rw [if_pos hFast]
    refine ⟨cap, rfl, ?_⟩
    cases hs : round.toNat - 1 with
    | zero => rfl
    | succ m =>
      cases Decidable.em (decay = 0) with
      | inl hd0 =>
        have hdNat : decay.toNat = 0 := by rw [hd0]; rfl
        rw [hdNat, Nat.sub_zero, decayConcessionSteps_retain_full]
      | inr hd0 =>
        cases Decidable.em (cap = 0) with
        | inl hc0 =>
          have hcNat : cap.toNat = 0 := by rw [hc0]; rfl
          rw [hcNat, decayConcessionSteps_zero]
        | inr hc0 =>
          have h1F : (Nat.succ m == 0) = false := rfl
          have h2F : (decay == 0) = false := decide_eq_false hd0
          have h3F : (cap == 0) = false := decide_eq_false hc0
          rw [hs] at hFast
          cases bool_or_true hFast with
          | inl hLeft =>
            cases bool_or_true hLeft with
            | inl hA => rw [h1F] at hA; cases hA
            | inr hB => rw [h2F] at hB; cases hB
          | inr hC2 => rw [h3F] at hC2; cases hC2
  | inr hFast =>
    rw [if_neg hFast]
    have hFastF : (round.toNat - 1 == 0 || decay == 0 || cap == 0) = false :=
      Bool.eq_false_iff.mpr hFast
    have ⟨h12, _⟩ := Bool.or_eq_false_iff.mp hFastF
    have ⟨hsFalse, _⟩ := Bool.or_eq_false_iff.mp h12
    have hsPos : round.toNat - 1 ≥ 1 := by
      cases hs : round.toNat - 1 with
      | zero => rw [hs] at hsFalse; cases hsFalse
      | succ m => exact Nat.zero_lt_succ m
    cases Decidable.em ((decay.toNat == BPS_DENOMINATOR) = true) with
    | inl hFullDecay =>
      rw [if_pos hFullDecay]
      have hdEq : decay.toNat = BPS_DENOMINATOR := of_decide_eq_true hFullDecay
      refine ⟨0, rfl, ?_⟩
      rw [hdEq, Nat.sub_self, decayConcessionSteps_retain_zero _ _ hsPos]
      rfl
    | inr hFullDecay =>
      rw [if_neg hFullDecay]
      have hValLe : decayConcessionSteps (BPS_DENOMINATOR - decay.toNat) (round.toNat - 1) cap.toNat ≤ cap.toNat :=
        decayConcessionSteps_monotone (BPS_DENOMINATOR - decay.toNat) 0 (round.toNat - 1) cap.toNat
          (Nat.sub_le _ _) (Nat.zero_le _)
      have hValLt16 : decayConcessionSteps (BPS_DENOMINATOR - decay.toNat) (round.toNat - 1) cap.toNat < UInt16.size :=
        Nat.lt_of_le_of_lt (Nat.le_trans hValLe hCap) (by decide : BPS_DENOMINATOR < UInt16.size)
      refine ⟨UInt16.ofNat (decayConcessionSteps (BPS_DENOMINATOR - decay.toNat) (round.toNat - 1) cap.toNat), rfl, ?_⟩
      change (BitVec.ofNat 16 _).toNat = _
      rw [BitVec.toNat_ofNat]
      exact Nat.mod_eq_of_lt hValLt16

/-- **Theorem 10 (`concession_decay_round_zero_rejected`, `RT-28`)**:
    Round `0` is rejected fail-closed with `.invalidPolicy` (rounds are strictly 1-indexed). -/
theorem concession_decay_round_zero_rejected (cap decay : UInt16) :
    concessionCapForRound1Indexed cap decay 0 = .error .invalidPolicy :=
  rfl

/-- **Theorem 11 (`concession_decay_round_one_eq_initial`, `RT-28`)**:
    At opening round `1`, `concessionCapForRound1Indexed cap decay 1 = .ok cap` (`0` decay steps). -/
theorem concession_decay_round_one_eq_initial
    (cap decay : UInt16)
    (hCap : cap.toNat ≤ BPS_DENOMINATOR)
    (hDecay : decay.toNat ≤ BPS_DENOMINATOR) :
    concessionCapForRound1Indexed cap decay 1 = .ok cap := by
  have ⟨out, hOk, hNat⟩ := concessionCapForRound1Indexed_eval cap decay 1 (by decide) hCap hDecay
  have hEq : out = cap := UInt16.eq_of_toBitVec_eq (BitVec.eq_of_toNat_eq hNat)
  rw [hEq] at hOk
  exact hOk

/-- **Theorem 12 (`concession_decay_1indexed_monotone_and_matches_800`, `RT-28`)**:
    For all `1 <= r₁ <= r₂` and `cap, decay <= 10_000`, `concessionCapForRound1Indexed` succeeds,
    is monotonically non-increasing (`c₂ <= c₁ <= cap`), and evaluates `(1000, 2000, r=2) = 800`. -/
theorem concession_decay_1indexed_monotone_and_matches_800
    (cap decay : UInt16) (r₁ r₂ : UInt32)
    (hCap : cap.toNat ≤ BPS_DENOMINATOR)
    (hDecay : decay.toNat ≤ BPS_DENOMINATOR)
    (hR1 : r₁.toNat ≥ 1)
    (hLe : r₁.toNat ≤ r₂.toNat) :
    concessionCapForRound1Indexed 1000 2000 1 = .ok 1000 ∧
    concessionCapForRound1Indexed 1000 2000 2 = .ok 800 ∧
    concessionCapForRound1Indexed 1000 2000 3 = .ok 640 ∧
    ∃ c₁ c₂ : UInt16,
      concessionCapForRound1Indexed cap decay r₁ = .ok c₁ ∧
      concessionCapForRound1Indexed cap decay r₂ = .ok c₂ ∧
      c₂.toNat ≤ c₁.toNat ∧
      c₁.toNat ≤ cap.toNat := by
  have hR2 : r₂.toNat ≥ 1 := Nat.le_trans hR1 hLe
  have ⟨c₁, hOk1, hNat1⟩ := concessionCapForRound1Indexed_eval cap decay r₁ hR1 hCap hDecay
  have ⟨c₂, hOk2, hNat2⟩ := concessionCapForRound1Indexed_eval cap decay r₂ hR2 hCap hDecay
  have hStepLe : r₁.toNat - 1 ≤ r₂.toNat - 1 := Nat.sub_le_sub_right hLe 1
  have hMono21 : c₂.toNat ≤ c₁.toNat := by
    rw [hNat1, hNat2]
    exact decayConcessionSteps_monotone (BPS_DENOMINATOR - decay.toNat)
      (r₁.toNat - 1) (r₂.toNat - 1) cap.toNat (Nat.sub_le _ _) hStepLe
  have hMono10 : c₁.toNat ≤ cap.toNat := by
    rw [hNat1]
    exact decayConcessionSteps_monotone (BPS_DENOMINATOR - decay.toNat)
      0 (r₁.toNat - 1) cap.toNat (Nat.sub_le _ _) (Nat.zero_le _)
  exact ⟨rfl, rfl, rfl, ⟨c₁, c₂, hOk1, hOk2, hMono21, hMono10⟩⟩

/-- **Theorem 13 (`concession_decay_1indexed_matches_rust`, `RT-28`)**:
    Alias matching Section 3.2 & Section 6 traceability table. -/
theorem concession_decay_1indexed_matches_rust
    (cap decay : UInt16) (r₁ r₂ : UInt32)
    (hCap : cap.toNat ≤ BPS_DENOMINATOR)
    (hDecay : decay.toNat ≤ BPS_DENOMINATOR)
    (hR1 : r₁.toNat ≥ 1)
    (hLe : r₁.toNat ≤ r₂.toNat) :
    concessionCapForRound1Indexed 1000 2000 2 = .ok 800 ∧
    ∃ c₁ c₂ : UInt16,
      concessionCapForRound1Indexed cap decay r₁ = .ok c₁ ∧
      concessionCapForRound1Indexed cap decay r₂ = .ok c₂ ∧
      c₂.toNat ≤ c₁.toNat := by
  have h := concession_decay_1indexed_monotone_and_matches_800 cap decay r₁ r₂ hCap hDecay hR1 hLe
  rcases h.2.2.2 with ⟨c₁, c₂, h1, h2, hle, _⟩
  exact ⟨h.2.1, ⟨c₁, c₂, h1, h2, hle⟩⟩

/-!
## 4. Stateful Zero-Oracle Negotiation Reference Monitor & BATNA Non-Interference
      (`RT-03`, `RT-07`, `RT-24`, `RT-25`, `RT-26`, `RT-41`, `SOTA-08`)
-/

/-- Maximum rejected advisor move attempts within a single round before locking the session into
    `.walkedAway` (`src/negotiation.rs::MAX_ADVISOR_RETRIES_PER_ROUND`, `RT-26`). -/
abbrev MAX_ADVISOR_RETRIES_PER_ROUND : Nat := 3

/-- Bilateral negotiation principal role. -/
inductive NegotiationRole where
  | buyer
  | seller
  deriving DecidableEq, Repr, Inhabited

/-- Opposite counterparty role (`buyer <-> seller`). -/
def NegotiationRole.opposite : NegotiationRole → NegotiationRole
  | .buyer  => .seller
  | .seller => .buyer

/-- Logical combinator for multi-condition Give-Get commercial reciprocity rules (`RT-24`). -/
inductive GiveGetCombinator where
  | allOf
  | anyOf
  deriving DecidableEq, Repr, Inhabited

/-- Multi-attribute commercial parameter vector (`src/negotiation.rs::NegotiationParameterVector`). -/
structure NegotiationParams where
  sku : String
  currency : CurrencySpec
  listUnitMinor : UInt64
  discountBps : UInt16
  netUnitMinor : UInt64
  quantity : UInt64
  taxMinor : UInt64
  paymentNetDays : UInt16
  deliverySlaDays : UInt16
  warrantyMonths : UInt16
  deriving DecidableEq, Repr, Inhabited

/-- Give-Get reciprocity rule supporting conjunctive `allOf` default and Seller-favorable
    `requiredMaxWarrantyMonths` (`params.warrantyMonths <= maxW`, `RT-24`). -/
structure GiveGetPolicyRule where
  triggerMinDiscountBps : UInt16
  combinator : GiveGetCombinator
  requiredMinQty : Option UInt64
  requiredMaxNetDays : Option UInt16
  requiredMaxWarrantyMonths : Option UInt16
  deriving DecidableEq, Repr, Inhabited

/-- Evaluates a single `GiveGetPolicyRule` against `params` (`src/negotiation.rs:567-585`, `RT-24`). -/
def GiveGetPolicyRule.isSatisfiedBy (rule : GiveGetPolicyRule) (params : NegotiationParams) : Bool :=
  let cQty : List Bool :=
    match rule.requiredMinQty with
    | some minQ => [decide (minQ.toNat ≥ 1 ∧ params.quantity.toNat ≥ minQ.toNat)]
    | none => []
  let cNet : List Bool :=
    match rule.requiredMaxNetDays with
    | some maxD => [decide (params.paymentNetDays.toNat ≤ maxD.toNat)]
    | none => []
  let cWar : List Bool :=
    match rule.requiredMaxWarrantyMonths with
    | some maxW => [decide (params.warrantyMonths.toNat ≤ maxW.toNat)]
    | none => []
  let checks := cQty ++ cNet ++ cWar
  if checks.isEmpty then
    false
  else
    match rule.combinator with
    | .allOf => checks.all (fun ok => ok)
    | .anyOf => checks.any (fun ok => ok)

/-- Verifies all triggered `GiveGetPolicyRule`s conjunctively across `rules` (`RT-24`). -/
def checkGiveGetRules (rules : List GiveGetPolicyRule) (params : NegotiationParams) : Bool :=
  rules.all (fun r =>
    if decide (params.discountBps.toNat ≥ r.triggerMinDiscountBps.toNat) then
      r.isSatisfiedBy params
    else
      true)

/-- Exact widened 128-bit `[minTaxBps, maxTaxBps]` tax corridor check
    (`subtotal * minTaxBps <= tax * 10_000 <= subtotal * maxTaxBps`, `RT-41`). -/
def checkTaxCorridor (subtotal tax : UInt64) (minTaxBps maxTaxBps : UInt16) : Bool :=
  let taxScaled := checkedMulU64ToU128 tax (UInt64.ofNat BPS_DENOMINATOR)
  let minScaled := checkedMulU64ToU128 subtotal (UInt64.ofNat minTaxBps.toNat)
  let maxScaled := checkedMulU64ToU128 subtotal (UInt64.ofNat maxTaxBps.toNat)
  decide (minScaled.toNat ≤ taxScaled.toNat ∧ taxScaled.toNat ≤ maxScaled.toNat)

/-- Reservation limit inside `SealedBatna` (`unconfigured` or `0` fails closed, `RT-25`). -/
inductive ReservationLimit where
  | unconfigured
  | buyerMaxTotalMinor (limit : UInt64)
  | sellerMinUnitPriceMinor (limit : UInt64)
  deriving DecidableEq, Repr, Inhabited

/-- Server-sealed private BATNA envelope (`src/negotiation.rs::BatnaEnvelope`, `RT-03`, `RT-25`, `RT-26`). -/
structure SealedBatna where
  role : NegotiationRole
  reservation : ReservationLimit
  initialConcessionCapBps : UInt16
  concessionDecayBps : UInt16
  deriving DecidableEq, Repr, Inhabited

/-- Public catalog, tax-corridor, DoA, and Give-Get projection of commercial governance policy. -/
structure PublicGovProjection where
  pinnedSku : String
  pinnedCurrency : CurrencySpec
  pinnedListUnitMinor : UInt64
  minTaxBps : UInt16
  maxTaxBps : UInt16
  doaPolicy : GrossDoaPolicy
  giveGetRules : List GiveGetPolicyRule
  deriving DecidableEq, Repr, Inhabited

/-- Full commercial governance policy combining public projection with private cost/margin/round
    secrets (`RT-07`, `RT-23`, `RT-26`, `RT-41`). -/
structure GovPolicy where
  publicProjection : PublicGovProjection
  unitCostBasisMinor : UInt64
  minMarginBps : UInt16
  maxRounds : UInt32
  deriving DecidableEq, Repr, Inhabited

/-- Stateful negotiation session lifecycle (`src/negotiation.rs::SessionLifecycle`). -/
inductive SessionLifecycle where
  | active
  | pausedHitl
  | accepted
  | walkedAway
  deriving DecidableEq, Repr, Inhabited

/-- Latest verified counterparty offer tracked on `NegSessionState` for `Accept` validation (`RT-25`). -/
structure LastCounterpartyOffer where
  proposerRole : NegotiationRole
  proposalHash : String
  round : UInt32
  params : NegotiationParams
  expiresAtUnix : UInt64
  deriving DecidableEq, Repr, Inhabited

/-- Stateful per-negotiation session record (`src/negotiation.rs::NegotiationSession`). -/
structure NegSessionState where
  lifecycle : SessionLifecycle
  currentRound : UInt32
  lastTurnRole : Option NegotiationRole
  lastCounterpartyOffer : Option LastCounterpartyOffer
  roundRetryCount : Nat
  deriving DecidableEq, Repr, Inhabited

/-- Negotiation move action kind. -/
inductive MoveKind where
  | offer
  | counterOffer
  | accept
  | walkaway
  deriving DecidableEq, Repr, Inhabited

/-- Candidate System-1 advisor move submitted to the System-2 Arbiter. -/
structure AdvisorMove where
  kind : MoveKind
  proposerRole : NegotiationRole
  round : UInt32
  parentHash : Option String
  params : NegotiationParams
  deriving DecidableEq, Repr, Inhabited

/-- Private BATNA, GAAP gross-margin, concession-cap, and round-ceiling admissibility predicate
    (`RT-23`, `RT-25`, `RT-26`, `RT-28`, `SOTA-08`).
    Note: depends on private `(b, pol)` secrets; any `false` result is collapsed to a single
    uniform opaque `.outsideAdmissibleEnvelope` outcome by `decideAdvisorMoveStateful`. -/
def isPrivatelyAdmissible
    (b : SealedBatna) (pol : GovPolicy) (_sess : NegSessionState) (mv : AdvisorMove) : Bool :=
  match checkedMulU64 mv.params.netUnitMinor mv.params.quantity with
  | .error _ => false
  | .ok netSub =>
    match checkedAddU64 netSub mv.params.taxMinor with
    | .error _ => false
    | .ok netTotal =>
      let roundOk := decide (1 ≤ mv.round.toNat ∧ mv.round.toNat ≤ pol.maxRounds.toNat)
      let capOk :=
        match concessionCapForRound1Indexed b.initialConcessionCapBps b.concessionDecayBps mv.round with
        | .ok cap => decide (mv.params.discountBps.toNat ≤ cap.toNat)
        | .error _ => false
      let batnaAndMarginOk :=
        match b.role, b.reservation with
        | .buyer, .buyerMaxTotalMinor maxTot =>
          decide (maxTot.toNat > 0 ∧ netTotal.toNat ≤ maxTot.toNat)
        | .seller, .sellerMinUnitPriceMinor minUnit =>
          decide (minUnit.toNat > 0 ∧ mv.params.netUnitMinor.toNat ≥ minUnit.toNat) &&
          (match minAllowedNetUnitPriceGaap pol.unitCostBasisMinor pol.minMarginBps with
           | .ok floor => decide (mv.params.netUnitMinor.toNat ≥ floor.toNat)
           | .error _ => false)
        | _, _ => false
      roundOk && capOk && batnaAndMarginOk

/-- Public structural, turn-alternation, catalog-invariance, tax-corridor, Give-Get, and DoA
    validator (depends ONLY on `role`, `pubPol`, `sess`, `mv`, and `now` — zero private BATNA input!). -/
def validatePublicMoveEnvelope
    (role : NegotiationRole)
    (pubPol : PublicGovProjection)
    (sess : NegSessionState)
    (mv : AdvisorMove)
    (now : UInt64) : Except KernelErrorClass KernelDoaTier := do
  let _ ← pubPol.doaPolicy.validate
  if decide (pubPol.minTaxBps.toNat > pubPol.maxTaxBps.toNat ∨
             pubPol.maxTaxBps.toNat > BPS_DENOMINATOR) then
    .error .invalidPolicy
  else if sess.lifecycle != .active then
    .error .invalidTurnOrAccept
  else if decide (sess.roundRetryCount ≥ MAX_ADVISOR_RETRIES_PER_ROUND) then
    .error .outsideAdmissibleEnvelope
  else if mv.proposerRole != role ||
          sess.lastTurnRole == some mv.proposerRole ||
          mv.round == 0 ||
          decide (mv.round.toNat ≠ sess.currentRound.toNat + 1) ||
          mv.params.quantity == 0 then
    .error .invalidTurnOrAccept
  else if mv.params.currency != pubPol.pinnedCurrency then
    .error .currencyMismatch
  else if pubPol.pinnedSku.isEmpty ||
          mv.params.sku != pubPol.pinnedSku ||
          mv.params.listUnitMinor != pubPol.pinnedListUnitMinor then
    .error .invalidPolicy
  else if decide (mv.params.discountBps.toNat > BPS_DENOMINATOR) then
    .error .outsideAdmissibleEnvelope
  else
    let expectedDiscount := (mv.params.listUnitMinor.toNat * mv.params.discountBps.toNat) / BPS_DENOMINATOR
    let expectedNet := mv.params.listUnitMinor.toNat - expectedDiscount
    if decide (mv.params.netUnitMinor.toNat ≠ expectedNet) then
      .error .arithmeticOverflow
    else
      let netSub ← checkedMulU64 mv.params.netUnitMinor mv.params.quantity
      let _ ← checkedAddU64 netSub mv.params.taxMinor
      let grossDeal ← grossDealMinorChecked mv.params.listUnitMinor mv.params.quantity mv.params.taxMinor
      if !checkTaxCorridor netSub mv.params.taxMinor pubPol.minTaxBps pubPol.maxTaxBps then
        .error .outsideAdmissibleEnvelope
      else
        let acceptValid : Bool :=
          match mv.kind with
          | .accept =>
            match sess.lastCounterpartyOffer with
            | some cp =>
              cp.proposerRole == role.opposite &&
              !cp.proposalHash.isEmpty &&
              mv.parentHash == some cp.proposalHash &&
              cp.round == sess.currentRound &&
              cp.params == mv.params &&
              decide (now.toNat < cp.expiresAtUnix.toNat)
            | none => false
          | _ => true
        if !acceptValid then
          .error .invalidTurnOrAccept
        else if !checkGiveGetRules pubPol.giveGetRules mv.params then
          .error .outsideAdmissibleEnvelope
        else
          let tier := classifyProposalDoaGross mv.params.discountBps grossDeal pubPol.doaPolicy
          if tier == .rejectedExceedsCap then
            .error .outsideAdmissibleEnvelope
          else
            .ok tier

/-- Stateful Zero-Oracle System-2 Arbiter move decision (`RT-03, 07, 24, 25, 26, 28, 41`, `SOTA-08`).
    Returns `(updatedSession, Except KernelErrorClass KernelDoaTier)`:
    - Public/turn/catalog failures return without exposing private BATNA state.
    - Private envelope rejections increment `roundRetryCount`, lock `lifecycle := .walkedAway` once
      `roundRetryCount >= 3`, and emit the single uniform `.error .outsideAdmissibleEnvelope`. -/
def decideAdvisorMoveStateful
    (b : SealedBatna)
    (pol : GovPolicy)
    (sess : NegSessionState)
    (mv : AdvisorMove)
    (now : UInt64) : NegSessionState × Except KernelErrorClass KernelDoaTier :=
  match validatePublicMoveEnvelope b.role pol.publicProjection sess mv now with
  | .error e =>
    let nextSess :=
      if sess.lifecycle == .active && decide (sess.roundRetryCount ≥ MAX_ADVISOR_RETRIES_PER_ROUND) then
        { sess with lifecycle := .walkedAway }
      else
        sess
    (nextSess, .error e)
  | .ok doaTier =>
    if mv.kind == .walkaway then
      ({ sess with
          lifecycle := .walkedAway
          currentRound := mv.round
          lastTurnRole := some mv.proposerRole
          roundRetryCount := 0 }, .ok doaTier)
    else if !isPrivatelyAdmissible b pol sess mv then
      let retries' := sess.roundRetryCount + 1
      let nextLife :=
        if decide (retries' ≥ MAX_ADVISOR_RETRIES_PER_ROUND) then .walkedAway else .active
      ({ sess with roundRetryCount := retries', lifecycle := nextLife },
       .error .outsideAdmissibleEnvelope)
    else
      let nextLife :=
        if doaTier != .autonomous then
          .pausedHitl
        else if mv.kind == .accept then
          .accepted
        else
          .active
      ({ sess with
          lifecycle := nextLife
          currentRound := mv.round
          lastTurnRole := some mv.proposerRole
          roundRetryCount := 0 }, .ok doaTier)

/-- **Theorem 14 (`batna_zero_oracle_non_interference`, `RT-26`, `SOTA-08`)**:
    Goguen-Meseguer Zero-Oracle Non-Interference: for ANY two private BATNA envelopes `b₁, b₂` and
    private governance policies `pol₁, pol₂` sharing the same `role` and `publicProjection`,
    whenever both privately reject `mv` (`isPrivatelyAdmissible = false`), `decideAdvisorMoveStateful`
    produces the **exact same** `(NegSessionState × Except KernelErrorClass KernelDoaTier)` output —
    leaking **0 bits** of private reservation price, GAAP cost basis, margin floor, or concession decay! -/
theorem batna_zero_oracle_non_interference
    (b₁ b₂ : SealedBatna) (pol₁ pol₂ : GovPolicy)
    (sess : NegSessionState) (mv : AdvisorMove) (now : UInt64)
    (hRole : b₁.role = b₂.role)
    (hPub : pol₁.publicProjection = pol₂.publicProjection)
    (hRej₁ : isPrivatelyAdmissible b₁ pol₁ sess mv = false)
    (hRej₂ : isPrivatelyAdmissible b₂ pol₂ sess mv = false) :
    decideAdvisorMoveStateful b₁ pol₁ sess mv now =
      decideAdvisorMoveStateful b₂ pol₂ sess mv now := by
  unfold decideAdvisorMoveStateful
  rw [hRole, hPub]
  cases validatePublicMoveEnvelope b₂.role pol₂.publicProjection sess mv now with
  | error e => rfl
  | ok doaTier =>
    dsimp only
    cases Decidable.em ((mv.kind == .walkaway) = true) with
    | inl hWalk => rw [if_pos hWalk, if_pos hWalk]
    | inr hWalk => rw [if_neg hWalk, if_neg hWalk, hRej₁, hRej₂]

/-- **Theorem 15 (`batna_none_fails_closed`, `RT-03`, `RT-25`)**:
    An unconfigured (`ReservationLimit.unconfigured`) or zero-valued (`limit = 0`) BATNA reservation
    limit is never privately admissible (`isPrivatelyAdmissible = false`) and fails closed on every
    non-walkaway move in `decideAdvisorMoveStateful`. -/
theorem batna_none_fails_closed
    (b : SealedBatna) (pol : GovPolicy) (sess : NegSessionState) (mv : AdvisorMove) (now : UInt64)
    (hUnsetOrZero :
      b.reservation = .unconfigured ∨
      b.reservation = .buyerMaxTotalMinor 0 ∨
      b.reservation = .sellerMinUnitPriceMinor 0)
    (hNotWalk : mv.kind ≠ .walkaway) :
    isPrivatelyAdmissible b pol sess mv = false ∧
    ∀ sess' tier, decideAdvisorMoveStateful b pol sess mv now ≠ (sess', .ok tier) := by
  have hPrivFalse : isPrivatelyAdmissible b pol sess mv = false := by
    unfold isPrivatelyAdmissible
    cases hMul : checkedMulU64 mv.params.netUnitMinor mv.params.quantity with
    | error _ => rfl
    | ok netSub =>
      dsimp only
      cases hAdd : checkedAddU64 netSub mv.params.taxMinor with
      | error _ => rfl
      | ok netTotal =>
        dsimp only
        rcases hUnsetOrZero with hU | hB0 | hS0
        · rw [hU]
          cases b.role <;> simp
        · rw [hB0]
          cases b.role <;> simp
        · rw [hS0]
          cases b.role <;> simp
  refine ⟨hPrivFalse, ?_⟩
  intro sess' tier hEq
  unfold decideAdvisorMoveStateful at hEq
  cases hPub : validatePublicMoveEnvelope b.role pol.publicProjection sess mv now with
  | error e =>
    rw [hPub] at hEq
    dsimp only at hEq
    exact Except.noConfusion (Prod.mk.inj hEq).2
  | ok doaTier =>
    rw [hPub] at hEq
    dsimp only at hEq
    have hWalkF : (mv.kind == .walkaway) = false := by
      cases hw : (mv.kind == .walkaway)
      · rfl
      · exact False.elim (hNotWalk (eq_of_beq hw))
    rw [hWalkF, if_neg Bool.false_ne_true, hPrivFalse] at hEq
    exact Except.noConfusion (Prod.mk.inj hEq).2

/-- Helper extracting `validatePublicMoveEnvelope = .ok doaTier` from an admitted move. -/
theorem decideAdvisorMoveStateful_ok_implies_public_ok
    (b : SealedBatna) (pol : GovPolicy) (sess sess' : NegSessionState)
    (mv : AdvisorMove) (now : UInt64) (tier : KernelDoaTier)
    (hOk : decideAdvisorMoveStateful b pol sess mv now = (sess', .ok tier)) :
    validatePublicMoveEnvelope b.role pol.publicProjection sess mv now = .ok tier := by
  unfold decideAdvisorMoveStateful at hOk
  cases hPub : validatePublicMoveEnvelope b.role pol.publicProjection sess mv now with
  | error e =>
    rw [hPub] at hOk
    dsimp only at hOk
    exact False.elim (Except.noConfusion (Prod.mk.inj hOk).2)
  | ok dt =>
    rw [hPub] at hOk
    dsimp only at hOk
    cases Decidable.em ((mv.kind == .walkaway) = true) with
    | inl hWalk =>
      rw [if_pos hWalk] at hOk
      injection (Prod.mk.inj hOk).2 with hTierEq
      rw [hTierEq]
    | inr hWalk =>
      rw [if_neg hWalk] at hOk
      cases Decidable.em ((!isPrivatelyAdmissible b pol sess mv) = true) with
      | inl hPriv =>
        rw [if_pos hPriv] at hOk
        exact False.elim (Except.noConfusion (Prod.mk.inj hOk).2)
      | inr hPriv =>
        rw [if_neg hPriv] at hOk
        injection (Prod.mk.inj hOk).2 with hTierEq
        rw [hTierEq]

/-- **Theorem 16 (`currency_and_sku_session_invariance`, `RT-07`)**:
    Every move admitted by `decideAdvisorMoveStateful` preserves the session's pinned `CurrencySpec`
    (blocking `USD` <-> `USDC` decimal arbitrage), pinned `sku`, and pinned `listUnitMinor`. -/
theorem currency_and_sku_session_invariance
    (b : SealedBatna) (pol : GovPolicy) (sess sess' : NegSessionState)
    (mv : AdvisorMove) (now : UInt64) (tier : KernelDoaTier)
    (hOk : decideAdvisorMoveStateful b pol sess mv now = (sess', .ok tier)) :
    mv.params.currency = pol.publicProjection.pinnedCurrency ∧
    mv.params.sku = pol.publicProjection.pinnedSku ∧
    mv.params.listUnitMinor = pol.publicProjection.pinnedListUnitMinor := by
  have hPub := decideAdvisorMoveStateful_ok_implies_public_ok b pol sess sess' mv now tier hOk
  unfold validatePublicMoveEnvelope at hPub
  cases hVal : pol.publicProjection.doaPolicy.validate with
  | error e => rw [hVal] at hPub; dsimp only [Bind.bind, Except.bind] at hPub; cases hPub
  | ok _ =>
    rw [hVal] at hPub
    dsimp only [Bind.bind, Except.bind] at hPub
    cases Decidable.em (decide (pol.publicProjection.minTaxBps.toNat > pol.publicProjection.maxTaxBps.toNat ∨
        pol.publicProjection.maxTaxBps.toNat > BPS_DENOMINATOR) = true) with
    | inl h1 => rw [if_pos h1] at hPub; cases hPub
    | inr h1 =>
      rw [if_neg h1] at hPub
      cases Decidable.em ((sess.lifecycle != .active) = true) with
      | inl h2 => rw [if_pos h2] at hPub; cases hPub
      | inr h2 =>
        rw [if_neg h2] at hPub
        cases Decidable.em (decide (sess.roundRetryCount ≥ MAX_ADVISOR_RETRIES_PER_ROUND) = true) with
        | inl h3 => rw [if_pos h3] at hPub; cases hPub
        | inr h3 =>
          rw [if_neg h3] at hPub
          cases Decidable.em ((mv.proposerRole != b.role || sess.lastTurnRole == some mv.proposerRole ||
              mv.round == 0 || decide (mv.round.toNat ≠ sess.currentRound.toNat + 1) ||
              mv.params.quantity == 0) = true) with
          | inl h4 => rw [if_pos h4] at hPub; cases hPub
          | inr h4 =>
            rw [if_neg h4] at hPub
            cases Decidable.em ((mv.params.currency != pol.publicProjection.pinnedCurrency) = true) with
            | inl h5 => rw [if_pos h5] at hPub; cases hPub
            | inr h5 =>
              rw [if_neg h5] at hPub
              cases Decidable.em ((pol.publicProjection.pinnedSku.isEmpty ||
                  mv.params.sku != pol.publicProjection.pinnedSku ||
                  mv.params.listUnitMinor != pol.publicProjection.pinnedListUnitMinor) = true) with
              | inl h6 => rw [if_pos h6] at hPub; cases hPub
              | inr h6 =>
                have h5f := Bool.eq_false_iff.mpr h5
                have h6f := Bool.eq_false_iff.mpr h6
                have ⟨h6a, hListNeF⟩ := Bool.or_eq_false_iff.mp h6f
                have ⟨_, hSkuNeF⟩ := Bool.or_eq_false_iff.mp h6a
                have hCur : mv.params.currency = pol.publicProjection.pinnedCurrency := by
                  cases hc : (mv.params.currency == pol.publicProjection.pinnedCurrency) with
                  | false =>
                    change (!(mv.params.currency == pol.publicProjection.pinnedCurrency)) = false at h5f
                    rw [hc] at h5f; cases h5f
                  | true => exact eq_of_beq hc
                have hSku : mv.params.sku = pol.publicProjection.pinnedSku := by
                  cases hs : (mv.params.sku == pol.publicProjection.pinnedSku) with
                  | false =>
                    change (!(mv.params.sku == pol.publicProjection.pinnedSku)) = false at hSkuNeF
                    rw [hs] at hSkuNeF; cases hSkuNeF
                  | true => exact eq_of_beq hs
                have hList : mv.params.listUnitMinor = pol.publicProjection.pinnedListUnitMinor := by
                  cases hl : (mv.params.listUnitMinor == pol.publicProjection.pinnedListUnitMinor) with
                  | false =>
                    change (!(mv.params.listUnitMinor == pol.publicProjection.pinnedListUnitMinor)) = false at hListNeF
                    rw [hl] at hListNeF; cases hListNeF
                  | true => exact eq_of_beq hl
                exact ⟨hCur, hSku, hList⟩

/-- **Theorem 17 (`tax_corridor_enforced_on_admitted_move`, `RT-41`)**:
    Every move admitted by `decideAdvisorMoveStateful` satisfies `checkTaxCorridor` within
    `[minTaxBps, maxTaxBps]` (preventing tax-inflation griefing). -/
theorem tax_corridor_enforced_on_admitted_move
    (b : SealedBatna) (pol : GovPolicy) (sess sess' : NegSessionState)
    (mv : AdvisorMove) (now : UInt64) (tier : KernelDoaTier)
    (hOk : decideAdvisorMoveStateful b pol sess mv now = (sess', .ok tier)) :
    ∃ netSub,
      checkedMulU64 mv.params.netUnitMinor mv.params.quantity = .ok netSub ∧
      checkTaxCorridor netSub mv.params.taxMinor
        pol.publicProjection.minTaxBps pol.publicProjection.maxTaxBps = true := by
  have hPub := decideAdvisorMoveStateful_ok_implies_public_ok b pol sess sess' mv now tier hOk
  unfold validatePublicMoveEnvelope at hPub
  cases hVal : pol.publicProjection.doaPolicy.validate with
  | error e => rw [hVal] at hPub; dsimp only [Bind.bind, Except.bind] at hPub; cases hPub
  | ok _ =>
    rw [hVal] at hPub
    dsimp only [Bind.bind, Except.bind] at hPub
    cases Decidable.em (decide (pol.publicProjection.minTaxBps.toNat > pol.publicProjection.maxTaxBps.toNat ∨
        pol.publicProjection.maxTaxBps.toNat > BPS_DENOMINATOR) = true) with
    | inl h1 => rw [if_pos h1] at hPub; cases hPub
    | inr h1 =>
      rw [if_neg h1] at hPub
      cases Decidable.em ((sess.lifecycle != .active) = true) with
      | inl h2 => rw [if_pos h2] at hPub; cases hPub
      | inr h2 =>
        rw [if_neg h2] at hPub
        cases Decidable.em (decide (sess.roundRetryCount ≥ MAX_ADVISOR_RETRIES_PER_ROUND) = true) with
        | inl h3 => rw [if_pos h3] at hPub; cases hPub
        | inr h3 =>
          rw [if_neg h3] at hPub
          cases Decidable.em ((mv.proposerRole != b.role || sess.lastTurnRole == some mv.proposerRole ||
              mv.round == 0 || decide (mv.round.toNat ≠ sess.currentRound.toNat + 1) ||
              mv.params.quantity == 0) = true) with
          | inl h4 => rw [if_pos h4] at hPub; cases hPub
          | inr h4 =>
            rw [if_neg h4] at hPub
            cases Decidable.em ((mv.params.currency != pol.publicProjection.pinnedCurrency) = true) with
            | inl h5 => rw [if_pos h5] at hPub; cases hPub
            | inr h5 =>
              rw [if_neg h5] at hPub
              cases Decidable.em ((pol.publicProjection.pinnedSku.isEmpty ||
                  mv.params.sku != pol.publicProjection.pinnedSku ||
                  mv.params.listUnitMinor != pol.publicProjection.pinnedListUnitMinor) = true) with
              | inl h6 => rw [if_pos h6] at hPub; cases hPub
              | inr h6 =>
                rw [if_neg h6] at hPub
                cases Decidable.em (decide (mv.params.discountBps.toNat > BPS_DENOMINATOR) = true) with
                | inl h7 => rw [if_pos h7] at hPub; cases hPub
                | inr h7 =>
                  rw [if_neg h7] at hPub
                  cases Decidable.em (decide (mv.params.netUnitMinor.toNat ≠
                      mv.params.listUnitMinor.toNat - (mv.params.listUnitMinor.toNat * mv.params.discountBps.toNat) / BPS_DENOMINATOR) = true) with
                  | inl h8 => rw [if_pos h8] at hPub; cases hPub
                  | inr h8 =>
                    rw [if_neg h8] at hPub
                    cases hSub : checkedMulU64 mv.params.netUnitMinor mv.params.quantity with
                    | error e => rw [hSub] at hPub; dsimp only [Bind.bind, Except.bind] at hPub; cases hPub
                    | ok netSub =>
                      rw [hSub] at hPub
                      dsimp only [Bind.bind, Except.bind] at hPub
                      cases hTot : checkedAddU64 netSub mv.params.taxMinor with
                      | error e => rw [hTot] at hPub; dsimp only [Bind.bind, Except.bind] at hPub; cases hPub
                      | ok _ =>
                        rw [hTot] at hPub
                        dsimp only [Bind.bind, Except.bind] at hPub
                        cases hGross : grossDealMinorChecked mv.params.listUnitMinor mv.params.quantity mv.params.taxMinor with
                        | error e => rw [hGross] at hPub; dsimp only [Bind.bind, Except.bind] at hPub; cases hPub
                        | ok _ =>
                          rw [hGross] at hPub
                          dsimp only [Bind.bind, Except.bind] at hPub
                          cases hTax : checkTaxCorridor netSub mv.params.taxMinor pol.publicProjection.minTaxBps pol.publicProjection.maxTaxBps with
                          | false => rw [hTax] at hPub; cases hPub
                          | true => exact ⟨netSub, rfl, hTax⟩

/-- **Theorem 18 (`stateful_round_strictly_advances`, `RT-03`, `RT-25`)**:
    Every move admitted by `decideAdvisorMoveStateful` requires `sess.lifecycle = .active`,
    strictly advances `sess'.currentRound = sess.currentRound + 1`, records
    `sess'.lastTurnRole = some mv.proposerRole`, and enforces strict turn alternation
    `sess.lastTurnRole != some mv.proposerRole`. -/
theorem stateful_round_strictly_advances
    (b : SealedBatna) (pol : GovPolicy) (sess sess' : NegSessionState)
    (mv : AdvisorMove) (now : UInt64) (tier : KernelDoaTier)
    (hOk : decideAdvisorMoveStateful b pol sess mv now = (sess', .ok tier)) :
    sess.lifecycle = .active ∧
    mv.proposerRole = b.role ∧
    sess.lastTurnRole ≠ some mv.proposerRole ∧
    mv.round.toNat = sess.currentRound.toNat + 1 ∧
    sess'.currentRound = mv.round ∧
    sess'.lastTurnRole = some mv.proposerRole := by
  have hPub := decideAdvisorMoveStateful_ok_implies_public_ok b pol sess sess' mv now tier hOk
  unfold validatePublicMoveEnvelope at hPub
  cases hVal : pol.publicProjection.doaPolicy.validate with
  | error e => rw [hVal] at hPub; dsimp only [Bind.bind, Except.bind] at hPub; cases hPub
  | ok _ =>
    rw [hVal] at hPub
    dsimp only [Bind.bind, Except.bind] at hPub
    cases Decidable.em (decide (pol.publicProjection.minTaxBps.toNat > pol.publicProjection.maxTaxBps.toNat ∨
        pol.publicProjection.maxTaxBps.toNat > BPS_DENOMINATOR) = true) with
    | inl h1 => rw [if_pos h1] at hPub; cases hPub
    | inr h1 =>
      rw [if_neg h1] at hPub
      cases Decidable.em ((sess.lifecycle != .active) = true) with
      | inl h2 => rw [if_pos h2] at hPub; cases hPub
      | inr h2 =>
        rw [if_neg h2] at hPub
        cases Decidable.em (decide (sess.roundRetryCount ≥ MAX_ADVISOR_RETRIES_PER_ROUND) = true) with
        | inl h3 => rw [if_pos h3] at hPub; cases hPub
        | inr h3 =>
          rw [if_neg h3] at hPub
          cases Decidable.em ((mv.proposerRole != b.role || sess.lastTurnRole == some mv.proposerRole ||
              mv.round == 0 || decide (mv.round.toNat ≠ sess.currentRound.toNat + 1) ||
              mv.params.quantity == 0) = true) with
          | inl h4 => rw [if_pos h4] at hPub; cases hPub
          | inr h4 =>
            have h2f := Bool.eq_false_iff.mpr h2
            have h4f := Bool.eq_false_iff.mpr h4
            have ⟨h4abcd, _⟩ := Bool.or_eq_false_iff.mp h4f
            have ⟨h4abc, hRoundNeF⟩ := Bool.or_eq_false_iff.mp h4abcd
            have ⟨h4ab, _⟩ := Bool.or_eq_false_iff.mp h4abc
            have ⟨hRoleNeF, hTurnEqF⟩ := Bool.or_eq_false_iff.mp h4ab
            have hLife : sess.lifecycle = .active := by
              cases hl : (sess.lifecycle == .active) with
              | false =>
                change (!(sess.lifecycle == .active)) = false at h2f
                rw [hl] at h2f; cases h2f
              | true => exact eq_of_beq hl
            have hRole : mv.proposerRole = b.role := by
              cases hr : (mv.proposerRole == b.role) with
              | false =>
                change (!(mv.proposerRole == b.role)) = false at hRoleNeF
                rw [hr] at hRoleNeF; cases hRoleNeF
              | true => exact eq_of_beq hr
            have hAlt : sess.lastTurnRole ≠ some mv.proposerRole := by
              intro hEq
              have hBeq : (sess.lastTurnRole == some mv.proposerRole) = true := beq_iff_eq.mpr hEq
              rw [hBeq] at hTurnEqF; cases hTurnEqF
            have hRound : mv.round.toNat = sess.currentRound.toNat + 1 := by
              apply Decidable.of_not_not
              intro hNe
              rw [decide_eq_true hNe] at hRoundNeF
              cases hRoundNeF
            have hPubOk := decideAdvisorMoveStateful_ok_implies_public_ok b pol sess sess' mv now tier hOk
            unfold decideAdvisorMoveStateful at hOk
            rw [hPubOk] at hOk
            dsimp only at hOk
            cases Decidable.em ((mv.kind == .walkaway) = true) with
            | inl hWalk =>
              rw [if_pos hWalk] at hOk
              have hSessEq := (Prod.mk.inj hOk).1
              rw [← hSessEq]
              exact ⟨hLife, hRole, hAlt, hRound, rfl, rfl⟩
            | inr hWalk =>
              rw [if_neg hWalk] at hOk
              cases Decidable.em ((!isPrivatelyAdmissible b pol sess mv) = true) with
              | inl hPriv =>
                rw [if_pos hPriv] at hOk
                exact False.elim (Except.noConfusion (Prod.mk.inj hOk).2)
              | inr hPriv =>
                rw [if_neg hPriv] at hOk
                have hSessEq := (Prod.mk.inj hOk).1
                rw [← hSessEq]
                exact ⟨hLife, hRole, hAlt, hRound, rfl, rfl⟩

/-- **Theorem 19 (`round_step_exact_increment`, `RT-25`)**:
    Alias matching Section 6 traceability matrix: admitted moves increment `currentRound` by `1`. -/
theorem round_step_exact_increment
    (b : SealedBatna) (pol : GovPolicy) (sess sess' : NegSessionState)
    (mv : AdvisorMove) (now : UInt64) (tier : KernelDoaTier)
    (hOk : decideAdvisorMoveStateful b pol sess mv now = (sess', .ok tier)) :
    sess'.currentRound.toNat = sess.currentRound.toNat + 1 := by
  have h := stateful_round_strictly_advances b pol sess sess' mv now tier hOk
  rw [h.2.2.2.2.1]
  exact h.2.2.2.1

/-- **Theorem 20 (`no_unilateral_or_stale_accept`, `RT-25`)**:
    An `Accept` move can never be admitted unless a live (`now < cp.expiresAtUnix`),
    opposite-role (`cp.proposerRole = b.role.opposite`), latest-round (`cp.round = sess.currentRound`),
    hash-linked (`mv.parentHash = some cp.proposalHash`), parameter-equal (`cp.params = mv.params`)
    counterparty offer is present on `sess`. -/
theorem no_unilateral_or_stale_accept
    (b : SealedBatna) (pol : GovPolicy) (sess sess' : NegSessionState)
    (mv : AdvisorMove) (now : UInt64) (tier : KernelDoaTier)
    (hAccept : mv.kind = .accept)
    (hOk : decideAdvisorMoveStateful b pol sess mv now = (sess', .ok tier)) :
    ∃ cp,
      sess.lastCounterpartyOffer = some cp ∧
      cp.proposerRole = b.role.opposite ∧
      mv.parentHash = some cp.proposalHash ∧
      cp.round = sess.currentRound ∧
      cp.params = mv.params ∧
      now.toNat < cp.expiresAtUnix.toNat := by
  have hPub := decideAdvisorMoveStateful_ok_implies_public_ok b pol sess sess' mv now tier hOk
  unfold validatePublicMoveEnvelope at hPub
  cases hVal : pol.publicProjection.doaPolicy.validate with
  | error e => rw [hVal] at hPub; dsimp only [Bind.bind, Except.bind] at hPub; cases hPub
  | ok _ =>
    rw [hVal] at hPub
    dsimp only [Bind.bind, Except.bind] at hPub
    cases Decidable.em (decide (pol.publicProjection.minTaxBps.toNat > pol.publicProjection.maxTaxBps.toNat ∨
        pol.publicProjection.maxTaxBps.toNat > BPS_DENOMINATOR) = true) with
    | inl h1 => rw [if_pos h1] at hPub; cases hPub
    | inr h1 =>
      rw [if_neg h1] at hPub
      cases Decidable.em ((sess.lifecycle != .active) = true) with
      | inl h2 => rw [if_pos h2] at hPub; cases hPub
      | inr h2 =>
        rw [if_neg h2] at hPub
        cases Decidable.em (decide (sess.roundRetryCount ≥ MAX_ADVISOR_RETRIES_PER_ROUND) = true) with
        | inl h3 => rw [if_pos h3] at hPub; cases hPub
        | inr h3 =>
          rw [if_neg h3] at hPub
          cases Decidable.em ((mv.proposerRole != b.role || sess.lastTurnRole == some mv.proposerRole ||
              mv.round == 0 || decide (mv.round.toNat ≠ sess.currentRound.toNat + 1) ||
              mv.params.quantity == 0) = true) with
          | inl h4 => rw [if_pos h4] at hPub; cases hPub
          | inr h4 =>
            rw [if_neg h4] at hPub
            cases Decidable.em ((mv.params.currency != pol.publicProjection.pinnedCurrency) = true) with
            | inl h5 => rw [if_pos h5] at hPub; cases hPub
            | inr h5 =>
              rw [if_neg h5] at hPub
              cases Decidable.em ((pol.publicProjection.pinnedSku.isEmpty ||
                  mv.params.sku != pol.publicProjection.pinnedSku ||
                  mv.params.listUnitMinor != pol.publicProjection.pinnedListUnitMinor) = true) with
              | inl h6 => rw [if_pos h6] at hPub; cases hPub
              | inr h6 =>
                rw [if_neg h6] at hPub
                cases Decidable.em (decide (mv.params.discountBps.toNat > BPS_DENOMINATOR) = true) with
                | inl h7 => rw [if_pos h7] at hPub; cases hPub
                | inr h7 =>
                  rw [if_neg h7] at hPub
                  cases Decidable.em (decide (mv.params.netUnitMinor.toNat ≠
                      mv.params.listUnitMinor.toNat - (mv.params.listUnitMinor.toNat * mv.params.discountBps.toNat) / BPS_DENOMINATOR) = true) with
                  | inl h8 => rw [if_pos h8] at hPub; cases hPub
                  | inr h8 =>
                    rw [if_neg h8] at hPub
                    cases hSub : checkedMulU64 mv.params.netUnitMinor mv.params.quantity with
                    | error e => rw [hSub] at hPub; dsimp only [Bind.bind, Except.bind] at hPub; cases hPub
                    | ok netSub =>
                      rw [hSub] at hPub
                      dsimp only [Bind.bind, Except.bind] at hPub
                      cases hTot : checkedAddU64 netSub mv.params.taxMinor with
                      | error e => rw [hTot] at hPub; dsimp only [Bind.bind, Except.bind] at hPub; cases hPub
                      | ok _ =>
                        rw [hTot] at hPub
                        dsimp only [Bind.bind, Except.bind] at hPub
                        cases hGross : grossDealMinorChecked mv.params.listUnitMinor mv.params.quantity mv.params.taxMinor with
                        | error e => rw [hGross] at hPub; dsimp only [Bind.bind, Except.bind] at hPub; cases hPub
                        | ok _ =>
                          rw [hGross] at hPub
                          dsimp only [Bind.bind, Except.bind] at hPub
                          cases hTax : checkTaxCorridor netSub mv.params.taxMinor pol.publicProjection.minTaxBps pol.publicProjection.maxTaxBps with
                          | false => rw [hTax] at hPub; cases hPub
                          | true =>
                            rw [hTax] at hPub
                            rw [hAccept] at hPub
                            dsimp only at hPub
                            cases hCp : sess.lastCounterpartyOffer with
                            | none => rw [hCp] at hPub; cases hPub
                            | some cp =>
                              rw [hCp] at hPub
                              cases Decidable.em ((cp.proposerRole == b.role.opposite &&
                                  !cp.proposalHash.isEmpty &&
                                  mv.parentHash == some cp.proposalHash &&
                                  cp.round == sess.currentRound &&
                                  cp.params == mv.params &&
                                  decide (now.toNat < cp.expiresAtUnix.toNat)) = true) with
                              | inl hAccOk =>
                                have ⟨hA, hExpDec⟩ := Bool.and_eq_true_iff.mp hAccOk
                                have ⟨hB, hParEq⟩ := Bool.and_eq_true_iff.mp hA
                                have ⟨hC, hRndEq⟩ := Bool.and_eq_true_iff.mp hB
                                have ⟨hD, hParentEq⟩ := Bool.and_eq_true_iff.mp hC
                                have ⟨hRoleEq, _⟩ := Bool.and_eq_true_iff.mp hD
                                exact ⟨cp, rfl, eq_of_beq hRoleEq, eq_of_beq hParentEq,
                                  eq_of_beq hRndEq, eq_of_beq hParEq, of_decide_eq_true hExpDec⟩
                              | inr hAccOk =>
                                have hAccF : (cp.proposerRole == b.role.opposite &&
                                    !cp.proposalHash.isEmpty &&
                                    mv.parentHash == some cp.proposalHash &&
                                    cp.round == sess.currentRound &&
                                    cp.params == mv.params &&
                                    decide (now.toNat < cp.expiresAtUnix.toNat)) = false :=
                                  Bool.eq_false_iff.mpr hAccOk
                                dsimp only at hPub
                                rw [hAccF] at hPub
                                cases hPub

/-- **Theorem 21 (`give_get_allof_conjunctive_and_max_warranty`, `RT-24`)**:
    A conjunctive `GiveGetCombinator.allOf` rule requiring both `minQty >= 100` AND
    `maxWarrantyMonths <= 12` rejects partial satisfaction (where `qty = 100` but
    `warrantyMonths = 24 > 12`), whereas `warrantyMonths <= 12` is accepted. -/
theorem give_get_allof_conjunctive_and_max_warranty (baseParams : NegotiationParams) :
    let rule : GiveGetPolicyRule := {
      triggerMinDiscountBps := 1500
      combinator := .allOf
      requiredMinQty := some 100
      requiredMaxNetDays := some 30
      requiredMaxWarrantyMonths := some 12
    }
    rule.isSatisfiedBy { baseParams with quantity := 100, paymentNetDays := 30, warrantyMonths := 24 } = false ∧
    rule.isSatisfiedBy { baseParams with quantity := 100, paymentNetDays := 30, warrantyMonths := 12 } = true :=
  ⟨rfl, rfl⟩

/-- **Theorem 22 (`retry_budget_bounded_session_termination`, `RT-26`)**:
    Once `roundRetryCount` reaches `2`, a 3rd private envelope rejection transitions `sess'.lifecycle`
    permanently to `.walkedAway`; and any session with `lifecycle != .active` (`.walkedAway`,
    `.accepted`, `.pausedHitl`) rejects all subsequent advisor moves fail-closed. -/
theorem retry_budget_bounded_session_termination
    (b : SealedBatna) (pol : GovPolicy) (sess : NegSessionState) (mv : AdvisorMove) (now : UInt64) :
    (sess.lifecycle ≠ .active →
      ∀ sess' tier, decideAdvisorMoveStateful b pol sess mv now ≠ (sess', .ok tier)) ∧
    (∀ doaTier,
      validatePublicMoveEnvelope b.role pol.publicProjection sess mv now = .ok doaTier →
      mv.kind ≠ .walkaway →
      isPrivatelyAdmissible b pol sess mv = false →
      sess.roundRetryCount = 2 →
      (decideAdvisorMoveStateful b pol sess mv now).1.lifecycle = .walkedAway ∧
      (decideAdvisorMoveStateful b pol sess mv now).2 = .error .outsideAdmissibleEnvelope) := by
  constructor
  · intro hInactive sess' tier hOk
    have h := stateful_round_strictly_advances b pol sess sess' mv now tier hOk
    exact hInactive h.1
  · intro doaTier hPub hNotWalk hRej hTwo
    unfold decideAdvisorMoveStateful
    rw [hPub]
    dsimp only
    have hWalkF : (mv.kind == .walkaway) = false := by
      cases hw : (mv.kind == .walkaway)
      · rfl
      · exact False.elim (hNotWalk (eq_of_beq hw))
    rw [hWalkF, if_neg Bool.false_ne_true, hRej, hTwo]
    exact ⟨rfl, rfl⟩

/-!
## 5. Split-Key Bilateral Deal & `CartMandate` Compilation (`RT-04`, `RT-24`)
-/

/-- Negotiated non-price commercial terms bound into compiled AP2 `CartMandate`s (`RT-24`). -/
structure NegotiatedCommercialTerms where
  paymentNetDays : UInt16
  deliverySlaDays : UInt16
  warrantyMonths : UInt16
  deriving DecidableEq, Repr, Inhabited

/-- Signed negotiation proposal artifact (`a2a-negotiation-proposal+jws`, `RT-04`, `RT-30`). -/
structure SignedNegotiationProposal where
  negotiationId : String
  proposalHash : String
  parentHash : Option String
  proposerRole : NegotiationRole
  kind : MoveKind
  round : UInt32
  params : NegotiationParams
  expiresAtUnix : UInt64
  signerKid : String
  isNegotiationProposalTyp : Bool
  signatureValid : Bool
  deriving DecidableEq, Repr, Inhabited

/-- Compiled bilateral `CartMandate` claim set (`src/negotiation.rs::compile_merchant_cart_draft`, `RT-04`, `RT-24`). -/
structure CompiledDealCartClaims where
  negotiationId : String
  acceptedProposalHash : String
  sku : String
  currency : CurrencySpec
  netUnitMinor : UInt64
  quantity : UInt64
  taxMinor : UInt64
  totalAmountMinor : UInt64
  expiresAtUnix : UInt64
  commercialTerms : NegotiatedCommercialTerms
  offerSignerKid : String
  acceptSignerKid : String
  deriving DecidableEq, Repr, Inhabited

/-- Verifies a bilateral counter-signed `(offer, accept)` pair and compiles single-spend
    `CompiledDealCartClaims` binding `NegotiatedCommercialTerms` (`RT-04`, `RT-24`, `RT-25`). -/
def compileCounterSignedDeal
    (offer accept : SignedNegotiationProposal)
    (spentDeals : List String)
    (nowUnix : UInt64) : Except KernelErrorClass CompiledDealCartClaims := do
  if !offer.signatureValid || !accept.signatureValid ||
     !offer.isNegotiationProposalTyp || !accept.isNegotiationProposalTyp then
    .error .invalidSignatureOrTyp
  else if accept.proposerRole != offer.proposerRole.opposite ||
          offer.signerKid.isEmpty || accept.signerKid.isEmpty ||
          offer.signerKid == accept.signerKid then
    .error .invalidTurnOrAccept
  else if !(offer.kind == .offer || offer.kind == .counterOffer) ||
          accept.kind != .accept then
    .error .invalidTurnOrAccept
  else if offer.negotiationId.isEmpty ||
          offer.negotiationId != accept.negotiationId ||
          offer.proposalHash.isEmpty ||
          accept.proposalHash.isEmpty ||
          accept.parentHash != some offer.proposalHash ||
          offer.round == 0 ||
          decide (accept.round.toNat ≠ offer.round.toNat + 1) ||
          accept.params != offer.params ||
          accept.params.quantity == 0 then
    .error .invalidTurnOrAccept
  else
    let minExpNat := Nat.min offer.expiresAtUnix.toNat accept.expiresAtUnix.toNat
    if decide (nowUnix.toNat ≥ minExpNat) then
      .error .outsideAdmissibleEnvelope
    else if spentDeals.contains accept.proposalHash then
      .error .idempotencyOrReplayConflict
    else
      let subtotal ← checkedMulU64 accept.params.netUnitMinor accept.params.quantity
      let total ← checkedAddU64 subtotal accept.params.taxMinor
      .ok {
        negotiationId := accept.negotiationId
        acceptedProposalHash := accept.proposalHash
        sku := accept.params.sku
        currency := accept.params.currency
        netUnitMinor := accept.params.netUnitMinor
        quantity := accept.params.quantity
        taxMinor := accept.params.taxMinor
        totalAmountMinor := total
        expiresAtUnix := UInt64.ofNat minExpNat
        commercialTerms := {
          paymentNetDays := accept.params.paymentNetDays
          deliverySlaDays := accept.params.deliverySlaDays
          warrantyMonths := accept.params.warrantyMonths
        }
        offerSignerKid := offer.signerKid
        acceptSignerKid := accept.signerKid
      }

/-- **Theorem 23 (`bilateral_countersigned_single_spend_no_replay`, `RT-04`, `RT-25`)**:
    Every compiled deal enforces dual valid `a2a-negotiation-proposal+jws` signatures, opposite
    principal roles, distinct signer `kid`s, `accept.parentHash = some offer.proposalHash`,
    `accept.params = offer.params`, `now < min offer.exp accept.exp`, and `!spentDeals.contains
    accept.proposalHash` — and replaying after recording `accept.proposalHash :: spentDeals` fails
    closed with `.idempotencyOrReplayConflict`. -/
theorem bilateral_countersigned_single_spend_no_replay
    (offer accept : SignedNegotiationProposal)
    (spentDeals : List String) (nowUnix : UInt64) (claims : CompiledDealCartClaims)
    (hOk : compileCounterSignedDeal offer accept spentDeals nowUnix = .ok claims) :
    offer.signatureValid = true ∧
    accept.signatureValid = true ∧
    accept.proposerRole = offer.proposerRole.opposite ∧
    offer.signerKid ≠ accept.signerKid ∧
    accept.parentHash = some offer.proposalHash ∧
    accept.params = offer.params ∧
    nowUnix.toNat < Nat.min offer.expiresAtUnix.toNat accept.expiresAtUnix.toNat ∧
    spentDeals.contains accept.proposalHash = false ∧
    compileCounterSignedDeal offer accept (accept.proposalHash :: spentDeals) nowUnix =
      .error .idempotencyOrReplayConflict := by
  unfold compileCounterSignedDeal at hOk ⊢
  cases Decidable.em ((!offer.signatureValid || !accept.signatureValid ||
      !offer.isNegotiationProposalTyp || !accept.isNegotiationProposalTyp) = true) with
  | inl h1 => rw [if_pos h1] at hOk; cases hOk
  | inr h1 =>
    rw [if_neg h1] at hOk ⊢
    cases Decidable.em ((accept.proposerRole != offer.proposerRole.opposite ||
        offer.signerKid.isEmpty || accept.signerKid.isEmpty ||
        offer.signerKid == accept.signerKid) = true) with
    | inl h2 => rw [if_pos h2] at hOk; cases hOk
    | inr h2 =>
      rw [if_neg h2] at hOk ⊢
      cases Decidable.em ((!(offer.kind == .offer || offer.kind == .counterOffer) ||
          accept.kind != .accept) = true) with
      | inl h3 => rw [if_pos h3] at hOk; cases hOk
      | inr h3 =>
        rw [if_neg h3] at hOk ⊢
        cases Decidable.em ((offer.negotiationId.isEmpty ||
            offer.negotiationId != accept.negotiationId ||
            offer.proposalHash.isEmpty ||
            accept.proposalHash.isEmpty ||
            accept.parentHash != some offer.proposalHash ||
            offer.round == 0 ||
            decide (accept.round.toNat ≠ offer.round.toNat + 1) ||
            accept.params != offer.params ||
            accept.params.quantity == 0) = true) with
        | inl h4 => rw [if_pos h4] at hOk; cases hOk
        | inr h4 =>
          rw [if_neg h4] at hOk ⊢
          dsimp only at hOk ⊢
          cases Decidable.em (decide (nowUnix.toNat ≥ Nat.min offer.expiresAtUnix.toNat accept.expiresAtUnix.toNat) = true) with
          | inl h5 => rw [if_pos h5] at hOk; cases hOk
          | inr h5 =>
            rw [if_neg h5] at hOk ⊢
            cases Decidable.em (spentDeals.contains accept.proposalHash = true) with
            | inl h6 => rw [if_pos h6] at hOk; cases hOk
            | inr h6 =>
              have h1f := Bool.eq_false_iff.mpr h1
              have ⟨h1_13, _⟩ := Bool.or_eq_false_iff.mp h1f
              have ⟨h1_12, _⟩ := Bool.or_eq_false_iff.mp h1_13
              have ⟨hNotSigOF, hNotSigAF⟩ := Bool.or_eq_false_iff.mp h1_12
              have hSigO : offer.signatureValid = true := by
                cases hs : offer.signatureValid with
                | false => rw [hs] at hNotSigOF; cases hNotSigOF
                | true => rfl
              have hSigA : accept.signatureValid = true := by
                cases hs : accept.signatureValid with
                | false => rw [hs] at hNotSigAF; cases hNotSigAF
                | true => rfl
              have h2f := Bool.eq_false_iff.mpr h2
              have ⟨h2_13, hKidEqF⟩ := Bool.or_eq_false_iff.mp h2f
              have ⟨h2_12, _⟩ := Bool.or_eq_false_iff.mp h2_13
              have ⟨hRoleNeF, _⟩ := Bool.or_eq_false_iff.mp h2_12
              have hRole : accept.proposerRole = offer.proposerRole.opposite := by
                cases hr : (accept.proposerRole == offer.proposerRole.opposite) with
                | false =>
                  change (!(accept.proposerRole == offer.proposerRole.opposite)) = false at hRoleNeF
                  rw [hr] at hRoleNeF; cases hRoleNeF
                | true => exact eq_of_beq hr
              have hKidNe : offer.signerKid ≠ accept.signerKid := by
                intro hEq
                have hBeq : (offer.signerKid == accept.signerKid) = true := beq_iff_eq.mpr hEq
                rw [hBeq] at hKidEqF; cases hKidEqF
              have h4f := Bool.eq_false_iff.mpr h4
              have ⟨h4_18, _⟩ := Bool.or_eq_false_iff.mp h4f
              have ⟨h4_17, hParNeF⟩ := Bool.or_eq_false_iff.mp h4_18
              have ⟨h4_16, _⟩ := Bool.or_eq_false_iff.mp h4_17
              have ⟨h4_15, _⟩ := Bool.or_eq_false_iff.mp h4_16
              have ⟨_, hParentNeF⟩ := Bool.or_eq_false_iff.mp h4_15
              have hParent : accept.parentHash = some offer.proposalHash := by
                cases hp : (accept.parentHash == some offer.proposalHash) with
                | false =>
                  change (!(accept.parentHash == some offer.proposalHash)) = false at hParentNeF
                  rw [hp] at hParentNeF; cases hParentNeF
                | true => exact eq_of_beq hp
              have hPar : accept.params = offer.params := by
                cases hpa : (accept.params == offer.params) with
                | false =>
                  change (!(accept.params == offer.params)) = false at hParNeF
                  rw [hpa] at hParNeF; cases hParNeF
                | true => exact eq_of_beq hpa
              have hNotGe : ¬ (nowUnix.toNat ≥ Nat.min offer.expiresAtUnix.toNat accept.expiresAtUnix.toNat) :=
                fun h => h5 (decide_eq_true h)
              have hExpLt : nowUnix.toNat < Nat.min offer.expiresAtUnix.toNat accept.expiresAtUnix.toNat :=
                Nat.lt_of_not_le hNotGe
              have hUnspent : spentDeals.contains accept.proposalHash = false :=
                Bool.eq_false_iff.mpr h6
              have hHeadContains : (accept.proposalHash :: spentDeals).contains accept.proposalHash = true := by
                show List.elem accept.proposalHash (accept.proposalHash :: spentDeals) = true
                unfold List.elem
                rw [beq_self_eq_true]
              rw [if_pos hHeadContains]
              exact ⟨hSigO, hSigA, hRole, hKidNe, hParent, hPar, hExpLt, hUnspent, rfl⟩

/-- Helper extracting compiled fields from `compileCounterSignedDeal = .ok claims`. -/
theorem compileDeal_claims_eq
    (offer accept : SignedNegotiationProposal)
    (spentDeals : List String) (nowUnix : UInt64) (claims : CompiledDealCartClaims)
    (hOk : compileCounterSignedDeal offer accept spentDeals nowUnix = .ok claims) :
    claims.commercialTerms = {
      paymentNetDays := accept.params.paymentNetDays
      deliverySlaDays := accept.params.deliverySlaDays
      warrantyMonths := accept.params.warrantyMonths
    } ∧
    claims.acceptedProposalHash = accept.proposalHash ∧
    claims.expiresAtUnix = UInt64.ofNat (Nat.min offer.expiresAtUnix.toNat accept.expiresAtUnix.toNat) := by
  unfold compileCounterSignedDeal at hOk
  cases Decidable.em ((!offer.signatureValid || !accept.signatureValid ||
      !offer.isNegotiationProposalTyp || !accept.isNegotiationProposalTyp) = true) with
  | inl h1 => rw [if_pos h1] at hOk; cases hOk
  | inr h1 =>
    rw [if_neg h1] at hOk
    cases Decidable.em ((accept.proposerRole != offer.proposerRole.opposite ||
        offer.signerKid.isEmpty || accept.signerKid.isEmpty ||
        offer.signerKid == accept.signerKid) = true) with
    | inl h2 => rw [if_pos h2] at hOk; cases hOk
    | inr h2 =>
      rw [if_neg h2] at hOk
      cases Decidable.em ((!(offer.kind == .offer || offer.kind == .counterOffer) ||
          accept.kind != .accept) = true) with
      | inl h3 => rw [if_pos h3] at hOk; cases hOk
      | inr h3 =>
        rw [if_neg h3] at hOk
        cases Decidable.em ((offer.negotiationId.isEmpty ||
            offer.negotiationId != accept.negotiationId ||
            offer.proposalHash.isEmpty ||
            accept.proposalHash.isEmpty ||
            accept.parentHash != some offer.proposalHash ||
            offer.round == 0 ||
            decide (accept.round.toNat ≠ offer.round.toNat + 1) ||
            accept.params != offer.params ||
            accept.params.quantity == 0) = true) with
        | inl h4 => rw [if_pos h4] at hOk; cases hOk
        | inr h4 =>
          rw [if_neg h4] at hOk
          dsimp only at hOk
          cases Decidable.em (decide (nowUnix.toNat ≥ Nat.min offer.expiresAtUnix.toNat accept.expiresAtUnix.toNat) = true) with
          | inl h5 => rw [if_pos h5] at hOk; cases hOk
          | inr h5 =>
            rw [if_neg h5] at hOk
            cases Decidable.em (spentDeals.contains accept.proposalHash = true) with
            | inl h6 => rw [if_pos h6] at hOk; cases hOk
            | inr h6 =>
              rw [if_neg h6] at hOk
              cases hSub : checkedMulU64 accept.params.netUnitMinor accept.params.quantity with
              | error e => rw [hSub] at hOk; dsimp only [Bind.bind, Except.bind] at hOk; cases hOk
              | ok subtotal =>
                rw [hSub] at hOk
                dsimp only [Bind.bind, Except.bind] at hOk
                cases hTot : checkedAddU64 subtotal accept.params.taxMinor with
                | error e => rw [hTot] at hOk; dsimp only [Bind.bind, Except.bind] at hOk; cases hOk
                | ok total =>
                  rw [hTot] at hOk
                  dsimp only [Bind.bind, Except.bind] at hOk
                  injection hOk with hClaimsEq
                  rw [← hClaimsEq]
                  exact ⟨rfl, rfl, rfl⟩

/-- **Theorem 24 (`give_get_combinator_and_cart_claims_binding`, `RT-24`)**:
    Every compiled `CompiledDealCartClaims` binds `paymentNetDays`, `deliverySlaDays`, and
    `warrantyMonths` 1:1 from the bilaterally counter-signed `NegotiationParams`, and preserves
    any `checkGiveGetRules` satisfaction verified on `offer.params`. -/
theorem give_get_combinator_and_cart_claims_binding
    (rules : List GiveGetPolicyRule)
    (offer accept : SignedNegotiationProposal)
    (spentDeals : List String) (nowUnix : UInt64) (claims : CompiledDealCartClaims)
    (hGiveGet : checkGiveGetRules rules offer.params = true)
    (hOk : compileCounterSignedDeal offer accept spentDeals nowUnix = .ok claims) :
    checkGiveGetRules rules accept.params = true ∧
    claims.commercialTerms.paymentNetDays = offer.params.paymentNetDays ∧
    claims.commercialTerms.deliverySlaDays = offer.params.deliverySlaDays ∧
    claims.commercialTerms.warrantyMonths = offer.params.warrantyMonths ∧
    claims.acceptedProposalHash = accept.proposalHash := by
  have hBilat := bilateral_countersigned_single_spend_no_replay offer accept spentDeals nowUnix claims hOk
  have hParEq : accept.params = offer.params := hBilat.2.2.2.2.2.1
  have ⟨hTerms, hHash, _⟩ := compileDeal_claims_eq offer accept spentDeals nowUnix claims hOk
  rw [hTerms, hHash, hParEq]
  exact ⟨hGiveGet, rfl, rfl, rfl, rfl⟩

/-- **Theorem 25 (`compiled_deal_expiry_capped_by_both_proposals`, `RT-04`)**:
    The compiled `CartMandate` expiration timestamp `claims.expiresAtUnix` never exceeds either
    `offer.expiresAtUnix` or `accept.expiresAtUnix`, and satisfies `nowUnix < claims.expiresAtUnix`. -/
theorem compiled_deal_expiry_capped_by_both_proposals
    (offer accept : SignedNegotiationProposal)
    (spentDeals : List String) (nowUnix : UInt64) (claims : CompiledDealCartClaims)
    (hOk : compileCounterSignedDeal offer accept spentDeals nowUnix = .ok claims) :
    nowUnix.toNat < claims.expiresAtUnix.toNat ∧
    claims.expiresAtUnix.toNat ≤ offer.expiresAtUnix.toNat ∧
    claims.expiresAtUnix.toNat ≤ accept.expiresAtUnix.toNat := by
  have hBilat := bilateral_countersigned_single_spend_no_replay offer accept spentDeals nowUnix claims hOk
  have hExpLt := hBilat.2.2.2.2.2.2.1
  have ⟨_, _, hExpEq⟩ := compileDeal_claims_eq offer accept spentDeals nowUnix claims hOk
  rw [hExpEq]
  have hMinLt64 : Nat.min offer.expiresAtUnix.toNat accept.expiresAtUnix.toNat < UInt64.size :=
    Nat.lt_of_le_of_lt (Nat.min_le_left _ _) offer.expiresAtUnix.toBitVec.isLt
  rw [uint64_toNat_ofNat_of_lt _ hMinLt64]
  exact ⟨hExpLt, Nat.min_le_left _ _, Nat.min_le_right _ _⟩

/-!
## 10. Zero-Glue Kernel Monitors for `OracleMain` (`RT2-37`, `RT2-38`)
-/

/-- Pure zero-glue negotiation move monitor mirroring `src/verified_kernel/decisions.rs::decide_negotiation_move`
    1-to-1 for `OracleMain` execution (`RT2-38`). -/
def decideNegotiationMoveOracleKernel
    (currentRound proposalRound maxRounds : UInt32)
    (listUnit netUnit quantity taxMinor : UInt64)
    (discountBps initialCapBps decayBps : UInt16)
    (costMarginOpt : Option (UInt64 × UInt16))
    (buyerMaxOpt sellerMinOpt : Option UInt64)
    (doaPolicy : GrossDoaPolicy) : Except KernelErrorClass (UInt32 × KernelDoaTier) := do
  let _ ← GrossDoaPolicy.validate doaPolicy
  if currentRound.toNat + 1 ≥ UInt32.size then
    .error .arithmeticOverflow
  else
    let expectedRound := UInt32.ofNat (currentRound.toNat + 1)
    if proposalRound != expectedRound || proposalRound == 0 || quantity == 0 then
      .error .invalidTurnOrAccept
    else if proposalRound.toNat > maxRounds.toNat then
      .error .outsideAdmissibleEnvelope
    else
      let roundCap ← concessionCapForRound1Indexed initialCapBps decayBps proposalRound
      if discountBps.toNat > roundCap.toNat then
        .error .outsideAdmissibleEnvelope
      else
        let grossDeal ← grossDealMinorChecked listUnit quantity taxMinor
        let netDeal ← grossDealMinorChecked netUnit quantity taxMinor
        let _ ←
          match costMarginOpt with
          | none => .ok ()
          | some (costMinor, minMarginBps) => do
            let minNet ← minAllowedNetUnitPriceGaap costMinor minMarginBps
            if netUnit.toNat < minNet.toNat then
              .error .outsideAdmissibleEnvelope
            else
              .ok ()
        let buyerOk :=
          match buyerMaxOpt with
          | none => true
          | some maxTot => netDeal.toNat ≤ maxTot.toNat
        let sellerOk :=
          match sellerMinOpt with
          | none => true
          | some minUnit => netUnit.toNat ≥ minUnit.toNat
        if !buyerOk || !sellerOk then
          .error .outsideAdmissibleEnvelope
        else
          let doaTier := classifyProposalDoaGross discountBps grossDeal doaPolicy
          if doaTier == .rejectedExceedsCap then
            .error .outsideAdmissibleEnvelope
          else
            .ok (proposalRound, doaTier)

/-- Pure calibrated cart total conservation check mirroring `compute_calibrated_cart_totals` 1-to-1. -/
def computeCalibratedCartTotalsKernel
    (unitPriceMinor quantity discountMinor taxMinor : UInt64) :
    Except KernelErrorClass (UInt64 × UInt64 × UInt64) := do
  let grossSubtotal ← checkedMulU64 unitPriceMinor quantity
  let netSubtotal ← checkedSubU64 grossSubtotal discountMinor
  let netTotal ← checkedAddU64 netSubtotal taxMinor
  .ok (grossSubtotal, netSubtotal, netTotal)

/-- Pure zero-glue bilateral deal compilation monitor mirroring
    `src/verified_kernel/decisions.rs::decide_bilateral_deal_compilation_checked` 1-to-1 (`RT2-37`, `RT2-38`). -/
def decideBilateralDealCheckedOracleKernel
    (acceptedProposalHashHex : String)
    (offerAndAcceptSigsVerified rolesAreDistinct offerIsOffer acceptIsAccept : Bool)
    (offerRound acceptRound : UInt32)
    (parametersEqual : Bool)
    (unitPriceMinor quantity discountMinor taxMinor : UInt64)
    (offerExpiresUnix acceptExpiresUnix nowUnix : UInt64)
    (alreadySpent : Bool) : Except KernelErrorClass String := do
  if !offerIsOffer || !acceptIsAccept || quantity == 0 then
    .error .invalidTurnOrAccept
  else
    let _ ← computeCalibratedCartTotalsKernel unitPriceMinor quantity discountMinor taxMinor
    if !offerAndAcceptSigsVerified then
      .error .invalidSignatureOrTyp
    else if !rolesAreDistinct || offerRound == 0 || !parametersEqual then
      .error .invalidTurnOrAccept
    else if offerRound.toNat + 1 ≥ UInt32.size then
      .error .arithmeticOverflow
    else if acceptRound.toNat != offerRound.toNat + 1 then
      .error .invalidTurnOrAccept
    else if nowUnix.toNat ≥ offerExpiresUnix.toNat || nowUnix.toNat ≥ acceptExpiresUnix.toNat then
      .error .outsideAdmissibleEnvelope
    else if alreadySpent then
      .error .idempotencyOrReplayConflict
    else
      .ok acceptedProposalHashHex

end WebMcpKernel.NegotiationNonInterference
