/-!
# `webmcp-gate v0.4.0` — Reconciled Formal Verification of Commercial Negotiation Arbiter,
# True GAAP Business Governance, Anti-Sybil Reputation, and Persisted A2A/UCP Invariants

Self-contained, zero-`sorry`, pure Lean 4 standard-library (`Init` only — zero Mathlib
dependency) formal verification facade reconciling all `v0.3.0 -> v0.4.0` kernel invariants
(`RT-04`, `RT-17`, `RT-23`, `RT-28`, `RT-29`):

- **Theorem 1 (`RT-23` True GAAP Gross Margin)**: `src/verified_kernel.rs::min_allowed_net_unit_price_gaap`
  & `src/negotiation.rs::GrossMarginFloor::min_allowed_net_unit_price_minor` — enforces
  `minMarginBps < 10_000`, `costBasis = 0` positivity (`if minMarginBps > 0 then 1 else 0`), and
  exact ceiling `ceil((costBasis * 10_000) / (10_000 - minMarginBps))`.
- **Theorem 2 (`RT-04`, `RT-41` Checked Conservation)**: `NegotiationParameterVector` and
  `CartMandate::verify_checked_arithmetic` checked integer conservation.
- **Theorem 3 (`RT-04`, `RT-23` BATNA, GAAP ZOPA & Single-Spend Bilateral Compilation)**:
  `BatnaEnvelope`, true-GAAP ZOPA bounds, and `VerifiedBilateralDeal` / `SpentDealLedger`
  opposite-role single-spend non-replay.
- **Theorem 4 (`RT-28` 1-Indexed `(10_000 - decayBps)` Concession Decay & Session Termination)**:
  `concession_cap_for_round_1indexed` (`(1000, 2000, r=2) = 800`) and bounded round termination.
- **Theorem 5 (`RT-29` Pairwise Anti-Sybil Dampening, Anti-Reputation-Armor & Slash Dominance)**:
  `pairwise_sybil_weight_pct` (`185` ceiling) + `compute_bounded_reputation_score` (`min 100`
  pre-penalty clamp and unconditional `score = 0` gate security slash dominance).
- **Theorem 6 (`RT-17` A2A v1.0 8-State Absorbing Terminal Safety & Persisted Store SecurityLock)**:
  `TaskState::can_transition_to` and persisted `A2aTaskStore::context_security_locks` `UCP-E-000006`
  monotonic irreversible security latch.
- **Theorem 7 (`RT-28`, `RT-41` Full 4-Tier + Rejected Gross-List-Deal-Value DoA Monotonicity)**:
  `classify_gross_doa_tier` over `(discountBps, grossListDealMinor)` (`autonomous < salesManager <
  director < cfoOrVpFinance < rejectedExceedsCap`), proving discounts NEVER downgrade HITL approval.

Verify standalone or via Lake (zero external dependencies):
```
lake --dir proofs build ArbiterInvariants
lean proofs/ArbiterInvariants.lean
```
-/

namespace WebMcpGate.ArbiterInvariants

/-- Basis-point denominator (`10_000` bps = `100.00%`). -/
abbrev BASIS_POINTS_DENOM : Nat := 10000

/-- Exact integer ceiling division `ceil(numerator / denom) = (numerator + (denom - 1)) / denom`
    for any positive divisor `denom > 0`. -/
def ceilDivPos (numerator denom : Nat) : Nat :=
  (numerator + (denom - 1)) / denom

/-- Helper: if `a ≤ b * 10000`, then floor division `a / 10000 ≤ b`. -/
theorem div10000_le_of_le_mul (a b : Nat) (h : a ≤ b * BASIS_POINTS_DENOM) :
    a / BASIS_POINTS_DENOM ≤ b := by
  unfold BASIS_POINTS_DENOM at *
  omega

/-- Helper: floor division by `10_000` is monotonically non-decreasing. -/
theorem div10000_mono (a b : Nat) (h : a ≤ b) :
    a / BASIS_POINTS_DENOM ≤ b / BASIS_POINTS_DENOM := by
  unfold BASIS_POINTS_DENOM
  omega

/-- Universal ceiling-division soundness & minimality for any positive divisor `d > 0`. -/
theorem ceilDivPos_iff (n d p : Nat) (hd : d > 0) :
    p ≥ ceilDivPos n d ↔ p * d ≥ n := by
  unfold ceilDivPos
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

/-- Ceiling division by `d > 0` never undercuts `n` when multiplied back by `d`. -/
theorem ceilDivPos_mul_ge (n d : Nat) (hd : d > 0) :
    ceilDivPos n d * d ≥ n :=
  (ceilDivPos_iff n d (ceilDivPos n d) hd).mp (Nat.le_refl _)

/-- Ceiling division by `d > 0` is the exact minimal integer satisfying `p * d >= n`. -/
theorem ceilDivPos_minimal (n d p : Nat) (hd : d > 0) (h : p * d ≥ n) :
    p ≥ ceilDivPos n d :=
  (ceilDivPos_iff n d p hd).mpr h

/-!
## Theorem 1: True GAAP Gross-Margin Ceiling Soundness & Exact Minimality (`RT-23`)

Maps 1:1 to `min_allowed_net_unit_price_gaap` (`src/verified_kernel.rs`) and
`GrossMarginFloor::min_allowed_net_unit_price_minor` (`src/negotiation.rs`):
- Requires `minMarginBps < 10_000`.
- When `costBasis = 0`, returns `1` if `minMarginBps > 0` (`$0` price yields `0` realized margin)
  and `0` if `minMarginBps = 0`.
- When `costBasis > 0`, computes `ceil((costBasis * 10_000) / (10_000 - minMarginBps))`.
-/

/-- Minimum admissible net unit price (in integer minor units) enforcing true GAAP gross margin
    `(net - cost) / net >= minMarginBps / 10_000` (`RT-23`). -/
def minAllowedNetUnitPrice (costBasis minMarginBps : Nat) : Nat :=
  if costBasis == 0 then
    if minMarginBps > 0 then 1 else 0
  else
    ceilDivPos (costBasis * BASIS_POINTS_DENOM) (BASIS_POINTS_DENOM - minMarginBps)

/-- **Theorem 1a (`RT-23` Zero-Cost Positivity Guard)**:
    When `costBasis = 0`, any positive target margin requires `netUnitPrice >= 1`. -/
theorem gross_margin_zero_cost_positivity (minMarginBps : Nat) :
    minAllowedNetUnitPrice 0 minMarginBps = (if minMarginBps > 0 then 1 else 0) :=
  rfl

/-- **Theorem 1b (`RT-23` Concrete GAAP Ceiling Benchmarks)**:
    `cost = 100, m = 2000 (20%) -> 125` (not `v0.3.0` cost-plus `120`) and
    `cost = 100, m = 2500 (25%) -> 134`. -/
theorem gross_margin_concrete_gaap_vectors :
    minAllowedNetUnitPrice 100 2000 = 125 ∧
    minAllowedNetUnitPrice 100 2500 = 134 := by
  decide

/-- **Theorem 1c (True GAAP Gross Margin Floor Soundness & Completeness Equivalence, `RT-23`)**:
    For all `costBasis`, `minMarginBps < 10_000`, and `netUnitPrice`,
    `netUnitPrice >= minAllowedNetUnitPrice costBasis minMarginBps` holds iff
    `netUnitPrice * (10_000 - minMarginBps) >= costBasis * 10_000` and
    `(minMarginBps > 0 -> netUnitPrice > 0)`. -/
theorem gross_margin_floor_iff
    (costBasis minMarginBps netUnitPrice : Nat)
    (hMargin : minMarginBps < BASIS_POINTS_DENOM) :
    netUnitPrice ≥ minAllowedNetUnitPrice costBasis minMarginBps ↔
      (netUnitPrice * (BASIS_POINTS_DENOM - minMarginBps) ≥ costBasis * BASIS_POINTS_DENOM ∧
       (minMarginBps > 0 → netUnitPrice > 0)) := by
  unfold minAllowedNetUnitPrice
  cases costBasis with
  | zero =>
    have h0 : ((0 : Nat) == 0) = true := rfl
    rw [if_pos h0]
    by_cases hm : minMarginBps > 0
    · rw [if_pos hm]
      constructor
      · intro hGe1
        exact ⟨by omega, fun _ => by omega⟩
      · intro ⟨_, hImp⟩
        have hPos := hImp hm
        omega
    · rw [if_neg hm]
      constructor
      · intro _
        exact ⟨by omega, fun h => False.elim (hm h)⟩
      · intro _
        omega
  | succ c =>
    have hNe0 : ((c + 1 : Nat) == 0) = false := rfl
    rw [hNe0, if_neg Bool.false_ne_true]
    have hdPos : BASIS_POINTS_DENOM - minMarginBps > 0 := by omega
    rw [ceilDivPos_iff ((c + 1) * BASIS_POINTS_DENOM) (BASIS_POINTS_DENOM - minMarginBps) netUnitPrice hdPos]
    constructor
    · intro hGe
      refine ⟨hGe, ?_⟩
      intro _
      cases netUnitPrice with
      | zero =>
        rw [Nat.zero_mul] at hGe
        unfold BASIS_POINTS_DENOM at hGe
        omega
      | succ _ => omega
    · intro ⟨hGe, _⟩
      exact hGe

/-- **Theorem 1 (True GAAP Gross Margin Floor Ceiling Soundness, `RT-23`)**:
    Whenever `minMarginBps < 10_000` and `netUnitPrice >= minAllowedNetUnitPrice costBasis minMarginBps`,
    integer rounding NEVER undercuts the seller's GAAP gross margin. -/
theorem gross_margin_floor_ceiling_soundness
    (costBasis minMarginBps netUnitPrice : Nat)
    (hMargin : minMarginBps < BASIS_POINTS_DENOM)
    (hAdmitted : netUnitPrice ≥ minAllowedNetUnitPrice costBasis minMarginBps) :
    netUnitPrice * (BASIS_POINTS_DENOM - minMarginBps) ≥ costBasis * BASIS_POINTS_DENOM ∧
    (minMarginBps > 0 → netUnitPrice > 0) :=
  (gross_margin_floor_iff costBasis minMarginBps netUnitPrice hMargin).mp hAdmitted

/-!
## Theorem 2: Checked Discount, Line-Item Monotonicity, & Total Conservation

Maps 1:1 to `NegotiationParameterVector::compute_checked` / `verify_checked_math` in
`src/negotiation.rs` and `CartMandate::verify_checked_arithmetic` in `src/sales.rs`.
-/

/-- Integer discount amount for `discountBps` applied to `listUnit`. -/
def discountAmount (listUnit discountBps : Nat) : Nat :=
  (listUnit * discountBps) / BASIS_POINTS_DENOM

/-- Net unit price after applying `discountBps` to `listUnit`. -/
def applyDiscount (listUnit discountBps : Nat) : Nat :=
  listUnit - discountAmount listUnit discountBps

/-- Checked line-item subtotal (`netUnit * qty`). -/
def lineSubtotal (netUnit qty : Nat) : Nat :=
  netUnit * qty

/-- Checked total including non-negative tax (`subtotal + tax`). -/
def totalWithTax (subtotal tax : Nat) : Nat :=
  subtotal + tax

/-- Any valid basis-point discount (`discountBps ≤ 10000`) never exceeds `listUnit`. -/
theorem discount_amount_le_list_price
    (listUnit discountBps : Nat)
    (hDisc : discountBps ≤ BASIS_POINTS_DENOM) :
    discountAmount listUnit discountBps ≤ listUnit :=
  div10000_le_of_le_mul (listUnit * discountBps) listUnit
    (Nat.mul_le_mul_left listUnit hDisc)

/-- Discounted net unit price never exceeds `listUnit`. -/
theorem apply_discount_le_list_price (listUnit discountBps : Nat) :
    applyDiscount listUnit discountBps ≤ listUnit :=
  Nat.sub_le listUnit (discountAmount listUnit discountBps)

/-- Exact zero-underflow conservation: `netUnit + discountAmount = listUnit` when `discountBps ≤ 10000`. -/
theorem apply_discount_conservation
    (listUnit discountBps : Nat)
    (hDisc : discountBps ≤ BASIS_POINTS_DENOM) :
    applyDiscount listUnit discountBps + discountAmount listUnit discountBps = listUnit :=
  Nat.sub_add_cancel (discount_amount_le_list_price listUnit discountBps hDisc)

/-- Monotonicity in discount rate: a higher `discountBps` never yields a higher `netUnit`. -/
theorem apply_discount_antitone_in_bps
    (listUnit d1 d2 : Nat)
    (hLe : d1 ≤ d2) :
    applyDiscount listUnit d2 ≤ applyDiscount listUnit d1 := by
  have hAmt : discountAmount listUnit d1 ≤ discountAmount listUnit d2 :=
    div10000_mono (listUnit * d1) (listUnit * d2) (Nat.mul_le_mul_left listUnit hLe)
  unfold applyDiscount
  omega

/-- Line-item monotonicity: discounted subtotal never exceeds list-price subtotal. -/
theorem line_item_monotonicity (listUnit discountBps qty : Nat) :
    lineSubtotal (applyDiscount listUnit discountBps) qty ≤ lineSubtotal listUnit qty :=
  Nat.mul_le_mul_right qty (apply_discount_le_list_price listUnit discountBps)

/-- Non-negative tax conservation: `total = subtotal + tax ≥ subtotal`. -/
theorem total_conservation_nonneg (netUnit qty tax : Nat) :
    totalWithTax (lineSubtotal netUnit qty) tax ≥ lineSubtotal netUnit qty := by
  unfold totalWithTax
  omega

/-- **Theorem 2 (Checked Discount, Line-Item Monotonicity, & Total Conservation)**:
    For any `discountBps ≤ 10000`, `netUnit = listUnit - (listUnit * discountBps) / 10000`
    satisfies `netUnit ≤ listUnit`, exact conservation `netUnit + discountAmount = listUnit`,
    `netUnit * qty ≤ listUnit * qty`, and `subtotal + tax ≥ subtotal`. -/
theorem checked_discount_and_total_conservation
    (listUnit discountBps qty tax : Nat)
    (hDisc : discountBps ≤ BASIS_POINTS_DENOM) :
    let netUnit := applyDiscount listUnit discountBps
    let subtotal := lineSubtotal netUnit qty
    let total := totalWithTax subtotal tax
    netUnit ≤ listUnit ∧
    netUnit + discountAmount listUnit discountBps = listUnit ∧
    subtotal ≤ lineSubtotal listUnit qty ∧
    total ≥ subtotal :=
  ⟨apply_discount_le_list_price listUnit discountBps,
   apply_discount_conservation listUnit discountBps hDisc,
   line_item_monotonicity listUnit discountBps qty,
   total_conservation_nonneg (applyDiscount listUnit discountBps) qty tax⟩

/-- Sum of `(quantity, unit_price_minor)` line items in an AP2 `CartMandate`. -/
def cartLineItemsSum : List (Nat × Nat) → Nat
  | [] => 0
  | (qty, unitPrice) :: rest => qty * unitPrice + cartLineItemsSum rest

/-- **Theorem 2b (`CartMandate::verify_checked_arithmetic` Multi-Line Total Conservation)**:
    When `discountMinor ≤ sum(subtotals)` and `total = sum(subtotals) - discountMinor + taxMinor`,
    `total + discountMinor = sum(subtotals) + taxMinor` and `total ≥ sum(subtotals) - discountMinor`. -/
theorem cart_mandate_total_conservation
    (items : List (Nat × Nat)) (discountMinor taxMinor : Nat)
    (hDisc : discountMinor ≤ cartLineItemsSum items) :
    let itemsSum := cartLineItemsSum items
    let total := (itemsSum - discountMinor) + taxMinor
    total + discountMinor = itemsSum + taxMinor ∧
    total ≥ itemsSum - discountMinor := by
  dsimp only
  constructor
  · omega
  · omega

/-!
## Theorem 3: BATNA Envelope, GAAP ZOPA & Single-Spend Counter-Signed Deal Admission (`RT-04`, `RT-23`)

Maps 1:1 to `BatnaEnvelope`, `VerifiedBilateralDeal::verify`, and `SpentDealLedger` in
`src/negotiation.rs`.
-/

/-- Buyer Arbiter admission predicate: total cost does not exceed buyer's private BATNA ceiling. -/
def admitBuyerOffer (maxTotal total : Nat) : Prop :=
  total ≤ maxTotal

/-- Seller Arbiter admission predicate: net unit price meets or exceeds seller's private BATNA floor. -/
def admitSellerOffer (minUnit netUnit : Nat) : Prop :=
  netUnit ≥ minUnit

/-- Bilateral reservation-envelope predicate: both principals' BATNA predicates accept the deal. -/
def admitBilateralDeal (maxTotal minUnit netUnit qty tax : Nat) : Prop :=
  admitBuyerOffer maxTotal (totalWithTax (lineSubtotal netUnit qty) tax) ∧
  admitSellerOffer minUnit netUnit

/-- Bilateral principal role (`Buyer` vs `Seller`) for split-key counter-signature checks (`RT-04`). -/
inductive DealRole where
  | buyer
  | seller
  deriving DecidableEq, Repr

/-- Opposite counterparty role. -/
def DealRole.opposite : DealRole → DealRole
  | .buyer  => .seller
  | .seller => .buyer

/-- Counter-signed single-spend bilateral deal compilation gate (`src/verified_kernel.rs::decide_bilateral_deal_compilation`, `RT-04`). -/
def decideSingleSpendBilateralDeal
    (offerRole acceptRole : DealRole)
    (offerSigValid acceptSigValid : Bool)
    (offerHash : String)
    (acceptParentHash : Option String)
    (acceptHash : String)
    (paramsEqual : Bool)
    (offerRound acceptRound : Nat)
    (offerExp acceptExp nowUnix : Nat)
    (spentDeals : List String) : Bool :=
  offerSigValid &&
  acceptSigValid &&
  acceptRole == offerRole.opposite &&
  !offerHash.isEmpty &&
  !acceptHash.isEmpty &&
  acceptParentHash == some offerHash &&
  paramsEqual &&
  decide (offerRound ≥ 1 ∧ acceptRound = offerRound + 1) &&
  decide (nowUnix < Nat.min offerExp acceptExp) &&
  !spentDeals.contains acceptHash

/-- **Theorem 3a (BATNA Envelope Enforcement)**:
    No bilaterally admitted deal can ever violate either principal's reservation price. -/
theorem batna_envelope_enforcement
    (maxTotal minUnit netUnit qty tax : Nat)
    (hAdmitted : admitBilateralDeal maxTotal minUnit netUnit qty tax) :
    totalWithTax (lineSubtotal netUnit qty) tax ≤ maxTotal ∧ netUnit ≥ minUnit :=
  hAdmitted

/-- **Theorem 3b (Accepted Trade Implies Non-Empty ZOPA)**:
    Whenever both buyer and seller Arbiter predicates accept a trade, `minUnit * qty ≤ maxTotal`. -/
theorem accepted_trade_implies_nonempty_zopa
    (maxTotal minUnit netUnit qty tax : Nat)
    (hBuyer : admitBuyerOffer maxTotal (totalWithTax (lineSubtotal netUnit qty) tax))
    (hSeller : admitSellerOffer minUnit netUnit) :
    minUnit * qty ≤ maxTotal := by
  have hSub : minUnit * qty ≤ netUnit * qty :=
    Nat.mul_le_mul_right qty hSeller
  have hTot : netUnit * qty ≤ totalWithTax (lineSubtotal netUnit qty) tax :=
    total_conservation_nonneg netUnit qty tax
  exact Nat.le_trans (Nat.le_trans hSub hTot) hBuyer

/-- Stronger tax-adjusted ZOPA bound: `minUnit * qty + tax ≤ maxTotal`. -/
theorem accepted_trade_implies_tax_adjusted_zopa
    (maxTotal minUnit netUnit qty tax : Nat)
    (hBuyer : admitBuyerOffer maxTotal (totalWithTax (lineSubtotal netUnit qty) tax))
    (hSeller : admitSellerOffer minUnit netUnit) :
    minUnit * qty + tax ≤ maxTotal := by
  have hSub : minUnit * qty ≤ netUnit * qty :=
    Nat.mul_le_mul_right qty hSeller
  unfold admitBuyerOffer totalWithTax lineSubtotal at hBuyer
  omega

/-- **Theorem 3c (Empty ZOPA Impossibility)**:
    If `minUnit * qty > maxTotal`, no `(netUnit, tax)` pair can ever be admitted bilaterally. -/
theorem empty_zopa_impossibility
    (maxTotal minUnit netUnit qty tax : Nat)
    (hEmpty : minUnit * qty > maxTotal) :
    ¬ admitBilateralDeal maxTotal minUnit netUnit qty tax := by
  intro h
  have hZopa := accepted_trade_implies_nonempty_zopa maxTotal minUnit netUnit qty tax h.1 h.2
  omega

/-- **Theorem 3d (True GAAP Margin-Guarded Bilateral ZOPA Soundness, `RT-23`)**:
    Connecting reconciled Theorem 1 and Theorem 3: when seller sets
    `minUnit := minAllowedNetUnitPrice costBasis minMarginBps` (`minMarginBps < 10_000`),
    any bilaterally admitted trade satisfies
    `costBasis * 10_000 * qty <= maxTotal * (10_000 - minMarginBps)`. -/
theorem margin_guarded_zopa_soundness
    (maxTotal costBasis minMarginBps netUnit qty tax : Nat)
    (hMarginBound : minMarginBps < BASIS_POINTS_DENOM)
    (hBuyer : admitBuyerOffer maxTotal (totalWithTax (lineSubtotal netUnit qty) tax))
    (hSeller : admitSellerOffer (minAllowedNetUnitPrice costBasis minMarginBps) netUnit) :
    costBasis * BASIS_POINTS_DENOM * qty ≤ maxTotal * (BASIS_POINTS_DENOM - minMarginBps) := by
  have hFloor :
      costBasis * BASIS_POINTS_DENOM ≤ netUnit * (BASIS_POINTS_DENOM - minMarginBps) :=
    (gross_margin_floor_ceiling_soundness costBasis minMarginBps netUnit hMarginBound hSeller).1
  have hScaled :
      costBasis * BASIS_POINTS_DENOM * qty ≤
        netUnit * (BASIS_POINTS_DENOM - minMarginBps) * qty :=
    Nat.mul_le_mul_right qty hFloor
  have hSwap :
      netUnit * (BASIS_POINTS_DENOM - minMarginBps) * qty =
        (netUnit * qty) * (BASIS_POINTS_DENOM - minMarginBps) :=
    calc netUnit * (BASIS_POINTS_DENOM - minMarginBps) * qty
        = netUnit * ((BASIS_POINTS_DENOM - minMarginBps) * qty) := Nat.mul_assoc _ _ _
      _ = netUnit * (qty * (BASIS_POINTS_DENOM - minMarginBps)) := by
            rw [Nat.mul_comm (BASIS_POINTS_DENOM - minMarginBps) qty]
      _ = (netUnit * qty) * (BASIS_POINTS_DENOM - minMarginBps) := (Nat.mul_assoc _ _ _).symm
  have hNetLe : netUnit * qty ≤ maxTotal :=
    Nat.le_trans (total_conservation_nonneg netUnit qty tax) hBuyer
  have hNetScaled :
      (netUnit * qty) * (BASIS_POINTS_DENOM - minMarginBps) ≤
        maxTotal * (BASIS_POINTS_DENOM - minMarginBps) :=
    Nat.mul_le_mul_right (BASIS_POINTS_DENOM - minMarginBps) hNetLe
  rw [hSwap] at hScaled
  exact Nat.le_trans hScaled hNetScaled

/-- **Theorem 3e (Bilateral Counter-Signed Single-Spend Non-Replay, `RT-04`)**:
    `decideSingleSpendBilateralDeal` enforces dual valid signatures, opposite principal roles,
    hash linkage, `acceptRound = offerRound + 1`, non-expiry, and `!spentDeals.contains acceptHash` —
    and immediately rejects replay once `acceptHash` is recorded in `spentDeals`. -/
theorem bilateral_single_spend_deal_no_replay
    (oRole aRole : DealRole) (oSig aSig : Bool)
    (oHash : String) (aParent : Option String) (aHash : String)
    (parEq : Bool) (oRound aRound oExp aExp now : Nat) (spent : List String)
    (hOk : decideSingleSpendBilateralDeal oRole aRole oSig aSig oHash aParent aHash
             parEq oRound aRound oExp aExp now spent = true) :
    oSig = true ∧
    aSig = true ∧
    aRole = oRole.opposite ∧
    aParent = some oHash ∧
    parEq = true ∧
    aRound = oRound + 1 ∧
    now < Nat.min oExp aExp ∧
    spent.contains aHash = false ∧
    decideSingleSpendBilateralDeal oRole aRole oSig aSig oHash aParent aHash
      parEq oRound aRound oExp aExp now (aHash :: spent) = false := by
  unfold decideSingleSpendBilateralDeal at hOk
  have ⟨h1, hNotSpent⟩ := Bool.and_eq_true_iff.mp hOk
  have ⟨h2, hExpDec⟩ := Bool.and_eq_true_iff.mp h1
  have ⟨h3, hRndDec⟩ := Bool.and_eq_true_iff.mp h2
  have ⟨h4, hParEq⟩ := Bool.and_eq_true_iff.mp h3
  have ⟨h5, hParent⟩ := Bool.and_eq_true_iff.mp h4
  have ⟨h6, _⟩ := Bool.and_eq_true_iff.mp h5
  have ⟨h7, _⟩ := Bool.and_eq_true_iff.mp h6
  have ⟨h8, hRoleEq⟩ := Bool.and_eq_true_iff.mp h7
  have ⟨hOSig, hASig⟩ := Bool.and_eq_true_iff.mp h8
  have hUnspent : spent.contains aHash = false := by
    cases hs : spent.contains aHash
    · rfl
    · rw [hs] at hNotSpent; cases hNotSpent
  have hReplay : (aHash :: spent).contains aHash = true := by simp
  have hFalse : decideSingleSpendBilateralDeal oRole aRole oSig aSig oHash aParent aHash
      parEq oRound aRound oExp aExp now (aHash :: spent) = false := by
    unfold decideSingleSpendBilateralDeal
    rw [hReplay]
    simp only [Bool.not_true, Bool.and_false]
  exact ⟨hOSig, hASig, eq_of_beq hRoleEq, eq_of_beq hParent, hParEq,
    (of_decide_eq_true hRndDec).2, of_decide_eq_true hExpDec, hUnspent, hFalse⟩

/-!
## Theorem 4: 1-Indexed `(10_000 - decayBps)` Concession Decay & Session Termination (`RT-28`)

Maps 1:1 to `concession_cap_for_round_1indexed` (`src/verified_kernel.rs`) and
`concession_cap_for_round` (`src/negotiation.rs`):
- Rounds are **1-indexed**: round `1` (`<= 1`) returns `baseCap` (`0` decay steps).
- Each subsequent round `r + 1` (`r >= 1`) multiplies the cap by `(10_000 - decayBps) / 10_000`,
  matching `concessionCapForRound 1000 2000 2 = 800`.
-/

/-- Iterated concession decay over `steps` steps using retention `(10_000 - decayBps) / 10_000`. -/
def concessionCapAfterSteps (baseCap decayBps : Nat) : Nat → Nat
  | 0 => baseCap
  | s + 1 =>
    (concessionCapAfterSteps baseCap decayBps s * (BASIS_POINTS_DENOM - decayBps)) /
      BASIS_POINTS_DENOM

/-- 1-indexed per-round concession cap matching `src/negotiation.rs::concession_cap_for_round` (`RT-28`). -/
def concessionCapForRound (baseCap decayBps round : Nat) : Nat :=
  concessionCapAfterSteps baseCap decayBps (round - 1)

/-- **Theorem 4a_0 (`RT-28` Opening Round 1 Cap & Exact `800` Benchmark)**:
    At opening round `1`, `concessionCapForRound baseCap decayBps 1 = baseCap`, and
    `(baseCap = 1000, decayBps = 2000)` yields `800` at round `2` and `640` at round `3`. -/
theorem concession_cap_round_one_and_800_vector (baseCap decayBps : Nat) :
    concessionCapForRound baseCap decayBps 1 = baseCap ∧
    concessionCapForRound 1000 2000 2 = 800 ∧
    concessionCapForRound 1000 2000 3 = 640 :=
  ⟨rfl, rfl, rfl⟩

/-- **Theorem 4a (Single-Step 1-Indexed Concession Decay Monotonicity, `RT-28`)**:
    For any `r >= 1` (`_hDecay : decayBps <= 10000`), `cap(r + 1) <= cap(r)`. -/
theorem concession_cap_step_nonincreasing
    (baseCap decayBps r : Nat)
    (_hDecay : decayBps ≤ BASIS_POINTS_DENOM)
    (hRound : r ≥ 1) :
    concessionCapForRound baseCap decayBps (r + 1) ≤
      concessionCapForRound baseCap decayBps r := by
  unfold concessionCapForRound
  have hSub : (r + 1) - 1 = (r - 1) + 1 := by omega
  rw [hSub]
  dsimp [concessionCapAfterSteps]
  have hRetLe : BASIS_POINTS_DENOM - decayBps ≤ BASIS_POINTS_DENOM := Nat.sub_le _ _
  exact div10000_le_of_le_mul
    (concessionCapAfterSteps baseCap decayBps (r - 1) * (BASIS_POINTS_DENOM - decayBps))
    (concessionCapAfterSteps baseCap decayBps (r - 1))
    (Nat.mul_le_mul_left _ hRetLe)

/-- **Theorem 4b (Multi-Round 1-Indexed Concession Decay Monotonicity, `RT-28`)**:
    For all `1 <= r1 <= r2` (or any `0 <= r1 <= r2`) and `decayBps <= 10000`, `cap(r2) <= cap(r1)`. -/
theorem concession_cap_monotone
    (baseCap decayBps r1 r2 : Nat)
    (_hDecay : decayBps ≤ BASIS_POINTS_DENOM)
    (hLe : r1 ≤ r2) :
    concessionCapForRound baseCap decayBps r2 ≤
      concessionCapForRound baseCap decayBps r1 := by
  unfold concessionCapForRound
  have hStepsLe : r1 - 1 ≤ r2 - 1 := by omega
  generalize r1 - 1 = s1 at hStepsLe
  generalize r2 - 1 = s2 at hStepsLe
  induction s2 with
  | zero =>
    have hs1 : s1 = 0 := by omega
    subst hs1
    exact Nat.le_refl _
  | succ k ih =>
    by_cases hEq : s1 = k + 1
    · subst hEq
      exact Nat.le_refl _
    · have hLeK : s1 ≤ k := by omega
      have hStep : concessionCapAfterSteps baseCap decayBps (k + 1) ≤
          concessionCapAfterSteps baseCap decayBps k := by
        dsimp [concessionCapAfterSteps]
        exact div10000_le_of_le_mul _ _
          (Nat.mul_le_mul_left _ (Nat.sub_le BASIS_POINTS_DENOM decayBps))
      exact Nat.le_trans hStep (ih hLeK)

/-- Corollary: the concession cap at any round `r` never exceeds `baseCap`. -/
theorem concession_cap_le_base
    (baseCap decayBps r : Nat)
    (hDecay : decayBps ≤ BASIS_POINTS_DENOM) :
    concessionCapForRound baseCap decayBps r ≤ baseCap :=
  concession_cap_monotone baseCap decayBps 1 (Nat.max 1 r) hDecay (Nat.le_max_left 1 r)
    |> (fun h => by
      cases r with
      | zero => exact Nat.le_refl baseCap
      | succ k =>
        have hMax : Nat.max 1 (k + 1) = k + 1 := Nat.max_eq_right (by omega)
        rw [hMax] at h
        exact h)

/-- Abstracted outcome of a single Arbiter round evaluation (`NegotiationDecision`). -/
inductive ArbiterRoundOutcome where
  | signedProposal (nextRound : Nat)
  | escalateToHitl
  | walkawayBatna
  deriving DecidableEq, Repr

/-- Deterministic round-cap & HITL escalation gate enforced by `NegotiationArbiter`. -/
def evaluateRoundGate (round maxRounds : Nat) (requiresHitl : Bool) : ArbiterRoundOutcome :=
  if round ≥ maxRounds then
    ArbiterRoundOutcome.walkawayBatna
  else
    match requiresHitl with
    | true => ArbiterRoundOutcome.escalateToHitl
    | false => ArbiterRoundOutcome.signedProposal (round + 1)

/-- **Theorem 4c (Round-Cap Forces WalkawayBatna)**:
    Whenever `round ≥ maxRounds`, the Arbiter unconditionally returns `walkawayBatna`. -/
theorem round_cap_forces_walkaway
    (round maxRounds : Nat) (requiresHitl : Bool)
    (hCap : round ≥ maxRounds) :
    evaluateRoundGate round maxRounds requiresHitl = ArbiterRoundOutcome.walkawayBatna := by
  unfold evaluateRoundGate
  exact if_pos hCap

/-- Helper: a `signedProposal` outcome strictly advances `round` to `round + 1`. -/
theorem evaluateRoundGate_signed_implies_next
    (round maxRounds nextRound : Nat) (requiresHitl : Bool)
    (h : evaluateRoundGate round maxRounds requiresHitl =
           ArbiterRoundOutcome.signedProposal nextRound) :
    nextRound = round + 1 := by
  unfold evaluateRoundGate at h
  cases Decidable.em (round ≥ maxRounds) with
  | inl hCap =>
    rw [if_pos hCap] at h
    cases h
  | inr hNotCap =>
    rw [if_neg hNotCap] at h
    cases requiresHitl with
    | true => cases h
    | false =>
      injection h with hEq
      exact hEq.symm

/-- Predicate identifying a halted negotiation outcome (`escalateToHitl` or `walkawayBatna`). -/
def isSessionHalted : ArbiterRoundOutcome → Bool
  | ArbiterRoundOutcome.signedProposal _ => false
  | ArbiterRoundOutcome.escalateToHitl => true
  | ArbiterRoundOutcome.walkawayBatna => true

/-- Bounded multi-round session step runner modeling repeated Arbiter evaluations. -/
def runSession (maxRounds : Nat) (hitlSchedule : Nat → Bool) :
    Nat → Nat → ArbiterRoundOutcome
  | round, 0 => evaluateRoundGate round maxRounds (hitlSchedule round)
  | round, steps + 1 =>
    match evaluateRoundGate round maxRounds (hitlSchedule round) with
    | ArbiterRoundOutcome.signedProposal nextRound =>
      runSession maxRounds hitlSchedule nextRound steps
    | outcome => outcome

/-- **Theorem 4d (Bounded-Round Session Termination)**:
    Starting at `round`, any negotiation session terminates (reaches `walkawayBatna` or
    `escalateToHitl`) within any step budget `k` satisfying `round + k ≥ maxRounds`. -/
theorem session_terminates_within_budget
    (maxRounds : Nat) (hitlSchedule : Nat → Bool) (k round : Nat)
    (hBound : round + k ≥ maxRounds) :
    isSessionHalted (runSession maxRounds hitlSchedule round k) = true := by
  induction k generalizing round with
  | zero =>
    have hCap : round ≥ maxRounds := by omega
    have hWalk := round_cap_forces_walkaway round maxRounds (hitlSchedule round) hCap
    dsimp [runSession]
    simp [hWalk, isSessionHalted]
  | succ m ih =>
    dsimp [runSession]
    cases hGate : evaluateRoundGate round maxRounds (hitlSchedule round) with
    | walkawayBatna => rfl
    | escalateToHitl => rfl
    | signedProposal nextRound =>
      have hNext : nextRound = round + 1 :=
        evaluateRoundGate_signed_implies_next round maxRounds nextRound (hitlSchedule round) hGate
      subst hNext
      exact ih (round + 1) (by omega)

/-- Corollary: starting at round `0`, every negotiation session halts in `≤ maxRounds` steps. -/
theorem session_terminates_within_max_rounds
    (maxRounds : Nat) (hitlSchedule : Nat → Bool) :
    isSessionHalted (runSession maxRounds hitlSchedule 0 maxRounds) = true :=
  session_terminates_within_budget maxRounds hitlSchedule maxRounds 0 (by omega)

/-- Corollary: without HITL escalation, an unconverged session hits `walkawayBatna` in `≤ maxRounds` steps. -/
theorem autonomous_session_reaches_walkaway_at_cap
    (maxRounds k round : Nat)
    (hBound : round + k ≥ maxRounds) :
    runSession maxRounds (fun _ => false) round k = ArbiterRoundOutcome.walkawayBatna := by
  induction k generalizing round with
  | zero =>
    have hCap : round ≥ maxRounds := by omega
    dsimp [runSession]
    exact round_cap_forces_walkaway round maxRounds false hCap
  | succ m ih =>
    dsimp [runSession]
    cases Decidable.em (round ≥ maxRounds) with
    | inl hCap =>
      have hWalk := round_cap_forces_walkaway round maxRounds false hCap
      simp [hWalk]
    | inr hNotCap =>
      have hStep :
          evaluateRoundGate round maxRounds false =
            ArbiterRoundOutcome.signedProposal (round + 1) := by
        unfold evaluateRoundGate
        simp [hNotCap]
      rw [hStep]
      exact ih (round + 1) (by omega)

/-!
## Theorem 5: Pairwise Anti-Sybil Dampening, Anti-Reputation-Armor & Slash Dominance (`RT-29`)

Maps 1:1 to `pairwise_sybil_weight_pct` (`src/reputation.rs`) and
`compute_bounded_reputation_score` (`src/verified_kernel.rs`).
-/

/-- Pairwise diminishing reputation weight schedule (`100, 50, 25, 10, 0, ...`). -/
def pairWeight : Nat → Nat
  | 0 => 0
  | 1 => 100
  | 2 => 50
  | 3 => 25
  | 4 => 10
  | _ + 5 => 0

/-- Cumulative pairwise reputation weight over `n` settled trades between the same pair. -/
def cumPairWeight : Nat → Nat
  | 0 => 0
  | n + 1 => cumPairWeight n + pairWeight (n + 1)

/-- Every trade from the 5th onward between the same pair contributes zero weight. -/
theorem pairWeight_zero_of_ge_5 (m : Nat) (h : m ≥ 5) :
    pairWeight m = 0 := by
  match m with
  | 0 => omega
  | 1 => omega
  | 2 => omega
  | 3 => omega
  | 4 => omega
  | _ + 5 => rfl

/-- Cumulative pairwise weight is monotonically non-decreasing. -/
theorem cumPairWeight_monotone (n : Nat) :
    cumPairWeight n ≤ cumPairWeight (n + 1) := by
  dsimp [cumPairWeight]
  omega

/-- Exact saturation: for every `n ≥ 4`, `cumPairWeight n = 185`. -/
theorem cumPairWeight_eq_185_of_ge_4 (n : Nat) (h : n ≥ 4) :
    cumPairWeight n = 185 := by
  induction n with
  | zero => omega
  | succ k ih =>
    cases Decidable.em (k ≥ 4) with
    | inl hk =>
      have hPrev : cumPairWeight k = 185 := ih hk
      have hZero : pairWeight (k + 1) = 0 := pairWeight_zero_of_ge_5 (k + 1) (by omega)
      calc cumPairWeight (k + 1)
          = cumPairWeight k + pairWeight (k + 1) := rfl
        _ = 185 + 0 := by rw [hPrev, hZero]
        _ = 185 := rfl
    | inr hnk =>
      have hEq : k = 3 := by omega
      subst hEq
      decide

/-- **Theorem 5a (Pairwise Anti-Sybil Reputation Boundedness)**:
    For ALL `n : Nat`, `cumPairWeight n ≤ 185`. -/
theorem pairwise_antisybil_boundedness (n : Nat) :
    cumPairWeight n ≤ 185 := by
  match n with
  | 0 => decide
  | 1 => decide
  | 2 => decide
  | 3 => decide
  | m + 4 =>
    have hEq : cumPairWeight (m + 4) = 185 :=
      cumPairWeight_eq_185_of_ge_4 (m + 4) (by omega)
    omega

/-- Corollary: zero marginal Sybil gain for every trade beyond the 4th (`n ≥ 4`). -/
theorem sybil_zero_marginal_gain (n : Nat) (h : n ≥ 4) :
    cumPairWeight (n + 1) = cumPairWeight n := by
  have h1 : cumPairWeight (n + 1) = 185 := cumPairWeight_eq_185_of_ge_4 (n + 1) (by omega)
  have h2 : cumPairWeight n = 185 := cumPairWeight_eq_185_of_ge_4 n h
  omega

/-- Concrete sanity check: `1,000,000` colluding trades yield exactly `185`, never more. -/
theorem pairwise_antisybil_million_trades :
    cumPairWeight 1000000 = 185 :=
  cumPairWeight_eq_185_of_ge_4 1000000 (by omega)

/-- Bounded anti-armor & slash-dominant reputation score (`src/verified_kernel.rs`, `RT-29`). -/
def computeBoundedReputationScore
    (prior pos neg pen : Nat) (hasGateSlash : Bool) (maxFlowCap : Option Nat) : Nat × Bool :=
  if hasGateSlash then
    (0, true)
  else
    let clampedPrior := Nat.min prior 100
    let flowPos := match maxFlowCap with | some cap => Nat.min pos cap | none => pos
    let prePenalty := Nat.min 100 (clampedPrior + flowPos)
    (prePenalty - (neg + pen), false)

/-- **Theorem 5b (`RT-29` Anti-Reputation-Armor Pre-Penalty `min 100` Cap)**:
    Positive attestations are clamped to `100` BEFORE subtracting `neg + pen`, so `neg + pen > 0`
    strictly reduces score below `100` regardless of `pos`. -/
theorem reputation_anti_armor_cap_100
    (prior pos neg pen : Nat) (maxFlowCap : Option Nat) (hPen : neg + pen > 0) :
    (computeBoundedReputationScore prior pos neg pen false maxFlowCap).1 ≤ 100 - (neg + pen) ∧
    (computeBoundedReputationScore prior pos neg pen false maxFlowCap).1 < 100 := by
  unfold computeBoundedReputationScore
  simp only [Bool.false_eq_true, ↓reduceIte]
  have hPre : Nat.min 100 (Nat.min prior 100 + match maxFlowCap with | some cap => Nat.min pos cap | none => pos) ≤ 100 :=
    Nat.min_le_left 100 _
  omega

/-- **Theorem 5c (`RT-29` Gate Security Slash Unconditional `score = 0` Dominance)**:
    Whenever `hasGateSlash = true`, `computeBoundedReputationScore` unconditionally returns `(0, true)`. -/
theorem reputation_gate_slash_zero_dominance
    (prior pos neg pen : Nat) (maxFlowCap : Option Nat) :
    computeBoundedReputationScore prior pos neg pen true maxFlowCap = (0, true) :=
  rfl

/-!
## Theorem 6: A2A v1.0 Absorbing Terminal States & Persisted Store SecurityLock (`RT-17`)

Maps 1:1 to `TaskState::can_transition_to`, `NegotiatedExtensions::verify_no_downgrade`, and
persisted `A2aTaskStore::context_security_locks` (`src/a2a.rs`).
-/

/-- Exact 8-state Google A2A v1.0 task lifecycle state machine (`src/a2a.rs`). -/
inductive TaskState where
  | submitted
  | working
  | inputRequired
  | authRequired
  | completed
  | failed
  | rejected
  | canceled
  deriving DecidableEq, Repr

/-- Terminal-state classifier matching `TaskState::is_terminal` (`src/a2a.rs`). -/
def TaskState.isTerminal : TaskState → Bool
  | .completed => true
  | .failed    => true
  | .rejected  => true
  | .canceled  => true
  | _          => false

/-- Paused-state classifier matching `TaskState::is_paused` (`src/a2a.rs`). -/
def TaskState.isPaused : TaskState → Bool
  | .inputRequired => true
  | .authRequired  => true
  | _              => false

/-- Exact transition relation matching `TaskState::can_transition_to` (`src/a2a.rs`). -/
def TaskState.canTransition : TaskState → TaskState → Bool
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

/-- **Theorem 6a (A2A v1.0 Terminal-State Absorbing Safety)**:
    Every terminal state (`completed`, `failed`, `rejected`, `canceled`) has ZERO
    legal outgoing transitions. -/
theorem a2a_terminal_state_absorbing (s s' : TaskState)
    (hTerm : s.isTerminal = true) :
    s.canTransition s' = false := by
  cases s with
  | submitted => cases hTerm
  | working => cases hTerm
  | inputRequired => cases hTerm
  | authRequired => cases hTerm
  | completed => cases s' <;> rfl
  | failed => cases s' <;> rfl
  | rejected => cases s' <;> rfl
  | canceled => cases s' <;> rfl

/-- No state in the 8-state A2A machine permits a silent self-transition. -/
theorem a2a_no_self_transition (s : TaskState) :
    s.canTransition s = false := by
  cases s <;> rfl

/-- Multi-step reflexive-transitive reachability over legal `TaskState` transitions. -/
inductive TaskReachable : TaskState → TaskState → Prop where
  | refl (s : TaskState) : TaskReachable s s
  | step {s₁ s₂ s₃ : TaskState} :
      s₁.canTransition s₂ = true →
      TaskReachable s₂ s₃ →
      TaskReachable s₁ s₃

/-- **Theorem 6b (Multi-Step Terminal Irreversibility)**:
    Once a task reaches any terminal state `s`, no finite sequence of legal transitions
    can ever move it to any distinct state `s' ≠ s`. -/
theorem a2a_terminal_state_irreversible (s s' : TaskState)
    (hTerm : s.isTerminal = true)
    (hReach : TaskReachable s s') :
    s' = s := by
  cases hReach with
  | refl => rfl
  | @step _ s₂ _ hStep _ =>
    have hFalse := a2a_terminal_state_absorbing s s₂ hTerm
    rw [hFalse] at hStep
    cases hStep

/-- Monotonic `UCP-E-000006` session SecurityLock latch transition. -/
def nextSecurityLocked (prevLocked ap2MandateActive : Bool) : Bool :=
  prevLocked || ap2MandateActive

/-- Exact boolean gate matching `NegotiatedExtensions::verify_no_downgrade` (`src/a2a.rs`). -/
def verifyNoDowngrade (prevLocked currentLocked : Bool) : Bool :=
  (!prevLocked) || currentLocked

/-- Multi-call SecurityLock latch execution across an arbitrary sequence of A2A calls. -/
def runSecurityLockTrace (initLocked : Bool) (ap2Steps : List Bool) : Bool :=
  ap2Steps.foldl nextSecurityLocked initLocked

/-- Persisted context security-lock map (`A2aTaskStore::context_security_locks`, `RT-17`). -/
abbrev ContextLockStore := List (String × Bool)

/-- Lookup persisted `securityLocked` bit for `contextId` in `store` (`RT-17`). -/
def lookupPersistedContextLock (store : ContextLockStore) (contextId : String) : Bool :=
  match store.find? (fun (cid, _) => cid == contextId) with
  | some (_, locked) => locked
  | none => false

/-- Monotonic upsert into `ContextLockStore` (`RT-17`). -/
def upsertPersistedContextLock
    (store : ContextLockStore) (contextId : String) (locked : Bool) : ContextLockStore :=
  match store with
  | [] => [(contextId, locked)]
  | (cid, prev) :: rest =>
    if cid == contextId then
      (cid, prev || locked) :: rest
    else
      (cid, prev) :: upsertPersistedContextLock rest contextId locked

/-- Store-level RPC extension negotiation step (`RT-17`): enforces `verifyNoDowngrade` against the
    persisted `ContextLockStore` and latches `nextSecurityLocked` back into `store`. -/
def stepPersistedContextLockStore
    (store : ContextLockStore) (contextId : String) (requestEnablesAp2 : Bool) :
    Option ContextLockStore :=
  let prev := lookupPersistedContextLock store contextId
  if verifyNoDowngrade prev requestEnablesAp2 then
    some (upsertPersistedContextLock store contextId (nextSecurityLocked prev requestEnablesAp2))
  else
    none

/-- **Theorem 6c (`UCP-E-000006` SecurityLock Single-Step Monotonicity)**:
    Once `securityLocked = true`, `nextSecurityLocked` can never downgrade back to `false`. -/
theorem ucp_security_lock_monotone (prevLocked ap2MandateActive : Bool)
    (hLocked : prevLocked = true) :
    nextSecurityLocked prevLocked ap2MandateActive = true := by
  subst hLocked
  rfl

/-- Equivalent non-downgrade formulation: `nextSecurityLocked true _ ≠ false`. -/
theorem ucp_security_lock_never_downgrades (prevLocked ap2MandateActive : Bool)
    (hLocked : prevLocked = true) :
    nextSecurityLocked prevLocked ap2MandateActive ≠ false := by
  have hTrue := ucp_security_lock_monotone prevLocked ap2MandateActive hLocked
  rw [hTrue]
  decide

/-- **Theorem 6d (`UCP-E-000006` Multi-Call SecurityLock Irreversibility)**:
    Across any arbitrary trace of subsequent extension negotiations, an already-locked
    session remains `securityLocked = true`. -/
theorem ucp_security_lock_trace_irreversible (ap2Steps : List Bool) :
    runSecurityLockTrace true ap2Steps = true := by
  induction ap2Steps with
  | nil => rfl
  | cons hd tl ih =>
    dsimp [runSecurityLockTrace, List.foldl, nextSecurityLocked]
    exact ih

/-- **Theorem 6e (`NegotiatedExtensions::verify_no_downgrade` Soundness)**:
    Any call admitted by `verifyNoDowngrade` when `prevLocked = true` must retain `currentLocked = true`. -/
theorem ucp_verify_no_downgrade_sound (prevLocked currentLocked : Bool)
    (hPrev : prevLocked = true)
    (hOk : verifyNoDowngrade prevLocked currentLocked = true) :
    currentLocked = true := by
  subst hPrev
  cases currentLocked with
  | true => rfl
  | false => cases hOk

/-- Helper: `upsertPersistedContextLock` preserves every already-locked context `queryCid`. -/
theorem upsertPersistedContextLock_monotone
    (store : ContextLockStore) (updCid queryCid : String) (locked : Bool)
    (hPrior : lookupPersistedContextLock store queryCid = true) :
    lookupPersistedContextLock (upsertPersistedContextLock store updCid locked) queryCid = true := by
  unfold lookupPersistedContextLock at hPrior ⊢
  induction store with
  | nil => cases hPrior
  | cons hd tl ih =>
    rcases hd with ⟨cid, prev⟩
    unfold upsertPersistedContextLock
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

/-- **Theorem 6f (`RT-17` Persisted Store `contextSecurityLocks` Latch Irreversibility)**:
    Once `lookupPersistedContextLock store cid = true`, any downgrade request (`requestEnablesAp2 = false`)
    on `cid` fails closed (`none`), and every admitted store step (on `cid` or any other context)
    preserves `lookupPersistedContextLock store' cid = true` permanently. -/
theorem ucp_persisted_store_latch_irreversible
    (store : ContextLockStore) (cid otherCid : String) (reqAp2 : Bool)
    (hLocked : lookupPersistedContextLock store cid = true) :
    stepPersistedContextLockStore store cid false = none ∧
    (∀ store', stepPersistedContextLockStore store otherCid reqAp2 = some store' →
      lookupPersistedContextLock store' cid = true) := by
  constructor
  · unfold stepPersistedContextLockStore
    rw [hLocked]
    rfl
  · intro store' hStep
    unfold stepPersistedContextLockStore at hStep
    dsimp only at hStep
    by_cases hVer : verifyNoDowngrade (lookupPersistedContextLock store otherCid) reqAp2 = true
    · rw [if_pos hVer] at hStep
      injection hStep with hEq
      rw [← hEq]
      exact upsertPersistedContextLock_monotone store otherCid cid _ hLocked
    · rw [if_neg hVer] at hStep
      cases hStep

/-!
## Theorem 7: Full 4-Tier + Rejected Gross-Deal-Value DoA Monotonicity (`RT-28`, `RT-41`)

Maps 1:1 to `KernelDoaTier` & `classify_gross_doa_tier` (`src/verified_kernel.rs`) and
`SalesGovernancePolicy::evaluate_proposal_governance` (`src/negotiation.rs`):
- Complete 5-variant DoA lattice:
  `autonomous < salesManager < director < cfoOrVpFinance < rejectedExceedsCap`.
- Classifies over `(discountBps, grossListDealMinor)` where
  `grossListDealMinor = listUnit * qty + tax`, eliminating the `v0.3.0` post-discount DoA downgrade.
-/

/-- Complete 5-variant Delegation-of-Authority (DoA) lattice (`RT-28`). -/
inductive DoaTier where
  | autonomous
  | salesManager
  | director
  | cfoOrVpFinance
  | rejectedExceedsCap
  deriving DecidableEq, Repr

/-- Monotone rank in `0..4` for `DoaTier`. -/
def DoaTier.toRank : DoaTier → Nat
  | .autonomous         => 0
  | .salesManager       => 1
  | .director           => 2
  | .cfoOrVpFinance     => 3
  | .rejectedExceedsCap => 4

/-- Gross-list DoA policy thresholds across all 4 approval tiers (`RT-28`, `RT-41`). -/
structure DoaThresholds where
  maxAutoDiscountBps : Nat
  maxManagerDiscountBps : Nat
  maxDirectorDiscountBps : Nat
  maxCfoDiscountBps : Nat
  maxAutoDealMinor : Nat
  maxManagerDealMinor : Nat
  maxDirectorDealMinor : Nat
  maxCfoDealMinor : Nat
  deriving DecidableEq, Repr

/-- Nested-prefix discount DoA classifier matching `src/verified_kernel.rs:575-591`. -/
def classifyDiscountDoa (pol : DoaThresholds) (discountBps : Nat) : DoaTier :=
  if decide (discountBps > BASIS_POINTS_DENOM ∨ discountBps > pol.maxCfoDiscountBps) then
    .rejectedExceedsCap
  else if decide (discountBps ≤ pol.maxAutoDiscountBps ∧
                  discountBps ≤ pol.maxManagerDiscountBps ∧
                  discountBps ≤ pol.maxDirectorDiscountBps) then
    .autonomous
  else if decide (discountBps ≤ pol.maxManagerDiscountBps ∧
                  discountBps ≤ pol.maxDirectorDiscountBps) then
    .salesManager
  else if decide (discountBps ≤ pol.maxDirectorDiscountBps) then
    .director
  else
    .cfoOrVpFinance

/-- Nested-prefix gross-list deal DoA classifier matching `src/verified_kernel.rs:593-608`. -/
def classifyGrossDealDoa (pol : DoaThresholds) (grossListDealMinor : Nat) : DoaTier :=
  if decide (grossListDealMinor > pol.maxCfoDealMinor) then
    .rejectedExceedsCap
  else if decide (grossListDealMinor ≤ pol.maxAutoDealMinor ∧
                  grossListDealMinor ≤ pol.maxManagerDealMinor ∧
                  grossListDealMinor ≤ pol.maxDirectorDealMinor) then
    .autonomous
  else if decide (grossListDealMinor ≤ pol.maxManagerDealMinor ∧
                  grossListDealMinor ≤ pol.maxDirectorDealMinor) then
    .salesManager
  else if decide (grossListDealMinor ≤ pol.maxDirectorDealMinor) then
    .director
  else
    .cfoOrVpFinance

/-- Lattice join (`max`) over `DoaTier`. -/
def maxDoaTier (a b : DoaTier) : DoaTier :=
  if decide (a.toRank ≥ b.toRank) then a else b

/-- Combined 2D `(discountBps, grossListDealMinor)` DoA classifier (`RT-28`, `RT-41`). -/
def classifyGrossProposalDoa (pol : DoaThresholds) (discountBps grossListDealMinor : Nat) : DoaTier :=
  maxDoaTier (classifyDiscountDoa pol discountBps) (classifyGrossDealDoa pol grossListDealMinor)

/-- Helper: every `DoaTier.toRank` is bounded by `4`. -/
theorem doa_tier_rank_bounded_4 (t : DoaTier) : t.toRank ≤ 4 := by
  cases t <;> decide

/-- Helper: `maxDoaTier` is jointly monotonic in `.toRank`. -/
theorem maxDoaTier_monotone (a₁ a₂ b₁ b₂ : DoaTier)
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

/-- **Theorem 7a (`classifyDiscountDoa` Monotonicity, `RT-28`)**:
    `d1 <= d2 => (classifyDiscountDoa pol d1).toRank <= (classifyDiscountDoa pol d2).toRank`. -/
theorem classify_discount_doa_monotone (pol : DoaThresholds) (d1 d2 : Nat) (hLe : d1 ≤ d2) :
    (classifyDiscountDoa pol d1).toRank ≤ (classifyDiscountDoa pol d2).toRank := by
  unfold classifyDiscountDoa
  cases Decidable.em (d1 > BASIS_POINTS_DENOM ∨ d1 > pol.maxCfoDiscountBps) with
  | inl hRej1 =>
    have hRej2 : d2 > BASIS_POINTS_DENOM ∨ d2 > pol.maxCfoDiscountBps :=
      match hRej1 with
      | Or.inl h => Or.inl (Nat.lt_of_lt_of_le h hLe)
      | Or.inr h => Or.inr (Nat.lt_of_lt_of_le h hLe)
    rw [if_pos (decide_eq_true hRej1), if_pos (decide_eq_true hRej2)]
    exact Nat.le_refl _
  | inr hRej1 =>
    rw [if_neg (fun hd => hRej1 (of_decide_eq_true hd))]
    cases Decidable.em (d2 > BASIS_POINTS_DENOM ∨ d2 > pol.maxCfoDiscountBps) with
    | inl hRej2 =>
      rw [if_pos (decide_eq_true hRej2)]
      exact doa_tier_rank_bounded_4 _
    | inr hRej2 =>
      rw [if_neg (fun hd => hRej2 (of_decide_eq_true hd))]
      cases Decidable.em (d2 ≤ pol.maxAutoDiscountBps ∧
          d2 ≤ pol.maxManagerDiscountBps ∧ d2 ≤ pol.maxDirectorDiscountBps) with
      | inl hAuto2 =>
        have hAuto1 : d1 ≤ pol.maxAutoDiscountBps ∧
            d1 ≤ pol.maxManagerDiscountBps ∧ d1 ≤ pol.maxDirectorDiscountBps :=
          ⟨Nat.le_trans hLe hAuto2.1, Nat.le_trans hLe hAuto2.2.1, Nat.le_trans hLe hAuto2.2.2⟩
        rw [if_pos (decide_eq_true hAuto1), if_pos (decide_eq_true hAuto2)]
        exact Nat.le_refl _
      | inr hAuto2 =>
        rw [if_neg (fun hd => hAuto2 (of_decide_eq_true hd))]
        cases Decidable.em (d1 ≤ pol.maxAutoDiscountBps ∧
            d1 ≤ pol.maxManagerDiscountBps ∧ d1 ≤ pol.maxDirectorDiscountBps) with
        | inl hAuto1 =>
          rw [if_pos (decide_eq_true hAuto1)]
          exact Nat.zero_le _
        | inr hAuto1 =>
          rw [if_neg (fun hd => hAuto1 (of_decide_eq_true hd))]
          cases Decidable.em (d2 ≤ pol.maxManagerDiscountBps ∧ d2 ≤ pol.maxDirectorDiscountBps) with
          | inl hMgr2 =>
            have hMgr1 : d1 ≤ pol.maxManagerDiscountBps ∧ d1 ≤ pol.maxDirectorDiscountBps :=
              ⟨Nat.le_trans hLe hMgr2.1, Nat.le_trans hLe hMgr2.2⟩
            rw [if_pos (decide_eq_true hMgr1), if_pos (decide_eq_true hMgr2)]
            exact Nat.le_refl _
          | inr hMgr2 =>
            rw [if_neg (fun hd => hMgr2 (of_decide_eq_true hd))]
            cases Decidable.em (d1 ≤ pol.maxManagerDiscountBps ∧ d1 ≤ pol.maxDirectorDiscountBps) with
            | inl hMgr1 =>
              rw [if_pos (decide_eq_true hMgr1)]
              cases Decidable.em (d2 ≤ pol.maxDirectorDiscountBps) with
              | inl hDir2 => rw [if_pos (decide_eq_true hDir2)]; decide
              | inr hDir2 => rw [if_neg (fun hd => hDir2 (of_decide_eq_true hd))]; decide
            | inr hMgr1 =>
              rw [if_neg (fun hd => hMgr1 (of_decide_eq_true hd))]
              cases Decidable.em (d2 ≤ pol.maxDirectorDiscountBps) with
              | inl hDir2 =>
                have hDir1 : d1 ≤ pol.maxDirectorDiscountBps := Nat.le_trans hLe hDir2
                rw [if_pos (decide_eq_true hDir1), if_pos (decide_eq_true hDir2)]
                exact Nat.le_refl _
              | inr hDir2 =>
                rw [if_neg (fun hd => hDir2 (of_decide_eq_true hd))]
                cases Decidable.em (d1 ≤ pol.maxDirectorDiscountBps) with
                | inl hDir1 => rw [if_pos (decide_eq_true hDir1)]; decide
                | inr hDir1 => rw [if_neg (fun hd => hDir1 (of_decide_eq_true hd))]; decide

/-- **Theorem 7b (`classifyGrossDealDoa` Monotonicity, `RT-28`)**:
    `g1 <= g2 => (classifyGrossDealDoa pol g1).toRank <= (classifyGrossDealDoa pol g2).toRank`. -/
theorem classify_gross_deal_doa_monotone (pol : DoaThresholds) (g1 g2 : Nat) (hLe : g1 ≤ g2) :
    (classifyGrossDealDoa pol g1).toRank ≤ (classifyGrossDealDoa pol g2).toRank := by
  unfold classifyGrossDealDoa
  cases Decidable.em (g1 > pol.maxCfoDealMinor) with
  | inl hRej1 =>
    have hRej2 : g2 > pol.maxCfoDealMinor := Nat.lt_of_lt_of_le hRej1 hLe
    rw [if_pos (decide_eq_true hRej1), if_pos (decide_eq_true hRej2)]
    exact Nat.le_refl _
  | inr hRej1 =>
    rw [if_neg (fun hd => hRej1 (of_decide_eq_true hd))]
    cases Decidable.em (g2 > pol.maxCfoDealMinor) with
    | inl hRej2 =>
      rw [if_pos (decide_eq_true hRej2)]
      exact doa_tier_rank_bounded_4 _
    | inr hRej2 =>
      rw [if_neg (fun hd => hRej2 (of_decide_eq_true hd))]
      cases Decidable.em (g2 ≤ pol.maxAutoDealMinor ∧
          g2 ≤ pol.maxManagerDealMinor ∧ g2 ≤ pol.maxDirectorDealMinor) with
      | inl hAuto2 =>
        have hAuto1 : g1 ≤ pol.maxAutoDealMinor ∧
            g1 ≤ pol.maxManagerDealMinor ∧ g1 ≤ pol.maxDirectorDealMinor :=
          ⟨Nat.le_trans hLe hAuto2.1, Nat.le_trans hLe hAuto2.2.1, Nat.le_trans hLe hAuto2.2.2⟩
        rw [if_pos (decide_eq_true hAuto1), if_pos (decide_eq_true hAuto2)]
        exact Nat.le_refl _
      | inr hAuto2 =>
        rw [if_neg (fun hd => hAuto2 (of_decide_eq_true hd))]
        cases Decidable.em (g1 ≤ pol.maxAutoDealMinor ∧
            g1 ≤ pol.maxManagerDealMinor ∧ g1 ≤ pol.maxDirectorDealMinor) with
        | inl hAuto1 =>
          rw [if_pos (decide_eq_true hAuto1)]
          exact Nat.zero_le _
        | inr hAuto1 =>
          rw [if_neg (fun hd => hAuto1 (of_decide_eq_true hd))]
          cases Decidable.em (g2 ≤ pol.maxManagerDealMinor ∧ g2 ≤ pol.maxDirectorDealMinor) with
          | inl hMgr2 =>
            have hMgr1 : g1 ≤ pol.maxManagerDealMinor ∧ g1 ≤ pol.maxDirectorDealMinor :=
              ⟨Nat.le_trans hLe hMgr2.1, Nat.le_trans hLe hMgr2.2⟩
            rw [if_pos (decide_eq_true hMgr1), if_pos (decide_eq_true hMgr2)]
            exact Nat.le_refl _
          | inr hMgr2 =>
            rw [if_neg (fun hd => hMgr2 (of_decide_eq_true hd))]
            cases Decidable.em (g1 ≤ pol.maxManagerDealMinor ∧ g1 ≤ pol.maxDirectorDealMinor) with
            | inl hMgr1 =>
              rw [if_pos (decide_eq_true hMgr1)]
              cases Decidable.em (g2 ≤ pol.maxDirectorDealMinor) with
              | inl hDir2 => rw [if_pos (decide_eq_true hDir2)]; decide
              | inr hDir2 => rw [if_neg (fun hd => hDir2 (of_decide_eq_true hd))]; decide
            | inr hMgr1 =>
              rw [if_neg (fun hd => hMgr1 (of_decide_eq_true hd))]
              cases Decidable.em (g2 ≤ pol.maxDirectorDealMinor) with
              | inl hDir2 =>
                have hDir1 : g1 ≤ pol.maxDirectorDealMinor := Nat.le_trans hLe hDir2
                rw [if_pos (decide_eq_true hDir1), if_pos (decide_eq_true hDir2)]
                exact Nat.le_refl _
              | inr hDir2 =>
                rw [if_neg (fun hd => hDir2 (of_decide_eq_true hd))]
                cases Decidable.em (g1 ≤ pol.maxDirectorDealMinor) with
                | inl hDir1 => rw [if_pos (decide_eq_true hDir1)]; decide
                | inr hDir1 => rw [if_neg (fun hd => hDir1 (of_decide_eq_true hd))]; decide

/-- **Theorem 7c (Full 4-Tier + Rejected Gross-Deal DoA Monotonicity, `RT-28`, `RT-41`)**:
    `classifyGrossProposalDoa` is jointly monotonic across all 5 `DoaTier` levels in both
    `discountBps` and `grossListDealMinor`. -/
theorem doa_gross_full_4tier_monotone
    (pol : DoaThresholds) (d1 d2 g1 g2 : Nat)
    (hDisc : d1 ≤ d2) (hGross : g1 ≤ g2) :
    (classifyGrossProposalDoa pol d1 g1).toRank ≤ (classifyGrossProposalDoa pol d2 g2).toRank :=
  maxDoaTier_monotone _ _ _ _
    (classify_discount_doa_monotone pol d1 d2 hDisc)
    (classify_gross_deal_doa_monotone pol g1 g2 hGross)

/-- **Theorem 7 (Non-Autonomous DoA Escalation Irreversibility, `RT-28`)**:
    If `(d1, g1)` requires human escalation (`≠ DoaTier.autonomous`), then any proposal `(d2, g2)`
    with `d1 <= d2` and `g1 <= g2` also requires human escalation and can NEVER downgrade to `autonomous`. -/
theorem doa_non_autonomous_monotone
    (pol : DoaThresholds) (d1 d2 g1 g2 : Nat)
    (hDisc : d1 ≤ d2) (hGross : g1 ≤ g2)
    (hEsc : classifyGrossProposalDoa pol d1 g1 ≠ DoaTier.autonomous) :
    classifyGrossProposalDoa pol d2 g2 ≠ DoaTier.autonomous := by
  have hMono := doa_gross_full_4tier_monotone pol d1 d2 g1 g2 hDisc hGross
  have hRank1Pos : (classifyGrossProposalDoa pol d1 g1).toRank ≥ 1 := by
    cases ht : classifyGrossProposalDoa pol d1 g1 with
    | autonomous => exact False.elim (hEsc ht)
    | salesManager | director | cfoOrVpFinance | rejectedExceedsCap =>
      simp [DoaTier.toRank]
  intro hEq2
  rw [hEq2] at hMono
  change (classifyGrossProposalDoa pol d1 g1).toRank ≤ 0 at hMono
  omega

/-- **Theorem 7d (`RT-28` Fixed List-Deal Discount Non-Downgrade & `55_000` Vector)**:
    For any fixed `(listUnit, qty, tax)`, `grossDeal = listUnit * qty + tax` is invariant under
    `discountBps`, so granting a 10% discount (`d = 1000`) on a `55_000` cent list deal
    (`> 50_000` autonomous ceiling) stays at `.salesManager` rather than downgrading to `.autonomous`. -/
theorem doa_fixed_list_deal_discount_never_downgrades_rt28
    (pol : DoaThresholds) (listUnit qty tax d1 d2 : Nat) (hLe : d1 ≤ d2) :
    let grossDeal := totalWithTax (lineSubtotal listUnit qty) tax
    (classifyGrossProposalDoa pol d1 grossDeal).toRank ≤
      (classifyGrossProposalDoa pol d2 grossDeal).toRank ∧
    let samplePol : DoaThresholds := {
      maxAutoDiscountBps := 500
      maxManagerDiscountBps := 1500
      maxDirectorDiscountBps := 2500
      maxCfoDiscountBps := 4000
      maxAutoDealMinor := 50000
      maxManagerDealMinor := 200000
      maxDirectorDealMinor := 800000
      maxCfoDealMinor := 5000000
    }
    classifyGrossProposalDoa samplePol 0 55000 = .salesManager ∧
    classifyGrossProposalDoa samplePol 1000 55000 = .salesManager :=
  ⟨doa_gross_full_4tier_monotone pol d1 d2 _ _ hLe (Nat.le_refl _), rfl, rfl⟩

/-!
## Theorem 8: Stateful Negotiation Retry-Lockout & Cross-Round Cumulative Probe Cap (`RT-26`, `SOTA-08`)

Maps 1:1 to `NegotiationArbiter::validate_and_sign_advisor_move_stateful` and
`NegotiationSession::record_proposal` (`src/negotiation.rs`):
- Every same-round probe (both `Ok` and `Err`) increments `roundRetryCount` until `record_proposal`
  commits the round, preventing both interleaved `[reject, 0-bps safe]` resets and same-round
  `Ok`-probing binary search.
- Every rejected probe (`Err`) also increments monotonic `totalRejectedRetries` (never reset by
  round commits), preventing slow multi-round BATNA binary-search probing.
- Exceeding `MAX_ADVISOR_RETRIES_PER_ROUND` (`3`) or `MAX_SESSION_TOTAL_RETRIES` (`6`)
  irreversibly locks the session into `SessionLifecycle::WalkedAway`.
-/

/-- Intra-round probe cap matching `MAX_ADVISOR_RETRIES_PER_ROUND` (`src/negotiation.rs`). -/
abbrev MAX_ADVISOR_RETRIES_PER_ROUND : Nat := 3

/-- Cross-round cumulative rejected-probe cap matching `MAX_SESSION_TOTAL_RETRIES` (`src/negotiation.rs`). -/
abbrev MAX_SESSION_TOTAL_RETRIES : Nat := 6

/-- Abstract retry-lockout state of `NegotiationSession` (`src/negotiation.rs`). -/
structure RetryLockoutState where
  roundRetryCount : Nat
  totalRejectedRetries : Nat
  locked : Bool
  deriving DecidableEq, Repr

/-- Exact transition on a single advisor probe (`probeOk = true` for `Ok`, `false` for `Err`). -/
def stepRetryProbe (s : RetryLockoutState) (probeOk : Bool) : RetryLockoutState :=
  if s.locked then
    s
  else
    let nextRound := s.roundRetryCount + 1
    let nextTotal := if probeOk then s.totalRejectedRetries else s.totalRejectedRetries + 1
    let nextLocked :=
      decide (nextRound > MAX_ADVISOR_RETRIES_PER_ROUND ∨ nextTotal > MAX_SESSION_TOTAL_RETRIES)
    { roundRetryCount := nextRound, totalRejectedRetries := nextTotal, locked := nextLocked }

/-- Exact transition on `NegotiationSession::record_proposal` advancing `current_round`. -/
def stepCommitRound (s : RetryLockoutState) : RetryLockoutState :=
  if s.locked then
    s
  else
    { roundRetryCount := 0, totalRejectedRetries := s.totalRejectedRetries, locked := false }

/-- **Theorem 8a (Retry-Lockout Absorbing Safety)**:
    Once `s.locked = true`, neither `stepRetryProbe` nor `stepCommitRound` can ever unlock `s`. -/
theorem retry_lockout_absorbing (s : RetryLockoutState) (probeOk : Bool)
    (hLocked : s.locked = true) :
    (stepRetryProbe s probeOk).locked = true ∧ (stepCommitRound s).locked = true := by
  unfold stepRetryProbe stepCommitRound
  simp [hLocked]

/-- **Theorem 8b (Monotonic Cross-Round `totalRejectedRetries` Invariant)**:
    Neither `stepRetryProbe` nor `stepCommitRound` can ever decrease `totalRejectedRetries`. -/
theorem total_rejected_retries_monotone (s : RetryLockoutState) (probeOk : Bool) :
    s.totalRejectedRetries ≤ (stepRetryProbe s probeOk).totalRejectedRetries ∧
    s.totalRejectedRetries ≤ (stepCommitRound s).totalRejectedRetries := by
  unfold stepRetryProbe stepCommitRound
  cases hLock : s.locked with
  | true => simp
  | false =>
    cases probeOk <;> simp

/-- Helper: an unlocked probe strictly increments `roundRetryCount` by `1`. -/
theorem stepRetryProbe_round_of_unlocked (s : RetryLockoutState) (p : Bool)
    (h : s.locked = false) :
    (stepRetryProbe s p).roundRetryCount = s.roundRetryCount + 1 := by
  unfold stepRetryProbe; simp [h]

/-- Helper: an unlocked probe with `roundRetryCount ≥ 3` locks the session. -/
theorem stepRetryProbe_locks_of_round_ge_3 (s : RetryLockoutState) (p : Bool)
    (h : s.locked = false) (hr : s.roundRetryCount ≥ 3) :
    (stepRetryProbe s p).locked = true := by
  unfold stepRetryProbe MAX_ADVISOR_RETRIES_PER_ROUND
  simp only [h, Bool.false_eq_true, ↓reduceIte, decide_eq_true_eq]
  left
  omega

/-- **Theorem 8c (4 Same-Round Probes Unconditionally Lock — Zero Interleaved/Ok-Probe Bypass)**:
    For ANY initial state `s` and ANY 4 boolean probe outcomes `(p1, p2, p3, p4)` on the same
    round (including arbitrary `[Err, Ok, Err, Ok]` interleavings), the session is guaranteed to
    be locked (`locked = true`) after the 4th probe. -/
theorem same_round_four_probes_always_lock
    (s : RetryLockoutState) (p1 p2 p3 p4 : Bool) :
    let s1 := stepRetryProbe s p1
    let s2 := stepRetryProbe s1 p2
    let s3 := stepRetryProbe s2 p3
    let s4 := stepRetryProbe s3 p4
    s4.locked = true := by
  dsimp only
  cases h0 : s.locked with
  | true =>
    have h1 := (retry_lockout_absorbing s p1 h0).1
    have h2 := (retry_lockout_absorbing _ p2 h1).1
    have h3 := (retry_lockout_absorbing _ p3 h2).1
    exact (retry_lockout_absorbing _ p4 h3).1
  | false =>
    cases h1 : (stepRetryProbe s p1).locked with
    | true =>
      have h2 := (retry_lockout_absorbing _ p2 h1).1
      have h3 := (retry_lockout_absorbing _ p3 h2).1
      exact (retry_lockout_absorbing _ p4 h3).1
    | false =>
      cases h2 : (stepRetryProbe (stepRetryProbe s p1) p2).locked with
      | true =>
        have h3 := (retry_lockout_absorbing _ p3 h2).1
        exact (retry_lockout_absorbing _ p4 h3).1
      | false =>
        cases h3 : (stepRetryProbe (stepRetryProbe (stepRetryProbe s p1) p2) p3).locked with
        | true =>
          exact (retry_lockout_absorbing _ p4 h3).1
        | false =>
          have hr1 := stepRetryProbe_round_of_unlocked s p1 h0
          have hr2 := stepRetryProbe_round_of_unlocked (stepRetryProbe s p1) p2 h1
          have hr3 := stepRetryProbe_round_of_unlocked (stepRetryProbe (stepRetryProbe s p1) p2) p3 h2
          exact stepRetryProbe_locks_of_round_ge_3 _ p4 h3 (by omega)

/-- Action sequence for cross-round retry traces (`probe ok` or `commitRound`). -/
inductive SessionRetryAction where
  | probe (ok : Bool)
  | commitRound
  deriving DecidableEq, Repr

/-- Executes a list of `SessionRetryAction`s from state `s`. -/
def runRetryTrace (s : RetryLockoutState) : List SessionRetryAction → RetryLockoutState
  | [] => s
  | .probe ok :: rest => runRetryTrace (stepRetryProbe s ok) rest
  | .commitRound :: rest => runRetryTrace (stepCommitRound s) rest

/-- Counts rejected probes (`probe false`) in a `SessionRetryAction` trace. -/
def countRejectedProbes : List SessionRetryAction → Nat
  | [] => 0
  | .probe false :: rest => 1 + countRejectedProbes rest
  | _ :: rest => countRejectedProbes rest

/-- Helper: if `s.locked = true`, `runRetryTrace s actions` stays permanently locked. -/
theorem runRetryTrace_locked_absorbing (s : RetryLockoutState) (actions : List SessionRetryAction)
    (hLocked : s.locked = true) :
    (runRetryTrace s actions).locked = true := by
  induction actions generalizing s with
  | nil => exact hLocked
  | cons act rest ih =>
    cases act with
    | probe ok =>
      exact ih (stepRetryProbe s ok) (retry_lockout_absorbing s ok hLocked).1
    | commitRound =>
      exact ih (stepCommitRound s) (retry_lockout_absorbing s false hLocked).2

/-- Helper: while unlocked, `totalRejectedRetries` grows by at least `countRejectedProbes actions`. -/
theorem runRetryTrace_rejected_bound (s : RetryLockoutState) (actions : List SessionRetryAction) :
    (runRetryTrace s actions).locked = true ∨
      (runRetryTrace s actions).totalRejectedRetries ≥
        s.totalRejectedRetries + countRejectedProbes actions := by
  induction actions generalizing s with
  | nil =>
    right
    simp [runRetryTrace, countRejectedProbes]
  | cons act rest ih =>
    cases hLock : s.locked with
    | true =>
      left
      cases act with
      | probe ok =>
        exact runRetryTrace_locked_absorbing _ rest (retry_lockout_absorbing s ok hLock).1
      | commitRound =>
        exact runRetryTrace_locked_absorbing _ rest (retry_lockout_absorbing s false hLock).2
    | false =>
      cases act with
      | commitRound =>
        have hStep : (stepCommitRound s).totalRejectedRetries = s.totalRejectedRetries := by
          unfold stepCommitRound; simp [hLock]
        cases ih (stepCommitRound s) with
        | inl hL => exact Or.inl hL
        | inr hGe =>
          right
          simp only [runRetryTrace, countRejectedProbes]
          omega
      | probe ok =>
        cases ok with
        | true =>
          have hStep : (stepRetryProbe s true).totalRejectedRetries = s.totalRejectedRetries := by
            unfold stepRetryProbe; simp [hLock]
          cases ih (stepRetryProbe s true) with
          | inl hL => exact Or.inl hL
          | inr hGe =>
            right
            simp only [runRetryTrace, countRejectedProbes]
            omega
        | false =>
          have hStep : (stepRetryProbe s false).totalRejectedRetries = s.totalRejectedRetries + 1 := by
            unfold stepRetryProbe; simp [hLock]
          cases ih (stepRetryProbe s false) with
          | inl hL => exact Or.inl hL
          | inr hGe =>
            right
            simp only [runRetryTrace, countRejectedProbes]
            omega

/-- Helper: if `s.totalRejectedRetries > MAX_SESSION_TOTAL_RETRIES` is reached on an unlocked step,
    the step itself sets `locked = true`; thus any state reachable from `totalRejectedRetries ≤ 6`
    with `locked = false` satisfies `totalRejectedRetries ≤ 6`. -/
theorem runRetryTrace_unlocked_bounded (s : RetryLockoutState) (actions : List SessionRetryAction)
    (hInit : s.locked = true ∨ s.totalRejectedRetries ≤ MAX_SESSION_TOTAL_RETRIES) :
    (runRetryTrace s actions).locked = true ∨
      (runRetryTrace s actions).totalRejectedRetries ≤ MAX_SESSION_TOTAL_RETRIES := by
  induction actions generalizing s with
  | nil => exact hInit
  | cons act rest ih =>
    cases hLock : s.locked with
    | true =>
      left
      cases act with
      | probe ok =>
        exact runRetryTrace_locked_absorbing _ rest (retry_lockout_absorbing s ok hLock).1
      | commitRound =>
        exact runRetryTrace_locked_absorbing _ rest (retry_lockout_absorbing s false hLock).2
    | false =>
      have hLe : s.totalRejectedRetries ≤ MAX_SESSION_TOTAL_RETRIES := by
        cases hInit with
        | inl h => rw [h] at hLock; cases hLock
        | inr h => exact h
      cases act with
      | commitRound =>
        apply ih (stepCommitRound s)
        right
        unfold stepCommitRound
        simp [hLock, hLe]
      | probe ok =>
        apply ih (stepRetryProbe s ok)
        unfold stepRetryProbe
        simp only [hLock, Bool.false_eq_true, ↓reduceIte]
        cases ok with
        | true => right; simp [hLe]
        | false =>
          by_cases hGt : s.totalRejectedRetries + 1 > MAX_SESSION_TOTAL_RETRIES
          · left; simp [hGt]
          · right; simp; omega

/-- **Theorem 8d (Cross-Round Cumulative Cap — 7 Rejected Probes Always Lock)**:
    Starting from a fresh session (`roundRetryCount = 0, totalRejectedRetries = 0, locked = false`),
    ANY cross-round trace containing at least `MAX_SESSION_TOTAL_RETRIES + 1` (`7`) rejected probes
    — regardless of how many `commitRound` or `probe true` steps are interleaved — unconditionally
    ends locked (`locked = true`). -/
theorem cross_round_seven_rejected_probes_always_lock
    (actions : List SessionRetryAction)
    (hRej : countRejectedProbes actions ≥ MAX_SESSION_TOTAL_RETRIES + 1) :
    (runRetryTrace { roundRetryCount := 0, totalRejectedRetries := 0, locked := false } actions).locked = true := by
  let s0 : RetryLockoutState := { roundRetryCount := 0, totalRejectedRetries := 0, locked := false }
  have hBound := runRetryTrace_rejected_bound s0 actions
  have hCap := runRetryTrace_unlocked_bounded s0 actions (Or.inr (Nat.zero_le _))
  cases hCap with
  | inl hLocked => exact hLocked
  | inr hLe =>
    cases hBound with
    | inl hLocked => exact hLocked
    | inr hGe =>
      change (runRetryTrace s0 actions).totalRejectedRetries ≥ 0 + countRejectedProbes actions at hGe
      omega

end WebMcpGate.ArbiterInvariants
