/-!
# `webmcp-gate v0.3.0` — Formal Verification of Commercial Negotiation Arbiter,
# Business Governance, Anti-Sybil Reputation, and A2A/UCP State-Machine Invariants

Self-contained, zero-`sorry`, pure Lean 4 standard-library (`Init` only — zero Mathlib
dependency) formal verification module proving the exact integer-arithmetic and state-machine
invariants enforced by `webmcp-gate v0.3.0`:

- `src/negotiation.rs`: `GrossMarginFloor::min_allowed_net_unit_price_minor`,
  `NegotiationParameterVector::compute_checked`, `BatnaEnvelope`, `NegotiationArbiter`,
  and `SalesGovernancePolicy` DoA escalation.
- `src/sales.rs`: `CartMandate::verify_checked_arithmetic` checked integer conservation.
- `src/reputation.rs`: Pairwise diminishing anti-Sybil reputation weight schedule.
- `src/a2a.rs`: Google A2A v1.0 8-state `TaskState::can_transition_to` absorbing terminal
  safety and `UCP-E-000006` `NegotiatedExtensions::verify_no_downgrade` monotonic SecurityLock.
- `src/yaml_safe.rs`: `GovernanceYamlRules` monotonic DoA discount tier thresholds.

Verify with Lean 4 (zero external dependencies):
```
lean proofs/ArbiterInvariants.lean
```
-/

namespace WebMcpGate.ArbiterInvariants

/-- Basis-point denominator (`10_000` bps = 100.00%). -/
abbrev BASIS_POINTS_DENOM : Nat := 10000

/-- Exact integer ceiling division by `10_000`:
    `ceil(numerator / 10000) = (numerator + 9999) / 10000`. -/
def ceilDiv10000 (numerator : Nat) : Nat :=
  (numerator + 9999) / BASIS_POINTS_DENOM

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

/-!
## Theorem 1: Gross Margin Floor Ceiling Soundness & Exact Minimality

Maps 1:1 to `GrossMarginFloor::min_allowed_net_unit_price_minor` in `src/negotiation.rs`.
Using ceiling division `ceilDiv10000 (costBasis * (10000 + minMarginBps))`, integer rounding
can **never** undercut the seller's minimum gross margin floor, and no smaller integer unit
price satisfies the margin floor.
-/

/-- Minimum admissible net unit price (in integer minor units) enforcing `minMarginBps`
    above `costBasis` via ceiling division. -/
def minAllowedNetUnitPrice (costBasis minMarginBps : Nat) : Nat :=
  ceilDiv10000 (costBasis * (BASIS_POINTS_DENOM + minMarginBps))

/-- Ceiling division by `10_000` never undercuts its numerator when scaled back by `10_000`. -/
theorem ceilDiv10000_mul_ge (n : Nat) :
    ceilDiv10000 n * BASIS_POINTS_DENOM ≥ n := by
  unfold ceilDiv10000 BASIS_POINTS_DENOM
  omega

/-- Ceiling division by `10_000` is the exact minimal integer satisfying `p * 10000 ≥ n`. -/
theorem ceilDiv10000_minimal (n p : Nat) (h : p * BASIS_POINTS_DENOM ≥ n) :
    p ≥ ceilDiv10000 n := by
  unfold ceilDiv10000 BASIS_POINTS_DENOM at *
  omega

/-- **Theorem 1 (Gross Margin Floor Ceiling Soundness)**:
    For all natural numbers `costBasis`, `minMarginBps ≤ 10000`, and `netUnitPrice`,
    whenever `netUnitPrice ≥ minAllowedNetUnitPrice costBasis minMarginBps`,
    `netUnitPrice * 10000 ≥ costBasis * (10000 + minMarginBps)`.
    Rounding can never undercut the business's minimum gross margin. -/
theorem gross_margin_floor_ceiling_soundness
    (costBasis minMarginBps netUnitPrice : Nat)
    (_hMargin : minMarginBps ≤ BASIS_POINTS_DENOM)
    (hAdmit : netUnitPrice ≥ minAllowedNetUnitPrice costBasis minMarginBps) :
    netUnitPrice * BASIS_POINTS_DENOM ≥ costBasis * (BASIS_POINTS_DENOM + minMarginBps) := by
  have hCeil :
      minAllowedNetUnitPrice costBasis minMarginBps * BASIS_POINTS_DENOM ≥
        costBasis * (BASIS_POINTS_DENOM + minMarginBps) :=
    ceilDiv10000_mul_ge (costBasis * (BASIS_POINTS_DENOM + minMarginBps))
  have hMul :
      minAllowedNetUnitPrice costBasis minMarginBps * BASIS_POINTS_DENOM ≤
        netUnitPrice * BASIS_POINTS_DENOM :=
    Nat.mul_le_mul_right BASIS_POINTS_DENOM hAdmit
  exact Nat.le_trans hCeil hMul

/-- **Theorem 1b (Gross Margin Floor Soundness & Completeness Equivalence)**:
    `minAllowedNetUnitPrice` is both sound (never undercuts) and tight (never over-rejects). -/
theorem gross_margin_floor_iff (costBasis minMarginBps netUnitPrice : Nat) :
    netUnitPrice ≥ minAllowedNetUnitPrice costBasis minMarginBps ↔
      netUnitPrice * BASIS_POINTS_DENOM ≥ costBasis * (BASIS_POINTS_DENOM + minMarginBps) := by
  constructor
  · intro hAdmit
    have hCeil := ceilDiv10000_mul_ge (costBasis * (BASIS_POINTS_DENOM + minMarginBps))
    have hMul := Nat.mul_le_mul_right BASIS_POINTS_DENOM hAdmit
    exact Nat.le_trans hCeil hMul
  · intro hMargin
    exact ceilDiv10000_minimal (costBasis * (BASIS_POINTS_DENOM + minMarginBps)) netUnitPrice hMargin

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
## Theorem 3: BATNA Envelope Enforcement & Non-Empty ZOPA

Maps 1:1 to `BatnaEnvelope` and `NegotiationArbiter::validate_and_sign_advisor_move`
in `src/negotiation.rs`.
-/

/-- Buyer Arbiter admission predicate: total cost does not exceed buyer's private BATNA ceiling. -/
def admitBuyerOffer (maxTotal total : Nat) : Prop :=
  total ≤ maxTotal

/-- Seller Arbiter admission predicate: net unit price meets or exceeds seller's private BATNA floor. -/
def admitSellerOffer (minUnit netUnit : Nat) : Prop :=
  netUnit ≥ minUnit

/-- Bilateral admission predicate: both principals' private BATNA predicates accept the deal. -/
def admitBilateralDeal (maxTotal minUnit netUnit qty tax : Nat) : Prop :=
  admitBuyerOffer maxTotal (totalWithTax (lineSubtotal netUnit qty) tax) ∧
  admitSellerOffer minUnit netUnit

/-- **Theorem 3a (BATNA Envelope Enforcement)**:
    No bilaterally admitted deal can ever violate either principal's reservation price. -/
theorem batna_envelope_enforcement
    (maxTotal minUnit netUnit qty tax : Nat)
    (hAdmit : admitBilateralDeal maxTotal minUnit netUnit qty tax) :
    totalWithTax (lineSubtotal netUnit qty) tax ≤ maxTotal ∧ netUnit ≥ minUnit :=
  hAdmit

/-- **Theorem 3b (Accepted Trade Implies Non-Empty ZOPA)**:
    Whenever both buyer and seller Arbiter predicates admit a trade, the Zone of Possible
    Agreement (ZOPA) is non-empty: `minUnit * qty ≤ maxTotal`. -/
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

/-- **Theorem 3d (Margin-Guarded Bilateral ZOPA Soundness)**:
    Connecting Theorem 1 and Theorem 3: when seller sets `minUnit := minAllowedNetUnitPrice costBasis minMarginBps`,
    any bilaterally admitted trade satisfies `costBasis * (10000 + minMarginBps) * qty ≤ maxTotal * 10000`. -/
theorem margin_guarded_zopa_soundness
    (maxTotal costBasis minMarginBps netUnit qty tax : Nat)
    (hMarginBound : minMarginBps ≤ BASIS_POINTS_DENOM)
    (hBuyer : admitBuyerOffer maxTotal (totalWithTax (lineSubtotal netUnit qty) tax))
    (hSeller : admitSellerOffer (minAllowedNetUnitPrice costBasis minMarginBps) netUnit) :
    costBasis * (BASIS_POINTS_DENOM + minMarginBps) * qty ≤ maxTotal * BASIS_POINTS_DENOM := by
  have hFloor :
      costBasis * (BASIS_POINTS_DENOM + minMarginBps) ≤ netUnit * BASIS_POINTS_DENOM :=
    gross_margin_floor_ceiling_soundness costBasis minMarginBps netUnit hMarginBound hSeller
  have hScaled :
      costBasis * (BASIS_POINTS_DENOM + minMarginBps) * qty ≤
        netUnit * BASIS_POINTS_DENOM * qty :=
    Nat.mul_le_mul_right qty hFloor
  have hSwap :
      netUnit * BASIS_POINTS_DENOM * qty = (netUnit * qty) * BASIS_POINTS_DENOM :=
    calc netUnit * BASIS_POINTS_DENOM * qty
        = netUnit * (BASIS_POINTS_DENOM * qty) := Nat.mul_assoc netUnit BASIS_POINTS_DENOM qty
      _ = netUnit * (qty * BASIS_POINTS_DENOM) := by rw [Nat.mul_comm BASIS_POINTS_DENOM qty]
      _ = (netUnit * qty) * BASIS_POINTS_DENOM := (Nat.mul_assoc netUnit qty BASIS_POINTS_DENOM).symm
  have hNetLe : netUnit * qty ≤ maxTotal :=
    Nat.le_trans (total_conservation_nonneg netUnit qty tax) hBuyer
  have hNetScaled : (netUnit * qty) * BASIS_POINTS_DENOM ≤ maxTotal * BASIS_POINTS_DENOM :=
    Nat.mul_le_mul_right BASIS_POINTS_DENOM hNetLe
  have hScaled' :
      costBasis * (BASIS_POINTS_DENOM + minMarginBps) * qty ≤
        (netUnit * qty) * BASIS_POINTS_DENOM := by
    rw [← hSwap]
    exact hScaled
  exact Nat.le_trans hScaled' hNetScaled

/-!
## Theorem 4: Concession Decay Monotonicity & Bounded-Round Termination

Maps 1:1 to `BatnaEnvelope::concession_decay_bps`, `max_concession_for_round_bps`,
and `NegotiationArbiter` round-cap deadlock termination (`WalkawayBatna`) in `src/negotiation.rs`.
-/

/-- Per-round concession cap under geometric integer decay `decayBps / 10000` per round. -/
def concessionCapForRound (baseCap decayBps : Nat) : Nat → Nat
  | 0 => baseCap
  | r + 1 => (concessionCapForRound baseCap decayBps r * decayBps) / BASIS_POINTS_DENOM

/-- **Theorem 4a (Single-Step Concession Decay Monotonicity)**:
    For any `decayBps ≤ 10000` and round `r`, `cap(r + 1) ≤ cap(r)`. -/
theorem concession_cap_step_nonincreasing
    (baseCap decayBps r : Nat)
    (hDecay : decayBps ≤ BASIS_POINTS_DENOM) :
    concessionCapForRound baseCap decayBps (r + 1) ≤
      concessionCapForRound baseCap decayBps r := by
  dsimp [concessionCapForRound]
  exact div10000_le_of_le_mul
    (concessionCapForRound baseCap decayBps r * decayBps)
    (concessionCapForRound baseCap decayBps r)
    (Nat.mul_le_mul_left (concessionCapForRound baseCap decayBps r) hDecay)

/-- **Theorem 4b (Multi-Round Concession Decay Monotonicity)**:
    For all `r1 ≤ r2` and `decayBps ≤ 10000`, `cap(r2) ≤ cap(r1)`. -/
theorem concession_cap_monotone
    (baseCap decayBps r1 r2 : Nat)
    (hDecay : decayBps ≤ BASIS_POINTS_DENOM)
    (hLe : r1 ≤ r2) :
    concessionCapForRound baseCap decayBps r2 ≤
      concessionCapForRound baseCap decayBps r1 := by
  induction r2 with
  | zero =>
    have hEq : r1 = 0 := by omega
    subst hEq
    exact Nat.le_refl _
  | succ k ih =>
    cases Decidable.em (r1 = k + 1) with
    | inl hEq =>
      subst hEq
      exact Nat.le_refl _
    | inr hNe =>
      have hLeK : r1 ≤ k := by omega
      exact Nat.le_trans
        (concession_cap_step_nonincreasing baseCap decayBps k hDecay)
        (ih hLeK)

/-- Corollary: the concession cap at any round never exceeds `baseCap`. -/
theorem concession_cap_le_base
    (baseCap decayBps r : Nat)
    (hDecay : decayBps ≤ BASIS_POINTS_DENOM) :
    concessionCapForRound baseCap decayBps r ≤ baseCap :=
  concession_cap_monotone baseCap decayBps 0 r hDecay (Nat.zero_le r)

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
## Theorem 5: Pairwise Anti-Sybil Reputation Boundedness

Maps 1:1 to the pairwise diminishing weight schedule in `src/reputation.rs`:
- Trade #1 between `(attestor, subject)`: `100%` (`100`)
- Trade #2: `50%` (`50`)
- Trade #3: `25%` (`25`)
- Trade #4: `10%` (`10`)
- Trade #5+: `0%` (`0`)

Cumulative weight for any `n : Nat` (including `n = 1,000,000` Sybil trades) is bounded
above by the exact finite ceiling `185`.
-/

/-- Pairwise diminishing reputation weight schedule for the `k`-th verified settlement
    between the same `(attestor, subject)` pair. -/
def pairWeight : Nat → Nat
  | 0 => 0
  | 1 => 100
  | 2 => 50
  | 3 => 25
  | 4 => 10
  | _ + 5 => 0

/-- Cumulative pairwise reputation weight over `n` settled trades between the same pair:
    `cumPairWeight n = ∑_{k=1..n} pairWeight k`. -/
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

/-- **Theorem 5 (Pairwise Anti-Sybil Reputation Boundedness)**:
    For ALL `n : Nat`, `cumPairWeight n ≤ 185`. Two colluding agents can never farm
    unbounded reputation regardless of trade volume. -/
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

/-!
## Theorem 6: A2A v1.0 Terminal-State Absorbing Safety & UCP SecurityLock Monotonicity

Maps 1:1 to `TaskState`, `TaskState::is_terminal`, `TaskState::can_transition_to`,
`NegotiatedExtensions::security_locked`, and `NegotiatedExtensions::verify_no_downgrade`
in `src/a2a.rs`.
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

/-- Exact transition relation matching `TaskState::can_transition_to` (`src/a2a.rs`):
    - `submitted -> working`
    - `working -> inputRequired | authRequired`
    - `inputRequired | authRequired -> working`
    - any non-terminal state -> `completed | failed | rejected | canceled`
    - terminal states have zero outgoing transitions. -/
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

/-- Monotonic `UCP-E-000006` session SecurityLock latch transition: once `prevLocked = true`,
    the session stays locked regardless of whether subsequent calls advertise AP2. -/
def nextSecurityLocked (prevLocked ap2MandateActive : Bool) : Bool :=
  prevLocked || ap2MandateActive

/-- Exact boolean gate matching `NegotiatedExtensions::verify_no_downgrade` (`src/a2a.rs`):
    rejects (`false`) iff `prevLocked = true` and `currentLocked = false`. -/
def verifyNoDowngrade (prevLocked currentLocked : Bool) : Bool :=
  (!prevLocked) || currentLocked

/-- Multi-call SecurityLock latch execution across an arbitrary sequence of A2A calls. -/
def runSecurityLockTrace (initLocked : Bool) (ap2Steps : List Bool) : Bool :=
  ap2Steps.foldl nextSecurityLocked initLocked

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

/-!
## Bonus Theorem 7: Business Governance DoA Escalation Monotonicity

Maps 1:1 to `GovernanceYamlRules` (`src/yaml_safe.rs`) and `SalesGovernancePolicy`
(`src/negotiation.rs`): increasing a requested discount can never bypass an already-required
human Delegation-of-Authority (DoA) approval tier back to `autonomous`.
-/

/-- Delegation-of-Authority (DoA) escalation tier for commercial discounts. -/
inductive DoaTier where
  | autonomous
  | salesManager
  | cfoOrVpFinance
  | rejectedExceedsCap
  deriving DecidableEq, Repr

/-- Deterministic discount DoA classifier matching `SalesGovernancePolicy`. -/
def classifyDiscountDoa (maxAuto maxMgr maxCfo discountBps : Nat) : DoaTier :=
  if discountBps ≤ maxAuto then
    DoaTier.autonomous
  else if discountBps ≤ maxMgr then
    DoaTier.salesManager
  else if discountBps ≤ maxCfo then
    DoaTier.cfoOrVpFinance
  else
    DoaTier.rejectedExceedsCap

/-- **Theorem 7 (DoA Escalation Monotonicity)**:
    If a discount `d1` requires escalation (is non-autonomous), then any larger discount
    `d2 ≥ d1` also requires escalation and can never downgrade back to `autonomous`. -/
theorem doa_non_autonomous_monotone
    (maxAuto maxMgr maxCfo d1 d2 : Nat)
    (hLe : d1 ≤ d2)
    (hEsc : classifyDiscountDoa maxAuto maxMgr maxCfo d1 ≠ DoaTier.autonomous) :
    classifyDiscountDoa maxAuto maxMgr maxCfo d2 ≠ DoaTier.autonomous := by
  unfold classifyDiscountDoa at hEsc ⊢
  cases Decidable.em (d1 ≤ maxAuto) with
  | inl hAuto1 =>
    rw [if_pos hAuto1] at hEsc
    exact False.elim (hEsc rfl)
  | inr hNotAuto1 =>
    have hNotAuto2 : ¬ (d2 ≤ maxAuto) := by omega
    rw [if_neg hNotAuto2]
    cases Decidable.em (d2 ≤ maxMgr) with
    | inl hMgr =>
      rw [if_pos hMgr]
      intro hEq
      cases hEq
    | inr hNotMgr =>
      rw [if_neg hNotMgr]
      cases Decidable.em (d2 ≤ maxCfo) with
      | inl hCfo =>
        rw [if_pos hCfo]
        intro hEq
        cases hEq
      | inr hNotCfo =>
        rw [if_neg hNotCfo]
        intro hEq
        cases hEq

end WebMcpGate.ArbiterInvariants
