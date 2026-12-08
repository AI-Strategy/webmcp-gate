import Lean.Data.Json
import WebMcpKernel

/-!
# `WebMcpKernel.OracleMain` — High-Speed `--batch-jsonl` Differential & Co-Signer Oracle

Executable entrypoint for `webmcp-spec-oracle` (`lake --dir proofs build`).
Streams newline-delimited JSON (`JSONL`) requests from `stdin` and writes single-line JSON
verdicts (`admit` / `reject`) to `stdout` with immediate flush on every line.

In Wave 0, supports:
- `"domain": "health"` — liveness & toolchain readiness check
- `"domain": "types_probe"` — differential probes over `WebMcpKernel.Types` (`principal_id`,
  `caller_id`, `currency`, `checked_add_u64`, `checked_sub_u64`, `ceil_div_u128`, `anchor_70_pct`,
  `gross_deal`, and default `ping`)
- Fail-closed stubs for Wave 4 domains (`tool_guard`, `sanitizer`, `mandate_a2a`, `negotiation`,
  `reputation`)
-/

namespace WebMcpKernel.OracleMain

open Lean
open WebMcpKernel.Types

/-- Zero-filled 64-hex placeholder digest for Wave 0 health/types probes. -/
def zeroDigestHex : String :=
  "0000000000000000000000000000000000000000000000000000000000000000"

/-- Construct a wire-compatible `admit` response object. -/
def mkAdmitResponse (normalizedCode : String) (extraFields : List (String × Json) := []) : Json :=
  Json.mkObj (
    [ ("verdict", Json.str "admit")
    , ("decision_digest_hex", Json.str zeroDigestHex)
    , ("normalized_code", Json.str normalizedCode)
    ] ++ extraFields
  )

/-- Construct a wire-compatible `reject` response object from a `KernelErrorClass`. -/
def mkRejectResponse (err : KernelErrorClass) (extraFields : List (String × Json) := []) : Json :=
  Json.mkObj (
    [ ("verdict", Json.str "reject")
    , ("error_class", Json.str err.toWireCode)
    ] ++ extraFields
  )

/-- Extract an optional string field from a JSON object. -/
def getOptStr (j : Json) (key : String) : Option String :=
  match j.getObjVal? key with
  | .ok (.str s) => some s
  | _ => none

/-- Extract an optional non-negative `Nat` field from a JSON object. -/
def getOptNat (j : Json) (key : String) : Option Nat :=
  match j.getObjVal? key with
  | .ok (.num n) =>
    if n.exponent == 0 && n.mantissa ≥ 0 then
      some n.mantissa.toNat
    else
      none
  | _ => none

/-- Convert a `Nat` strictly bounded by `UInt64.size` into `UInt64`, or fail closed. -/
def natToU64Checked (n : Nat) : Except KernelErrorClass UInt64 :=
  if n < UInt64.size then
    .ok (UInt64.ofNat n)
  else
    .error .arithmeticOverflow

/-- Convert a `Nat` strictly bounded by `U128_MODULUS` into `BitVec 128`, or fail closed. -/
def natToU128Checked (n : Nat) : Except KernelErrorClass (BitVec 128) :=
  if n < U128_MODULUS then
    .ok (BitVec.ofNat 128 n)
  else
    .error .arithmeticOverflow

/-- Dispatch `"domain": "types_probe"` queries against `WebMcpKernel.Types`. -/
def handleTypesProbe (req : Json) : Json :=
  let op := (getOptStr req "op").getD "ping"
  match op with
  | "ping" =>
    mkAdmitResponse "types_probe_ok" [("oracle_version", Json.str "0.4.0-w0")]
  | "principal_id" =>
    match getOptStr req "raw" with
    | none => mkRejectResponse .invalidJson
    | some raw =>
      match canonicalizePrincipalId raw with
      | .ok pid => mkAdmitResponse pid.val
      | .error e => mkRejectResponse e
  | "caller_id" =>
    match getOptStr req "raw" with
    | none => mkRejectResponse .invalidJson
    | some raw =>
      match canonicalizeCallerId raw with
      | .ok cid => mkAdmitResponse cid.val
      | .error e => mkRejectResponse e
  | "currency" =>
    match getOptStr req "code" with
    | none => mkRejectResponse .invalidJson
    | some code =>
      let decOpt : Except KernelErrorClass (Option UInt8) :=
        match req.getObjVal? "decimals" with
        | .error _ => .ok none
        | .ok .null => .ok none
        | .ok _ =>
          match getOptNat req "decimals" with
          | some d =>
            if d < 256 then .ok (some (UInt8.ofNat d)) else .error .currencyMismatch
          | none => .error .invalidJson
      match decOpt with
      | .error e => mkRejectResponse e
      | .ok expected =>
        match CurrencySpec.fromRegistry code expected with
        | .ok spec =>
          mkAdmitResponse spec.code.asStr
            [("minor_decimals", Json.num spec.minorDecimals.toNat)]
        | .error e => mkRejectResponse e
  | "checked_add_u64" =>
    match getOptNat req "a", getOptNat req "b" with
    | some aNat, some bNat =>
      let res : Except KernelErrorClass UInt64 := do
        let a ← natToU64Checked aNat
        let b ← natToU64Checked bNat
        checkedAddU64 a b
      match res with
      | .ok r => mkAdmitResponse (toString r.toNat) [("value", Json.num r.toNat)]
      | .error e => mkRejectResponse e
    | _, _ => mkRejectResponse .invalidJson
  | "checked_sub_u64" =>
    match getOptNat req "a", getOptNat req "b" with
    | some aNat, some bNat =>
      let res : Except KernelErrorClass UInt64 := do
        let a ← natToU64Checked aNat
        let b ← natToU64Checked bNat
        checkedSubU64 a b
      match res with
      | .ok r => mkAdmitResponse (toString r.toNat) [("value", Json.num r.toNat)]
      | .error e => mkRejectResponse e
    | _, _ => mkRejectResponse .invalidJson
  | "ceil_div_u128" =>
    match getOptNat req "num", getOptNat req "denom" with
    | some numNat, some denomNat =>
      let res : Except KernelErrorClass UInt64 := do
        let num ← natToU128Checked numNat
        let denom ← natToU128Checked denomNat
        ceilDivU128ToU64 num denom
      match res with
      | .ok q => mkAdmitResponse (toString q.toNat) [("value", Json.num q.toNat)]
      | .error e => mkRejectResponse e
    | _, _ => mkRejectResponse .invalidJson
  | "anchor_70_pct" =>
    match getOptNat req "list_unit" with
    | some listNat =>
      match natToU64Checked listNat with
      | .ok listU64 =>
        let r := u128Anchor70Pct listU64
        mkAdmitResponse (toString r.toNat) [("value", Json.num r.toNat)]
      | .error e => mkRejectResponse e
    | none => mkRejectResponse .invalidJson
  | "gross_deal" =>
    match getOptNat req "list_unit", getOptNat req "qty", getOptNat req "tax" with
    | some lNat, some qNat, some tNat =>
      let res : Except KernelErrorClass UInt64 := do
        let l ← natToU64Checked lNat
        let q ← natToU64Checked qNat
        let t ← natToU64Checked tNat
        grossDealMinorChecked l q t
      match res with
      | .ok g => mkAdmitResponse (toString g.toNat) [("value", Json.num g.toNat)]
      | .error e => mkRejectResponse e
    | _, _, _ => mkRejectResponse .invalidJson
  | _ =>
    mkRejectResponse .invalidPolicy [("detail", Json.str "unknown_types_probe_op")]

/-- Evaluate a single JSONL line into a single JSON verdict object. -/
def evaluateJsonLine (rawLine : String) : Json :=
  match Json.parse rawLine with
  | .error _ => mkRejectResponse .invalidJson
  | .ok req =>
    match getOptStr req "domain" with
    | some "health" =>
      mkAdmitResponse "ok"
        [ ("domain", Json.str "health")
        , ("status", Json.str "ok")
        , ("oracle_version", Json.str "0.4.0-w0")
        ]
    | some "types_probe" => handleTypesProbe req
    | some "tool_guard"
    | some "sanitizer"
    | some "mandate_a2a"
    | some "negotiation"
    | some "reputation" =>
      mkRejectResponse .invalidPolicy [("detail", Json.str "domain_pending_wave4")]
    | _ =>
      mkRejectResponse .invalidJson [("detail", Json.str "missing_or_unknown_domain")]

/-- Total `--batch-jsonl` stdin -> stdout loop (zero `partial` definitions). -/
def runBatchJsonlLoop : IO UInt32 := do
  let stdin ← IO.getStdin
  let stdout ← IO.getStdout
  repeat do
    let line ← stdin.getLine
    if line.isEmpty then
      break
    let trimmed := line.trim
    if !trimmed.isEmpty then
      let resp := evaluateJsonLine trimmed
      stdout.putStrLn resp.compress
      stdout.flush
  return 0

end WebMcpKernel.OracleMain

/-- CLI entrypoint for `webmcp-spec-oracle`. -/
def main (args : List String) : IO UInt32 := do
  match args with
  | [] | ["--batch-jsonl"] =>
    WebMcpKernel.OracleMain.runBatchJsonlLoop
  | ["--health"] =>
    let stdout ← IO.getStdout
    let resp := WebMcpKernel.OracleMain.mkAdmitResponse "ok"
      [ ("domain", Lean.Json.str "health")
      , ("status", Lean.Json.str "ok")
      , ("oracle_version", Lean.Json.str "0.4.0-w0")
      ]
    stdout.putStrLn resp.compress
    stdout.flush
    return 0
  | _ =>
    let stderr ← IO.getStderr
    stderr.putStrLn "usage: webmcp-spec-oracle [--batch-jsonl | --health]"
    return 2
