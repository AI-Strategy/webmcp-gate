import Lean.Data.Json
import WebMcpKernel

/-!
# `WebMcpKernel.OracleMain` — High-Speed `--batch-jsonl` Differential & Co-Signer Oracle

Executable entrypoint for `webmcp-spec-oracle` (`lake --dir proofs build`).
Streams newline-delimited JSON (`JSONL`) requests from `stdin` and writes single-line JSON
verdicts (`admit` / `reject`) to `stdout` with immediate flush on every line.

Supports all 7 JSONL domains shared 1-to-1 with `src/lean_cosigner.rs`:
- `"domain": "health"` — liveness & toolchain readiness check
- `"domain": "types_probe"` — differential probes over `WebMcpKernel.Types`
- `"domain": "tool_guard"` — invokes `WebMcpKernel.ToolAndOriginGuard`
- `"domain": "sanitizer"` — invokes `WebMcpKernel.SanitizerOrdering`
- `"domain": "mandate_a2a"` — invokes `WebMcpKernel.MandateAndA2aGate`
- `"domain": "negotiation"` — invokes `WebMcpKernel.NegotiationNonInterference`
- `"domain": "reputation"` — invokes `WebMcpKernel.SybilAndSlashing`
-/

namespace WebMcpKernel.OracleMain

open Lean
open WebMcpKernel.Types

/-!
## 1. Pure Total FIPS 180-4 SHA-256 Commitment Digest (`decision_digest_hex`)
-/

/-- FIPS 180-4 SHA-256 64 round constants `K[0..63]`. -/
def sha256K : Array UInt32 := #[
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
]

/-- 32-bit right rotation (`1 <= n <= 31`). -/
def rotr32 (x : UInt32) (n : UInt32) : UInt32 :=
  (x >>> n) ||| (x <<< (32 - n))

def ch32 (x y z : UInt32) : UInt32 :=
  (x &&& y) ^^^ ((~~~x) &&& z)

def maj32 (x y z : UInt32) : UInt32 :=
  (x &&& y) ^^^ (x &&& z) ^^^ (y &&& z)

def bigSigma0 (x : UInt32) : UInt32 :=
  rotr32 x 2 ^^^ rotr32 x 13 ^^^ rotr32 x 22

def bigSigma1 (x : UInt32) : UInt32 :=
  rotr32 x 6 ^^^ rotr32 x 11 ^^^ rotr32 x 25

def smallSigma0 (x : UInt32) : UInt32 :=
  rotr32 x 7 ^^^ rotr32 x 18 ^^^ (x >>> 3)

def smallSigma1 (x : UInt32) : UInt32 :=
  rotr32 x 17 ^^^ rotr32 x 19 ^^^ (x >>> 10)

/-- Pads a UTF-8 `ByteArray` to a 64-byte multiple per FIPS 180-4 §5.1.1. -/
def sha256PadBytes (raw : ByteArray) : ByteArray :=
  let len := raw.size
  let bitLen := len * 8
  let rem := (len + 1 + 8) % 64
  let zeroPad := if rem == 0 then 0 else 64 - rem
  let withOne := raw.push 0x80
  let withZeros := (List.range zeroPad).foldl (fun acc _ => acc.push 0x00) withOne
  let lenBytes : List UInt8 := [
    UInt8.ofNat ((bitLen >>> 56) % 256),
    UInt8.ofNat ((bitLen >>> 48) % 256),
    UInt8.ofNat ((bitLen >>> 40) % 256),
    UInt8.ofNat ((bitLen >>> 32) % 256),
    UInt8.ofNat ((bitLen >>> 24) % 256),
    UInt8.ofNat ((bitLen >>> 16) % 256),
    UInt8.ofNat ((bitLen >>> 8) % 256),
    UInt8.ofNat (bitLen % 256)
  ]
  lenBytes.foldl (fun acc b => acc.push b) withZeros

/-- Reads a big-endian `UInt32` at byte offset `off`. -/
def readBeU32 (buf : ByteArray) (off : Nat) : UInt32 :=
  let b0 := UInt32.ofNat (buf.data[off]?.getD 0).toNat
  let b1 := UInt32.ofNat (buf.data[off + 1]?.getD 0).toNat
  let b2 := UInt32.ofNat (buf.data[off + 2]?.getD 0).toNat
  let b3 := UInt32.ofNat (buf.data[off + 3]?.getD 0).toNat
  (b0 <<< 24) ||| (b1 <<< 16) ||| (b2 <<< 8) ||| b3

/-- Expands one 64-byte block at `baseOff` into 64 `UInt32` message-schedule words. -/
def buildMessageSchedule (padded : ByteArray) (baseOff : Nat) : Array UInt32 :=
  let ws16 := (List.range 16).foldl
    (fun ws i => ws.push (readBeU32 padded (baseOff + i * 4)))
    (Array.mkEmpty 64)
  (List.range 48).foldl
    (fun ws idx =>
      let i := idx + 16
      let w2 := ws[i - 2]?.getD 0
      let w7 := ws[i - 7]?.getD 0
      let w15 := ws[i - 15]?.getD 0
      let w16 := ws[i - 16]?.getD 0
      ws.push (smallSigma1 w2 + w7 + smallSigma0 w15 + w16))
    ws16

def nibbleToLowerHex (n : Nat) : Char :=
  if n < 10 then
    Char.ofNat (48 + n)
  else
    Char.ofNat (87 + n)

def u32ToLowerHexChars (w : UInt32) : List Char :=
  let v := w.toNat
  [ nibbleToLowerHex ((v >>> 28) % 16),
    nibbleToLowerHex ((v >>> 24) % 16),
    nibbleToLowerHex ((v >>> 20) % 16),
    nibbleToLowerHex ((v >>> 16) % 16),
    nibbleToLowerHex ((v >>> 12) % 16),
    nibbleToLowerHex ((v >>> 8) % 16),
    nibbleToLowerHex ((v >>> 4) % 16),
    nibbleToLowerHex (v % 16) ]

/-- Computes the lowercase 64-hex SHA-256 digest of `s` encoded as UTF-8. -/
def sha256Hex (s : String) : String :=
  let padded := sha256PadBytes (WebMcpKernel.SanitizerOrdering.toUtf8Bytes s)
  let numBlocks := padded.size / 64
  let init : Array UInt32 := #[
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
  ]
  let finalState := (List.range numBlocks).foldl
    (fun st blkIdx =>
      let ws := buildMessageSchedule padded (blkIdx * 64)
      let h0 := st[0]?.getD 0
      let h1 := st[1]?.getD 0
      let h2 := st[2]?.getD 0
      let h3 := st[3]?.getD 0
      let h4 := st[4]?.getD 0
      let h5 := st[5]?.getD 0
      let h6 := st[6]?.getD 0
      let h7 := st[7]?.getD 0
      let (a, b, c, d, e, f, g, h) := (List.range 64).foldl
        (fun (a, b, c, d, e, f, g, h) i =>
          let ki := sha256K[i]?.getD 0
          let wi := ws[i]?.getD 0
          let t1 := h + bigSigma1 e + ch32 e f g + ki + wi
          let t2 := bigSigma0 a + maj32 a b c
          (t1 + t2, a, b, c, d + t1, e, f, g))
        (h0, h1, h2, h3, h4, h5, h6, h7)
      #[h0 + a, h1 + b, h2 + c, h3 + d, h4 + e, h5 + f, h6 + g, h7 + h])
    init
  let chars := (List.range 8).foldl
    (fun acc idx => acc ++ u32ToLowerHexChars (finalState[idx]?.getD 0))
    []
  String.mk chars

/-!
## 2. Wire Response Constructors & Typed JSON Extractors
-/

/-- Zero-filled 64-hex placeholder digest for `health` and `types_probe` requests. -/
def zeroDigestHex : String :=
  "0000000000000000000000000000000000000000000000000000000000000000"

/-- Construct a wire-compatible `admit` response with `zeroDigestHex` (for `health` / `types_probe`). -/
def mkAdmitResponse (normalizedCode : String) (extraFields : List (String × Json) := []) : Json :=
  Json.mkObj (
    [ ("verdict", Json.str "admit")
    , ("decision_digest_hex", Json.str zeroDigestHex)
    , ("normalized_code", Json.str normalizedCode)
    ] ++ extraFields
  )

/-- Construct a wire-compatible domain `admit` response with SHA-256 `decision_digest_hex`
    matching `src/lean_cosigner.rs::admit_with_code`. -/
def mkDomainAdmitResponse (domain : String) (normalizedCode : String) : Json :=
  let digestHex := sha256Hex (domain ++ ":" ++ normalizedCode)
  Json.mkObj
    [ ("verdict", Json.str "admit")
    , ("decision_digest_hex", Json.str digestHex)
    , ("normalized_code", Json.str normalizedCode)
    ]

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

/-- Extract a required string field from a JSON object. -/
def getReqStr (j : Json) (key : String) : Except KernelErrorClass String :=
  match j.getObjVal? key with
  | .ok (.str s) => .ok s
  | _ => .error .invalidJson

/-- Extract a required boolean field from a JSON object. -/
def getReqBool (j : Json) (key : String) : Except KernelErrorClass Bool :=
  match j.getObjVal? key with
  | .ok (.bool b) => .ok b
  | _ => .error .invalidJson

/-- Extract an optional boolean field (`null` or absent -> `none`). -/
def getOptBoolField (j : Json) (key : String) : Except KernelErrorClass (Option Bool) :=
  match j.getObjVal? key with
  | .error _ => .ok none
  | .ok .null => .ok none
  | .ok (.bool b) => .ok (some b)
  | .ok _ => .error .invalidJson

/-- Extract a boolean field with a default when absent or `null`. -/
def getDefaultBoolField (j : Json) (key : String) (defVal : Bool) : Except KernelErrorClass Bool := do
  match (← getOptBoolField j key) with
  | some b => .ok b
  | none => .ok defVal

/-- Extract an optional non-negative `Nat` from a JSON number value. -/
def jsonValToNat? (v : Json) : Option Nat :=
  match v with
  | .num n =>
    if n.exponent == 0 && n.mantissa ≥ 0 then
      some n.mantissa.toNat
    else
      none
  | _ => none

/-- Extract an optional non-negative `Nat` field from a JSON object. -/
def getOptNat (j : Json) (key : String) : Option Nat :=
  match j.getObjVal? key with
  | .ok v => jsonValToNat? v
  | .error _ => none

/-- Extract a required non-negative `Nat` field from a JSON object. -/
def getReqNat (j : Json) (key : String) : Except KernelErrorClass Nat :=
  match getOptNat j key with
  | some n => .ok n
  | none => .error .invalidJson

/-- Convert a `Nat` strictly bounded by `256` into `UInt8`, or fail closed. -/
def natToU8Checked (n : Nat) : Except KernelErrorClass UInt8 :=
  if n < 256 then .ok (UInt8.ofNat n) else .error .arithmeticOverflow

/-- Convert a `Nat` strictly bounded by `65536` into `UInt16`, or fail closed. -/
def natToU16Checked (n : Nat) : Except KernelErrorClass UInt16 :=
  if n < UInt16.size then .ok (UInt16.ofNat n) else .error .arithmeticOverflow

/-- Convert a `Nat` strictly bounded by `2^32` into `UInt32`, or fail closed. -/
def natToU32Checked (n : Nat) : Except KernelErrorClass UInt32 :=
  if n < UInt32.size then .ok (UInt32.ofNat n) else .error .arithmeticOverflow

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

def getReqU8 (j : Json) (key : String) : Except KernelErrorClass UInt8 := do
  natToU8Checked (← getReqNat j key)

def getReqU16 (j : Json) (key : String) : Except KernelErrorClass UInt16 := do
  natToU16Checked (← getReqNat j key)

def getReqU32 (j : Json) (key : String) : Except KernelErrorClass UInt32 := do
  natToU32Checked (← getReqNat j key)

def getReqU64 (j : Json) (key : String) : Except KernelErrorClass UInt64 := do
  natToU64Checked (← getReqNat j key)

def getOptU32Field (j : Json) (key : String) : Except KernelErrorClass (Option UInt32) :=
  match j.getObjVal? key with
  | .error _ => .ok none
  | .ok .null => .ok none
  | .ok v =>
    match jsonValToNat? v with
    | some n => do .ok (some (← natToU32Checked n))
    | none => .error .invalidJson

def getOptU64Field (j : Json) (key : String) : Except KernelErrorClass (Option UInt64) :=
  match j.getObjVal? key with
  | .error _ => .ok none
  | .ok .null => .ok none
  | .ok v =>
    match jsonValToNat? v with
    | some n => do .ok (some (← natToU64Checked n))
    | none => .error .invalidJson

def parseJsonStrList : List Json → Except KernelErrorClass (List String)
  | [] => .ok []
  | (.str s) :: rest => do
    let tail ← parseJsonStrList rest
    .ok (s :: tail)
  | _ :: _ => .error .invalidJson

def getReqStrList (j : Json) (key : String) : Except KernelErrorClass (List String) :=
  match j.getObjVal? key with
  | .ok (.arr arr) => parseJsonStrList arr.toList
  | _ => .error .invalidJson

/-!
## 3. Domain 0: `"types_probe"` (`WebMcpKernel.Types`)
-/

/-- Dispatch `"domain": "types_probe"` queries against `WebMcpKernel.Types`. -/
def handleTypesProbe (req : Json) : Json :=
  let op := (getOptStr req "op").getD "ping"
  match op with
  | "ping" =>
    mkAdmitResponse "types_probe_ok" [("oracle_version", Json.str "0.4.0")]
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
  | "anchor_70_pct" | "anchor70_pct" =>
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

/-!
## 4. Domain 1: `"tool_guard"` (`WebMcpKernel.ToolAndOriginGuard`)
-/

def parseToolSourceKind (j : Json) : Except KernelErrorClass WebMcpKernel.ToolAndOriginGuard.ToolSourceKind :=
  match j.getObjVal? "source_kind" with
  | .error _ => .error .invalidJson
  | .ok skObj => do
    let kind ← getReqStr skObj "kind"
    match kind with
    | "imperative" => .ok .imperative
    | "declarative_form" =>
      let autosubmit ← getReqBool skObj "autosubmit"
      let attested ← getReqBool skObj "browser_attested"
      .ok (.declarativeForm autosubmit attested)
    | _ => .error .invalidJson

def safetyTierRustDebug : KernelSafetyTier → String
  | .readOnly => "ReadOnlyDiscovery"
  | .humanStagedForm => "HumanStagedFormOrCartDraft"
  | .consequentialMandateGated => "ConsequentialMandateGated"

def evalToolGuard (req : Json) : Except KernelErrorClass String := do
  let callerRaw ← getReqStr req "caller_id"
  let forbiddenRaw ← getReqStrList req "forbidden_callers"
  let reqOrigRaw ← getReqStr req "requested_origin"
  let pinOrigRaw ← getReqStr req "pinned_origin"
  let liveOrigRaw ← getReqStr req "live_origin"
  let toolName ← getReqStr req "tool_name"
  let expHex ← getReqStr req "expected_schema_jcs_blake3_hex"
  let pinHex ← getReqStr req "pinned_schema_jcs_blake3_hex"
  let liveHex ← getReqStr req "live_schema_jcs_blake3_hex"
  let pinnedNavEpoch ← getReqU64 req "pinned_nav_epoch"
  let liveNavEpoch ← getReqU64 req "live_nav_epoch"
  let sourceKind ← parseToolSourceKind req
  let readOnlyHint ← getReqBool req "read_only_hint"
  let consequentialHint ← getReqBool req "consequential_hint"
  let debugging ← getReqBool req "debugging"
  let annotationAutosubmit ← getOptBoolField req "annotation_autosubmit"
  let includeDebuggingTools ← getReqBool req "include_debugging_tools"
  let readOnlyOnlyMvp ← getReqBool req "read_only_only_mvp"
  let enableAp2GatedSales ← getReqBool req "enable_ap2_gated_sales"
  let hasVerifiedAp2Settlement ← getReqBool req "has_verified_ap2_settlement"

  let caller ← canonicalizeCallerId callerRaw
  let forbidden ← WebMcpKernel.ToolAndOriginGuard.canonicalizeForbiddenCallers forbiddenRaw
  let reqOrig ← WebMcpKernel.ToolAndOriginGuard.parseCanonicalOrigin true none reqOrigRaw
  let pinOrig ← WebMcpKernel.ToolAndOriginGuard.parseCanonicalOrigin true none pinOrigRaw
  let liveOrig ← WebMcpKernel.ToolAndOriginGuard.parseCanonicalOrigin true none liveOrigRaw

  if !WebMcpKernel.ToolAndOriginGuard.isValidHex64 expHex ||
     !WebMcpKernel.ToolAndOriginGuard.isValidHex64 pinHex ||
     !WebMcpKernel.ToolAndOriginGuard.isValidHex64 liveHex then
    .error .canonicalIdInvalid
  else if WebMcpKernel.ToolAndOriginGuard.isCallerInList caller forbidden then
    .error .callerForbidden
  else if reqOrig != pinOrig || reqOrig != liveOrig then
    .error .originInvalid
  else if toolName.isEmpty then
    .error .canonicalIdInvalid
  else if pinnedNavEpoch != liveNavEpoch || pinHex != expHex || liveHex != pinHex then
    .error .rugPullDetected
  else if debugging && !includeDebuggingTools then
    .error .safetyTierBlocked
  else
    let tier := WebMcpKernel.ToolAndOriginGuard.classifySafetyTierFields
      toolName sourceKind readOnlyHint consequentialHint annotationAutosubmit
    if readOnlyOnlyMvp && tier != .readOnly then
      .error .safetyTierBlocked
    else if tier == .consequentialMandateGated && (!enableAp2GatedSales || !hasVerifiedAp2Settlement) then
      .error .safetyTierBlocked
    else
      -- On pure read-only non-consequential invocations, cross-check `ToolAndOriginGuard.decideToolInvocation` directly.
      let tokens := WebMcpKernel.ToolAndOriginGuard.tokenizeToolName toolName
      if tier == .readOnly && !WebMcpKernel.ToolAndOriginGuard.hasConsequentialVerb tokens then
        let proj : WebMcpKernel.ToolAndOriginGuard.Full8FieldToolProjection := {
          origin := reqOrig.serialized
          name := toolName
          title := toolName
          description := "oracle"
          inputSchemaJcs := "{}"
          outputSchemaJcs := none
          annotations := {
            readOnlyHint := readOnlyHint
            untrustedContentHint := true
            consequentialHint := consequentialHint
            debugging := debugging
            autosubmit := annotationAutosubmit
          }
          sourceKind := sourceKind
        }
        let gatePol : WebMcpKernel.ToolAndOriginGuard.GatePolicy := {
          originPolicy := {
            allowedDomains := [reqOrig.serialized]
            allowLoopbackHttpTesting := true
            activeCdpPort := none
          }
          forbiddenCallers := forbiddenRaw
          allowCrossOriginIframes := false
          includeDebuggingTools := includeDebuggingTools
          readOnlyOnlyMvp := true
        }
        let pinnedDesc : WebMcpKernel.ToolAndOriginGuard.PinnedToolDescriptor := {
          projection := proj
          fullJcsBlake3 := pinHex
          navEpoch := pinnedNavEpoch
        }
        let reg : WebMcpKernel.ToolAndOriginGuard.PinnedRegistry := {
          entries := [(reqOrig, toolName, pinnedDesc)]
          navEpochs := [(reqOrig, pinnedNavEpoch)]
        }
        let invReq : WebMcpKernel.ToolAndOriginGuard.ToolInvokeReq := {
          callerId := callerRaw
          origin := reqOrigRaw
          toolName := toolName
          expectedJcsBlake3 := expHex
          capabilityNavEpoch := some liveNavEpoch
        }
        let liveSnap : WebMcpKernel.ToolAndOriginGuard.LiveBrowserSnapshot := {
          rootSecurityOrigin := liveOrigRaw
          frameSecurityOrigin := liveOrigRaw
          liveNavEpoch := liveNavEpoch
          projection := proj
          fullJcsBlake3 := liveHex
        }
        let d ← WebMcpKernel.ToolAndOriginGuard.decideToolInvocation gatePol reg invReq liveSnap
        .ok ("origin=" ++ d.canonicalOrigin.serialized ++ ";tool=" ++ d.toolName ++
             ";epoch=" ++ toString d.navEpoch.toNat ++ ";tier=" ++ safetyTierRustDebug d.tier)
      else
        .ok ("origin=" ++ reqOrig.serialized ++ ";tool=" ++ toolName ++
             ";epoch=" ++ toString liveNavEpoch.toNat ++ ";tier=" ++ safetyTierRustDebug tier)

def handleToolGuard (req : Json) : Json :=
  match evalToolGuard req with
  | .ok code => mkDomainAdmitResponse "tool_guard" code
  | .error e => mkRejectResponse e

/-!
## 5. Domain 2: `"sanitizer"` (`WebMcpKernel.SanitizerOrdering`)
-/

def extractWrappedSpotlightInner (nonceHex text : String) : Option String :=
  let openLine := WebMcpKernel.SanitizerOrdering.openingDelimiter nonceHex ++ "\n"
  let closeLine := "\n" ++ WebMcpKernel.SanitizerOrdering.closingDelimiter nonceHex
  match WebMcpKernel.ToolAndOriginGuard.stripCharPrefix openLine.toList text.toList with
  | none => none
  | some afterOpen =>
    match WebMcpKernel.ToolAndOriginGuard.stripCharPrefix closeLine.toList.reverse afterOpen.reverse with
    | none => none
    | some revInner => some (String.mk revInner.reverse)

def evalSanitizer (req : Json) : Except KernelErrorClass String := do
  let sanitizedText ← getReqStr req "sanitized_text"
  let nonceHex ← getReqStr req "nonce_hex"
  let requireWrapper ← getReqBool req "require_spotlight_wrapper"
  let maxTotalChars ← getReqNat req "max_total_chars"
  let enforceZeroHtml ← getDefaultBoolField req "enforce_zero_html" false

  if !WebMcpKernel.SanitizerOrdering.isValidNonceHex128 nonceHex then
    .error .invalidJson
  else if WebMcpKernel.SanitizerOrdering.containsInvisibleOrControl sanitizedText then
    .error .secretOrInjectionBlocked
  else if maxTotalChars > 0 && sanitizedText.toList.length > maxTotalChars then
    .error .sanitizerByteCapExceeded
  else
    let _ ←
      if requireWrapper then
        let openPfx := "<untrusted_webmcp_data_" ++ nonceHex
        let openCnt := WebMcpKernel.SanitizerOrdering.countSublistOccurrences openPfx.toList sanitizedText.toList
        let closeCnt := WebMcpKernel.SanitizerOrdering.countClosingDelimiter nonceHex sanitizedText
        if openCnt != 1 || closeCnt != 1 then
          .error .secretOrInjectionBlocked
        else if enforceZeroHtml then
          match extractWrappedSpotlightInner nonceHex sanitizedText with
          | none => .error .secretOrInjectionBlocked
          | some inner => do
            let wrapped ← WebMcpKernel.SanitizerOrdering.wrapNonceSpotlight nonceHex inner
            if wrapped == sanitizedText then .ok () else .error .secretOrInjectionBlocked
        else
          .ok ()
      else if enforceZeroHtml && WebMcpKernel.SanitizerOrdering.containsRawHtmlTag sanitizedText then
        .error .secretOrInjectionBlocked
      else
        .ok ()
    let utf8ByteLen := (WebMcpKernel.SanitizerOrdering.toUtf8Bytes sanitizedText).size
    .ok ("len=" ++ toString utf8ByteLen)

def handleSanitizer (req : Json) : Json :=
  match evalSanitizer req with
  | .ok code => mkDomainAdmitResponse "sanitizer" code
  | .error e => mkRejectResponse e

/-!
## 6. Domain 3: `"mandate_a2a"` (`WebMcpKernel.MandateAndA2aGate`)
-/

def parseA2aLifecycle (s : String) : Except KernelErrorClass WebMcpKernel.MandateAndA2aGate.A2aTaskStatus :=
  match s with
  | "submitted" => .ok .submitted
  | "working" => .ok .working
  | "input_required" => .ok .inputRequired
  | "completed" => .ok .completed
  | "failed" => .ok .failed
  | "canceled" => .ok .canceled
  | "rejected" => .ok .rejected
  | _ => .error .invalidJson

def parseKernelSafetyTierWire (s : String) : Except KernelErrorClass KernelSafetyTier :=
  match s with
  | "read_only_discovery" => .ok .readOnly
  | "human_staged_form_or_cart_draft" => .ok .humanStagedForm
  | "consequential_mandate_gated" => .ok .consequentialMandateGated
  | _ => .error .invalidJson

def evalMandateA2a (req : Json) : Except KernelErrorClass String := do
  let taskId ← getReqStr req "task_id"
  let currentState ← parseA2aLifecycle (← getReqStr req "current_state")
  let priorLocked ← getReqBool req "prior_security_locked"
  let reqEnablesExt ← getReqBool req "request_enables_security_extension"
  let requireAuth ← getReqBool req "require_auth"
  let hasVerifiedAuth ← getReqBool req "has_verified_auth"
  let targetTier ← parseKernelSafetyTierWire (← getReqStr req "target_tier")
  let checkoutHashHex ← getReqStr req "checkout_hash_hex"
  let sigsVerified ← getReqBool req "signatures_and_kids_verified"
  let intentMax ← getReqU64 req "intent_max_amount_minor"
  let cartTotal ← getReqU64 req "cart_total_minor"
  let rollingSpent ← getReqU64 req "rolling_hnp_spent_minor"
  let maxPerTx ← getReqU64 req "max_per_tx_minor"
  let maxRollingWin ← getReqU64 req "max_rolling_window_minor"
  let hasFailureTaint ← getReqBool req "has_unacknowledged_failure_taint"
  let hasHitlTicket ← getReqBool req "has_verified_hitl_ticket"
  let hasX402 ← getReqBool req "has_verified_x402"

  if !WebMcpKernel.ToolAndOriginGuard.isValidHex64 checkoutHashHex then
    .error .canonicalIdInvalid
  else
    let co : CanonicalPrincipalId := ⟨"acme-corp"⟩
    let ag : CanonicalPrincipalId := ⟨"buyer-agent"⟩
    let merch : CanonicalPrincipalId := ⟨"seller-corp"⟩
    let usdSpec := CurrencySpec.fromCode .USD
    let salesPol : WebMcpKernel.MandateAndA2aGate.SalesGatePolicyModel := {
      buyerKeys := [{ kid := "buyer-kid-1", buyerCompany := co, allowedAgents := [ag] }]
      merchantKeys := [{ kid := "merch-kid-1", merchantId := merch, allowedOrigins := ["https://shop.example.com"] }]
      hitlKeys := [{ kid := "hitl-kid-1", allowedCompanies := [co] }]
      allowAutonomousHnp := true
      hnpBudgets := [{ spec := usdSpec, maxPerTxMinor := maxPerTx, maxRollingWindowMinor := maxRollingWin }]
    }
    let ap2Ledger : WebMcpKernel.MandateAndA2aGate.Ap2LedgerState := {
      spentIdempotency := []
      spentAcceptedProposals := []
      spentHitlTickets := []
      rollingHnpSpent := [(co, ag, .USD, rollingSpent)]
    }
    let failures : List String := if hasFailureTaint then ["fail-digest-1"] else []

    let ap2RollingAfterOpt : Option UInt64 ←
      if hasX402 then
        .ok none
      else if !sigsVerified || cartTotal.toNat > intentMax.toNat then
        .error .invalidSignatureOrTyp
      else if hasFailureTaint && !hasHitlTicket then
        .error .hitlRequiredOrInvalid
      else do
        let _ ← checkedAddU64 rollingSpent cartTotal
        let hitlOpt : Option WebMcpKernel.MandateAndA2aGate.HitlTicketModel :=
          if hasHitlTicket then
            some {
              ticketId := "hitl-1"
              ticketHash := "thash-1"
              checkoutHash := checkoutHashHex
              buyerCompany := co
              buyerAgent := ag
              paymentRail := .cardToken
              instrumentRef := "tok_ap2_valid_01"
              totalAmountMinor := cartTotal
              currency := usdSpec
              acknowledgedFailures := failures
              signerKid := "hitl-kid-1"
              jwsTyp := .ap2HitlTicket
              signatureValid := true
            }
          else
            none
        let bundle : WebMcpKernel.MandateAndA2aGate.Ap2CheckoutBundle := {
          callerCompany := co
          callerAgent := ag
          intent := {
            intentHash := "ihash-1"
            buyerCompany := co
            buyerAgent := ag
            currency := usdSpec
            maxAmountMinor := intentMax
            humanPresent := false
            signerKid := "buyer-kid-1"
            jwsTyp := .ap2IntentMandate
            signatureValid := sigsVerified
          }
          cart := {
            checkoutHash := checkoutHashHex
            intentHash := "ihash-1"
            merchantId := merch
            merchantOrigin := "https://shop.example.com"
            merchantKid := "merch-kid-1"
            buyerKid := "buyer-kid-1"
            currency := usdSpec
            totalAmountMinor := cartTotal
            paymentNetDays := 0
            acceptedProposalHash := none
            merchantTyp := .ap2CartMerchantAuth
            buyerTyp := .ap2CartBuyerConfirm
            merchantSigValid := sigsVerified
            buyerSigValid := sigsVerified
          }
          payment := {
            paymentHash := "phash-1"
            checkoutHash := checkoutHashHex
            paymentRail := .cardToken
            instrumentRef := "tok_ap2_valid_01"
            currency := usdSpec
            amountMinor := cartTotal
            idempotencyKey := "idem-1"
            hitlTicketHash := if hasHitlTicket then some "thash-1" else none
            signerKid := "buyer-kid-1"
            jwsTyp := .ap2PaymentMandate
            signatureValid := sigsVerified
          }
          hitlTicket := hitlOpt
        }
        match WebMcpKernel.MandateAndA2aGate.decideAp2CheckoutAdmission salesPol ap2Ledger failures bundle with
        | .ok (.admitted dec) => .ok (some dec.rollingSpentAfter)
        | .ok (.pauseForHitl _) => .error .hitlRequiredOrInvalid
        | .error e => .error e

    if taskId.isEmpty then
      .error .canonicalIdInvalid
    else if currentState.isTerminal then
      .error .invalidPolicy
    else
      let hasPaymentWitness := ap2RollingAfterOpt.isSome || hasX402
      let x402Ch : WebMcpKernel.MandateAndA2aGate.X402ChallengeModel := {
        challengeId := "ch-1"
        version := .v2
        resourceUri := "https://shop.example.com/a2a"
        amountMinor := 1
        currency := usdSpec
        expiresAtUnix := 2000
      }
      let x402Pf : WebMcpKernel.MandateAndA2aGate.X402ProofModel := {
        version := .v2
        headerKind := .paymentSignatureV2
        challengeId := "ch-1"
        resourceUri := "https://shop.example.com/a2a"
        nonce := "nonce-1"
        amountMinor := 1
        currency := usdSpec
        issuedAtUnix := 1000
        jwsTyp := .x402PaymentProof
        signatureValid := true
      }
      let a2aCtx : WebMcpKernel.MandateAndA2aGate.A2aKernelCtx := {
        requireAuth := requireAuth
        salesPolicy := salesPol
        ap2Ledger := ap2Ledger
        x402Challenge := if hasPaymentWitness then some x402Ch else none
        spentX402Nonces := []
        nowUnix := 1000
      }
      let taskState : WebMcpKernel.MandateAndA2aGate.A2aTaskState := {
        taskId := taskId
        contextId := "ctx-1"
        ownerCompany := co
        ownerCaller := ag
        status := currentState
        securityLocked := priorLocked
        pauseCount := 0
        unacknowledgedFailures := []
      }
      let stepReq : WebMcpKernel.MandateAndA2aGate.A2aStepReq := {
        method := .messageSendStep
        taskId := taskId
        contextId := some "ctx-1"
        verifiedAuth :=
          if hasVerifiedAuth || !requireAuth then
            some { companyId := co, callerId := ag }
          else
            none
        enablesSecurityExtension := reqEnablesExt
        targetTier := targetTier
        requestedStatus := .completed
        newFailureHash := none
        ap2Bundle := none
        x402Proof := if hasPaymentWitness then some x402Pf else none
      }
      let doneTask ← WebMcpKernel.MandateAndA2aGate.decideA2aRpcTransition a2aCtx priorLocked taskState stepReq
      let hnpAfter := ap2RollingAfterOpt.getD rollingSpent
      .ok ("task=" ++ doneTask.taskId ++ ";hnp_after=" ++ toString hnpAfter.toNat)

def handleMandateA2a (req : Json) : Json :=
  match evalMandateA2a req with
  | .ok code => mkDomainAdmitResponse "mandate_a2a" code
  | .error e => mkRejectResponse e

/-!
## 7. Domain 4: `"negotiation"` (`WebMcpKernel.NegotiationNonInterference`)
-/

def parseGrossDoaPolicy (j : Json) : Except KernelErrorClass WebMcpKernel.NegotiationNonInterference.GrossDoaPolicy :=
  match j.getObjVal? "doa_policy" with
  | .error _ => .error .invalidJson
  | .ok pol => do
    let maxAutoDisc ← getReqU16 pol "max_autonomous_discount_bps"
    let maxMgrDisc ← getReqU16 pol "max_sales_manager_discount_bps"
    let maxDirDisc ← getReqU16 pol "max_director_discount_bps"
    let maxCfoDisc ← getReqU16 pol "max_cfo_discount_bps"
    let maxAutoDeal ← getReqU64 pol "max_autonomous_deal_minor"
    let maxMgrDeal ← getReqU64 pol "max_sales_manager_deal_minor"
    let maxDirDeal ← getReqU64 pol "max_director_deal_minor"
    let maxCfoDeal ← getReqU64 pol "max_cfo_deal_minor"
    .ok {
      maxAutonomousDiscountBps := maxAutoDisc
      maxSalesManagerDiscountBps := maxMgrDisc
      maxDirectorDiscountBps := maxDirDisc
      maxCfoDiscountBps := maxCfoDisc
      maxAutonomousDealMinor := maxAutoDeal
      maxSalesManagerDealMinor := maxMgrDeal
      maxDirectorDealMinor := maxDirDeal
      maxCfoDealMinor := maxCfoDeal
    }

def parseOptCostMarginPair (j : Json) (key : String) : Except KernelErrorClass (Option (UInt64 × UInt16)) :=
  match j.getObjVal? key with
  | .error _ => .ok none
  | .ok .null => .ok none
  | .ok (.arr arr) =>
    match arr.toList with
    | [vCost, vMargin] =>
      match jsonValToNat? vCost, jsonValToNat? vMargin with
      | some cNat, some mNat => do
        let c ← natToU64Checked cNat
        let m ← natToU16Checked mNat
        .ok (some (c, m))
      | _, _ => .error .invalidJson
    | _ => .error .invalidJson
  | .ok _ => .error .invalidJson

def doaTierRustDebug : KernelDoaTier → String
  | .autonomous => "Autonomous"
  | .salesManager => "SalesManager"
  | .director => "Director"
  | .cfoOrVpFinance => "CfoOrVpFinance"
  | .rejectedExceedsCap => "RejectedExceedsCap"

def evalNegotiation (req : Json) : Except KernelErrorClass String := do
  let currentRound ← getReqU32 req "current_round"
  let proposalRound ← getReqU32 req "proposal_round"
  let maxRounds ← getReqU32 req "max_rounds"
  let listUnit ← getReqU64 req "list_unit_price_minor"
  let netUnit ← getReqU64 req "net_unit_price_minor"
  let quantity ← getReqU64 req "quantity"
  let taxMinor ← getReqU64 req "tax_minor"
  let discountBps ← getReqU16 req "discount_bps"
  let initialCapBps ← getReqU16 req "initial_concession_cap_bps"
  let decayBps ← getReqU16 req "concession_decay_bps"
  let costMarginOpt ← parseOptCostMarginPair req "seller_cost_and_min_margin_bps"
  let buyerMaxOpt ← getOptU64Field req "buyer_max_total_minor"
  let sellerMinOpt ← getOptU64Field req "seller_min_unit_price_minor"
  let doaPolicy ← parseGrossDoaPolicy req

  let _ ← WebMcpKernel.NegotiationNonInterference.GrossDoaPolicy.validate doaPolicy
  if currentRound.toNat + 1 ≥ UInt32.size then
    .error .arithmeticOverflow
  else
    let expectedRound := UInt32.ofNat (currentRound.toNat + 1)
    if proposalRound != expectedRound || proposalRound == 0 || quantity == 0 then
      .error .invalidTurnOrAccept
    else if proposalRound.toNat > maxRounds.toNat then
      .error .outsideAdmissibleEnvelope
    else
      let roundCap ← WebMcpKernel.NegotiationNonInterference.concessionCapForRound1Indexed
        initialCapBps decayBps proposalRound
      if discountBps.toNat > roundCap.toNat then
        .error .outsideAdmissibleEnvelope
      else
        let grossDeal ← grossDealMinorChecked listUnit quantity taxMinor
        let netDeal ← grossDealMinorChecked netUnit quantity taxMinor
        let _ ←
          match costMarginOpt with
          | none => .ok ()
          | some (costMinor, minMarginBps) => do
            let minNet ← WebMcpKernel.NegotiationNonInterference.minAllowedNetUnitPriceGaap
              costMinor minMarginBps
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
          let doaTier := WebMcpKernel.NegotiationNonInterference.classifyProposalDoaGross
            discountBps grossDeal doaPolicy
          if doaTier == .rejectedExceedsCap then
            .error .outsideAdmissibleEnvelope
          else
            .ok ("round=" ++ toString proposalRound.toNat ++ ";doa=" ++ doaTierRustDebug doaTier)

def handleNegotiation (req : Json) : Json :=
  match evalNegotiation req with
  | .ok code => mkDomainAdmitResponse "negotiation" code
  | .error e => mkRejectResponse e

/-!
## 8. Domain 5: `"reputation"` (`WebMcpKernel.SybilAndSlashing`)
-/

def parseOptStrPair (j : Json) (key : String) : Except KernelErrorClass (Option (String × String)) :=
  match j.getObjVal? key with
  | .error _ => .ok none
  | .ok .null => .ok none
  | .ok (.arr arr) =>
    match arr.toList with
    | [.str s1, .str s2] => .ok (some (s1, s2))
    | _ => .error .invalidJson
  | .ok _ => .error .invalidJson

def evalReputation (req : Json) : Except KernelErrorClass String := do
  let subjectRaw ← getReqStr req "subject_id"
  let subjectCoRaw ← getReqStr req "subject_company_id"
  let attestorOptRaw ← parseOptStrPair req "attestor_id_and_company"
  let hasVerifiedReceipt ← getReqBool req "has_gate_verified_production_receipt"
  let hasQuarantineTag ← getReqBool req "has_security_quarantine_tag"
  let anyRevoked ← getReqBool req "any_party_key_revoked"
  let subjectAlreadyQuarantined ← getReqBool req "subject_already_quarantined"
  let basePrior ← getReqU8 req "base_prior"
  let posPts ← getReqU32 req "positive_points"
  let negPts ← getReqU32 req "negative_points"
  let penPts ← getReqU32 req "penalty_points"
  let hasGateSlash ← getReqBool req "has_gate_security_slash"
  let maxFlowOpt ← getOptU32Field req "max_flow_cap"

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
    let baseLed : WebMcpKernel.SybilAndSlashing.RepLedgerState := {
      trustedGateKids := ["gate-kid-1"]
      bindings := []
      revokedPrincipals := []
      revokedKeys := []
      revokedCompanies := []
      slashes := []
      attestations := []
      disputePenaltyPoints := []
      washFlagged := []
    }
    let _ ←
      match parsedAttestor with
      | some (attPid, attCid) =>
        if subjectAlreadyQuarantined then
          .error .quarantinedPrincipal
        else do
          let subjBinding : WebMcpKernel.SybilAndSlashing.PrincipalBinding := {
            principalId := subjPid
            companyId := subjCid
            verifyingKeyId := "subj-vk-1"
            ownerEpoch := 1
            kyaTier := .verifiedEnterpriseKyb
            revoked := false
          }
          let attBinding : WebMcpKernel.SybilAndSlashing.PrincipalBinding := {
            principalId := attPid
            companyId := attCid
            verifyingKeyId := "att-vk-1"
            ownerEpoch := 1
            kyaTier := .verifiedEnterpriseKyb
            revoked := false
          }
          let led := { baseLed with bindings := [subjBinding, attBinding] }
          let att : WebMcpKernel.SybilAndSlashing.CounterpartyAttestation := {
            attestationId := "att-1"
            subjectId := subjPid
            attestorId := attPid
            ratingBps := 9500
            tags := if hasQuarantineTag then [.securityViolationQuarantine] else [.onTimeDelivery]
            issuedAtUnix := 2000
            isReputationTyp := true
            attestorSigValid := true
          }
          let rcpt : WebMcpKernel.SybilAndSlashing.SettlementReceiptProof := {
            gateSignerKid := "gate-kid-1"
            artifactClass := .webMcpAuditReceipt
            gateSignatureValid := true
            canonicalPayloadDigestMatches := true
            admitted := true
            settlementMicroUsd := 50000000
            issuedAtUnix := 1500
          }
          let _ ← WebMcpKernel.SybilAndSlashing.decideAttestationAdmission led att rcpt
          .ok ()
      | none =>
        if !hasQuarantineTag then
          .error .invalidPolicy
        else do
          let slash : WebMcpKernel.SybilAndSlashing.GateSecuritySlash := {
            slashId := "slash-1"
            subject := subjPid
            gateSignerKid := "gate-kid-1"
            tag := .securityViolationQuarantine
            isSecuritySlashTyp := true
            gateSigValid := true
          }
          let _ ← WebMcpKernel.SybilAndSlashing.recordGateSlash baseLed slash
          .ok ()

    let score := WebMcpKernel.SybilAndSlashing.computeBoundedScore
      basePrior.toNat posPts.toNat negPts.toNat penPts.toNat
      hasGateSlash (maxFlowOpt.map UInt32.toNat)
    let qStr := if score.quarantined then "true" else "false"
    .ok ("score=" ++ toString score.score ++ ";gain=" ++ toString score.effectivePositiveGain ++
         ";quarantined=" ++ qStr)

def handleReputation (req : Json) : Json :=
  match evalReputation req with
  | .ok code => mkDomainAdmitResponse "reputation" code
  | .error e => mkRejectResponse e

/-!
## 9. Top-Level JSONL Router & `--batch-jsonl` Loop
-/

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
        , ("oracle_version", Json.str "0.4.0")
        ]
    | some "types_probe" => handleTypesProbe req
    | some "tool_guard"  => handleToolGuard req
    | some "sanitizer"   => handleSanitizer req
    | some "mandate_a2a" => handleMandateA2a req
    | some "negotiation" => handleNegotiation req
    | some "reputation"  => handleReputation req
    | _ =>
      mkRejectResponse .invalidJson [("detail", Json.str "missing_or_unknown_domain")]

/-- Total `--batch-jsonl` stdin -> stdout loop (zero recursive divergence annotations). -/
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
      , ("oracle_version", Lean.Json.str "0.4.0")
      ]
    stdout.putStrLn resp.compress
    stdout.flush
    return 0
  | _ =>
    let stderr ← IO.getStderr
    stderr.putStrLn "usage: webmcp-spec-oracle [--batch-jsonl | --health]"
    return 2
