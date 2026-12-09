import WebMcpKernel

/-!
# `WebMcpKernel.OracleMain` — Zero-Glue `Init`-Only `--batch-jsonl` Differential & Co-Signer Oracle

Executable entrypoint for `webmcp-spec-oracle` (`lake --dir proofs build`).
Depends strictly on `WebMcpKernel` (`Init` only — zero `Lean.Data.Json`, zero Mathlib,
zero `partial`, zero `unsafe`, zero shadow procedural decision glue; `RT2-38`).

Streams newline-delimited Strict I-JSON (`JSONL`) requests from `stdin` (rejecting duplicate
object keys, invalid escapes, unpaired UTF-16 surrogates, and excessive nesting depth) and
writes single-line JSON verdicts (`admit` / `reject`) to `stdout` with immediate flush.

Supports all 13 JSONL domains shared 1-to-1 with `src/lean_cosigner.rs`:
- `"domain": "health"` — liveness & toolchain readiness check
- `"domain": "types_probe"` — differential probes over `WebMcpKernel.Types`
- `"domain": "tool_guard"` — invokes `WebMcpKernel.ToolAndOriginGuard.decideToolInvocationOracleKernel`
- `"domain": "sanitizer"` — invokes `WebMcpKernel.SanitizerOrdering.mintSanitizedOutputEnvelope`
- `"domain": "mandate_a2a"` — invokes `WebMcpKernel.MandateAndA2aGate.decideMandateA2aKernel`
- `"domain": "negotiation"` — invokes `WebMcpKernel.NegotiationNonInterference.decideNegotiationMoveOracleKernel`
- `"domain": "reputation"` — invokes `WebMcpKernel.SybilAndSlashing.decideReputationMutationOracleKernel`
- `"domain": "bilateral_deal"` — invokes `WebMcpKernel.NegotiationNonInterference.decideBilateralDealCheckedOracleKernel`
- `"domain": "owasp_guard"` — invokes `WebMcpKernel.ToolAndOriginGuard.decideOwaspGuardAdmission`
- `"domain": "route_path"` — invokes `WebMcpKernel.ToolAndOriginGuard.canonicalizeAndClassifyRoutePath`
- `"domain": "x402_settlement"` — invokes `WebMcpKernel.MandateAndA2aGate.decideX402SettlementKernel`
- `"domain": "hnp_three_tier"` — invokes `WebMcpKernel.MandateAndA2aGate.checkHnpThreeTierBudget`
- `"domain": "net_terms_credit"` — invokes `WebMcpKernel.MandateAndA2aGate.checkNetTermsCreditExposure`
-/

namespace WebMcpKernel.OracleMain

open WebMcpKernel.Types

/-- Synchronized with `Cargo.toml` `CARGO_PKG_VERSION` (`RT2-38`, `RT2-53`). -/
def ORACLE_VERSION : String := "0.6.0"

/-!
## 1. Pure Total `Init`-Only Strict I-JSON AST, Parser & Serializer (`RT2-38`)
-/

/-- Pure `Init`-only JSON value representation (zero `Lean.Data.Json` TCB dependency). -/
inductive StrictJson where
  | null
  | bool (b : Bool)
  | int (n : Int)
  | str (s : String)
  | arr (items : List StrictJson)
  | obj (fields : List (String × StrictJson))
  deriving Inhabited

def StrictJson.getObjVal? (j : StrictJson) (key : String) : Option StrictJson :=
  match j with
  | .obj fields =>
    match fields.find? (fun p => p.1 == key) with
    | some (_, v) => some v
    | none => none
  | _ => none

def isJsonWs (c : Char) : Bool :=
  c == ' ' || c == '\t' || c == '\n' || c == '\r'

def skipWs : List Char → List Char
  | [] => []
  | c :: rest => if isJsonWs c then skipWs rest else c :: rest

def hexCharVal? (c : Char) : Option Nat :=
  let v := c.toNat
  if 48 ≤ v && v ≤ 57 then some (v - 48)
  else if 97 ≤ v && v ≤ 102 then some (v - 87)
  else if 65 ≤ v && v ≤ 70 then some (v - 55)
  else none

def parseHex4 : List Char → Option (Nat × List Char)
  | h0 :: h1 :: h2 :: h3 :: rest =>
    match hexCharVal? h0, hexCharVal? h1, hexCharVal? h2, hexCharVal? h3 with
    | some a, some b, some c, some d =>
      some (a * 4096 + b * 256 + c * 16 + d, rest)
    | _, _, _, _ => none
  | _ => none

/-- Total RFC 8259 string parser with `\uXXXX` + UTF-16 surrogate pair decoding. -/
def parseJsonStringAux : Nat → List Char → List Char → Option (String × List Char)
  | 0, _, _ => none
  | _ + 1, [], _ => none
  | fuel + 1, c :: rest, acc =>
    if c == '"' then
      some (String.mk acc.reverse, rest)
    else if c.toNat < 0x20 then
      none
    else if c == '\\' then
      match rest with
      | [] => none
      | '"' :: tail => parseJsonStringAux fuel tail ('"' :: acc)
      | '\\' :: tail => parseJsonStringAux fuel tail ('\\' :: acc)
      | '/' :: tail => parseJsonStringAux fuel tail ('/' :: acc)
      | 'b' :: tail => parseJsonStringAux fuel tail (Char.ofNat 0x08 :: acc)
      | 'f' :: tail => parseJsonStringAux fuel tail (Char.ofNat 0x0C :: acc)
      | 'n' :: tail => parseJsonStringAux fuel tail ('\n' :: acc)
      | 'r' :: tail => parseJsonStringAux fuel tail ('\r' :: acc)
      | 't' :: tail => parseJsonStringAux fuel tail ('\t' :: acc)
      | 'u' :: tail =>
        match parseHex4 tail with
        | none => none
        | some (u1, afterU1) =>
          if 0xD800 ≤ u1 && u1 ≤ 0xDBFF then
            match afterU1 with
            | '\\' :: 'u' :: tail2 =>
              match parseHex4 tail2 with
              | some (u2, afterU2) =>
                if 0xDC00 ≤ u2 && u2 ≤ 0xDFFF then
                  let cp := 0x10000 + ((u1 - 0xD800) * 1024) + (u2 - 0xDC00)
                  parseJsonStringAux fuel afterU2 (Char.ofNat cp :: acc)
                else
                  none
              | none => none
            | _ => none
          else if 0xDC00 ≤ u1 && u1 ≤ 0xDFFF then
            none
          else
            parseJsonStringAux fuel afterU1 (Char.ofNat u1 :: acc)
      | _ => none
    else
      parseJsonStringAux fuel rest (c :: acc)

def parseDigitsSpan : List Char → Nat → Nat → (Nat × Nat × List Char)
  | [], acc, cnt => (acc, cnt, [])
  | c :: rest, acc, cnt =>
    match asciiCharToDigit? c with
    | some d => parseDigitsSpan rest (acc * 10 + d) (cnt + 1)
    | none => (acc, cnt, c :: rest)

/-- Total RFC 8259 integer parser (rejects floats, exponents, leading zeros, and `-0`). -/
def parseJsonInt (cs : List Char) : Option (Int × List Char) :=
  let (isNeg, afterSign) :=
    match cs with
    | '-' :: rest => (true, rest)
    | _ => (false, cs)
  match afterSign with
  | [] => none
  | '0' :: rest =>
    match rest with
    | c :: _ =>
      if (asciiCharToDigit? c).isSome || c == '.' || c == 'e' || c == 'E' then none
      else if isNeg then none
      else some (0, rest)
    | [] => if isNeg then none else some (0, [])
  | c :: rest =>
    match asciiCharToDigit? c with
    | none => none
    | some d0 =>
      let (mag, _, tail) := parseDigitsSpan rest d0 1
      match tail with
      | '.' :: _ | 'e' :: _ | 'E' :: _ => none
      | _ =>
        if isNeg then some (-(Int.ofNat mag), tail)
        else some (Int.ofNat mag, tail)

def matchLitChars : List Char → List Char → Option (List Char)
  | [], rest => some rest
  | _ :: _, [] => none
  | x :: xs, y :: ys => if x == y then matchLitChars xs ys else none

/-- Total Strict I-JSON recursive-descent parser with structural fuel, depth bound, and
    duplicate-key rejection (`RT2-38`). -/
def parseJsonVal (fuel depth : Nat) (cs : List Char) : Option (StrictJson × List Char) :=
  match fuel with
  | 0 => none
  | fuel' + 1 =>
    if depth > 64 then none
    else
      let cs' := skipWs cs
      match cs' with
      | [] => none
      | '"' :: rest =>
        match parseJsonStringAux (rest.length + 1) rest [] with
        | some (s, tail) => some (.str s, tail)
        | none => none
      | 't' :: _ =>
        match matchLitChars ['t', 'r', 'u', 'e'] cs' with
        | some tail => some (.bool true, tail)
        | none => none
      | 'f' :: _ =>
        match matchLitChars ['f', 'a', 'l', 's', 'e'] cs' with
        | some tail => some (.bool false, tail)
        | none => none
      | 'n' :: _ =>
        match matchLitChars ['n', 'u', 'l', 'l'] cs' with
        | some tail => some (.null, tail)
        | none => none
      | '[' :: rest =>
        let rest' := skipWs rest
        match rest' with
        | ']' :: tail => some (.arr [], tail)
        | _ => parseJsonArr fuel' (depth + 1) rest' []
      | '{' :: rest =>
        let rest' := skipWs rest
        match rest' with
        | '}' :: tail => some (.obj [], tail)
        | _ => parseJsonObj fuel' (depth + 1) rest' []
      | _ =>
        match parseJsonInt cs' with
        | some (n, tail) => some (.int n, tail)
        | none => none
where
  parseJsonArr (fuel depth : Nat) (cs : List Char) (acc : List StrictJson) :
      Option (StrictJson × List Char) :=
    match fuel with
    | 0 => none
    | fuel' + 1 =>
      match parseJsonVal fuel' depth cs with
      | none => none
      | some (v, afterV) =>
        let afterV' := skipWs afterV
        match afterV' with
        | ']' :: tail => some (.arr (v :: acc).reverse, tail)
        | ',' :: tail => parseJsonArr fuel' depth tail (v :: acc)
        | _ => none
  parseJsonObj (fuel depth : Nat) (cs : List Char) (acc : List (String × StrictJson)) :
      Option (StrictJson × List Char) :=
    match fuel with
    | 0 => none
    | fuel' + 1 =>
      let cs' := skipWs cs
      match cs' with
      | '"' :: keyRest =>
        match parseJsonStringAux (keyRest.length + 1) keyRest [] with
        | none => none
        | some (key, afterKey) =>
          -- Strict I-JSON duplicate key rejection (`RT2-38`).
          if acc.any (fun p => p.1 == key) then
            none
          else
            let afterKey' := skipWs afterKey
            match afterKey' with
            | ':' :: afterColon =>
              match parseJsonVal fuel' depth afterColon with
              | none => none
              | some (v, afterV) =>
                let afterV' := skipWs afterV
                match afterV' with
                | '}' :: tail => some (.obj ((key, v) :: acc).reverse, tail)
                | ',' :: tail => parseJsonObj fuel' depth tail ((key, v) :: acc)
                | _ => none
            | _ => none
      | _ => none

def parseStrictJson (raw : String) : Option StrictJson :=
  let cs := raw.toList
  match parseJsonVal (cs.length + 1) 0 cs with
  | some (v, rest) =>
    if (skipWs rest).isEmpty then some v else none
  | none => none

def nibbleToLowerHex (n : Nat) : Char :=
  if n < 10 then Char.ofNat (48 + n) else Char.ofNat (87 + n)

def escapeJsonChar (c : Char) : String :=
  if c == '"' then "\\\""
  else if c == '\\' then "\\\\"
  else if c == '\n' then "\\n"
  else if c == '\r' then "\\r"
  else if c == '\t' then "\\t"
  else if c.toNat < 0x20 then
    let v := c.toNat
    String.mk ['\\', 'u', '0', '0', nibbleToLowerHex ((v / 16) % 16), nibbleToLowerHex (v % 16)]
  else
    String.singleton c

def escapeJsonString (s : String) : String :=
  "\"" ++ String.join (s.toList.map escapeJsonChar) ++ "\""

mutual
  def StrictJson.compress : StrictJson → String
    | .null => "null"
    | .bool true => "true"
    | .bool false => "false"
    | .int n => formatJcsInt n
    | .str s => escapeJsonString s
    | .arr items => "[" ++ String.intercalate "," (compressArr items) ++ "]"
    | .obj fields => "{" ++ String.intercalate "," (compressObj fields) ++ "}"

  def compressArr : List StrictJson → List String
    | [] => []
    | v :: rest => v.compress :: compressArr rest

  def compressObj : List (String × StrictJson) → List String
    | [] => []
    | (k, v) :: rest => (escapeJsonString k ++ ":" ++ v.compress) :: compressObj rest
end

/-!
## 2. Pure Total FIPS 180-4 SHA-256 Commitment Digest (`decision_digest_hex`)
-/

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

def readBeU32 (buf : ByteArray) (off : Nat) : UInt32 :=
  let b0 := UInt32.ofNat (buf.data[off]?.getD 0).toNat
  let b1 := UInt32.ofNat (buf.data[off + 1]?.getD 0).toNat
  let b2 := UInt32.ofNat (buf.data[off + 2]?.getD 0).toNat
  let b3 := UInt32.ofNat (buf.data[off + 3]?.getD 0).toNat
  (b0 <<< 24) ||| (b1 <<< 16) ||| (b2 <<< 8) ||| b3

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
## 3. Wire Response Constructors & Typed Strict I-JSON Extractors
-/

def zeroDigestHex : String :=
  "0000000000000000000000000000000000000000000000000000000000000000"

def mkAdmitResponse (normalizedCode : String) (extraFields : List (String × StrictJson) := []) : StrictJson :=
  .obj (
    [ ("verdict", .str "admit")
    , ("decision_digest_hex", .str zeroDigestHex)
    , ("normalized_code", .str normalizedCode)
    ] ++ extraFields
  )

def mkDomainAdmitResponse (domain : String) (normalizedCode : String) : StrictJson :=
  let digestHex := sha256Hex (domain ++ ":" ++ normalizedCode)
  .obj
    [ ("verdict", .str "admit")
    , ("decision_digest_hex", .str digestHex)
    , ("normalized_code", .str normalizedCode)
    ]

def mkRejectResponse (err : KernelErrorClass) (extraFields : List (String × StrictJson) := []) : StrictJson :=
  .obj (
    [ ("verdict", .str "reject")
    , ("error_class", .str err.toWireCode)
    ] ++ extraFields
  )

def getOptStr (j : StrictJson) (key : String) : Option String :=
  match j.getObjVal? key with
  | some (.str s) => some s
  | _ => none

def getReqStr (j : StrictJson) (key : String) : Except KernelErrorClass String :=
  match j.getObjVal? key with
  | some (.str s) => .ok s
  | _ => .error .invalidJson

def getReqBool (j : StrictJson) (key : String) : Except KernelErrorClass Bool :=
  match j.getObjVal? key with
  | some (.bool b) => .ok b
  | _ => .error .invalidJson

def getOptBoolField (j : StrictJson) (key : String) : Except KernelErrorClass (Option Bool) :=
  match j.getObjVal? key with
  | none => .ok none
  | some .null => .ok none
  | some (.bool b) => .ok (some b)
  | some _ => .error .invalidJson

def jsonValToNat? : StrictJson → Option Nat
  | .int n => if n ≥ 0 then some n.toNat else none
  | _ => none

def getOptNat (j : StrictJson) (key : String) : Option Nat :=
  match j.getObjVal? key with
  | some v => jsonValToNat? v
  | none => none

def getReqNat (j : StrictJson) (key : String) : Except KernelErrorClass Nat :=
  match getOptNat j key with
  | some n => .ok n
  | none => .error .invalidJson

def natToU8Checked (n : Nat) : Except KernelErrorClass UInt8 :=
  if n < 256 then .ok (UInt8.ofNat n) else .error .arithmeticOverflow

def natToU16Checked (n : Nat) : Except KernelErrorClass UInt16 :=
  if n < UInt16.size then .ok (UInt16.ofNat n) else .error .arithmeticOverflow

def natToU32Checked (n : Nat) : Except KernelErrorClass UInt32 :=
  if n < UInt32.size then .ok (UInt32.ofNat n) else .error .arithmeticOverflow

def natToU64Checked (n : Nat) : Except KernelErrorClass UInt64 :=
  if n < UInt64.size then .ok (UInt64.ofNat n) else .error .arithmeticOverflow

def natToU128Checked (n : Nat) : Except KernelErrorClass (BitVec 128) :=
  if n < U128_MODULUS then .ok (BitVec.ofNat 128 n) else .error .arithmeticOverflow

def getReqU8 (j : StrictJson) (key : String) : Except KernelErrorClass UInt8 := do
  natToU8Checked (← getReqNat j key)

def getReqU16 (j : StrictJson) (key : String) : Except KernelErrorClass UInt16 := do
  natToU16Checked (← getReqNat j key)

def getReqU32 (j : StrictJson) (key : String) : Except KernelErrorClass UInt32 := do
  natToU32Checked (← getReqNat j key)

def getReqU64 (j : StrictJson) (key : String) : Except KernelErrorClass UInt64 := do
  natToU64Checked (← getReqNat j key)

def getOptU32Field (j : StrictJson) (key : String) : Except KernelErrorClass (Option UInt32) :=
  match j.getObjVal? key with
  | none => .ok none
  | some .null => .ok none
  | some v =>
    match jsonValToNat? v with
    | some n => do .ok (some (← natToU32Checked n))
    | none => .error .invalidJson

def getOptU64Field (j : StrictJson) (key : String) : Except KernelErrorClass (Option UInt64) :=
  match j.getObjVal? key with
  | none => .ok none
  | some .null => .ok none
  | some v =>
    match jsonValToNat? v with
    | some n => do .ok (some (← natToU64Checked n))
    | none => .error .invalidJson

def parseJsonStrList : List StrictJson → Except KernelErrorClass (List String)
  | [] => .ok []
  | (.str s) :: rest => do
    let tail ← parseJsonStrList rest
    .ok (s :: tail)
  | _ :: _ => .error .invalidJson

def getReqStrList (j : StrictJson) (key : String) : Except KernelErrorClass (List String) :=
  match j.getObjVal? key with
  | some (.arr items) => parseJsonStrList items
  | _ => .error .invalidJson

/-!
## 4. Zero-Glue Domain Handlers Calling Verified `WebMcpKernel.*` Functions Directly (`RT2-38`)
-/

def handleTypesProbe (req : StrictJson) : StrictJson :=
  let op := (getOptStr req "op").getD "ping"
  match op with
  | "ping" =>
    mkAdmitResponse "types_probe_ok" [("oracle_version", .str ORACLE_VERSION)]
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
        | none => .ok none
        | some .null => .ok none
        | some v =>
          match jsonValToNat? v with
          | some d =>
            if d < 256 then .ok (some (UInt8.ofNat d)) else .error .currencyMismatch
          | none => .error .invalidJson
      match decOpt with
      | .error e => mkRejectResponse e
      | .ok expected =>
        match CurrencySpec.fromRegistry code expected with
        | .ok spec =>
          mkAdmitResponse spec.code.asStr
            [("minor_decimals", .int (Int.ofNat spec.minorDecimals.toNat))]
        | .error e => mkRejectResponse e
  | "checked_add_u64" =>
    match getOptNat req "a", getOptNat req "b" with
    | some aNat, some bNat =>
      let res : Except KernelErrorClass UInt64 := do
        checkedAddU64 (← natToU64Checked aNat) (← natToU64Checked bNat)
      match res with
      | .ok r => mkAdmitResponse (toString r.toNat) [("value", .int (Int.ofNat r.toNat))]
      | .error e => mkRejectResponse e
    | _, _ => mkRejectResponse .invalidJson
  | "checked_sub_u64" =>
    match getOptNat req "a", getOptNat req "b" with
    | some aNat, some bNat =>
      let res : Except KernelErrorClass UInt64 := do
        checkedSubU64 (← natToU64Checked aNat) (← natToU64Checked bNat)
      match res with
      | .ok r => mkAdmitResponse (toString r.toNat) [("value", .int (Int.ofNat r.toNat))]
      | .error e => mkRejectResponse e
    | _, _ => mkRejectResponse .invalidJson
  | "ceil_div_u128" =>
    match getOptNat req "num", getOptNat req "denom" with
    | some numNat, some denomNat =>
      let res : Except KernelErrorClass UInt64 := do
        ceilDivU128ToU64 (← natToU128Checked numNat) (← natToU128Checked denomNat)
      match res with
      | .ok q => mkAdmitResponse (toString q.toNat) [("value", .int (Int.ofNat q.toNat))]
      | .error e => mkRejectResponse e
    | _, _ => mkRejectResponse .invalidJson
  | "anchor_70_pct" | "anchor70_pct" =>
    match getOptNat req "list_unit" with
    | some listNat =>
      match natToU64Checked listNat with
      | .ok listU64 =>
        let r := u128Anchor70Pct listU64
        mkAdmitResponse (toString r.toNat) [("value", .int (Int.ofNat r.toNat))]
      | .error e => mkRejectResponse e
    | none => mkRejectResponse .invalidJson
  | "gross_deal" =>
    match getOptNat req "list_unit", getOptNat req "qty", getOptNat req "tax" with
    | some lNat, some qNat, some tNat =>
      let res : Except KernelErrorClass UInt64 := do
        grossDealMinorChecked (← natToU64Checked lNat) (← natToU64Checked qNat) (← natToU64Checked tNat)
      match res with
      | .ok g => mkAdmitResponse (toString g.toNat) [("value", .int (Int.ofNat g.toNat))]
      | .error e => mkRejectResponse e
    | _, _, _ => mkRejectResponse .invalidJson
  | _ =>
    mkRejectResponse .invalidPolicy [("detail", .str "unknown_types_probe_op")]

def parseToolSourceKind (j : StrictJson) : Except KernelErrorClass WebMcpKernel.ToolAndOriginGuard.ToolSourceKind :=
  match j.getObjVal? "source_kind" with
  | none => .error .invalidJson
  | some skObj => do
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

def evalToolGuard (req : StrictJson) : Except KernelErrorClass String := do
  let (orig, toolName, epoch, tier) ←
    WebMcpKernel.ToolAndOriginGuard.decideToolInvocationOracleKernel
      (← getReqStr req "caller_id")
      (← getReqStrList req "forbidden_callers")
      (← getReqStr req "requested_origin")
      (← getReqStr req "pinned_origin")
      (← getReqStr req "live_origin")
      (← getReqStr req "tool_name")
      (← getReqStr req "expected_schema_jcs_blake3_hex")
      (← getReqStr req "pinned_schema_jcs_blake3_hex")
      (← getReqStr req "live_schema_jcs_blake3_hex")
      (← getReqU64 req "pinned_nav_epoch")
      (← getReqU64 req "live_nav_epoch")
      (← parseToolSourceKind req)
      (← getReqBool req "read_only_hint")
      (← getReqBool req "consequential_hint")
      (← getReqBool req "debugging")
      (← getOptBoolField req "annotation_autosubmit")
      (← getReqBool req "include_debugging_tools")
      (← getReqBool req "read_only_only_mvp")
      (← getReqBool req "enable_ap2_gated_sales")
      (← getReqBool req "has_verified_ap2_settlement")
  .ok ("origin=" ++ orig.serialized ++ ";tool=" ++ toolName ++
       ";epoch=" ++ toString epoch.toNat ++ ";tier=" ++ safetyTierRustDebug tier)

def evalSanitizer (req : StrictJson) : Except KernelErrorClass String := do
  -- Pure pass-through to `WebMcpKernel.SanitizerOrdering.mintSanitizedOutputEnvelope` (`RT2-33`, `RT2-38`).
  let env ← WebMcpKernel.SanitizerOrdering.mintSanitizedOutputEnvelope
    (← getReqStr req "sanitized_text")
    (← getReqStr req "nonce_hex")
    (← getReqBool req "require_spotlight_wrapper")
    (← getReqNat req "max_total_chars")
  let utf8ByteLen := (WebMcpKernel.SanitizerOrdering.toUtf8Bytes env.text).size
  .ok ("len=" ++ toString utf8ByteLen)

def parseA2aLifecycle (s : String) : Except KernelErrorClass WebMcpKernel.MandateAndA2aGate.A2aTaskStatus :=
  match s with
  | "submitted" => .ok .submitted
  | "working" => .ok .working
  | "input_required" => .ok .inputRequired
  | "auth_required" => .ok .authRequired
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

def evalMandateA2a (req : StrictJson) : Except KernelErrorClass String := do
  let taskId ← getReqStr req "task_id"
  let checkoutHashHex ← getReqStr req "checkout_hash_hex"
  if !WebMcpKernel.ToolAndOriginGuard.isValidHex64 checkoutHashHex then
    .error .canonicalIdInvalid
  else
    let hnpAfter ← WebMcpKernel.MandateAndA2aGate.decideMandateA2aKernel
      taskId
      (← parseA2aLifecycle (← getReqStr req "current_state"))
      (← getReqBool req "prior_security_locked")
      (← getReqBool req "request_enables_security_extension")
      (← getReqBool req "require_auth")
      (← getReqBool req "has_verified_auth")
      (← parseKernelSafetyTierWire (← getReqStr req "target_tier"))
      (← getReqBool req "signatures_and_kids_verified")
      (← getReqU64 req "intent_max_amount_minor")
      (← getReqU64 req "cart_total_minor")
      (← getReqU64 req "rolling_hnp_spent_minor")
      (← getReqU64 req "max_per_tx_minor")
      (← getReqU64 req "max_rolling_window_minor")
      (← getReqBool req "has_unacknowledged_failure_taint")
      (← getReqBool req "has_verified_hitl_ticket")
      (← getReqBool req "has_verified_x402")
    .ok ("task=" ++ taskId ++ ";hnp_after=" ++ toString hnpAfter.toNat)

def parseGrossDoaPolicy (j : StrictJson) : Except KernelErrorClass WebMcpKernel.NegotiationNonInterference.GrossDoaPolicy :=
  match j.getObjVal? "doa_policy" with
  | none => .error .invalidJson
  | some pol => do
    .ok {
      maxAutonomousDiscountBps := ← getReqU16 pol "max_autonomous_discount_bps"
      maxSalesManagerDiscountBps := ← getReqU16 pol "max_sales_manager_discount_bps"
      maxDirectorDiscountBps := ← getReqU16 pol "max_director_discount_bps"
      maxCfoDiscountBps := ← getReqU16 pol "max_cfo_discount_bps"
      maxAutonomousDealMinor := ← getReqU64 pol "max_autonomous_deal_minor"
      maxSalesManagerDealMinor := ← getReqU64 pol "max_sales_manager_deal_minor"
      maxDirectorDealMinor := ← getReqU64 pol "max_director_deal_minor"
      maxCfoDealMinor := ← getReqU64 pol "max_cfo_deal_minor"
    }

def parseOptCostMarginPair (j : StrictJson) (key : String) : Except KernelErrorClass (Option (UInt64 × UInt16)) :=
  match j.getObjVal? key with
  | none => .ok none
  | some .null => .ok none
  | some (.arr [vCost, vMargin]) =>
    match jsonValToNat? vCost, jsonValToNat? vMargin with
    | some cNat, some mNat => do
      .ok (some (← natToU64Checked cNat, ← natToU16Checked mNat))
    | _, _ => .error .invalidJson
  | some _ => .error .invalidJson

def doaTierRustDebug : KernelDoaTier → String
  | .autonomous => "Autonomous"
  | .salesManager => "SalesManager"
  | .director => "Director"
  | .cfoOrVpFinance => "CfoOrVpFinance"
  | .rejectedExceedsCap => "RejectedExceedsCap"

def evalNegotiation (req : StrictJson) : Except KernelErrorClass String := do
  let (round, doaTier) ←
    WebMcpKernel.NegotiationNonInterference.decideNegotiationMoveOracleKernel
      (← getReqU32 req "current_round")
      (← getReqU32 req "proposal_round")
      (← getReqU32 req "max_rounds")
      (← getReqU64 req "list_unit_price_minor")
      (← getReqU64 req "net_unit_price_minor")
      (← getReqU64 req "quantity")
      (← getReqU64 req "tax_minor")
      (← getReqU16 req "discount_bps")
      (← getReqU16 req "initial_concession_cap_bps")
      (← getReqU16 req "concession_decay_bps")
      (← parseOptCostMarginPair req "seller_cost_and_min_margin_bps")
      (← getOptU64Field req "buyer_max_total_minor")
      (← getOptU64Field req "seller_min_unit_price_minor")
      (← parseGrossDoaPolicy req)
  .ok ("round=" ++ toString round.toNat ++ ";doa=" ++ doaTierRustDebug doaTier)

def parseOptStrPair (j : StrictJson) (key : String) : Except KernelErrorClass (Option (String × String)) :=
  match j.getObjVal? key with
  | none => .ok none
  | some .null => .ok none
  | some (.arr [.str s1, .str s2]) => .ok (some (s1, s2))
  | some _ => .error .invalidJson

def evalReputation (req : StrictJson) : Except KernelErrorClass String := do
  let score ← WebMcpKernel.SybilAndSlashing.decideReputationMutationOracleKernel
    (← getReqStr req "subject_id")
    (← getReqStr req "subject_company_id")
    (← parseOptStrPair req "attestor_id_and_company")
    (← getReqBool req "has_gate_verified_production_receipt")
    (← getReqBool req "has_security_quarantine_tag")
    (← getReqBool req "any_party_key_revoked")
    (← getReqBool req "subject_already_quarantined")
    (← getReqU8 req "base_prior")
    (← getReqU32 req "positive_points")
    (← getReqU32 req "negative_points")
    (← getReqU32 req "penalty_points")
    (← getReqBool req "has_gate_security_slash")
    (← getOptU32Field req "max_flow_cap")
  let qStr := if score.quarantined then "true" else "false"
  .ok ("score=" ++ toString score.score ++ ";gain=" ++ toString score.effectivePositiveGain ++
       ";quarantined=" ++ qStr)

def evalBilateralDeal (req : StrictJson) : Except KernelErrorClass String := do
  let hashHex ← getReqStr req "accepted_proposal_hash_hex"
  if !WebMcpKernel.ToolAndOriginGuard.isValidHex64 hashHex then
    .error .canonicalIdInvalid
  else
    let h ← WebMcpKernel.NegotiationNonInterference.decideBilateralDealCheckedOracleKernel
      hashHex
      (← getReqBool req "offer_and_accept_signatures_verified")
      (← getReqBool req "roles_are_distinct")
      (← getReqBool req "offer_is_offer")
      (← getReqBool req "accept_is_accept")
      (← getReqU32 req "offer_round")
      (← getReqU32 req "accept_round")
      (← getReqBool req "parameters_equal")
      (← getReqU64 req "unit_price_minor")
      (← getReqU64 req "quantity")
      (← getReqU64 req "discount_minor")
      (← getReqU64 req "tax_minor")
      (← getReqU64 req "offer_expires_unix")
      (← getReqU64 req "accept_expires_unix")
      (← getReqU64 req "now_unix")
      (← getReqBool req "already_spent")
    .ok ("hash=" ++ h)

def evalOwaspGuard (req : StrictJson) : Except KernelErrorClass String := do
  let w ← WebMcpKernel.ToolAndOriginGuard.decideOwaspGuardAdmission
    .mcp
    (← getReqStr req "caller_id")
    (← getReqStrList req "forbidden_callers")
    (← getReqStr req "circuit_key")
    (← getReqBool req "emergency_halted")
    (← getReqBool req "caller_quarantined")
    (← getReqBool req "table_saturated")
    (← getReqBool req "circuit_open")
    (← getReqU32 req "rate_count")
    (← getReqU32 req "rate_limit")
    (← getReqU32 req "consecutive_failures")
    (← getReqU32 req "max_consecutive_failures")
  .ok ("caller=" ++ w.callerId.val ++ ";rem=" ++ toString w.rateRemaining.toNat ++
       ";fails=" ++ toString w.consecutiveFailures.toNat)

def evalRoutePath (req : StrictJson) : Except KernelErrorClass String := do
  let w ← WebMcpKernel.ToolAndOriginGuard.canonicalizeAndClassifyRoutePath
    (← getReqStr req "raw_path")
    (← getReqStrList req "locked_down_prefixes")
  let lStr := if w.isLockedDown then "true" else "false"
  .ok ("path=" ++ w.canonicalPath ++ ";locked=" ++ lStr)

def evalX402Settlement (req : StrictJson) : Except KernelErrorClass String := do
  let ch ← getReqStr req "checkout_hash_hex"
  let ech ← getReqStr req "expected_checkout_hash_hex"
  let pd ← getReqStr req "payee_destination_hash_hex"
  let apd ← getReqStr req "allowed_payee_destination_hash_hex"
  let an ← getReqStr req "asset_and_network_hash_hex"
  let ean ← getReqStr req "expected_asset_and_network_hash_hex"
  if !WebMcpKernel.ToolAndOriginGuard.isValidHex64 ch ||
     !WebMcpKernel.ToolAndOriginGuard.isValidHex64 ech ||
     !WebMcpKernel.ToolAndOriginGuard.isValidHex64 pd ||
     !WebMcpKernel.ToolAndOriginGuard.isValidHex64 apd ||
     !WebMcpKernel.ToolAndOriginGuard.isValidHex64 an ||
     !WebMcpKernel.ToolAndOriginGuard.isValidHex64 ean then
    .error .canonicalIdInvalid
  else
    let w ← WebMcpKernel.MandateAndA2aGate.decideX402SettlementKernel {
      checkoutHashHex := ch
      expectedCheckoutHashHex := ech
      payeeDestinationHashHex := pd
      allowedPayeeDestinationHashHex := apd
      assetAndNetworkHashHex := an
      expectedAssetAndNetworkHashHex := ean
      amountMinor := ← getReqU64 req "amount_minor"
      expectedCartTotalMinor := ← getReqU64 req "expected_cart_total_minor"
      nowUnix := ← getReqU64 req "now_unix"
      expiresAtUnix := ← getReqU64 req "expires_at_unix"
      signatureAndReceiptVerified := ← getReqBool req "signature_and_receipt_verified"
      alreadyReplayedOrSettledOnOtherRail := ← getReqBool req "already_replayed_or_settled_on_other_rail"
    }
    .ok ("amount=" ++ toString w.amountMinor.toNat ++ ";settled=" ++ toString w.settledAtUnix.toNat)

def evalHnpThreeTier (req : StrictJson) : Except KernelErrorClass String := do
  let after ← WebMcpKernel.MandateAndA2aGate.checkHnpThreeTierBudget {
    txAmountMinor := ← getReqU64 req "tx_amount_minor"
    tier1RollingSpentMinor := ← getReqU64 req "tier1_rolling_spent_minor"
    tier1MaxPerTxMinor := ← getReqU64 req "tier1_max_per_tx_minor"
    tier1MaxRollingWindowMinor := ← getReqU64 req "tier1_max_rolling_window_minor"
    txAmountMicroUsd := ← getReqU64 req "tx_amount_micro_usd"
    tier2AgentRollingMicroUsd := ← getReqU64 req "tier2_agent_rolling_micro_usd"
    tier2AgentMaxPerTxMicroUsd := ← getReqU64 req "tier2_agent_max_per_tx_micro_usd"
    tier2AgentMaxRollingMicroUsd := ← getReqU64 req "tier2_agent_max_rolling_micro_usd"
    tier3CompanyRollingMicroUsd := ← getReqU64 req "tier3_company_rolling_micro_usd"
    tier3CompanyMaxPerTxMicroUsd := ← getReqU64 req "tier3_company_max_per_tx_micro_usd"
    tier3CompanyMaxRollingMicroUsd := ← getReqU64 req "tier3_company_max_rolling_micro_usd"
  }
  .ok ("t1=" ++ toString after.tier1AfterMinor.toNat ++
       ";t2=" ++ toString after.tier2AgentAfterMicroUsd.toNat ++
       ";t3=" ++ toString after.tier3CompanyAfterMicroUsd.toNat)

def evalNetTermsCredit (req : StrictJson) : Except KernelErrorClass String := do
  let after ← WebMcpKernel.MandateAndA2aGate.checkNetTermsCreditExposure {
    hasNegotiatedTerms := ← getReqBool req "has_negotiated_terms"
    paymentNetDays := ← getReqU16 req "payment_net_days"
    maxAllowedNetDays := ← getReqU16 req "max_allowed_net_days"
    orderAmountMicroUsd := ← getReqU64 req "order_amount_micro_usd"
    pairOpenCreditMicroUsd := ← getReqU64 req "pair_open_credit_micro_usd"
    globalOpenCreditMicroUsd := ← getReqU64 req "global_open_credit_micro_usd"
    policyMaxOpenCreditMicroUsd := ← getReqU64 req "policy_max_open_credit_micro_usd"
    trailing90dPaidUpfrontMicroUsd := ← getReqU64 req "trailing_90d_paid_upfront_micro_usd"
    creditMultiplierBps := ← getReqU32 req "credit_multiplier_bps"
  }
  .ok ("pair=" ++ toString after.pairAfterMicroUsd.toNat ++
       ";global=" ++ toString after.globalAfterMicroUsd.toNat ++
       ";cap=" ++ toString after.effectiveCreditCapMicroUsd.toNat)

def handleDomain (domain : String) (evalFn : StrictJson → Except KernelErrorClass String)
    (req : StrictJson) : StrictJson :=
  match evalFn req with
  | .ok code => mkDomainAdmitResponse domain code
  | .error e => mkRejectResponse e

/-!
## 5. Top-Level JSONL Router & `--batch-jsonl` Loop
-/

def evaluateJsonLine (rawLine : String) : StrictJson :=
  match parseStrictJson rawLine with
  | none => mkRejectResponse .invalidJson
  | some req =>
    match getOptStr req "domain" with
    | some "health" =>
      mkAdmitResponse "ok"
        [ ("domain", .str "health")
        , ("status", .str "ok")
        , ("oracle_version", .str ORACLE_VERSION)
        ]
    | some "types_probe"      => handleTypesProbe req
    | some "tool_guard"       => handleDomain "tool_guard" evalToolGuard req
    | some "sanitizer"        => handleDomain "sanitizer" evalSanitizer req
    | some "mandate_a2a"      => handleDomain "mandate_a2a" evalMandateA2a req
    | some "negotiation"      => handleDomain "negotiation" evalNegotiation req
    | some "reputation"       => handleDomain "reputation" evalReputation req
    | some "bilateral_deal"   => handleDomain "bilateral_deal" evalBilateralDeal req
    | some "owasp_guard"      => handleDomain "owasp_guard" evalOwaspGuard req
    | some "route_path"       => handleDomain "route_path" evalRoutePath req
    | some "x402_settlement"  => handleDomain "x402_settlement" evalX402Settlement req
    | some "hnp_three_tier"   => handleDomain "hnp_three_tier" evalHnpThreeTier req
    | some "net_terms_credit" => handleDomain "net_terms_credit" evalNetTermsCredit req
    | _ =>
      mkRejectResponse .invalidJson [("detail", .str "missing_or_unknown_domain")]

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
      [ ("domain", .str "health")
      , ("status", .str "ok")
      , ("oracle_version", .str WebMcpKernel.OracleMain.ORACLE_VERSION)
      ]
    stdout.putStrLn resp.compress
    stdout.flush
    return 0
  | _ =>
    let stderr ← IO.getStderr
    stderr.putStrLn "usage: webmcp-spec-oracle [--batch-jsonl | --health]"
    return 2
