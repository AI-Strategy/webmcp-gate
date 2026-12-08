import WebMcpKernel.Types

/-!
# `WebMcpKernel.ToolAndOriginGuard` — Browser Origin, CDP, Safety Lattice & Rug-Pull Reference Monitor

Mechanized Lean 4 (`v4.20.0`, `Init` + `WebMcpKernel.Types` only — zero `sorry`, zero custom axioms)
computable decision procedures and 22 zero-`sorry` security theorems mirroring `src/verified_kernel.rs`,
`src/policy.rs`, `src/types.rs`, and `src/cdp.rs` in `webmcp-gate v0.4.0`:

1. **RFC 6454 Canonical Origin Quotient (`RT-33`)**:
   `parseCanonicalOrigin` & `canonicalizeOrigin` (scheme/host ASCII lowercasing, default `:443`/`:80`
   stripping, rejecting paths/queries/fragments/userinfo/backslashes, rejecting forbidden ports
   `3000, 5432, 7474, 7687, 8080` and active `cdpPort`, restricting `http://` to loopback).
2. **Loopback CDP Grammar & `/json/list` Host:Port Pinning (`RT-10`)**:
   `parseLoopbackCdpUrl` & `validateCdpEndpoint` (`127.0.0.1` / `[::1]` only, non-zero non-forbidden
   port, strict `/devtools/(browser|browser/<id>|page/<id>)` path grammar with zero CR/LF/space/control/
   `..`/`?`/`#`/`\`/`%`, and `(resolved.host, resolved.port) == (base.host, base.port)` pinning).
3. **Identifier Tokenizer & 3-Tier Safety Lattice (`RT-13`)**:
   `tokenizeToolName` (separators, `aB` camelCase `completeCheckout`, `ABc` acronym PascalCase
   `ACHWireTransfer`, digit transitions, and inflection stems), `ToolSourceKind` (`imperative` vs
   `declarativeForm`), and `classifySafetyTier` (`imperative` NEVER classifies as `humanStagedForm`).
4. **Full 8-Field Rug-Pull Pinning, Frame Isolation, Epoch Capabilities & Caller Gate (`RT-08, 12, 14, 34`, `SOTA-06`)**:
   `Full8FieldToolProjection`, `PinnedRegistry` (`bumpNavEpoch`), and `decideToolInvocation`.
-/

namespace WebMcpKernel.ToolAndOriginGuard

open WebMcpKernel.Types

/-!
## 1. General Total List, Decidability & ASCII Helpers
-/

/-- Computable `DecidableEq` instance for `Except ε α` (`KernelResult α`). -/
instance instDecidableEqExcept {ε α : Type} [DecidableEq ε] [DecidableEq α] :
    DecidableEq (Except ε α)
  | .error e₁, .error e₂ =>
    match decEq e₁ e₂ with
    | isTrue h => isTrue (by rw [h])
    | isFalse h => isFalse (fun heq => by injection heq with h'; exact h h')
  | .ok a₁, .ok a₂ =>
    match decEq a₁ a₂ with
    | isTrue h => isTrue (by rw [h])
    | isFalse h => isFalse (fun heq => by injection heq with h'; exact h h')
  | .error _, .ok _ => isFalse (fun h => by cases h)
  | .ok _, .error _ => isFalse (fun h => by cases h)

/-- Total `concatMap` over lists (reduces definitionally without external imports). -/
def concatMap {α β : Type} (f : α → List β) : List α → List β
  | [] => []
  | x :: xs => f x ++ concatMap f xs

/-- Lowercases a single ASCII uppercase letter `'A'..'Z'` to `'a'..'z'`, leaving all other chars unchanged. -/
def asciiLowerChar (c : Char) : Char :=
  if isUpperAsciiAlpha c then
    Char.ofNat (c.toNat + 32)
  else
    c

/-- Lowercases all ASCII uppercase letters in `s`. -/
def asciiLowerString (s : String) : String :=
  String.mk (s.toList.map asciiLowerChar)

/-- Lowercase ASCII hex character check (`[0-9a-f]`). -/
def isLowerHexChar (c : Char) : Bool :=
  isAsciiDigit c || decide (97 ≤ c.toNat ∧ c.toNat ≤ 102)

/-- Case-insensitive ASCII hex character check (`[0-9a-fA-F]`). -/
def isAsciiHexChar (c : Char) : Bool :=
  isLowerHexChar c || decide (65 ≤ c.toNat ∧ c.toNat ≤ 70)

/-- Validates a strict 64-character lowercase hexadecimal BLAKE3/SHA-256 digest (`CanonicalHex64`). -/
def isValidHex64 (s : String) : Bool :=
  s.toList.length == 64 && s.toList.all isLowerHexChar

/-- Printable single-line non-whitespace ASCII byte check (`0x21 ≤ c ≤ 0x7E`). -/
def isPrintableNonSpaceAscii (c : Char) : Bool :=
  decide (0x21 ≤ c.toNat ∧ c.toNat ≤ 0x7E)

/-- Checks whether `pre` is a prefix of `cs`. -/
def isCharPrefix : List Char → List Char → Bool
  | [], _ => true
  | _ :: _, [] => false
  | p :: ps, c :: cs => (p == c) && isCharPrefix ps cs

/-!
## 2. RFC 6454 Canonical Origin Parser & Policy Allowlist (`RT-33`)
-/

/-- Standard host ports permanently reserved for external production workloads (`src/policy.rs`). -/
def FORBIDDEN_STANDARD_PORTS : List UInt16 := [3000, 5432, 7474, 7687, 8080]

/-- Returns `true` iff `p` is one of `3000, 5432, 7474, 7687, 8080`. -/
def isForbiddenStandardPort (p : UInt16) : Bool :=
  p == 3000 || p == 5432 || p == 7474 || p == 7687 || p == 8080

/-- Supported WebMCP origin schemes (`https` or loopback-only `http`). -/
inductive OriginScheme where
  | https
  | http
  deriving DecidableEq, Repr, Inhabited

/-- Canonical lowercase wire string for `OriginScheme`. -/
def OriginScheme.asStr : OriginScheme → String
  | .https => "https"
  | .http  => "http"

/-- Authoritative RFC 6454 default TCP port for `OriginScheme` (`443` for `https`, `80` for `http`). -/
def OriginScheme.defaultPort : OriginScheme → UInt16
  | .https => 443
  | .http  => 80

/-- Normalized RFC 6454 origin (`src/types.rs::CanonicalOrigin`).
    `port` is `none` whenever the effective port equals `scheme.defaultPort`. -/
structure CanonicalOrigin where
  scheme : OriginScheme
  host : String
  port : Option UInt16
  serialized : String
  deriving DecidableEq, Repr, Inhabited

/-- Effective TCP port of a `CanonicalOrigin`. -/
def CanonicalOrigin.effectivePort (o : CanonicalOrigin) : UInt16 :=
  match o.port with
  | some p => p
  | none => o.scheme.defaultPort

/-- Origin policy projection matching `WebMcpGatePolicy` (`RT-33`). -/
structure OriginPolicy where
  allowedDomains : List String
  allowLoopbackHttpTesting : Bool := false
  activeCdpPort : Option UInt16 := some 9222
  deriving DecidableEq, Repr, Inhabited

/-- Bounded decimal accumulator rejecting values above `65535` or non-digit characters. -/
def parseDecimalPortAcc : List Char → Nat → Option Nat
  | [], acc => some acc
  | c :: rest, acc =>
    if isAsciiDigit c then
      let next := acc * 10 + (c.toNat - 48)
      if next ≤ 65535 then
        parseDecimalPortAcc rest next
      else
        none
    else
      none

/-- Parses a strict non-zero TCP port (`1..65535`) from decimal ASCII digits. -/
def parseStrictPortU16 (cs : List Char) : Option UInt16 :=
  match cs with
  | [] => none
  | _ =>
    match parseDecimalPortAcc cs 0 with
    | some n =>
      if 1 ≤ n ∧ n ≤ 65535 then
        some (UInt16.ofNat n)
      else
        none
    | none => none

/-- Converts a single decimal digit `0..9` into `'0'..'9'`. -/
def decimalDigitChar (d : Nat) : Char :=
  Char.ofNat (48 + d)

/-- Formats a `UInt16` (`0..65535`) into its canonical decimal ASCII string without recursion. -/
def formatPortU16 (p : UInt16) : String :=
  let n := p.toNat
  let cs :=
    if n ≥ 10000 then
      [decimalDigitChar (n / 10000), decimalDigitChar ((n / 1000) % 10),
       decimalDigitChar ((n / 100) % 10), decimalDigitChar ((n / 10) % 10),
       decimalDigitChar (n % 10)]
    else if n ≥ 1000 then
      [decimalDigitChar (n / 1000), decimalDigitChar ((n / 100) % 10),
       decimalDigitChar ((n / 10) % 10), decimalDigitChar (n % 10)]
    else if n ≥ 100 then
      [decimalDigitChar (n / 100), decimalDigitChar ((n / 10) % 10),
       decimalDigitChar (n % 10)]
    else if n ≥ 10 then
      [decimalDigitChar (n / 10), decimalDigitChar (n % 10)]
    else
      [decimalDigitChar n]
  String.mk cs

/-- Splits `scheme://authority` at the first `"://"`, rejecting `':'` or `'/'` inside `scheme`. -/
def splitSchemeAuthority : List Char → Option (List Char × List Char)
  | [] => none
  | ':' :: '/' :: '/' :: rest => some ([], rest)
  | c :: rest =>
    if c == ':' || c == '/' then
      none
    else
      match splitSchemeAuthority rest with
      | some (sch, auth) => some (c :: sch, auth)
      | none => none

/-- Parses case-insensitive `"https"` or (when permitted) `"http"` origin scheme. -/
def parseOriginScheme (allowLoopbackHttp : Bool) (schemeCs : List Char) : KernelResult OriginScheme :=
  let schemeLower := String.mk (schemeCs.map asciiLowerChar)
  if schemeLower == "https" then
    .ok .https
  else if schemeLower == "http" then
    if allowLoopbackHttp then .ok .http else .error .originInvalid
  else
    .error .originInvalid

/-- Forbidden post-scheme origin characters (`'/'`, `'?'`, `'#'`, `'@'`, `'\\'`) per RFC 6454 (`RT-33`). -/
def isForbiddenOriginAuthorityDelimiter (c : Char) : Bool :=
  c == '/' || c == '?' || c == '#' || c == '@' || c == '\\'

/-- Splits an IPv6 bracket body `[body]tail` at the first `']'`, rejecting nested `'['`. -/
def splitBracketClose : List Char → Option (List Char × List Char)
  | [] => none
  | ']' :: tail => some ([], tail)
  | c :: rest =>
    if c == '[' then
      none
    else
      match splitBracketClose rest with
      | some (body, tail) => some (c :: body, tail)
      | none => none

/-- Permitted IPv6 literal character (`[0-9a-fA-F:]`). -/
def isIpv6BodyChar (c : Char) : Bool :=
  isAsciiHexChar c || c == ':'

/-- Validates non-empty IPv6 literal body containing at least one `':'`. -/
def isValidIpv6Body (body : List Char) : Bool :=
  !body.isEmpty && body.contains ':' && body.all isIpv6BodyChar

/-- Permitted DNS / IPv4 label character (`[A-Za-z0-9-]`). -/
def isHostLabelChar (c : Char) : Bool :=
  isAsciiAlnum c || c == '-'

/-- Single-pass structural validator for dot-separated DNS/IPv4 host labels (`1..63` chars/label,
    no leading/trailing `'.'`, no `".."`, no leading/trailing `'-'` on any label). -/
def checkDnsLabels : List Char → Nat → Bool → Bool
  | [], curLen, prevWasHyphen =>
    decide (1 ≤ curLen ∧ curLen ≤ 63) && !prevWasHyphen
  | '.' :: rest, curLen, prevWasHyphen =>
    decide (1 ≤ curLen ∧ curLen ≤ 63) && !prevWasHyphen && checkDnsLabels rest 0 false
  | c :: rest, curLen, _ =>
    if !isHostLabelChar c then
      false
    else if curLen == 0 && c == '-' then
      false
    else if decide (curLen + 1 > 63) then
      false
    else
      checkDnsLabels rest (curLen + 1) (c == '-')

/-- Validates a non-bracketed DNS/IPv4 host (`1..253` chars total + valid labels). -/
def isValidDnsHostChars (cs : List Char) : Bool :=
  decide (1 ≤ cs.length ∧ cs.length ≤ 253) && checkDnsLabels cs 0 false

/-- Splits non-IPv6 `host[:port]` on `':'`, rejecting multiple colons. -/
def splitHostPort : List Char → Option (List Char × Option (List Char))
  | [] => some ([], none)
  | ':' :: portCs =>
    if portCs.contains ':' then none else some ([], some portCs)
  | c :: rest =>
    match splitHostPort rest with
    | some (h, p) => some (c :: h, p)
    | none => none

/-- Parses bracketed IPv6 authority `afterOpen` (`body]` or `body]:port`). -/
def parseIpv6Authority (afterOpen : List Char) : KernelResult (String × Option UInt16) :=
  match splitBracketClose afterOpen with
  | none => .error .originInvalid
  | some (body, tail) =>
    if !isValidIpv6Body body then
      .error .originInvalid
    else
      let normHost := String.mk ('[' :: (body.map asciiLowerChar ++ [']']))
      match tail with
      | [] => .ok (normHost, none)
      | tc :: portCs =>
        if tc == ':' then
          match parseStrictPortU16 portCs with
          | some p => .ok (normHost, some p)
          | none => .error .originInvalid
        else
          .error .originInvalid

/-- Parses non-bracketed DNS/IPv4 authority `authCs` (`host` or `host:port`). -/
def parseDnsAuthority (authCs : List Char) : KernelResult (String × Option UInt16) :=
  if authCs.any (fun c => c == '[' || c == ']') then
    .error .originInvalid
  else
    match splitHostPort authCs with
    | none => .error .originInvalid
    | some (hostCs, optPortCs) =>
      if !isValidDnsHostChars hostCs then
        .error .originInvalid
      else
        let normHost := String.mk (hostCs.map asciiLowerChar)
        match optPortCs with
        | none => .ok (normHost, none)
        | some portCs =>
          match parseStrictPortU16 portCs with
          | some p => .ok (normHost, some p)
          | none => .error .originInvalid

/-- Parses `(normalizedHost, optionalExplicitPort)` from an RFC 6454 origin authority (`RT-33`). -/
def parseOriginAuthority (authCs : List Char) : KernelResult (String × Option UInt16) :=
  match authCs with
  | [] => .error .originInvalid
  | c₀ :: rest =>
    if c₀ == '[' then
      parseIpv6Authority rest
    else
      parseDnsAuthority (c₀ :: rest)

/-- Strict RFC 6454 origin parser mirroring `src/types.rs::CanonicalOrigin::parse_strict` (`RT-33`). -/
def parseCanonicalOrigin
    (allowLoopbackHttp : Bool)
    (excludedCdpPort : Option UInt16)
    (raw : String) : KernelResult CanonicalOrigin :=
  let cs := raw.toList
  if cs.isEmpty || !cs.all isPrintableNonSpaceAscii then
    .error .originInvalid
  else
    match splitSchemeAuthority cs with
    | none => .error .originInvalid
    | some (schemeCs, afterScheme) =>
      match parseOriginScheme allowLoopbackHttp schemeCs with
      | .error e => .error e
      | .ok scheme =>
        if afterScheme.isEmpty || afterScheme.any isForbiddenOriginAuthorityDelimiter then
          .error .originInvalid
        else
          match parseOriginAuthority afterScheme with
          | .error e => .error e
          | .ok (hostNorm, explicitPort) =>
            if scheme == .http && hostNorm != "127.0.0.1" && hostNorm != "[::1]" then
              .error .originInvalid
            else
              let defaultPort := scheme.defaultPort
              let effectivePort := explicitPort.getD defaultPort
              if isForbiddenStandardPort effectivePort then
                .error .originInvalid
              else if excludedCdpPort == some effectivePort then
                .error .originInvalid
              else
                let normPort := if effectivePort == defaultPort then none else some effectivePort
                let serialized :=
                  match normPort with
                  | none => scheme.asStr ++ "://" ++ hostNorm
                  | some p => scheme.asStr ++ "://" ++ hostNorm ++ ":" ++ formatPortU16 p
                .ok {
                  scheme := scheme
                  host := hostNorm
                  port := normPort
                  serialized := serialized
                }

/-- Checks whether a parsed `CanonicalOrigin` is permitted by `allowedDomains` (`src/policy.rs:618-680`). -/
def isOriginAllowlisted (allowedDomains : List String) (orig : CanonicalOrigin) : Bool :=
  if allowedDomains.isEmpty then
    false
  else
    match orig.scheme, orig.port with
    | .http, _ =>
      let hp := orig.host ++ ":" ++ formatPortU16 orig.effectivePort
      let full := "http://" ++ hp
      allowedDomains.any (fun e =>
        let low := asciiLowerString e
        low == hp || low == full)
    | .https, some p =>
      let hp := orig.host ++ ":" ++ formatPortU16 p
      let full := "https://" ++ hp
      allowedDomains.any (fun e =>
        let low := asciiLowerString e
        low == hp || low == full)
    | .https, none =>
      let h := orig.host
      let h443 := h ++ ":443"
      let full := "https://" ++ h
      let full443 := "https://" ++ h443
      allowedDomains.any (fun e =>
        let low := asciiLowerString e
        low == h || low == h443 || low == full || low == full443)

/-- Full policy-checked RFC 6454 origin canonicalizer mirroring `WebMcpGatePolicy::validate_origin` (`RT-33`). -/
def canonicalizeOrigin (pol : OriginPolicy) (raw : String) : KernelResult CanonicalOrigin :=
  match parseCanonicalOrigin pol.allowLoopbackHttpTesting pol.activeCdpPort raw with
  | .error e => .error e
  | .ok orig =>
    if isOriginAllowlisted pol.allowedDomains orig then
      .ok orig
    else
      .error .originInvalid

/-- Explicit detector for browser opaque frame/tab security origins (`"null"`, `""`, `about:*`,
    `data:*`, `blob:*`, `sandbox*`, `RT-14`). -/
def isOpaqueOriginString (raw : String) : Bool :=
  let low := (asciiLowerString raw).toList
  low.isEmpty ||
  low == "null".toList ||
  isCharPrefix "about:".toList low ||
  isCharPrefix "data:".toList low ||
  isCharPrefix "blob:".toList low ||
  isCharPrefix "sandbox".toList low

/-!
## 3. Loopback CDP Endpoint Grammar & `/json/list` Host:Port Pinning (`RT-10`)
-/

/-- Validated loopback CDP WebSocket target (`src/policy.rs::ValidatedLoopbackCdpEndpoint`). -/
structure ValidatedCdpEndpoint where
  host : String
  port : UInt16
  path : String
  deriving DecidableEq, Repr, Inhabited

/-- Permitted character in a `/devtools/...` target ID segment (`[A-Za-z0-9._~-]`). -/
def isCdpPathSegmentChar (c : Char) : Bool :=
  isAsciiAlnum c || c == '.' || c == '_' || c == '~' || c == '-'

/-- Forbidden character anywhere in a CDP endpoint path (`?`, `#`, `\`, `%`, whitespace, control). -/
def isForbiddenCdpPathChar (c : Char) : Bool :=
  !isPrintableNonSpaceAscii c || c == '?' || c == '#' || c == '\\' || c == '%'

/-- Splits a path string on `'/'` into character-list segments. -/
def splitSlashSegmentsAux : List Char → List Char → List (List Char)
  | [], cur => [cur.reverse]
  | '/' :: rest, cur => cur.reverse :: splitSlashSegmentsAux rest []
  | c :: rest, cur => splitSlashSegmentsAux rest (c :: cur)

/-- Validates a non-empty CDP target ID segment (`1..128` `[A-Za-z0-9._~-]` chars, not `"."` or `".."`). -/
def isValidCdpTargetIdSegment (seg : List Char) : Bool :=
  decide (1 ≤ seg.length ∧ seg.length ≤ 128) &&
  seg != ['.'] &&
  seg != ['.', '.'] &&
  seg.all isCdpPathSegmentChar

/-- Validates `/devtools/browser`, `/devtools/browser/<id>`, or `/devtools/page/<id>` (`RT-10`). -/
def isValidCdpDevtoolsPath (pathCs : List Char) : Bool :=
  if pathCs.any isForbiddenCdpPathChar then
    false
  else
    match pathCs with
    | '/' :: tail =>
      match splitSlashSegmentsAux tail [] with
      | [seg0, seg1] =>
        seg0 == "devtools".toList && seg1 == "browser".toList
      | [seg0, seg1, seg2] =>
        seg0 == "devtools".toList &&
        (seg1 == "browser".toList || seg1 == "page".toList) &&
        isValidCdpTargetIdSegment seg2
      | _ => false
    | _ => false

/-- Splits `authority/pathTail` at the first `'/'`. -/
def splitAuthorityAndPath : List Char → Option (List Char × List Char)
  | [] => none
  | '/' :: pathTail => some ([], '/' :: pathTail)
  | c :: rest =>
    match splitAuthorityAndPath rest with
    | some (auth, p) => some (c :: auth, p)
    | none => none

/-- Strips an exact character prefix `pre` from `cs`. -/
def stripCharPrefix : List Char → List Char → Option (List Char)
  | [], cs => some cs
  | _ :: _, [] => none
  | p :: ps, c :: cs =>
    if p == c then stripCharPrefix ps cs else none

/-- Parses loopback authority `"127.0.0.1:<port>"` or `"[::1]:<port>"`. -/
def parseCdpLoopbackHostPort (authCs : List Char) : Option (String × List Char) :=
  match stripCharPrefix "127.0.0.1:".toList authCs with
  | some portCs => some ("127.0.0.1", portCs)
  | none =>
    match stripCharPrefix "[::1]:".toList authCs with
    | some portCs => some ("::1", portCs)
    | none => none

/-- Parses and validates a single loopback CDP `ws://` URL (`src/policy.rs::validate_cdp_endpoint`, `RT-10`). -/
def parseLoopbackCdpUrl (raw : String) : KernelResult ValidatedCdpEndpoint :=
  let cs := raw.toList
  if cs.isEmpty || !cs.all isPrintableNonSpaceAscii then
    .error .cdpEndpointInvalid
  else
    match stripCharPrefix "ws://".toList cs with
    | none => .error .cdpEndpointInvalid
    | some afterWs =>
      match splitAuthorityAndPath afterWs with
      | none => .error .cdpEndpointInvalid
      | some (authCs, pathCs) =>
        if !isValidCdpDevtoolsPath pathCs then
          .error .cdpEndpointInvalid
        else
          match parseCdpLoopbackHostPort authCs with
          | none => .error .cdpEndpointInvalid
          | some (host, portCs) =>
            match parseStrictPortU16 portCs with
            | none => .error .cdpEndpointInvalid
            | some port =>
              if isForbiddenStandardPort port then
                .error .cdpEndpointInvalid
              else
                .ok {
                  host := host
                  port := port
                  path := String.mk pathCs
                }

/-- Validates `baseRaw` and (when resolving `/json/list` `webSocketDebuggerUrl`) enforces
    `(resolved.host, resolved.port) == (base.host, base.port)` (`RT-10`). -/
def validateCdpEndpoint
    (baseRaw : String)
    (resolvedTargetRaw : Option String := none) : KernelResult ValidatedCdpEndpoint :=
  match parseLoopbackCdpUrl baseRaw with
  | .error e => .error e
  | .ok base =>
    match resolvedTargetRaw with
    | none => .ok base
    | some targetRaw =>
      match parseLoopbackCdpUrl targetRaw with
      | .error e => .error e
      | .ok resolved =>
        if resolved.host == base.host && resolved.port == base.port then
          .ok resolved
        else
          .error .cdpEndpointInvalid

/-!
## 4. Identifier Tokenization, Verb Stems & Safety-Tier Lattice (`RT-13`)
-/

/-- Splits `List Char` into non-empty ASCII alphanumeric chunks (`src/verified_kernel.rs:664`). -/
def splitAlnumChunksAux : List Char → List Char → List (List Char)
  | [], [] => []
  | [], cur => [cur.reverse]
  | c :: rest, cur =>
    if isAsciiAlnum c then
      splitAlnumChunksAux rest (c :: cur)
    else
      match cur with
      | [] => splitAlnumChunksAux rest []
      | _ => cur.reverse :: splitAlnumChunksAux rest []

/-- Boundary predicate inside an alphanumeric chunk (`aB` camelCase, `ABc` PascalCase acronym,
    and letter/digit transitions, `src/verified_kernel.rs:675-681`). -/
def isIdentifierBoundary (prev curr : Char) (next? : Option Char) : Bool :=
  let digitBoundary := isAsciiDigit prev != isAsciiDigit curr
  let camelBoundary := isLowerAsciiAlpha prev && isUpperAsciiAlpha curr
  let acronymBoundary :=
    isUpperAsciiAlpha prev && isUpperAsciiAlpha curr &&
    match next? with
    | some nxt => isLowerAsciiAlpha nxt
    | none => false
  digitBoundary || camelBoundary || acronymBoundary

/-- Splits an alphanumeric chunk starting at `prev` into lowercase tokens. -/
def splitChunkTokensAux : Char → List Char → List Char → List String
  | prev, [], curRev =>
    [String.mk ((asciiLowerChar prev :: curRev).reverse)]
  | prev, curr :: rest, curRev =>
    let next? := rest.head?
    if isIdentifierBoundary prev curr next? then
      String.mk ((asciiLowerChar prev :: curRev).reverse) ::
        splitChunkTokensAux curr rest []
    else
      splitChunkTokensAux curr rest (asciiLowerChar prev :: curRev)

/-- Splits a single alphanumeric chunk into lowercase tokens. -/
def splitChunkTokens : List Char → List String
  | [] => []
  | c₀ :: rest => splitChunkTokensAux c₀ rest []

/-- Tokenizes a WebMCP tool identifier across separators (`_`, `-`, `.`, `:`, `/`), `aB` camelCase
    (`completeCheckout`), `ABc` acronym PascalCase (`ACHWireTransfer`), and digit transitions (`RT-13`). -/
def tokenizeToolName (name : String) : List String :=
  concatMap splitChunkTokens (splitAlnumChunksAux name.toList [])

/-- Authoritative consequential commit verb list (`src/policy.rs::CONSEQUENTIAL_COMMIT_VERBS`). -/
def CONSEQUENTIAL_COMMIT_VERBS : List String :=
  [ "accept", "authorize", "bind", "buy", "cancel", "charge", "checkout",
    "commit", "complete", "confirm", "delete", "deploy", "destroy", "drop",
    "finalize", "grant", "lock", "order", "pay", "purchase", "refund",
    "revoke", "settle", "submit", "transfer", "wire" ]

/-- Authoritative mutating tool verb list (`src/policy.rs::MUTATING_TOOL_VERBS`). -/
def MUTATING_TOOL_VERBS : List String :=
  [ "buy", "cancel", "charge", "checkout", "create", "delete", "deploy",
    "destroy", "drop", "edit", "grant", "insert", "merge", "modify",
    "mutate", "order", "pay", "post", "publish", "purchase", "refund",
    "remove", "revoke", "send", "set", "submit", "transfer", "update",
    "upsert", "wire", "write" ]

/-- Strips `suf` from the end of `token` when present. -/
def stripTokenSuffix (token suf : String) : Option String :=
  match stripCharPrefix suf.toList.reverse token.toList.reverse with
  | some revStem => some (String.mk revStem.reverse)
  | none => none

/-- Drops a trailing doubled character (e.g. `"submitt"` -> `"submit"`, `"dropp"` -> `"drop"`). -/
def dropTrailingDoubledChar (stem : String) : Option String :=
  match stem.toList.reverse with
  | c₁ :: c₂ :: rest =>
    if decide ((c₁ :: c₂ :: rest).length ≥ 3) && c₁ == c₂ then
      some (String.mk (c₂ :: rest).reverse)
    else
      none
  | _ => none

/-- Matches `token` or its inflectional stem (`-s`, `-es`, `-ed`, `-ing`, `-ion`, `-ation`)
    against `verbs` (`src/verified_kernel.rs:691-782`). -/
def tokenMatchesVerbOrStem (token : String) (verbs : List String) : Bool :=
  if verbs.contains token then
    true
  else
    let matchS :=
      match stripTokenSuffix token "s" with
      | some stem => decide (stem.toList.length ≥ 3) && verbs.contains stem
      | none => false
    let matchEs :=
      match stripTokenSuffix token "es" with
      | some stem => decide (stem.toList.length ≥ 3) && verbs.contains stem
      | none => false
    let matchEd :=
      match stripTokenSuffix token "ed" with
      | some stem =>
        decide (stem.toList.length ≥ 2) &&
        (verbs.contains stem ||
         verbs.contains (stem ++ "e") ||
         match dropTrailingDoubledChar stem with
         | some s2 => verbs.contains s2
         | none => false)
      | none => false
    let matchIng :=
      match stripTokenSuffix token "ing" with
      | some stem =>
        decide (stem.toList.length ≥ 2) &&
        (verbs.contains stem ||
         verbs.contains (stem ++ "e") ||
         match dropTrailingDoubledChar stem with
         | some s2 => verbs.contains s2
         | none => false)
      | none => false
    let matchIon :=
      match stripTokenSuffix token "ion" with
      | some stem =>
        decide (stem.toList.length ≥ 3) &&
        (verbs.contains stem || verbs.contains (stem ++ "e"))
      | none => false
    let matchAtion :=
      match stripTokenSuffix token "ation" with
      | some stem =>
        decide (stem.toList.length ≥ 3) &&
        (verbs.contains stem ||
         verbs.contains (stem ++ "e") ||
         match dropTrailingDoubledChar stem with
         | some s2 => verbs.contains s2
         | none => false)
      | none => false
    matchS || matchEs || matchEd || matchIng || matchIon || matchAtion

/-- Returns `true` iff any token in `tokens` matches `CONSEQUENTIAL_COMMIT_VERBS`. -/
def hasConsequentialVerb (tokens : List String) : Bool :=
  tokens.any (fun t => tokenMatchesVerbOrStem t CONSEQUENTIAL_COMMIT_VERBS)

/-- Returns `true` iff any token in `tokens` matches `MUTATING_TOOL_VERBS`. -/
def hasMutatingVerb (tokens : List String) : Bool :=
  tokens.any (fun t => tokenMatchesVerbOrStem t MUTATING_TOOL_VERBS)

/-- Returns `true` iff any token in `tokens` matches either mutating or consequential verb sets. -/
def hasMutatingOrConsequentialVerb (tokens : List String) : Bool :=
  hasMutatingVerb tokens || hasConsequentialVerb tokens

/-- Tool registration provenance (`src/verified_kernel.rs::KernelToolSourceKind`, `RT-13`). -/
inductive ToolSourceKind where
  | imperative
  | declarativeForm (autosubmit : Bool) (browserAttested : Bool)
  deriving DecidableEq, Repr, Inhabited

/-- 3-tier WebMCP safety classification lattice (`readOnly < humanStagedForm < consequentialMandateGated`). -/
abbrev SafetyTier : Type := KernelSafetyTier

/-- Decidable total order `≤` on `SafetyTier` via `toRank` (`0 ≤ 1 ≤ 2`). -/
def SafetyTier.le (a b : SafetyTier) : Bool :=
  decide (a.toRank ≤ b.toRank)

/-- Join (least upper bound) on the 3-tier `SafetyTier` lattice. -/
def SafetyTier.join (a b : SafetyTier) : SafetyTier :=
  if a.toRank ≥ b.toRank then a else b

/-- WebMCP tool advisory annotations (`src/policy.rs::WebMcpToolAnnotations`). -/
structure ToolAnnotations where
  readOnlyHint : Bool := false
  untrustedContentHint : Bool := true
  consequentialHint : Bool := false
  debugging : Bool := false
  autosubmit : Option Bool := none
  deriving DecidableEq, Repr, Inhabited

/-- Full 8-field canonical tool schema projection (`src/policy.rs::CanonicalToolSchemaProjection` &
    `src/cdp.rs:618-627`, `RT-12`), explicitly binding `annotations.autosubmit` and `sourceKind`. -/
structure Full8FieldToolProjection where
  origin : String
  name : String
  title : String
  description : String
  inputSchemaJcs : String
  outputSchemaJcs : Option String
  annotations : ToolAnnotations
  sourceKind : ToolSourceKind
  deriving DecidableEq, Repr, Inhabited

/-- Evaluates whether a tool is an attested declarative HTML `<form>` without autosubmit (`RT-13`).
    **Critical Invariant**: `ToolSourceKind.imperative` returns `false` unconditionally! -/
def isHumanStagedForm (sourceKind : ToolSourceKind) (annotationAutosubmit : Option Bool) : Bool :=
  match sourceKind with
  | .imperative => false
  | .declarativeForm autosubmit browserAttested =>
    browserAttested && !autosubmit && (annotationAutosubmit != some true)

/-- Pure boolean core of the 3-tier safety classifier (`RT-13`). -/
def classifySafetyTierCore
    (consequentialHint : Bool)
    (isStagedForm : Bool)
    (hasConseq : Bool)
    (readOnlyHint : Bool)
    (hasMut : Bool) : SafetyTier :=
  if consequentialHint then
    .consequentialMandateGated
  else if !isStagedForm && hasConseq then
    .consequentialMandateGated
  else if readOnlyHint && !hasMut then
    .readOnly
  else
    .humanStagedForm

/-- Field-level 3-tier safety classifier mirroring `classify_tool_safety_tier_kernel`
    in `src/verified_kernel.rs:789-824` 1-to-1 (`RT-13`). -/
def classifySafetyTierFields
    (toolName : String)
    (sourceKind : ToolSourceKind)
    (readOnlyHint : Bool)
    (consequentialHint : Bool)
    (annotationAutosubmit : Option Bool) : SafetyTier :=
  let tokens := tokenizeToolName toolName
  classifySafetyTierCore
    consequentialHint
    (isHumanStagedForm sourceKind annotationAutosubmit)
    (hasConsequentialVerb tokens)
    readOnlyHint
    (hasMutatingVerb tokens)

/-- Classifies a `Full8FieldToolProjection` into its `SafetyTier` (`RT-13`). -/
def classifySafetyTier (proj : Full8FieldToolProjection) : SafetyTier :=
  classifySafetyTierFields
    proj.name
    proj.sourceKind
    proj.annotations.readOnlyHint
    proj.annotations.consequentialHint
    proj.annotations.autosubmit

/-!
## 5. Full 8-Field Canonical Encoding, Registry Epochs & Complete-Mediation Gate (`RT-08, 12, 14, 34`, `SOTA-06`)
-/

/-- Canonical structured 8-tuple representation of `Full8FieldToolProjection` (`RT-12`). -/
def Full8FieldToolProjection.toCanonical8Tuple (p : Full8FieldToolProjection) :
    String × String × String × String × String × Option String × ToolAnnotations × ToolSourceKind :=
  (p.origin, p.name, p.title, p.description, p.inputSchemaJcs, p.outputSchemaJcs, p.annotations, p.sourceKind)

/-- Pinned tool record stored inside `PinnedRegistry` (`src/policy.rs::PinnedToolRegistry`). -/
structure PinnedToolDescriptor where
  projection : Full8FieldToolProjection
  fullJcsBlake3 : String
  navEpoch : UInt64
  deriving DecidableEq, Repr, Inhabited

/-- Session-scoped pinned tool registry with per-origin monotonic `navEpoch` counters (`SOTA-06`). -/
structure PinnedRegistry where
  entries : List (CanonicalOrigin × String × PinnedToolDescriptor) := []
  navEpochs : List (CanonicalOrigin × UInt64) := []
  deriving DecidableEq, Repr, Inhabited

/-- Looks up a pinned tool descriptor by `(canonicalOrigin, toolName)`. -/
def lookupEntries (orig : CanonicalOrigin) (toolName : String) :
    List (CanonicalOrigin × String × PinnedToolDescriptor) → Option PinnedToolDescriptor
  | [] => none
  | (o, n, desc) :: rest =>
    if o == orig && n == toolName then
      some desc
    else
      lookupEntries orig toolName rest

/-- Looks up `(orig, toolName)` in `PinnedRegistry`. -/
def PinnedRegistry.lookup (reg : PinnedRegistry) (orig : CanonicalOrigin) (toolName : String) :
    Option PinnedToolDescriptor :=
  lookupEntries orig toolName reg.entries

/-- Looks up the active monotonic navigation epoch for `orig` (defaulting to `0`). -/
def lookupNavEpoch (orig : CanonicalOrigin) : List (CanonicalOrigin × UInt64) → UInt64
  | [] => 0
  | (o, ep) :: rest =>
    if o == orig then ep else lookupNavEpoch orig rest

/-- Active navigation epoch for `orig` in `PinnedRegistry`. -/
def PinnedRegistry.activeNavEpoch (reg : PinnedRegistry) (orig : CanonicalOrigin) : UInt64 :=
  lookupNavEpoch orig reg.navEpochs

/-- Advances the navigation epoch for `orig` (saturating at `UInt64` max or `+ 1`) and evicts
    all stale pre-navigation tool pins for `orig` (`src/policy.rs::bump_navigation_epoch`, `SOTA-06`). -/
def PinnedRegistry.bumpNavEpoch (reg : PinnedRegistry) (orig : CanonicalOrigin) : PinnedRegistry :=
  let cur := reg.activeNavEpoch orig
  let next : UInt64 :=
    if cur.toNat + 1 < UInt64.size then
      UInt64.ofNat (cur.toNat + 1)
    else
      cur
  { entries := reg.entries.filter (fun (o, _, _) => o != orig)
    navEpochs := (orig, next) :: reg.navEpochs }

/-- Gate policy governing WebMCP tool invocation (`src/policy.rs::WebMcpGatePolicy`). -/
structure GatePolicy where
  originPolicy : OriginPolicy
  forbiddenCallers : List String := []
  allowCrossOriginIframes : Bool := false
  includeDebuggingTools : Bool := false
  readOnlyOnlyMvp : Bool := true
  deriving DecidableEq, Repr, Inhabited

/-- Fail-closed canonicalization of `policy.forbiddenCallers` (`src/policy.rs::try_canonical_forbidden_callers`, `RT-34`). -/
def canonicalizeForbiddenCallers : List String → KernelResult (List CanonicalCallerId)
  | [] => .ok []
  | raw :: rest =>
    match canonicalizeCallerId raw with
    | .error e => .error e
    | .ok cid =>
      match canonicalizeForbiddenCallers rest with
      | .error e => .error e
      | .ok tail => .ok (cid :: tail)

/-- Structural caller membership check over canonicalized forbidden caller list. -/
def isCallerInList (target : CanonicalCallerId) : List CanonicalCallerId → Bool
  | [] => false
  | x :: xs => (x == target) || isCallerInList target xs

/-- Tool invocation request submitted to `webmcp-gate` (`RT-08`, `SOTA-06`). -/
structure ToolInvokeReq where
  callerId : String
  origin : String
  toolName : String
  expectedJcsBlake3 : String
  capabilityNavEpoch : Option UInt64 := none
  deriving DecidableEq, Repr, Inhabited

/-- Live browser discovery snapshot collected over isolated-world CDP + `Page.getFrameTree` (`RT-08, 12, 14`). -/
structure LiveBrowserSnapshot where
  rootSecurityOrigin : String
  frameSecurityOrigin : String
  liveNavEpoch : UInt64
  projection : Full8FieldToolProjection
  fullJcsBlake3 : String
  deriving DecidableEq, Repr, Inhabited

/-- Admitted tool invocation witness mirroring `verified_kernel::capabilities::AdmittedToolInvocation`. -/
structure AdmittedToolDecision where
  canonicalCaller : CanonicalCallerId
  canonicalOrigin : CanonicalOrigin
  frameOrigin : CanonicalOrigin
  toolName : String
  fullJcsBlake3 : String
  navEpoch : UInt64
  tier : SafetyTier
  untrustedContentHintLocked : Bool
  deriving DecidableEq, Repr, Inhabited

/-- Checks epoch-bound capability token parity when supplied (`SOTA-06`). -/
def checkCapabilityEpoch (capOpt : Option UInt64) (activeEpoch : UInt64) : Bool :=
  match capOpt with
  | none => true
  | some ep => ep == activeEpoch

/-- Checks rug-pull & epoch parity between `req`, `pinned`, `live`, and `activeEpoch` (`RT-08, 12`). -/
def passesRugPullAndEpochGate
    (req : ToolInvokeReq)
    (pinned : PinnedToolDescriptor)
    (live : LiveBrowserSnapshot)
    (activeEpoch : UInt64) : Bool :=
  isValidHex64 req.expectedJcsBlake3 &&
  isValidHex64 pinned.fullJcsBlake3 &&
  isValidHex64 live.fullJcsBlake3 &&
  checkCapabilityEpoch req.capabilityNavEpoch activeEpoch &&
  (pinned.navEpoch == activeEpoch) &&
  (live.liveNavEpoch == pinned.navEpoch) &&
  (req.expectedJcsBlake3 == pinned.fullJcsBlake3) &&
  (live.fullJcsBlake3 == pinned.fullJcsBlake3) &&
  (live.projection == pinned.projection)

/-- Complete-mediation reference monitor for WebMCP readonly tool invocation
    (`src/verified_kernel.rs::decide_tool_invocation` & `src/policy.rs::admit_live_tool_invocation`). -/
def decideToolInvocation
    (policy : GatePolicy)
    (reg : PinnedRegistry)
    (req : ToolInvokeReq)
    (live : LiveBrowserSnapshot) : KernelResult AdmittedToolDecision :=
  match canonicalizeCallerId req.callerId with
  | .error e => .error e
  | .ok caller =>
    match canonicalizeForbiddenCallers policy.forbiddenCallers with
    | .error e => .error e
    | .ok forbidden =>
      if isCallerInList caller forbidden then
        .error .callerForbidden
      else
        match canonicalizeOrigin policy.originPolicy req.origin with
        | .error e => .error e
        | .ok reqOrigin =>
          if isOpaqueOriginString live.rootSecurityOrigin || isOpaqueOriginString live.frameSecurityOrigin then
            .error .originInvalid
          else
            match canonicalizeOrigin policy.originPolicy live.rootSecurityOrigin with
            | .error e => .error e
            | .ok rootOrigin =>
              if rootOrigin != reqOrigin then
                .error .originInvalid
              else
                match canonicalizeOrigin policy.originPolicy live.frameSecurityOrigin with
                | .error e => .error e
                | .ok frameOrigin =>
                  if !policy.allowCrossOriginIframes && frameOrigin != rootOrigin then
                    .error .originInvalid
                  else
                    match canonicalizeOrigin policy.originPolicy live.projection.origin with
                    | .error e => .error e
                    | .ok liveProjOrigin =>
                      if frameOrigin != reqOrigin || liveProjOrigin != reqOrigin then
                        .error .originInvalid
                      else if req.toolName.isEmpty || live.projection.name != req.toolName then
                        .error .rugPullDetected
                      else
                        match reg.lookup reqOrigin req.toolName with
                        | none => .error .rugPullDetected
                        | some pinned =>
                          let activeEpoch := reg.activeNavEpoch reqOrigin
                          if !passesRugPullAndEpochGate req pinned live activeEpoch then
                            .error .rugPullDetected
                          else if live.projection.annotations.debugging && !policy.includeDebuggingTools then
                            .error .safetyTierBlocked
                          else if !live.projection.annotations.untrustedContentHint then
                            .error .safetyTierBlocked
                          else if !live.projection.annotations.readOnlyHint then
                            .error .safetyTierBlocked
                          else if hasMutatingOrConsequentialVerb (tokenizeToolName live.projection.name) then
                            .error .safetyTierBlocked
                          else
                            let tier := classifySafetyTier live.projection
                            if tier != .readOnly then
                              .error .safetyTierBlocked
                            else
                              .ok {
                                canonicalCaller := caller
                                canonicalOrigin := reqOrigin
                                frameOrigin := frameOrigin
                                toolName := req.toolName
                                fullJcsBlake3 := pinned.fullJcsBlake3
                                navEpoch := pinned.navEpoch
                                tier := tier
                                untrustedContentHintLocked := live.projection.annotations.untrustedContentHint
                              }

/-!
## 6. Mechanized Zero-`sorry` Security Invariants (22 Theorems)
-/

/-- Master structural inversion lemma decomposing `decideToolInvocation policy reg req live = .ok d`
    into all verified caller, origin, frame, registry, digest, epoch, and safety-tier conditions. -/
theorem decideToolInvocation_ok_inv
    (policy : GatePolicy) (reg : PinnedRegistry) (req : ToolInvokeReq)
    (live : LiveBrowserSnapshot) (d : AdmittedToolDecision)
    (hOk : decideToolInvocation policy reg req live = .ok d) :
    ∃ (forbidden : List CanonicalCallerId) (pinned : PinnedToolDescriptor),
      canonicalizeCallerId req.callerId = .ok d.canonicalCaller ∧
      canonicalizeForbiddenCallers policy.forbiddenCallers = .ok forbidden ∧
      isCallerInList d.canonicalCaller forbidden = false ∧
      canonicalizeOrigin policy.originPolicy req.origin = .ok d.canonicalOrigin ∧
      isOpaqueOriginString live.rootSecurityOrigin = false ∧
      isOpaqueOriginString live.frameSecurityOrigin = false ∧
      canonicalizeOrigin policy.originPolicy live.rootSecurityOrigin = .ok d.canonicalOrigin ∧
      canonicalizeOrigin policy.originPolicy live.frameSecurityOrigin = .ok d.canonicalOrigin ∧
      canonicalizeOrigin policy.originPolicy live.projection.origin = .ok d.canonicalOrigin ∧
      d.frameOrigin = d.canonicalOrigin ∧
      reg.lookup d.canonicalOrigin req.toolName = some pinned ∧
      passesRugPullAndEpochGate req pinned live (reg.activeNavEpoch d.canonicalOrigin) = true ∧
      (live.projection.annotations.debugging && !policy.includeDebuggingTools) = false ∧
      live.projection.annotations.untrustedContentHint = true ∧
      live.projection.annotations.readOnlyHint = true ∧
      hasMutatingOrConsequentialVerb (tokenizeToolName live.projection.name) = false ∧
      classifySafetyTier live.projection = .readOnly ∧
      d.tier = .readOnly ∧
      d.untrustedContentHintLocked = true := by
  unfold decideToolInvocation at hOk
  cases hCaller : canonicalizeCallerId req.callerId with
  | error _ => rw [hCaller] at hOk; cases hOk
  | ok caller =>
    rw [hCaller] at hOk; dsimp only at hOk
    cases hForb : canonicalizeForbiddenCallers policy.forbiddenCallers with
    | error _ => rw [hForb] at hOk; cases hOk
    | ok forbidden =>
      rw [hForb] at hOk; dsimp only at hOk
      cases hInForb : isCallerInList caller forbidden with
      | true => rw [hInForb] at hOk; cases hOk
      | false =>
        simp only [hInForb, Bool.false_eq_true, ↓reduceIte] at hOk
        cases hReqOrig : canonicalizeOrigin policy.originPolicy req.origin with
        | error _ => rw [hReqOrig] at hOk; cases hOk
        | ok reqOrigin =>
          rw [hReqOrig] at hOk; dsimp only at hOk
          cases hOpqR : isOpaqueOriginString live.rootSecurityOrigin with
          | true => rw [hOpqR] at hOk; cases hOk
          | false =>
            rw [hOpqR] at hOk
            cases hOpqF : isOpaqueOriginString live.frameSecurityOrigin with
            | true => rw [hOpqF] at hOk; cases hOk
            | false =>
              simp only [hOpqF, Bool.or_false, Bool.false_eq_true, ↓reduceIte] at hOk
              cases hRoot : canonicalizeOrigin policy.originPolicy live.rootSecurityOrigin with
              | error _ => rw [hRoot] at hOk; cases hOk
              | ok rootOrigin =>
                rw [hRoot] at hOk; dsimp only at hOk
                cases hRootNe : (rootOrigin != reqOrigin) with
                | true => rw [hRootNe] at hOk; cases hOk
                | false =>
                  simp only [hRootNe, Bool.false_eq_true, ↓reduceIte] at hOk
                  have hRootEq : rootOrigin = reqOrigin := by
                    by_cases he : rootOrigin = reqOrigin
                    · exact he
                    · have : (rootOrigin != reqOrigin) = true := by simp [bne, he]
                      rw [this] at hRootNe; cases hRootNe
                  cases hFrame : canonicalizeOrigin policy.originPolicy live.frameSecurityOrigin with
                  | error _ => rw [hFrame] at hOk; cases hOk
                  | ok frameOrigin =>
                    rw [hFrame] at hOk; dsimp only at hOk
                    cases hXFrame : (!policy.allowCrossOriginIframes && frameOrigin != rootOrigin) with
                    | true => rw [hXFrame] at hOk; cases hOk
                    | false =>
                      simp only [hXFrame, Bool.false_eq_true, ↓reduceIte] at hOk
                      cases hLiveOrig : canonicalizeOrigin policy.originPolicy live.projection.origin with
                      | error _ => rw [hLiveOrig] at hOk; cases hOk
                      | ok liveProjOrigin =>
                        rw [hLiveOrig] at hOk; dsimp only at hOk
                        cases hFrameNe : (frameOrigin != reqOrigin) with
                        | true => rw [hFrameNe] at hOk; cases hOk
                        | false =>
                          rw [hFrameNe] at hOk
                          have hFrameEq : frameOrigin = reqOrigin := by
                            by_cases he : frameOrigin = reqOrigin
                            · exact he
                            · have : (frameOrigin != reqOrigin) = true := by simp [bne, he]
                              rw [this] at hFrameNe; cases hFrameNe
                          cases hLiveNe : (liveProjOrigin != reqOrigin) with
                          | true => rw [hLiveNe] at hOk; cases hOk
                          | false =>
                            simp only [hLiveNe, Bool.or_false, Bool.false_eq_true, ↓reduceIte] at hOk
                            have hLiveEq : liveProjOrigin = reqOrigin := by
                              by_cases he : liveProjOrigin = reqOrigin
                              · exact he
                              · have : (liveProjOrigin != reqOrigin) = true := by simp [bne, he]
                                rw [this] at hLiveNe; cases hLiveNe
                            cases hName : (req.toolName.isEmpty || live.projection.name != req.toolName) with
                            | true => rw [hName] at hOk; cases hOk
                            | false =>
                              simp only [hName, Bool.false_eq_true, ↓reduceIte] at hOk
                              cases hPin : reg.lookup reqOrigin req.toolName with
                              | none => rw [hPin] at hOk; cases hOk
                              | some pinned =>
                                rw [hPin] at hOk; dsimp only at hOk
                                cases hRug : passesRugPullAndEpochGate req pinned live (reg.activeNavEpoch reqOrigin) with
                                | false => rw [hRug] at hOk; cases hOk
                                | true =>
                                  simp only [hRug, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hOk
                                  cases hDbg : (live.projection.annotations.debugging && !policy.includeDebuggingTools) with
                                  | true => rw [hDbg] at hOk; cases hOk
                                  | false =>
                                    simp only [hDbg, Bool.false_eq_true, ↓reduceIte] at hOk
                                    cases hUnt : live.projection.annotations.untrustedContentHint with
                                    | false => rw [hUnt] at hOk; cases hOk
                                    | true =>
                                      simp only [hUnt, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hOk
                                      cases hRo : live.projection.annotations.readOnlyHint with
                                      | false => rw [hRo] at hOk; cases hOk
                                      | true =>
                                        simp only [hRo, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hOk
                                        cases hVerb : hasMutatingOrConsequentialVerb (tokenizeToolName live.projection.name) with
                                        | true => rw [hVerb] at hOk; cases hOk
                                        | false =>
                                          simp only [hVerb, Bool.false_eq_true, ↓reduceIte] at hOk
                                          cases hTier : classifySafetyTier live.projection with
                                          | humanStagedForm => simp [hTier] at hOk
                                          | consequentialMandateGated => simp [hTier] at hOk
                                          | readOnly =>
                                            simp only [hTier, bne_self_eq_false, Bool.false_eq_true, ↓reduceIte] at hOk
                                            injection hOk with hDEq
                                            rw [← hDEq]
                                            subst hRootEq hFrameEq hLiveEq
                                            exact ⟨forbidden, pinned, rfl, rfl, hInForb,
                                              rfl, rfl, rfl, rfl, rfl, rfl,
                                              rfl, hPin, hRug, rfl, rfl, rfl, rfl, rfl, rfl, rfl⟩

/-- **Theorem 1 (`rug_pull_non_bypass`, `RT-08`)**:
    No WebMCP tool invocation can succeed unless `req.origin` canonicalizes to an allowlisted
    `orig`, `(orig, req.toolName)` exists in `PinnedRegistry`, `req.expectedJcsBlake3` is a valid
    non-empty 64-hex digest matching `pinned.fullJcsBlake3`, `live.fullJcsBlake3 == pinned.fullJcsBlake3`,
    and the live 8-field browser descriptor equals `pinned.projection` identically. -/
theorem rug_pull_non_bypass
    (policy : GatePolicy)
    (reg : PinnedRegistry)
    (req : ToolInvokeReq)
    (live : LiveBrowserSnapshot)
    (d : AdmittedToolDecision)
    (hOk : decideToolInvocation policy reg req live = .ok d) :
    ∃ orig pinned,
      canonicalizeOrigin policy.originPolicy req.origin = .ok orig ∧
      reg.lookup orig req.toolName = some pinned ∧
      isValidHex64 req.expectedJcsBlake3 = true ∧
      pinned.fullJcsBlake3 = req.expectedJcsBlake3 ∧
      live.fullJcsBlake3 = pinned.fullJcsBlake3 ∧
      live.projection = pinned.projection := by
  rcases decideToolInvocation_ok_inv policy reg req live d hOk with
    ⟨_, pinned, _, _, _, hOrig, _, _, _, _, _, _, hPin, hRug, _⟩
  unfold passesRugPullAndEpochGate at hRug
  have hHex : isValidHex64 req.expectedJcsBlake3 = true := by
    cases hx : isValidHex64 req.expectedJcsBlake3
    · simp [hx] at hRug
    · rfl
  have hExp : req.expectedJcsBlake3 = pinned.fullJcsBlake3 := by
    cases he : (req.expectedJcsBlake3 == pinned.fullJcsBlake3)
    · simp [he] at hRug
    · exact eq_of_beq he
  have hLive : live.fullJcsBlake3 = pinned.fullJcsBlake3 := by
    cases hl : (live.fullJcsBlake3 == pinned.fullJcsBlake3)
    · simp [hl] at hRug
    · exact eq_of_beq hl
  have hProj : live.projection = pinned.projection := by
    cases hp : (live.projection == pinned.projection)
    · simp [hp] at hRug
    · exact eq_of_beq hp
  exact ⟨d.canonicalOrigin, pinned, hOrig, hPin, hHex, hExp.symm, hLive, hProj⟩

/-- **Theorem 2 (`full_8field_projection_digest_soundness`, `RT-12`)**:
    `Full8FieldToolProjection.toCanonical8Tuple` is strictly injective across all 8 semantic
    descriptor fields (specifically including `annotations.autosubmit` and `sourceKind`), and any
    live mutation to `annotations.autosubmit` or `sourceKind` away from the pinned descriptor
    causes `decideToolInvocation` to reject fail-closed. -/
theorem full_8field_projection_digest_soundness
    (p₁ p₂ : Full8FieldToolProjection) :
    (p₁.toCanonical8Tuple = p₂.toCanonical8Tuple ↔ p₁ = p₂) ∧
    ((p₁.annotations.autosubmit ≠ p₂.annotations.autosubmit ∨ p₁.sourceKind ≠ p₂.sourceKind) →
      p₁.toCanonical8Tuple ≠ p₂.toCanonical8Tuple) ∧
    (∀ (policy : GatePolicy) (reg : PinnedRegistry) (req : ToolInvokeReq)
       (live : LiveBrowserSnapshot) (orig : CanonicalOrigin) (pinned : PinnedToolDescriptor),
      canonicalizeOrigin policy.originPolicy req.origin = .ok orig →
      reg.lookup orig req.toolName = some pinned →
      (live.projection.annotations.autosubmit ≠ pinned.projection.annotations.autosubmit ∨
       live.projection.sourceKind ≠ pinned.projection.sourceKind) →
      ∀ d, decideToolInvocation policy reg req live ≠ .ok d) := by
  have hInj : p₁.toCanonical8Tuple = p₂.toCanonical8Tuple → p₁ = p₂ := by
    intro hEq
    rcases p₁ with ⟨o1, n1, t1, d1, i1, out1, a1, s1⟩
    rcases p₂ with ⟨o2, n2, t2, d2, i2, out2, a2, s2⟩
    unfold Full8FieldToolProjection.toCanonical8Tuple at hEq
    dsimp only at hEq
    injection hEq with ho h1
    injection h1 with hn h2
    injection h2 with ht h3
    injection h3 with hd h4
    injection h4 with hi h5
    injection h5 with hout h6
    injection h6 with ha hs
    subst ho hn ht hd hi hout ha hs
    rfl
  refine ⟨⟨hInj, fun h => by rw [h]⟩, ?_, ?_⟩
  · intro hDiff hTupleEq
    have hProjEq := hInj hTupleEq
    subst hProjEq
    rcases hDiff with hAuto | hSk
    · exact hAuto rfl
    · exact hSk rfl
  · intro policy reg req live orig pinned hOrig hPin hDrift d hAdm
    rcases rug_pull_non_bypass policy reg req live d hAdm with
      ⟨orig', pinned', hOrig', hPin', _, _, _, hProjEq⟩
    rw [hOrig] at hOrig'
    injection hOrig' with hOrigEq
    subst hOrigEq
    rw [hPin] at hPin'
    injection hPin' with hPinEq
    subst hPinEq
    rw [hProjEq] at hDrift
    rcases hDrift with hA | hS
    · exact hA rfl
    · exact hS rfl

/-- **Theorem 3 (`imperative_autosubmit_no_tier_downgrade`, `RT-13`)**:
    An imperative JS tool (`sourceKind = .imperative`) NEVER qualifies as `isHumanStagedForm`—even
    when a malicious webpage sets `annotations.autosubmit = some false` and `readOnlyHint = true`—and
    always classifies as `.consequentialMandateGated` whenever its tokenized name contains a
    consequential verb. -/
theorem imperative_autosubmit_no_tier_downgrade
    (proj : Full8FieldToolProjection)
    (hImp : proj.sourceKind = .imperative)
    (hVerb : hasConsequentialVerb (tokenizeToolName proj.name) = true) :
    isHumanStagedForm proj.sourceKind proj.annotations.autosubmit = false ∧
    classifySafetyTier proj = .consequentialMandateGated := by
  have hStaged : isHumanStagedForm proj.sourceKind proj.annotations.autosubmit = false := by
    rw [hImp]
    rfl
  refine ⟨hStaged, ?_⟩
  unfold classifySafetyTier classifySafetyTierFields classifySafetyTierCore
  dsimp only
  rw [hStaged, hVerb]
  cases proj.annotations.consequentialHint <;> rfl

/-- **Theorem 4 (`camelcase_consequential_verb_detected`, `RT-13`)**:
    `tokenizeToolName` splits camelCase `"completeCheckout"` into `["complete", "checkout"]`,
    detects `"checkout"` as a consequential commit verb, and classifies an imperative
    `"completeCheckout"` tool as `.consequentialMandateGated` even when `readOnlyHint = true`,
    `consequentialHint = false`, and `autosubmit = some false`. -/
theorem camelcase_consequential_verb_detected :
    tokenizeToolName "completeCheckout" = ["complete", "checkout"] ∧
    "checkout" ∈ tokenizeToolName "completeCheckout" ∧
    hasConsequentialVerb (tokenizeToolName "completeCheckout") = true ∧
    classifySafetyTierFields "completeCheckout" .imperative true false (some false) =
      .consequentialMandateGated := by
  decide

/-- **Theorem 5 (`pascalcase_acronym_and_digit_boundary_verb_detected`, `RT-13`)**:
    `tokenizeToolName` splits acronym PascalCase `"ACHWireTransfer"`, digit transitions `"v2Pay"`,
    and inflectional gerund/participle stems (`"purchasingProducts"`, `"deletedRecord"`),
    detecting consequential/mutating verbs across all naming conventions. -/
theorem pascalcase_acronym_and_digit_boundary_verb_detected :
    tokenizeToolName "ACHWireTransfer" = ["ach", "wire", "transfer"] ∧
    tokenizeToolName "v2Pay" = ["v", "2", "pay"] ∧
    hasConsequentialVerb (tokenizeToolName "ACHWireTransfer") = true ∧
    hasConsequentialVerb (tokenizeToolName "v2Pay") = true ∧
    hasConsequentialVerb (tokenizeToolName "purchasingProducts") = true ∧
    hasMutatingVerb (tokenizeToolName "deletedRecord") = true := by
  decide

/-- **Theorem 6 (`unattested_or_autosubmit_declarative_form_no_downgrade`, `RT-13`)**:
    A declarative `<form>` tool that lacks isolated-world/DOM browser attestation
    (`browserAttested = false`), enables `autosubmit = true`, or carries `annotations.autosubmit = some true`
    never downgrades consequential verbs to `humanStagedForm`. -/
theorem unattested_or_autosubmit_declarative_form_no_downgrade
    (name : String) (readOnlyHint consequentialHint : Bool)
    (hVerb : hasConsequentialVerb (tokenizeToolName name) = true) :
    (∀ auto ann, classifySafetyTierFields name (.declarativeForm auto false) readOnlyHint consequentialHint ann =
      .consequentialMandateGated) ∧
    (∀ att ann, classifySafetyTierFields name (.declarativeForm true att) readOnlyHint consequentialHint ann =
      .consequentialMandateGated) ∧
    (∀ auto att, classifySafetyTierFields name (.declarativeForm auto att) readOnlyHint consequentialHint (some true) =
      .consequentialMandateGated) := by
  refine ⟨?_, ?_, ?_⟩
  · intro auto ann
    unfold classifySafetyTierFields isHumanStagedForm classifySafetyTierCore
    dsimp only
    rw [hVerb]
    cases consequentialHint <;> simp
  · intro att ann
    unfold classifySafetyTierFields isHumanStagedForm classifySafetyTierCore
    dsimp only
    rw [hVerb]
    cases consequentialHint <;> simp
  · intro auto att
    unfold classifySafetyTierFields isHumanStagedForm classifySafetyTierCore
    dsimp only
    rw [hVerb]
    cases consequentialHint <;> simp

/-- **Theorem 7 (`safety_tier_monotone_lattice`, `RT-13`)**:
    `SafetyTier` (`readOnly < humanStagedForm < consequentialMandateGated`) forms a total bounded
    lattice under `SafetyTier.le` and `SafetyTier.join`, and strengthening risk signals
    (enabling `consequentialHint = true` or clearing `readOnlyHint = false`) monotonically increases
    `classifySafetyTierFields`. -/
theorem safety_tier_monotone_lattice
    (name : String) (sk : ToolSourceKind) (ro ch : Bool) (ann : Option Bool) :
    (∀ a : SafetyTier, SafetyTier.le a a = true) ∧
    (∀ a b : SafetyTier, SafetyTier.le a b = true → SafetyTier.le b a = true → a = b) ∧
    (∀ a b c : SafetyTier, SafetyTier.le a b = true → SafetyTier.le b c = true → SafetyTier.le a c = true) ∧
    (∀ a : SafetyTier,
      SafetyTier.le KernelSafetyTier.readOnly a = true ∧
      SafetyTier.le a KernelSafetyTier.consequentialMandateGated = true) ∧
    SafetyTier.le
      (classifySafetyTierFields name sk ro ch ann)
      (classifySafetyTierFields name sk ro true ann) = true ∧
    SafetyTier.le
      (classifySafetyTierFields name sk true ch ann)
      (classifySafetyTierFields name sk false ch ann) = true := by
  have hCoreCh : ∀ (c st hc r hm : Bool),
      SafetyTier.le (classifySafetyTierCore c st hc r hm) (classifySafetyTierCore true st hc r hm) = true := by
    intro c st hc r hm
    cases c <;> cases st <;> cases hc <;> cases r <;> cases hm <;> decide
  have hCoreRo : ∀ (c st hc hm : Bool),
      SafetyTier.le (classifySafetyTierCore c st hc true hm) (classifySafetyTierCore c st hc false hm) = true := by
    intro c st hc hm
    cases c <;> cases st <;> cases hc <;> cases hm <;> decide
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_⟩
  · intro a; cases a <;> decide
  · intro a b; cases a <;> cases b <;> decide
  · intro a b c; cases a <;> cases b <;> cases c <;> decide
  · intro a; cases a <;> decide
  · unfold classifySafetyTierFields
    exact hCoreCh ch (isHumanStagedForm sk ann) (hasConsequentialVerb (tokenizeToolName name)) ro
      (hasMutatingVerb (tokenizeToolName name))
  · unfold classifySafetyTierFields
    exact hCoreRo ch (isHumanStagedForm sk ann) (hasConsequentialVerb (tokenizeToolName name))
      (hasMutatingVerb (tokenizeToolName name))

/-- **Theorem 8 (`untrusted_hint_monotone_locked`, `RT-08`)**:
    Any browser tool descriptor that attempts to disable output spotlighting by setting
    `annotations.untrustedContentHint = false` is unconditionally rejected with `.safetyTierBlocked`,
    and every admitted decision carries `d.untrustedContentHintLocked = true`. -/
theorem untrusted_hint_monotone_locked
    (policy : GatePolicy) (reg : PinnedRegistry) (req : ToolInvokeReq) (live : LiveBrowserSnapshot) :
    (live.projection.annotations.untrustedContentHint = false →
      ∀ d, decideToolInvocation policy reg req live ≠ .ok d) ∧
    (∀ d, decideToolInvocation policy reg req live = .ok d →
      d.untrustedContentHintLocked = true ∧ live.projection.annotations.untrustedContentHint = true) := by
  have hMain : ∀ d, decideToolInvocation policy reg req live = .ok d →
      d.untrustedContentHintLocked = true ∧ live.projection.annotations.untrustedContentHint = true := by
    intro d hOk
    rcases decideToolInvocation_ok_inv policy reg req live d hOk with
      ⟨_, _, _, _, _, _, _, _, _, _, _, _, _, _, _, hUnt, _, _, _, _, hLock⟩
    exact ⟨hLock, hUnt⟩
  refine ⟨?_, hMain⟩
  intro hFalse d hOk
  have ⟨_, hTrue⟩ := hMain d hOk
  rw [hFalse] at hTrue
  cases hTrue

/-- **Theorem 9 (`cdp_endpoint_no_crlf_and_port_pinned`, `RT-10`)**:
    Every endpoint admitted by `validateCdpEndpoint` contains zero CR (`\r`), LF (`\n`), space,
    or ASCII control characters, binds strictly to `"127.0.0.1"` or `"::1"` on a non-zero
    non-forbidden port, starts with `"/devtools/"`, and—whenever resolving a `/json/list`
    page target—enforces `(ep.host, ep.port) == (base.host, base.port)` so cross-port SSRF
    redirects (e.g. pivoting `:9222` to Redis `:6379`) fail closed. -/
theorem cdp_endpoint_no_crlf_and_port_pinned
    (baseRaw : String) (targetOpt : Option String) (ep : ValidatedCdpEndpoint)
    (hOk : validateCdpEndpoint baseRaw targetOpt = .ok ep) :
    (ep.host = "127.0.0.1" ∨ ep.host = "::1") ∧
    ep.port ≠ 0 ∧
    isForbiddenStandardPort ep.port = false ∧
    '\r' ∉ ep.path.toList ∧
    '\n' ∉ ep.path.toList ∧
    ' ' ∉ ep.path.toList ∧
    isValidCdpDevtoolsPath ep.path.toList = true ∧
    (∃ baseEp, parseLoopbackCdpUrl baseRaw = .ok baseEp ∧
      ep.host = baseEp.host ∧ ep.port = baseEp.port) := by
  have hUrlProps : ∀ (u : String) (v : ValidatedCdpEndpoint),
      parseLoopbackCdpUrl u = .ok v →
      (v.host = "127.0.0.1" ∨ v.host = "::1") ∧
      v.port ≠ 0 ∧
      isForbiddenStandardPort v.port = false ∧
      isValidCdpDevtoolsPath v.path.toList = true := by
    intro u v hv
    unfold parseLoopbackCdpUrl at hv
    dsimp only at hv
    cases h1 : (u.toList.isEmpty || !u.toList.all isPrintableNonSpaceAscii) with
    | true => rw [h1] at hv; cases hv
    | false =>
      simp only [h1, Bool.false_eq_true, ↓reduceIte] at hv
      cases h2 : stripCharPrefix "ws://".toList u.toList with
      | none => rw [h2] at hv; cases hv
      | some afterWs =>
        rw [h2] at hv; dsimp only at hv
        cases h3 : splitAuthorityAndPath afterWs with
        | none => rw [h3] at hv; cases hv
        | some pair =>
          rcases pair with ⟨authCs, pathCs⟩
          rw [h3] at hv; dsimp only at hv
          cases hPath : isValidCdpDevtoolsPath pathCs with
          | false => rw [hPath] at hv; cases hv
          | true =>
            simp only [hPath, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hv
            cases hHP : parseCdpLoopbackHostPort authCs with
            | none => rw [hHP] at hv; cases hv
            | some hpPair =>
              rcases hpPair with ⟨hStr, pCs⟩
              rw [hHP] at hv; dsimp only at hv
              have hHostOr : hStr = "127.0.0.1" ∨ hStr = "::1" := by
                unfold parseCdpLoopbackHostPort at hHP
                cases hV4 : stripCharPrefix "127.0.0.1:".toList authCs with
                | some _ =>
                  rw [hV4] at hHP
                  injection hHP with hP
                  injection hP with hH _
                  exact Or.inl hH.symm
                | none =>
                  rw [hV4] at hHP
                  cases hV6 : stripCharPrefix "[::1]:".toList authCs with
                  | none => rw [hV6] at hHP; cases hHP
                  | some _ =>
                    rw [hV6] at hHP
                    injection hHP with hP
                    injection hP with hH _
                    exact Or.inr hH.symm
              cases hP : parseStrictPortU16 pCs with
              | none => rw [hP] at hv; cases hv
              | some port =>
                rw [hP] at hv; dsimp only at hv
                cases hForb : isForbiddenStandardPort port with
                | true => rw [hForb] at hv; cases hv
                | false =>
                  simp only [hForb, Bool.false_eq_true, ↓reduceIte] at hv
                  injection hv with hVEq
                  cases hVEq
                  have hNeZero : port ≠ 0 := by
                    intro hZero
                    subst hZero
                    unfold parseStrictPortU16 at hP
                    cases pCs with
                    | nil => cases hP
                    | cons c0 cr =>
                      dsimp only at hP
                      cases hAcc : parseDecimalPortAcc (c0 :: cr) 0 with
                      | none => rw [hAcc] at hP; cases hP
                      | some n =>
                        rw [hAcc] at hP; dsimp only at hP
                        by_cases hB : 1 ≤ n ∧ n ≤ 65535
                        · rw [if_pos hB] at hP
                          injection hP with hU
                          have hMod : (UInt16.ofNat n).toNat = n % 65536 := UInt16.toNat_ofNat
                          have hZ : (0 : UInt16).toNat = 0 := rfl
                          rw [hU, hZ] at hMod
                          omega
                        · rw [if_neg hB] at hP; cases hP
                  exact ⟨hHostOr, hNeZero, hForb, hPath⟩
  have hNoBadChars : ∀ cs : List Char, isValidCdpDevtoolsPath cs = true →
      '\r' ∉ cs ∧ '\n' ∉ cs ∧ ' ' ∉ cs := by
    intro cs hVal
    unfold isValidCdpDevtoolsPath at hVal
    cases hAny : cs.any isForbiddenCdpPathChar with
    | true => rw [hAny] at hVal; cases hVal
    | false =>
      have hNotMem : ∀ ch : Char, isForbiddenCdpPathChar ch = true → ch ∉ cs := by
        intro ch hForbCh hMem
        have hTrue : cs.any isForbiddenCdpPathChar = true :=
          List.any_eq_true.mpr ⟨ch, hMem, hForbCh⟩
        rw [hAny] at hTrue
        cases hTrue
      exact ⟨hNotMem '\r' (by decide), hNotMem '\n' (by decide), hNotMem ' ' (by decide)⟩
  unfold validateCdpEndpoint at hOk
  cases hBase : parseLoopbackCdpUrl baseRaw with
  | error _ => rw [hBase] at hOk; cases hOk
  | ok baseEp =>
    rw [hBase] at hOk; dsimp only at hOk
    cases targetOpt with
    | none =>
      injection hOk with hEq
      have ⟨hH, hP0, hPF, hPathOk⟩ := hUrlProps baseRaw baseEp hBase
      have ⟨hCr, hLf, hSp⟩ := hNoBadChars baseEp.path.toList hPathOk
      rw [← hEq]
      exact ⟨hH, hP0, hPF, hCr, hLf, hSp, hPathOk, ⟨baseEp, rfl, rfl, rfl⟩⟩
    | some targetRaw =>
      dsimp only at hOk
      cases hRes : parseLoopbackCdpUrl targetRaw with
      | error _ => rw [hRes] at hOk; cases hOk
      | ok resEp =>
        rw [hRes] at hOk; dsimp only at hOk
        cases hMatch : (resEp.host == baseEp.host && resEp.port == baseEp.port) with
        | false => rw [hMatch] at hOk; cases hOk
        | true =>
          simp only [hMatch, ↓reduceIte] at hOk
          injection hOk with hEq
          have ⟨hH, hP0, hPF, hPathOk⟩ := hUrlProps targetRaw resEp hRes
          have ⟨hCr, hLf, hSp⟩ := hNoBadChars resEp.path.toList hPathOk
          have ⟨hHostEqB, hPortEqB⟩ := Bool.and_eq_true_iff.mp hMatch
          rw [← hEq]
          exact ⟨hH, hP0, hPF, hCr, hLf, hSp, hPathOk,
            ⟨baseEp, rfl, eq_of_beq hHostEqB, eq_of_beq hPortEqB⟩⟩

/-- **Theorem 10 (`cdp_endpoint_rejects_non_loopback_and_forbidden_ports`, `RT-10`)**:
    Non-loopback CDP authorities (`localhost`, `0.0.0.0`, external IPs), `wss://`/HTTP URLs,
    port `0`, forbidden standard ports (`3000, 5432, 7474, 7687, 8080`), CRLF injection, and
    cross-port `/json/list` redirects (e.g. `:9222 -> :6379`) fail closed with `.cdpEndpointInvalid`. -/
theorem cdp_endpoint_rejects_non_loopback_and_forbidden_ports :
    validateCdpEndpoint "ws://localhost:9222/devtools/browser" = .error .cdpEndpointInvalid ∧
    validateCdpEndpoint "ws://0.0.0.0:9222/devtools/browser" = .error .cdpEndpointInvalid ∧
    validateCdpEndpoint "ws://127.0.0.1:0/devtools/browser" = .error .cdpEndpointInvalid ∧
    validateCdpEndpoint "ws://127.0.0.1:5432/devtools/browser" = .error .cdpEndpointInvalid ∧
    validateCdpEndpoint "ws://127.0.0.1:8080/devtools/browser" = .error .cdpEndpointInvalid ∧
    validateCdpEndpoint "ws://127.0.0.1:9222/devtools/page/abc\r\nSLAVEOF" = .error .cdpEndpointInvalid ∧
    validateCdpEndpoint
      "ws://127.0.0.1:9222/devtools/browser"
      (some "ws://127.0.0.1:6379/devtools/page/tab12345") = .error .cdpEndpointInvalid := by
  decide

/-- **Theorem 11 (`cdp_endpoint_rejects_traversal_and_invalid_target_shapes`, `RT-10`)**:
    Path traversal (`..`), query strings (`?`), fragments (`#`), percent escapes (`%`),
    backslashes (`\`), and paths outside `/devtools/(browser|browser/<id>|page/<id>)`
    fail closed with `.cdpEndpointInvalid`. -/
theorem cdp_endpoint_rejects_traversal_and_invalid_target_shapes :
    validateCdpEndpoint "ws://127.0.0.1:9222/devtools/page/.." = .error .cdpEndpointInvalid ∧
    validateCdpEndpoint "ws://127.0.0.1:9222/devtools/browser/../../json" = .error .cdpEndpointInvalid ∧
    validateCdpEndpoint "ws://127.0.0.1:9222/devtools/page/tab1?x=1" = .error .cdpEndpointInvalid ∧
    validateCdpEndpoint "ws://127.0.0.1:9222/devtools/page/tab1#frag" = .error .cdpEndpointInvalid ∧
    validateCdpEndpoint "ws://127.0.0.1:9222/devtools/page/tab%2f1" = .error .cdpEndpointInvalid ∧
    validateCdpEndpoint "ws://127.0.0.1:9222/json/list" = .error .cdpEndpointInvalid := by
  decide

/-- **Theorem 12 (`cross_origin_iframe_and_opaque_origin_rejected`, `RT-14`)**:
    Opaque frame or root origins (`"null"`, `""`, `"about:blank"`, `"data:text/html,..."`,
    `"blob:..."`, `"sandbox"`) and any cross-origin iframe (`frameOrigin ≠ rootOrigin`) are
    rejected fail-closed with `.originInvalid`. -/
theorem cross_origin_iframe_and_opaque_origin_rejected
    (policy : GatePolicy) (reg : PinnedRegistry) (req : ToolInvokeReq) (live : LiveBrowserSnapshot) :
    ((isOpaqueOriginString live.frameSecurityOrigin = true ∨
      isOpaqueOriginString live.rootSecurityOrigin = true) →
      ∀ d, decideToolInvocation policy reg req live ≠ .ok d) ∧
    (∀ rootOrig frameOrig,
      canonicalizeOrigin policy.originPolicy live.rootSecurityOrigin = .ok rootOrig →
      canonicalizeOrigin policy.originPolicy live.frameSecurityOrigin = .ok frameOrig →
      frameOrig ≠ rootOrig →
      ∀ d, decideToolInvocation policy reg req live ≠ .ok d) ∧
    (isOpaqueOriginString "null" = true ∧
     isOpaqueOriginString "" = true ∧
     isOpaqueOriginString "about:blank" = true ∧
     isOpaqueOriginString "data:text/html,<h1>x</h1>" = true ∧
     isOpaqueOriginString "blob:https://shop.example.com/123" = true) := by
  refine ⟨?_, ?_, by decide⟩
  · intro hOpq d hOk
    rcases decideToolInvocation_ok_inv policy reg req live d hOk with
      ⟨_, _, _, _, _, _, hOpqR, hOpqF, _⟩
    rcases hOpq with hFT | hRT
    · rw [hOpqF] at hFT; cases hFT
    · rw [hOpqR] at hRT; cases hRT
  · intro rootOrig frameOrig hRoot hFrame hNe d hOk
    rcases decideToolInvocation_ok_inv policy reg req live d hOk with
      ⟨_, _, _, _, _, _, _, _, hRoot', hFrame', _⟩
    rw [hRoot] at hRoot'
    rw [hFrame] at hFrame'
    injection hRoot' with e1
    injection hFrame' with e2
    exact hNe (e2.trans e1.symm)

/-- **Theorem 13 (`cross_origin_iframe_and_exact_tab_soundness`, `RT-14`)**:
    Every admitted tool invocation guarantees exact 4-way canonical origin agreement across
    `req.origin`, the browser tab's `rootSecurityOrigin` (zero wrong-tab fallback), the executing
    frame's `frameSecurityOrigin`, and `live.projection.origin`. -/
theorem cross_origin_iframe_and_exact_tab_soundness
    (policy : GatePolicy) (reg : PinnedRegistry) (req : ToolInvokeReq)
    (live : LiveBrowserSnapshot) (d : AdmittedToolDecision)
    (hOk : decideToolInvocation policy reg req live = .ok d) :
    canonicalizeOrigin policy.originPolicy req.origin = .ok d.canonicalOrigin ∧
    canonicalizeOrigin policy.originPolicy live.rootSecurityOrigin = .ok d.canonicalOrigin ∧
    canonicalizeOrigin policy.originPolicy live.frameSecurityOrigin = .ok d.canonicalOrigin ∧
    canonicalizeOrigin policy.originPolicy live.projection.origin = .ok d.canonicalOrigin ∧
    d.frameOrigin = d.canonicalOrigin := by
  rcases decideToolInvocation_ok_inv policy reg req live d hOk with
    ⟨_, _, _, _, _, hReq, _, _, hRoot, hFrame, hLive, hFrameEq, _⟩
  exact ⟨hReq, hRoot, hFrame, hLive, hFrameEq⟩

/-- Helper: filtering `reg.entries` by `o != orig` removes every lookup for `orig`. -/
theorem lookupEntries_filter_ne
    (orig : CanonicalOrigin) (toolName : String)
    (entries : List (CanonicalOrigin × String × PinnedToolDescriptor)) :
    lookupEntries orig toolName (entries.filter (fun (o, _, _) => o != orig)) = none := by
  induction entries with
  | nil => rfl
  | cons hd tl ih =>
    rcases hd with ⟨o, n, desc⟩
    simp only [List.filter_cons]
    by_cases hNe : (o != orig) = true
    · simp only [hNe, ↓reduceIte, lookupEntries]
      have hEqF : (o == orig) = false := by
        cases hEq : (o == orig)
        · rfl
        · have := eq_of_beq hEq
          subst this
          simp [bne] at hNe
      simp [hEqF, ih]
    · simp [hNe, ih]

/-- **Theorem 14 (`nav_epoch_bump_invalidates_stale_capability`, `SOTA-06`)**:
    Advancing an origin's navigation epoch via `reg.bumpNavEpoch orig` strictly increments
    `activeNavEpoch orig` (whenever below `2^64 - 1`), evicts all pre-navigation tool pins for
    `orig` (`lookup = none`), and causes any subsequent `decideToolInvocation` against `orig`
    (without fresh post-navigation re-discovery & re-pinning) to fail closed with `.rugPullDetected`. -/
theorem nav_epoch_bump_invalidates_stale_capability
    (policy : GatePolicy) (reg : PinnedRegistry) (orig : CanonicalOrigin)
    (req : ToolInvokeReq) (live : LiveBrowserSnapshot)
    (hOrig : canonicalizeOrigin policy.originPolicy req.origin = .ok orig) :
    (reg.bumpNavEpoch orig).lookup orig req.toolName = none ∧
    ((reg.activeNavEpoch orig).toNat + 1 < UInt64.size →
      ((reg.bumpNavEpoch orig).activeNavEpoch orig).toNat = (reg.activeNavEpoch orig).toNat + 1) ∧
    (∀ d, decideToolInvocation policy (reg.bumpNavEpoch orig) req live ≠ .ok d) := by
  have hLookupNone : (reg.bumpNavEpoch orig).lookup orig req.toolName = none := by
    unfold PinnedRegistry.bumpNavEpoch PinnedRegistry.lookup
    exact lookupEntries_filter_ne orig req.toolName reg.entries
  refine ⟨hLookupNone, ?_, ?_⟩
  · intro hLt
    unfold PinnedRegistry.bumpNavEpoch
    simp only [PinnedRegistry.activeNavEpoch, lookupNavEpoch, beq_self_eq_true, ↓reduceIte]
    unfold PinnedRegistry.activeNavEpoch at hLt
    rw [if_pos hLt]
    exact uint64_toNat_ofNat_of_lt _ hLt
  · intro d hAdm
    rcases rug_pull_non_bypass policy (reg.bumpNavEpoch orig) req live d hAdm with
      ⟨orig', pinned, hOrig', hPin', _⟩
    rw [hOrig] at hOrig'
    injection hOrig' with hEq
    subst hEq
    rw [hLookupNone] at hPin'
    cases hPin'

/-- **Theorem 15 (`origin_quotient_default_port_and_case_uniqueness`, `RT-33`)**:
    Mixed-case schemes/hosts and explicit default ports (`:443` for `https`, `:80` for loopback
    `http`) collapse to the exact same `CanonicalOrigin` quotient element
    (`"HTTPS://SHOP.EXAMPLE.COM:443"` == `"https://shop.example.com"`, and
    `"HTTP://127.0.0.1:80"` == `"http://127.0.0.1"`), while non-default ports (`:8443`) remain
    distinct unless explicitly allowlisted as `host:port`. -/
theorem origin_quotient_default_port_and_case_uniqueness :
    let pol : OriginPolicy := {
      allowedDomains := ["shop.example.com", "127.0.0.1:80"]
      allowLoopbackHttpTesting := true
      activeCdpPort := some 9222
    }
    canonicalizeOrigin pol "HTTPS://SHOP.EXAMPLE.COM:443" =
      canonicalizeOrigin pol "https://shop.example.com" ∧
    (∃ o, canonicalizeOrigin pol "HTTPS://SHOP.EXAMPLE.COM:443" = .ok o ∧
      o.serialized = "https://shop.example.com" ∧ o.port = none) ∧
    canonicalizeOrigin pol "HTTP://127.0.0.1:80" =
      canonicalizeOrigin pol "http://127.0.0.1" ∧
    canonicalizeOrigin pol "https://shop.example.com:8443" = .error .originInvalid := by
  refine ⟨by decide, ?_, by decide, by decide⟩
  exact ⟨{ scheme := .https, host := "shop.example.com", port := none, serialized := "https://shop.example.com" },
    rfl, rfl, rfl⟩

/-- Helper: `asciiLowerChar` is idempotent on all Unicode characters. -/
theorem asciiLowerChar_idempotent (c : Char) :
    asciiLowerChar (asciiLowerChar c) = asciiLowerChar c := by
  unfold asciiLowerChar
  cases hu : isUpperAsciiAlpha c with
  | false =>
    simp only [hu, Bool.false_eq_true, ↓reduceIte]
  | true =>
    simp only [hu, ↓reduceIte]
    have hb : 65 ≤ c.toNat ∧ c.toNat ≤ 90 := of_decide_eq_true hu
    have hLt128 : c.toNat + 32 < 128 :=
      Nat.lt_of_le_of_lt (Nat.add_le_add_right hb.2 32) (by decide)
    have htn : (Char.ofNat (c.toNat + 32)).toNat = c.toNat + 32 :=
      char_toNat_ofNat_ascii (c.toNat + 32) hLt128
    have hnu : isUpperAsciiAlpha (Char.ofNat (c.toNat + 32)) = false := by
      unfold isUpperAsciiAlpha
      rw [htn]
      exact decide_eq_false (fun ⟨_, hHi⟩ =>
        absurd (Nat.le_trans (Nat.add_le_add_right hb.1 32) hHi) (by decide))
    simp only [hnu, Bool.false_eq_true, ↓reduceIte]

/-- Helper: `formatPortU16 p` round-trips through `parseStrictPortU16` for every `1 ≤ p.toNat`. -/
theorem parsePort_formatPort (p : UInt16) (hPos : 1 ≤ p.toNat) :
    parseStrictPortU16 (formatPortU16 p).toList = some p := by
  have hLt : p.toNat < 65536 := p.toBitVec.isLt
  have hDig : ∀ d : Nat, d < 10 →
      isAsciiDigit (decimalDigitChar d) = true ∧ (decimalDigitChar d).toNat - 48 = d := by
    intro d hd
    have htn : (decimalDigitChar d).toNat = 48 + d := by
      unfold decimalDigitChar
      exact char_toNat_ofNat_ascii (48 + d) (by omega)
    have hA : isAsciiDigit (decimalDigitChar d) = true := by
      unfold isAsciiDigit; rw [htn]; exact decide_eq_true (by omega)
    exact ⟨hA, by omega⟩
  have hU16 : UInt16.ofNat p.toNat = p := UInt16.ofNat_toNat
  unfold formatPortU16 parseStrictPortU16
  dsimp only
  by_cases h10000 : p.toNat ≥ 10000
  · rw [if_pos h10000]
    change (match parseDecimalPortAcc
        [decimalDigitChar (p.toNat / 10000), decimalDigitChar ((p.toNat / 1000) % 10),
         decimalDigitChar ((p.toNat / 100) % 10), decimalDigitChar ((p.toNat / 10) % 10),
         decimalDigitChar (p.toNat % 10)] 0 with
      | some n => if 1 ≤ n ∧ n ≤ 65535 then some (UInt16.ofNat n) else none
      | none => none) = some p
    rcases hDig (p.toNat / 10000) (by omega) with ⟨hd1, hv1⟩
    rcases hDig ((p.toNat / 1000) % 10) (by omega) with ⟨hd2, hv2⟩
    rcases hDig ((p.toNat / 100) % 10) (by omega) with ⟨hd3, hv3⟩
    rcases hDig ((p.toNat / 10) % 10) (by omega) with ⟨hd4, hv4⟩
    rcases hDig (p.toNat % 10) (by omega) with ⟨hd5, hv5⟩
    have hb1 : 0 * 10 + p.toNat / 10000 ≤ 65535 := by omega
    have hb2 : (0 * 10 + p.toNat / 10000) * 10 + (p.toNat / 1000) % 10 ≤ 65535 := by omega
    have hb3 : ((0 * 10 + p.toNat / 10000) * 10 + (p.toNat / 1000) % 10) * 10 + (p.toNat / 100) % 10 ≤ 65535 := by omega
    have hb4 : (((0 * 10 + p.toNat / 10000) * 10 + (p.toNat / 1000) % 10) * 10 + (p.toNat / 100) % 10) * 10 + (p.toNat / 10) % 10 ≤ 65535 := by omega
    have hSum : ((((0 * 10 + p.toNat / 10000) * 10 + (p.toNat / 1000) % 10) * 10 + (p.toNat / 100) % 10) * 10 + (p.toNat / 10) % 10) * 10 + p.toNat % 10 = p.toNat := by omega
    have hb5 : p.toNat ≤ 65535 := by omega
    simp only [parseDecimalPortAcc, hd1, hv1, hd2, hv2, hd3, hv3, hd4, hv4, hd5, hv5,
      hb1, hb2, hb3, hb4, hSum, hPos, hb5, and_self, ↓reduceIte, hU16]
  · rw [if_neg h10000]
    by_cases h1000 : p.toNat ≥ 1000
    · rw [if_pos h1000]
      change (match parseDecimalPortAcc
          [decimalDigitChar (p.toNat / 1000), decimalDigitChar ((p.toNat / 100) % 10),
           decimalDigitChar ((p.toNat / 10) % 10), decimalDigitChar (p.toNat % 10)] 0 with
        | some n => if 1 ≤ n ∧ n ≤ 65535 then some (UInt16.ofNat n) else none
        | none => none) = some p
      rcases hDig (p.toNat / 1000) (by omega) with ⟨hd1, hv1⟩
      rcases hDig ((p.toNat / 100) % 10) (by omega) with ⟨hd2, hv2⟩
      rcases hDig ((p.toNat / 10) % 10) (by omega) with ⟨hd3, hv3⟩
      rcases hDig (p.toNat % 10) (by omega) with ⟨hd4, hv4⟩
      have hb1 : 0 * 10 + p.toNat / 1000 ≤ 65535 := by omega
      have hb2 : (0 * 10 + p.toNat / 1000) * 10 + (p.toNat / 100) % 10 ≤ 65535 := by omega
      have hb3 : ((0 * 10 + p.toNat / 1000) * 10 + (p.toNat / 100) % 10) * 10 + (p.toNat / 10) % 10 ≤ 65535 := by omega
      have hSum : (((0 * 10 + p.toNat / 1000) * 10 + (p.toNat / 100) % 10) * 10 + (p.toNat / 10) % 10) * 10 + p.toNat % 10 = p.toNat := by omega
      have hb4 : p.toNat ≤ 65535 := by omega
      simp only [parseDecimalPortAcc, hd1, hv1, hd2, hv2, hd3, hv3, hd4, hv4,
        hb1, hb2, hb3, hSum, hPos, hb4, and_self, ↓reduceIte, hU16]
    · rw [if_neg h1000]
      by_cases h100 : p.toNat ≥ 100
      · rw [if_pos h100]
        change (match parseDecimalPortAcc
            [decimalDigitChar (p.toNat / 100), decimalDigitChar ((p.toNat / 10) % 10),
             decimalDigitChar (p.toNat % 10)] 0 with
          | some n => if 1 ≤ n ∧ n ≤ 65535 then some (UInt16.ofNat n) else none
          | none => none) = some p
        rcases hDig (p.toNat / 100) (by omega) with ⟨hd1, hv1⟩
        rcases hDig ((p.toNat / 10) % 10) (by omega) with ⟨hd2, hv2⟩
        rcases hDig (p.toNat % 10) (by omega) with ⟨hd3, hv3⟩
        have hb1 : 0 * 10 + p.toNat / 100 ≤ 65535 := by omega
        have hb2 : (0 * 10 + p.toNat / 100) * 10 + (p.toNat / 10) % 10 ≤ 65535 := by omega
        have hSum : ((0 * 10 + p.toNat / 100) * 10 + (p.toNat / 10) % 10) * 10 + p.toNat % 10 = p.toNat := by omega
        have hb3 : p.toNat ≤ 65535 := by omega
        simp only [parseDecimalPortAcc, hd1, hv1, hd2, hv2, hd3, hv3,
          hb1, hb2, hSum, hPos, hb3, and_self, ↓reduceIte, hU16]
      · rw [if_neg h100]
        by_cases h10 : p.toNat ≥ 10
        · rw [if_pos h10]
          change (match parseDecimalPortAcc
              [decimalDigitChar (p.toNat / 10), decimalDigitChar (p.toNat % 10)] 0 with
            | some n => if 1 ≤ n ∧ n ≤ 65535 then some (UInt16.ofNat n) else none
            | none => none) = some p
          rcases hDig (p.toNat / 10) (by omega) with ⟨hd1, hv1⟩
          rcases hDig (p.toNat % 10) (by omega) with ⟨hd2, hv2⟩
          have hb1 : 0 * 10 + p.toNat / 10 ≤ 65535 := by omega
          have hSum : (0 * 10 + p.toNat / 10) * 10 + p.toNat % 10 = p.toNat := by omega
          have hb2 : p.toNat ≤ 65535 := by omega
          simp only [parseDecimalPortAcc, hd1, hv1, hd2, hv2,
            hb1, hSum, hPos, hb2, and_self, ↓reduceIte, hU16]
        · rw [if_neg h10]
          change (match parseDecimalPortAcc [decimalDigitChar p.toNat] 0 with
            | some n => if 1 ≤ n ∧ n ≤ 65535 then some (UInt16.ofNat n) else none
            | none => none) = some p
          rcases hDig p.toNat (by omega) with ⟨hd1, hv1⟩
          have hSum : 0 * 10 + p.toNat = p.toNat := by omega
          have hb1 : p.toNat ≤ 65535 := by omega
          simp only [parseDecimalPortAcc, hd1, hv1, hSum, hPos, hb1, and_self, ↓reduceIte, hU16]

/-- Helper: every host emitted by `parseOriginAuthority` is already lowercase ASCII. -/
theorem parseOriginAuthority_host_lowercase
    (authCs : List Char) (hostNorm : String) (explicitPort : Option UInt16)
    (hAuth : parseOriginAuthority authCs = .ok (hostNorm, explicitPort)) :
    asciiLowerString hostNorm = hostNorm := by
  have hMapIdem : ∀ cs : List Char,
      (cs.map asciiLowerChar).map asciiLowerChar = cs.map asciiLowerChar := by
    intro cs
    induction cs with
    | nil => rfl
    | cons x xr ih => simp only [List.map_cons, asciiLowerChar_idempotent, ih]
  unfold parseOriginAuthority at hAuth
  cases authCs with
  | nil => cases hAuth
  | cons c₀ rest =>
    dsimp only at hAuth
    cases hBr : (c₀ == '[') with
    | true =>
      simp only [hBr, ↓reduceIte] at hAuth
      unfold parseIpv6Authority at hAuth
      cases hClose : splitBracketClose rest with
      | none => rw [hClose] at hAuth; cases hAuth
      | some bp =>
        rcases bp with ⟨body, tail⟩
        rw [hClose] at hAuth; dsimp only at hAuth
        cases hVb : isValidIpv6Body body with
        | false => rw [hVb] at hAuth; cases hAuth
        | true =>
          simp only [hVb, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hAuth
          have hHostEq : hostNorm = String.mk ('[' :: (body.map asciiLowerChar ++ [']'])) := by
            cases tail with
            | nil => injection hAuth with hP; injection hP with hH _; exact hH.symm
            | cons tc tr =>
              dsimp only at hAuth
              cases hCol : (tc == ':') with
              | false => rw [hCol] at hAuth; cases hAuth
              | true =>
                simp only [hCol, ↓reduceIte] at hAuth
                cases hPrt : parseStrictPortU16 tr with
                | none => rw [hPrt] at hAuth; cases hAuth
                | some p =>
                  rw [hPrt] at hAuth
                  injection hAuth with hP; injection hP with hH _; exact hH.symm
          rw [hHostEq]
          unfold asciiLowerString
          have hLBr : asciiLowerChar '[' = '[' := by decide
          have hRBr : asciiLowerChar ']' = ']' := by decide
          have hMap : (('[' :: (body.map asciiLowerChar ++ [']'])).map asciiLowerChar) =
              '[' :: (body.map asciiLowerChar ++ [']']) := by
            simp only [List.map_cons, List.map_append, hLBr, hRBr, hMapIdem]
            rfl
          exact congrArg String.mk hMap
    | false =>
      simp only [hBr, Bool.false_eq_true, ↓reduceIte] at hAuth
      unfold parseDnsAuthority at hAuth
      cases hAnyB : ((c₀ :: rest).any (fun c => c == '[' || c == ']')) with
      | true => rw [hAnyB] at hAuth; cases hAuth
      | false =>
        simp only [hAnyB, Bool.false_eq_true, ↓reduceIte] at hAuth
        cases hSp : splitHostPort (c₀ :: rest) with
        | none => rw [hSp] at hAuth; cases hAuth
        | some hpPair =>
          rcases hpPair with ⟨hostCs, optPortCs⟩
          rw [hSp] at hAuth; dsimp only at hAuth
          cases hDns : isValidDnsHostChars hostCs with
          | false => rw [hDns] at hAuth; cases hAuth
          | true =>
            simp only [hDns, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hAuth
            have hHostEq : hostNorm = String.mk (hostCs.map asciiLowerChar) := by
              cases optPortCs with
              | none => injection hAuth with hP; injection hP with hH _; exact hH.symm
              | some pCs =>
                dsimp only at hAuth
                cases hPrt : parseStrictPortU16 pCs with
                | none => rw [hPrt] at hAuth; cases hAuth
                | some p =>
                  rw [hPrt] at hAuth
                  injection hAuth with hP; injection hP with hH _; exact hH.symm
            rw [hHostEq]
            unfold asciiLowerString
            exact congrArg String.mk (hMapIdem hostCs)

/-- Helper: extracts all structural invariants of `parseCanonicalOrigin` on `.ok o`. -/
theorem parseCanonicalOrigin_inv
    (allowLoopbackHttp : Bool) (excludedCdpPort : Option UInt16)
    (raw : String) (o : CanonicalOrigin)
    (hp : parseCanonicalOrigin allowLoopbackHttp excludedCdpPort raw = .ok o) :
    o.port ≠ some o.scheme.defaultPort ∧
    isForbiddenStandardPort o.effectivePort = false ∧
    excludedCdpPort ≠ some o.effectivePort ∧
    asciiLowerString o.host = o.host ∧
    (o.scheme = .http → allowLoopbackHttp = true ∧ (o.host = "127.0.0.1" ∨ o.host = "[::1]")) ∧
    o.port = (if o.effectivePort == o.scheme.defaultPort then none else some o.effectivePort) ∧
    o.serialized =
      (match o.port with
       | none => o.scheme.asStr ++ "://" ++ o.host
       | some p => o.scheme.asStr ++ "://" ++ o.host ++ ":" ++ formatPortU16 p) := by
  unfold parseCanonicalOrigin at hp
  dsimp only at hp
  cases h1 : (raw.toList.isEmpty || !raw.toList.all isPrintableNonSpaceAscii) with
  | true => rw [h1] at hp; cases hp
  | false =>
    simp only [h1, Bool.false_eq_true, ↓reduceIte] at hp
    cases h2 : splitSchemeAuthority raw.toList with
    | none => rw [h2] at hp; cases hp
    | some saPair =>
      rcases saPair with ⟨schemeCs, afterScheme⟩
      rw [h2] at hp; dsimp only at hp
      cases hSch : parseOriginScheme allowLoopbackHttp schemeCs with
      | error _ => rw [hSch] at hp; cases hp
      | ok scheme =>
        rw [hSch] at hp; dsimp only at hp
        cases h3 : (afterScheme.isEmpty || afterScheme.any isForbiddenOriginAuthorityDelimiter) with
        | true => rw [h3] at hp; cases hp
        | false =>
          simp only [h3, Bool.false_eq_true, ↓reduceIte] at hp
          cases hAuth : parseOriginAuthority afterScheme with
          | error _ => rw [hAuth] at hp; cases hp
          | ok authPair =>
            rcases authPair with ⟨hostNorm, explicitPort⟩
            rw [hAuth] at hp; dsimp only at hp
            have hHostLow := parseOriginAuthority_host_lowercase afterScheme hostNorm explicitPort hAuth
            cases hHttpGuard : (scheme == .http && hostNorm != "127.0.0.1" && hostNorm != "[::1]") with
            | true => rw [hHttpGuard] at hp; cases hp
            | false =>
              simp only [hHttpGuard, Bool.false_eq_true, ↓reduceIte] at hp
              cases hForb : isForbiddenStandardPort (explicitPort.getD scheme.defaultPort) with
              | true => rw [hForb] at hp; cases hp
              | false =>
                simp only [hForb, Bool.false_eq_true, ↓reduceIte] at hp
                cases hCdp : (excludedCdpPort == some (explicitPort.getD scheme.defaultPort)) with
                | true => rw [hCdp] at hp; cases hp
                | false =>
                  simp only [hCdp, Bool.false_eq_true, ↓reduceIte] at hp
                  injection hp with hOE
                  cases hOE
                  dsimp only [CanonicalOrigin.effectivePort]
                  have hEffEq :
                      (match (if (explicitPort.getD scheme.defaultPort == scheme.defaultPort) = true
                              then none else some (explicitPort.getD scheme.defaultPort)) with
                       | some p => p
                       | none => scheme.defaultPort) = explicitPort.getD scheme.defaultPort := by
                    by_cases hDef : (explicitPort.getD scheme.defaultPort == scheme.defaultPort) = true
                    · rw [if_pos hDef]; exact (eq_of_beq hDef).symm
                    · rw [if_neg hDef]
                  rw [hEffEq]
                  have hNoRedundant :
                      (if (explicitPort.getD scheme.defaultPort == scheme.defaultPort) = true
                       then none else some (explicitPort.getD scheme.defaultPort)) ≠
                        some scheme.defaultPort := by
                    by_cases hDef : (explicitPort.getD scheme.defaultPort == scheme.defaultPort) = true
                    · rw [if_pos hDef]; intro hC; cases hC
                    · rw [if_neg hDef]
                      intro hC
                      injection hC with hE
                      exact hDef (beq_iff_eq.mpr hE)
                  have hNotCdp : excludedCdpPort ≠ some (explicitPort.getD scheme.defaultPort) := by
                    intro hEqC
                    rw [hEqC, beq_self_eq_true] at hCdp
                    cases hCdp
                  have hHttpImp :
                      scheme = .http → allowLoopbackHttp = true ∧ (hostNorm = "127.0.0.1" ∨ hostNorm = "[::1]") := by
                    intro hIsHttp
                    subst hIsHttp
                    have hLoopTrue : allowLoopbackHttp = true := by
                      unfold parseOriginScheme at hSch
                      dsimp only at hSch
                      cases hIsS : (String.mk (schemeCs.map asciiLowerChar) == "https") with
                      | true => rw [hIsS] at hSch; cases hSch
                      | false =>
                        simp only [hIsS, Bool.false_eq_true, ↓reduceIte] at hSch
                        cases hIsH : (String.mk (schemeCs.map asciiLowerChar) == "http") with
                        | false => rw [hIsH] at hSch; cases hSch
                        | true =>
                          simp only [hIsH, ↓reduceIte] at hSch
                          cases allowLoopbackHttp with
                          | false => cases hSch
                          | true => rfl
                    have hHostLoop : hostNorm = "127.0.0.1" ∨ hostNorm = "[::1]" := by
                      cases hA : (hostNorm == "127.0.0.1") with
                      | true => exact Or.inl (eq_of_beq hA)
                      | false =>
                        cases hB : (hostNorm == "[::1]") with
                        | true => exact Or.inr (eq_of_beq hB)
                        | false =>
                          have hBad : (OriginScheme.http == OriginScheme.http && hostNorm != "127.0.0.1" && hostNorm != "[::1]") = true := by
                            unfold bne
                            rw [hA, hB]
                            rfl
                          rw [hBad] at hHttpGuard
                          cases hHttpGuard
                    exact ⟨hLoopTrue, hHostLoop⟩
                  exact ⟨hNoRedundant, hForb, hNotCdp, hHostLow, hHttpImp, rfl, rfl⟩

/-- **Theorem 16 (`origin_quotient_pin_uniqueness`, `RT-33`)**:
    Every `CanonicalOrigin` admitted by `canonicalizeOrigin` satisfies normal-form invariants:
    its stored `port` is never redundant (`orig.port ≠ some orig.scheme.defaultPort`), its
    effective port is neither a forbidden standard port nor the active CDP port, its host is
    purely lowercase ASCII (`asciiLowerString orig.host = orig.host`), and any two raw origin
    strings sharing the same `(scheme, host, effectivePort)` map to the exact same `CanonicalOrigin`
    (so `PinnedRegistry` lookups cannot be split by case or `:443`/`:80` aliasing). -/
theorem origin_quotient_pin_uniqueness
    (pol : OriginPolicy) (raw₁ raw₂ : String) (o₁ o₂ : CanonicalOrigin)
    (h₁ : canonicalizeOrigin pol raw₁ = .ok o₁)
    (h₂ : canonicalizeOrigin pol raw₂ = .ok o₂) :
    o₁.port ≠ some o₁.scheme.defaultPort ∧
    isForbiddenStandardPort o₁.effectivePort = false ∧
    pol.activeCdpPort ≠ some o₁.effectivePort ∧
    asciiLowerString o₁.host = o₁.host ∧
    ((o₁.scheme = o₂.scheme ∧ o₁.host = o₂.host ∧ o₁.effectivePort = o₂.effectivePort) → o₁ = o₂) := by
  have hUnwrap : ∀ (r : String) (o : CanonicalOrigin),
      canonicalizeOrigin pol r = .ok o →
      parseCanonicalOrigin pol.allowLoopbackHttpTesting pol.activeCdpPort r = .ok o := by
    intro r o hOk
    unfold canonicalizeOrigin at hOk
    cases hp : parseCanonicalOrigin pol.allowLoopbackHttpTesting pol.activeCdpPort r with
    | error _ => rw [hp] at hOk; cases hOk
    | ok parsed =>
      rw [hp] at hOk; dsimp only at hOk
      cases hAllow : isOriginAllowlisted pol.allowedDomains parsed with
      | false => rw [hAllow] at hOk; cases hOk
      | true =>
        simp only [hAllow, ↓reduceIte] at hOk
        injection hOk with hEq
        rw [← hEq]
  rcases parseCanonicalOrigin_inv _ _ raw₁ o₁ (hUnwrap raw₁ o₁ h₁) with
    ⟨hNR₁, hForb₁, hCdp₁, hLow₁, _, hPort₁, hSer₁⟩
  rcases parseCanonicalOrigin_inv _ _ raw₂ o₂ (hUnwrap raw₂ o₂ h₂) with
    ⟨_, _, _, _, _, hPort₂, hSer₂⟩
  refine ⟨hNR₁, hForb₁, hCdp₁, hLow₁, ?_⟩
  intro ⟨hSchEq, hHostEq, hEffEq⟩
  have hPortEq : o₁.port = o₂.port := by
    rw [hPort₁, hPort₂, hSchEq, hEffEq]
  have hSerEq : o₁.serialized = o₂.serialized := by
    rw [hSer₁, hSer₂, hSchEq, hHostEq, hPortEq]
  cases o₁
  cases o₂
  dsimp only at hSchEq hHostEq hPortEq hSerEq
  subst hSchEq hHostEq hPortEq hSerEq
  rfl

/-- **Theorem 17 (`origin_rejects_path_query_and_forbidden_ports`, `RT-33`)**:
    Origins containing trailing slashes, paths (`/`), queries (`?`), fragments (`#`), userinfo (`@`),
    backslashes (`\`), or forbidden standard ports (`3000, 5432, 7474, 7687, 8080`)—even via
    explicit allowlist entries—are unconditionally rejected fail-closed with `.originInvalid`. -/
theorem origin_rejects_path_query_and_forbidden_ports :
    let pol : OriginPolicy := {
      allowedDomains := [
        "shop.example.com",
        "shop.example.com:3000",
        "shop.example.com:5432",
        "shop.example.com:7474",
        "shop.example.com:7687",
        "shop.example.com:8080"
      ]
      allowLoopbackHttpTesting := true
      activeCdpPort := some 9222
    }
    canonicalizeOrigin pol "https://shop.example.com/" = .error .originInvalid ∧
    canonicalizeOrigin pol "https://shop.example.com/api/v1" = .error .originInvalid ∧
    canonicalizeOrigin pol "https://shop.example.com?redirect=evil" = .error .originInvalid ∧
    canonicalizeOrigin pol "https://shop.example.com#frag" = .error .originInvalid ∧
    canonicalizeOrigin pol "https://admin@shop.example.com" = .error .originInvalid ∧
    canonicalizeOrigin pol "https://shop.example.com\\evil" = .error .originInvalid ∧
    canonicalizeOrigin pol "https://shop.example.com:3000" = .error .originInvalid ∧
    canonicalizeOrigin pol "https://shop.example.com:5432" = .error .originInvalid ∧
    canonicalizeOrigin pol "https://shop.example.com:7474" = .error .originInvalid ∧
    canonicalizeOrigin pol "https://shop.example.com:7687" = .error .originInvalid ∧
    canonicalizeOrigin pol "https://shop.example.com:8080" = .error .originInvalid := by
  decide

/-- **Theorem 18 (`origin_rejects_cdp_port_and_remote_http`, `RT-33`)**:
    `parseCanonicalOrigin` and `canonicalizeOrigin` unconditionally reject any origin whose
    effective port equals `activeCdpPort` (on both `https://` and loopback `http://`) and reject
    every non-loopback `http://` origin even when `allowLoopbackHttpTesting = true`. -/
theorem origin_rejects_cdp_port_and_remote_http
    (pol : OriginPolicy) (raw : String) (cdpPort : UInt16) :
    (pol.activeCdpPort = some cdpPort →
      ∀ o, canonicalizeOrigin pol raw = .ok o → o.effectivePort ≠ cdpPort) ∧
    (∀ o, canonicalizeOrigin pol raw = .ok o → o.scheme = .http →
      pol.allowLoopbackHttpTesting = true ∧ (o.host = "127.0.0.1" ∨ o.host = "[::1]")) := by
  have hUnwrap : ∀ o, canonicalizeOrigin pol raw = .ok o →
      parseCanonicalOrigin pol.allowLoopbackHttpTesting pol.activeCdpPort raw = .ok o := by
    intro o hOk
    unfold canonicalizeOrigin at hOk
    cases hp : parseCanonicalOrigin pol.allowLoopbackHttpTesting pol.activeCdpPort raw with
    | error _ => rw [hp] at hOk; cases hOk
    | ok parsed =>
      rw [hp] at hOk; dsimp only at hOk
      cases hAllow : isOriginAllowlisted pol.allowedDomains parsed with
      | false => rw [hAllow] at hOk; cases hOk
      | true =>
        simp only [hAllow, ↓reduceIte] at hOk
        injection hOk with hEq
        rw [← hEq]
  refine ⟨?_, ?_⟩
  · intro hCdp o hOk hEff
    have ⟨_, _, hNotCdp, _⟩ := parseCanonicalOrigin_inv _ _ raw o (hUnwrap o hOk)
    rw [hCdp, hEff] at hNotCdp
    exact hNotCdp rfl
  · intro o hOk hHttp
    have ⟨_, _, _, _, hHttpImp, _⟩ := parseCanonicalOrigin_inv _ _ raw o (hUnwrap o hOk)
    exact hHttpImp hHttp

/-- Helper: if `raw ∈ forbList` and `canonicalizeForbiddenCallers forbList = .ok canonicalList`,
    then any `cid` with `canonicalizeCallerId raw = .ok cid` satisfies `isCallerInList cid canonicalList = true`. -/
theorem mem_canonicalizeForbiddenCallers
    (forbList : List String) (canonicalList : List CanonicalCallerId)
    (raw : String) (cid : CanonicalCallerId)
    (hForbOk : canonicalizeForbiddenCallers forbList = .ok canonicalList)
    (hMem : raw ∈ forbList)
    (hCid : canonicalizeCallerId raw = .ok cid) :
    isCallerInList cid canonicalList = true := by
  induction forbList generalizing canonicalList with
  | nil => cases hMem
  | cons hd tl ih =>
    unfold canonicalizeForbiddenCallers at hForbOk
    cases hHd : canonicalizeCallerId hd with
    | error _ => rw [hHd] at hForbOk; cases hForbOk
    | ok hdCid =>
      rw [hHd] at hForbOk; dsimp only at hForbOk
      cases hTl : canonicalizeForbiddenCallers tl with
      | error _ => rw [hTl] at hForbOk; cases hForbOk
      | ok tlCids =>
        rw [hTl] at hForbOk; dsimp only at hForbOk
        injection hForbOk with hListEq
        subst hListEq
        unfold isCallerInList
        rcases List.mem_cons.mp hMem with rfl | hInTl
        · rw [hHd] at hCid
          injection hCid with hEq
          subst hEq
          rw [beq_self_eq_true]
          rfl
        · rw [ih tlCids hTl hInTl, Bool.or_true]

/-- **Theorem 19 (`canonical_caller_exclusion_total`, `RT-34`)**:
    `decideToolInvocation` enforces total quotient exclusion over `policy.forbiddenCallers`:
    1. Malformed caller IDs (empty, whitespace, non-ASCII, control) fail closed with `.canonicalIdInvalid`.
    2. Malformed entries in `policy.forbiddenCallers` fail closed with `.canonicalIdInvalid` (zero silent ignore).
    3. Any `req.callerId` that folds under `canonicalizeCallerId` (`'-' | '.' | ':' -> '_'`, ASCII lowercase)
       to the same `CanonicalCallerId` as ANY entry in `policy.forbiddenCallers` (e.g.
       `"System-1:Orchestrator"` matching `"system_1.orchestrator"`) is rejected with `.callerForbidden`. -/
theorem canonical_caller_exclusion_total
    (policy : GatePolicy) (reg : PinnedRegistry) (req : ToolInvokeReq) (live : LiveBrowserSnapshot) :
    (∀ e, canonicalizeCallerId req.callerId = .error e →
      decideToolInvocation policy reg req live = .error e) ∧
    (∀ forbEntry ∈ policy.forbiddenCallers, ∀ cid : CanonicalCallerId,
      canonicalizeCallerId forbEntry = .ok cid →
      canonicalizeCallerId req.callerId = .ok cid →
      ∀ d, decideToolInvocation policy reg req live ≠ .ok d) ∧
    (canonicalizeCallerId "System-1:Orchestrator" =
      canonicalizeCallerId "system_1.orchestrator") := by
  refine ⟨?_, ?_, by decide⟩
  · intro e hErr
    unfold decideToolInvocation
    rw [hErr]
  · intro forbEntry hMem cid hEntryCid hReqCid d hOk
    rcases decideToolInvocation_ok_inv policy reg req live d hOk with
      ⟨forbidden, _, hCaller, hForb, hNotIn, _⟩
    rw [hReqCid] at hCaller
    injection hCaller with hCidEq
    rw [hCidEq] at hEntryCid
    have hIn := mem_canonicalizeForbiddenCallers policy.forbiddenCallers forbidden forbEntry d.canonicalCaller hForb hMem hEntryCid
    rw [hIn] at hNotIn
    cases hNotIn

/-- **Theorem 20 (`unpinned_or_empty_digest_invocation_rejected`, `RT-08`)**:
    Invoking a tool that is absent from `PinnedRegistry` (`reg.lookup = none`) or supplying an
    empty/non-64-hex `expectedJcsBlake3` (such as `""` from a legacy unpinned `"tool"` payload)
    never admits an `AdmittedToolDecision`. -/
theorem unpinned_or_empty_digest_invocation_rejected
    (policy : GatePolicy) (reg : PinnedRegistry) (req : ToolInvokeReq) (live : LiveBrowserSnapshot) :
    (isValidHex64 req.expectedJcsBlake3 = false →
      ∀ d, decideToolInvocation policy reg req live ≠ .ok d) ∧
    (∀ orig, canonicalizeOrigin policy.originPolicy req.origin = .ok orig →
      reg.lookup orig req.toolName = none →
      ∀ d, decideToolInvocation policy reg req live ≠ .ok d) := by
  refine ⟨?_, ?_⟩
  · intro hBadHex d hAdm
    rcases rug_pull_non_bypass policy reg req live d hAdm with ⟨_, _, _, _, hValidHex, _⟩
    rw [hBadHex] at hValidHex
    cases hValidHex
  · intro orig hOrig hNone d hAdm
    rcases rug_pull_non_bypass policy reg req live d hAdm with ⟨orig', pinned, hOrig', hPin', _⟩
    rw [hOrig] at hOrig'
    injection hOrig' with hEq
    subst hEq
    rw [hNone] at hPin'
    cases hPin'

/-- **Theorem 21 (`debugging_tool_blocked_when_disabled`, `RT-08`, `RT-13`)**:
    Whenever `policy.includeDebuggingTools = false`, any tool carrying `annotations.debugging = true`
    is unconditionally blocked before browser execution. -/
theorem debugging_tool_blocked_when_disabled
    (policy : GatePolicy) (reg : PinnedRegistry) (req : ToolInvokeReq) (live : LiveBrowserSnapshot)
    (hPol : policy.includeDebuggingTools = false)
    (hDbg : live.projection.annotations.debugging = true) :
    ∀ d, decideToolInvocation policy reg req live ≠ .ok d := by
  intro d hOk
  rcases decideToolInvocation_ok_inv policy reg req live d hOk with
    ⟨_, _, _, _, _, _, _, _, _, _, _, _, _, _, hDbgF, _⟩
  rw [hDbg, hPol] at hDbgF
  cases hDbgF

/-- **Theorem 22 (`admitted_invocation_strictly_readonly_and_allowlisted`, `RT-08, 12, 13, 14, 33, 34`)**:
    Every admitted `AdmittedToolDecision` satisfies the complete conjunction of Phase 1 read-only
    WebMCP kernel security properties: allowlisted canonical origin, non-excluded canonical caller,
    `tier = .readOnly`, `classifySafetyTier live.projection = .readOnly`,
    `annotations.readOnlyHint = true`, `untrustedContentHintLocked = true`, and zero mutating or
    consequential verbs in `tokenizeToolName live.projection.name`. -/
theorem admitted_invocation_strictly_readonly_and_allowlisted
    (policy : GatePolicy) (reg : PinnedRegistry) (req : ToolInvokeReq)
    (live : LiveBrowserSnapshot) (d : AdmittedToolDecision)
    (hOk : decideToolInvocation policy reg req live = .ok d) :
    isOriginAllowlisted policy.originPolicy.allowedDomains d.canonicalOrigin = true ∧
    canonicalizeCallerId req.callerId = .ok d.canonicalCaller ∧
    d.tier = .readOnly ∧
    classifySafetyTier live.projection = .readOnly ∧
    live.projection.annotations.readOnlyHint = true ∧
    d.untrustedContentHintLocked = true ∧
    hasMutatingOrConsequentialVerb (tokenizeToolName live.projection.name) = false := by
  rcases decideToolInvocation_ok_inv policy reg req live d hOk with
    ⟨_, _, hCaller, _, _, hOrig, _, _, _, _, _, _, _, _, _, _, hRo, hVerb, hTier, hDTier, hLock⟩
  have hAllow : isOriginAllowlisted policy.originPolicy.allowedDomains d.canonicalOrigin = true := by
    unfold canonicalizeOrigin at hOrig
    cases hp : parseCanonicalOrigin policy.originPolicy.allowLoopbackHttpTesting policy.originPolicy.activeCdpPort req.origin with
    | error _ => rw [hp] at hOrig; cases hOrig
    | ok parsed =>
      rw [hp] at hOrig; dsimp only at hOrig
      cases hA : isOriginAllowlisted policy.originPolicy.allowedDomains parsed with
      | false => rw [hA] at hOrig; cases hOrig
      | true =>
        simp only [hA, ↓reduceIte] at hOrig
        injection hOrig with hEq
        subst hEq
        exact hA
  exact ⟨hAllow, hCaller, hDTier, hTier, hRo, hLock, hVerb⟩

/-!
## 10. Monotone `OwaspSecurityMonitor` Admission & Non-Evictable Sentinel Bucketing (`RT2-01`, `RT2-02`, `RT2-36`)
-/

/-- Transport channel governed by `OwaspSecurityMonitor` (`MCP` vs `HTTP`). -/
inductive GuardTransport where
  | mcp
  | http
  deriving DecidableEq, Repr, Inhabited

/-- Sentinel circuit-breaker bucket key for all unallowlisted origin probes (`RT2-02`). -/
def UNALLOWLISTED_CIRCUIT_SENTINEL : String := "__unallowlisted__"

/-- Maps an origin probe to its circuit key: unallowlisted origins collapse to a single
    non-evicting sentinel bucket so attacker origin spraying consumes at most `1` key (`RT2-02`). -/
def resolveCircuitKey (originAllowlisted : Bool) (canonicalOrigin : String) : String :=
  if originAllowlisted then canonicalOrigin else UNALLOWLISTED_CIRCUIT_SENTINEL

/-- Abstract `OwaspSecurityMonitor` state tracking consecutive failures and latched blocks. -/
structure OwaspMonitorState where
  emergencyHalted : Bool
  circuitOpen : Bool
  callerQuarantined : Bool
  tableSaturated : Bool
  consecutiveFailures : UInt32
  deriving DecidableEq, Repr, Inhabited

/-- Passive local read operations (`tools/list`, `resources/read`, etc.) never decrement
    `consecutiveFailures` and never clear latched emergency/circuit/quarantine flags (`RT2-02`). -/
def recordPassiveLocalRead (st : OwaspMonitorState) : OwaspMonitorState :=
  st

/-- Pure scalar OWASP guard admission monitor mirroring `src/verified_kernel/arithmetic_and_tiers.rs::check_owasp_guard_monotone` 1-to-1. -/
def checkOwaspGuardMonotone
    (emergencyHalted callerForbidden callerQuarantined tableSaturated circuitOpen : Bool)
    (rateCount rateLimit consecutiveFailures maxConsecutiveFailures : UInt32) :
    Except KernelErrorClass UInt32 :=
  if emergencyHalted then
    .error .safetyTierBlocked
  else if callerForbidden then
    .error .callerForbidden
  else if callerQuarantined then
    .error .quarantinedPrincipal
  else if tableSaturated || circuitOpen then
    .error .safetyTierBlocked
  else if maxConsecutiveFailures.toNat > 0 && consecutiveFailures.toNat ≥ maxConsecutiveFailures.toNat then
    .error .safetyTierBlocked
  else if rateLimit == 0 || rateCount.toNat ≥ rateLimit.toNat then
    .error .safetyTierBlocked
  else
    .ok (UInt32.ofNat (rateLimit.toNat - rateCount.toNat - 1))

/-- Verified OWASP guard admission witness (`RT2-01`, `RT2-02`, `RT2-36`). -/
structure AdmittedOwaspGuard where
  callerId : CanonicalCallerId
  circuitKey : String
  rateRemaining : UInt32
  consecutiveFailures : UInt32
  deriving DecidableEq, Repr, Inhabited

/-- Pure cross-transport OWASP guard admission monitor mirroring `decide_owasp_guard_admission` 1-to-1. -/
def decideOwaspGuardAdmission
    (_transport : GuardTransport)
    (callerRaw : String)
    (forbiddenRaw : List String)
    (circuitKey : String)
    (emergencyHalted callerQuarantined tableSaturated circuitOpen : Bool)
    (rateCount rateLimit consecutiveFailures maxConsecutiveFailures : UInt32) :
    Except KernelErrorClass AdmittedOwaspGuard := do
  let caller ← canonicalizeCallerId callerRaw
  let forbidden ← canonicalizeForbiddenCallers forbiddenRaw
  if circuitKey.isEmpty then
    .error .canonicalIdInvalid
  else
    let callerForbidden := isCallerInList caller forbidden
    let rateRemaining ← checkOwaspGuardMonotone
      emergencyHalted callerForbidden callerQuarantined tableSaturated circuitOpen
      rateCount rateLimit consecutiveFailures maxConsecutiveFailures
    .ok {
      callerId := caller
      circuitKey := circuitKey
      rateRemaining := rateRemaining
      consecutiveFailures := consecutiveFailures
    }

/-- **Theorem 23 (`owasp_circuit_and_watchdog_monotone_non_evictable`, `RT2-01`, `RT2-02`, `RT2-36`)**:
    1. Passive local reads never decrement `consecutiveFailures` or clear latched flags.
    2. Unallowlisted origin probes collapse to the single sentinel bucket `UNALLOWLISTED_CIRCUIT_SENTINEL`.
    3. Once `emergencyHalted`, `circuitOpen`, `callerQuarantined`, or `tableSaturated` latches,
       `decideOwaspGuardAdmission` rejects fail-closed across BOTH `.mcp` and `.http` transports. -/
theorem owasp_circuit_and_watchdog_monotone_non_evictable :
    (∀ st : OwaspMonitorState,
      (recordPassiveLocalRead st).consecutiveFailures = st.consecutiveFailures ∧
      (recordPassiveLocalRead st).emergencyHalted = st.emergencyHalted ∧
      (recordPassiveLocalRead st).circuitOpen = st.circuitOpen) ∧
    (∀ o₁ o₂ : String,
      resolveCircuitKey false o₁ = UNALLOWLISTED_CIRCUIT_SENTINEL ∧
      resolveCircuitKey false o₁ = resolveCircuitKey false o₂) ∧
    (∀ (tr : GuardTransport) (callerRaw : String) (forbRaw : List String) (ckey : String)
       (em cq ts co : Bool) (rc rl cf mcf : UInt32),
      (em = true ∨ cq = true ∨ ts = true ∨ co = true) →
      ∀ w, decideOwaspGuardAdmission tr callerRaw forbRaw ckey em cq ts co rc rl cf mcf ≠ .ok w) := by
  refine ⟨?_, ?_, ?_⟩
  · intro st; exact ⟨rfl, rfl, rfl⟩
  · intro o₁ o₂; exact ⟨rfl, rfl⟩
  · intro tr callerRaw forbRaw ckey em cq ts co rc rl cf mcf hLatched w hOk
    unfold decideOwaspGuardAdmission at hOk
    cases hc : canonicalizeCallerId callerRaw with
    | error e => simp [hc, Bind.bind, Except.bind] at hOk
    | ok caller =>
      simp only [hc, Bind.bind, Except.bind] at hOk
      cases hf : canonicalizeForbiddenCallers forbRaw with
      | error e => simp [hf] at hOk
      | ok forb =>
        simp only [hf] at hOk
        by_cases hEmpty : ckey.isEmpty = true
        · simp [hEmpty] at hOk
        · simp only [hEmpty, Bool.false_eq_true, ↓reduceIte] at hOk
          have hMonErr : ∃ e, checkOwaspGuardMonotone em (isCallerInList caller forb) cq ts co rc rl cf mcf = .error e := by
            unfold checkOwaspGuardMonotone
            rcases hLatched with rfl | rfl | rfl | rfl
            · exact ⟨.safetyTierBlocked, rfl⟩
            · by_cases hE : em = true
              · exact ⟨.safetyTierBlocked, by simp [hE]⟩
              · by_cases hF : isCallerInList caller forb = true
                · exact ⟨.callerForbidden, by simp [hE, hF]⟩
                · exact ⟨.quarantinedPrincipal, by simp [hE, hF]⟩
            · by_cases hE : em = true
              · exact ⟨.safetyTierBlocked, by simp [hE]⟩
              · by_cases hF : isCallerInList caller forb = true
                · exact ⟨.callerForbidden, by simp [hE, hF]⟩
                · by_cases hQ : cq = true
                  · exact ⟨.quarantinedPrincipal, by simp [hE, hF, hQ]⟩
                  · exact ⟨.safetyTierBlocked, by simp [hE, hF, hQ]⟩
            · by_cases hE : em = true
              · exact ⟨.safetyTierBlocked, by simp [hE]⟩
              · by_cases hF : isCallerInList caller forb = true
                · exact ⟨.callerForbidden, by simp [hE, hF]⟩
                · by_cases hQ : cq = true
                  · exact ⟨.quarantinedPrincipal, by simp [hE, hF, hQ]⟩
                  · exact ⟨.safetyTierBlocked, by simp [hE, hF, hQ]⟩
          rcases hMonErr with ⟨e, hErr⟩
          simp [hErr] at hOk

/-!
## 11. `CanonicalRoutePath` Non-Bypass Percent-Decoding & Classification (`RT2-04`, `RT2-36`)
-/

/-- RFC 3986 §2.3 unreserved byte predicate (`ALPHA / DIGIT / '-' / '.' / '_' / '~'`). -/
def isRfc3986UnreservedByte (b : UInt8) : Bool :=
  let v := b.toNat
  decide ((65 ≤ v ∧ v ≤ 90) ∨ (97 ≤ v ∧ v ≤ 122) ∨ (48 ≤ v ∧ v ≤ 57) ∨
          v = 45 ∨ v = 46 ∨ v = 95 ∨ v = 126)

/-- Hex nibble decoder for `%XX` route decoding. -/
def hexByteToNibble? (b : UInt8) : Option UInt8 :=
  let v := b.toNat
  if 48 ≤ v && v ≤ 57 then some (UInt8.ofNat (v - 48))
  else if 97 ≤ v && v ≤ 102 then some (UInt8.ofNat (v - 87))
  else if 65 ≤ v && v ≤ 70 then some (UInt8.ofNat (v - 55))
  else none

/-- Decodes `%XX` strictly when the decoded byte is RFC 3986 §2.3 unreserved (`RT2-04`).
    Mirrors `src/verified_kernel/arithmetic_and_tiers.rs::decode_unreserved_percent_byte` 1-to-1. -/
def decodeUnreservedPercentByte (hi lo : UInt8) : Option UInt8 :=
  match hexByteToNibble? hi, hexByteToNibble? lo with
  | some h, some l =>
    let decoded := (h <<< 4) ||| l
    if isRfc3986UnreservedByte decoded then some decoded else none
  | _, _ => none

/-- Forbidden raw route bytes (controls, whitespace, `\`, `;`, `?`, `#`). -/
def isForbiddenRouteByte (b : UInt8) : Bool :=
  let v := b.toNat
  v < 0x20 || v == 0x7F || v == 0x20 || v == 0x09 || v == 0x0A || v == 0x0D ||
  v == 0x0C || v == 92 || v == 59 || v == 63 || v == 35

/-- Structurally recursive route byte decoder with explicit fuel (zero `WellFounded.fix`). -/
def decodeRouteBytesAux : Nat → List UInt8 → Except KernelErrorClass (List Char)
  | 0, bs =>
    match bs with
    | [] => .ok []
    | _ :: _ => .error .originInvalid
  | fuel' + 1, bs =>
    match bs with
    | [] => .ok []
    | b :: rest =>
      if isForbiddenRouteByte b then
        .error .originInvalid
      else if b == 37 then
        match rest with
        | hi :: lo :: tail =>
          match decodeUnreservedPercentByte hi lo with
          | none => .error .originInvalid
          | some dec =>
            match decodeRouteBytesAux fuel' tail with
            | .error e => .error e
            | .ok tailChars => .ok (Char.ofNat dec.toNat :: tailChars)
        | _ => .error .originInvalid
      else if b.toNat < 0x80 then
        match decodeRouteBytesAux fuel' rest with
        | .error e => .error e
        | .ok tailChars => .ok (Char.ofNat b.toNat :: tailChars)
      else
        .error .originInvalid

/-- Decodes raw route bytes enforcing RFC 3986 unreserved-only `%XX` and rejecting controls,
    whitespace, `\`, `;`, `?`, `#`, and non-ASCII bytes (`RT2-04`). -/
def decodeRouteBytes (bs : List UInt8) : Except KernelErrorClass (List Char) :=
  decodeRouteBytesAux bs.length bs

/-- Splits a list of characters on `'/'`. -/
def splitOnSlashAux (cur : List Char) : List Char → List (List Char)
  | [] => [cur.reverse]
  | c :: rest =>
    if c == '/' then cur.reverse :: splitOnSlashAux [] rest
    else splitOnSlashAux (c :: cur) rest

def splitOnSlash (xs : List Char) : List (List Char) :=
  splitOnSlashAux [] xs

/-- Checks whether `xs` contains consecutive `'/'` (`"//"`). -/
def containsDoubleSlash : List Char → Bool
  | [] => false
  | [_] => false
  | a :: b :: rest => (a == '/' && b == '/') || containsDoubleSlash (b :: rest)

/-- Strips trailing `'/'` characters from a `List Char`. -/
def trimTrailingSlashes (xs : List Char) : List Char :=
  (xs.reverse.dropWhile (fun c => c == '/')).reverse

/-- ASCII lowercase for `List Char`. -/
def asciiLowerChars (xs : List Char) : List Char :=
  xs.map asciiLowerChar

/-- Checks if `lowerPath` equals `normPrefix` or begins with `normPrefix ++ ['/']`. -/
def matchesLockedPrefix (lowerPath : List Char) (rawPrefix : String) : Bool :=
  let normPrefix := asciiLowerChars (trimTrailingSlashes rawPrefix.toList)
  if normPrefix.isEmpty then false
  else if lowerPath == normPrefix then true
  else
    match stripCharPrefix normPrefix lowerPath with
    | some ('/' :: _) => true
    | _ => false

/-- Verified canonical route path witness (`RT2-04`, `RT2-36`). -/
structure CanonicalRoutePath where
  canonicalPath : String
  isLockedDown : Bool
  deriving DecidableEq, Repr, Inhabited

/-- Pure route canonicalizer and locked-down prefix classifier mirroring
    `src/verified_kernel/decisions.rs::canonicalize_and_classify_route_path` 1-to-1 (`RT2-04`). -/
def canonicalizeAndClassifyRoutePath
    (rawPath : String)
    (lockedDownPrefixes : List String) : Except KernelErrorClass CanonicalRoutePath :=
  let bytes := rawPath.toUTF8.data.toList
  match bytes with
  | [] => .error .originInvalid
  | b0 :: _ =>
    if b0 != 47 then
      .error .originInvalid
    else do
      let decodedChars ← decodeRouteBytes bytes
      let segs := (splitOnSlash decodedChars).drop 1
      if segs.any (fun s => s == ['.'] || s == ['.', '.']) then
        .error .originInvalid
      else if decodedChars.length > 1 && containsDoubleSlash decodedChars then
        .error .originInvalid
      else
        let lowerPath := asciiLowerChars decodedChars
        let isLocked := lockedDownPrefixes.any (matchesLockedPrefix lowerPath)
        .ok {
          canonicalPath := String.mk decodedChars
          isLockedDown := isLocked
        }

private theorem decodeUnreservedPercentByte_ne_percent (hi lo dec : UInt8)
    (hDec : decodeUnreservedPercentByte hi lo = some dec) :
    isRfc3986UnreservedByte dec = true ∧ dec ≠ 47 ∧ dec ≠ 92 ∧ dec ≠ 59 ∧ dec ≠ 37 := by
  unfold decodeUnreservedPercentByte at hDec
  cases hh : hexByteToNibble? hi with
  | none => rw [hh] at hDec; cases hDec
  | some hv =>
    rw [hh] at hDec
    cases hl : hexByteToNibble? lo with
    | none => rw [hl] at hDec; cases hDec
    | some lv =>
      rw [hl] at hDec
      dsimp only at hDec
      by_cases hU : isRfc3986UnreservedByte ((hv <<< 4) ||| lv) = true
      · rw [if_pos hU] at hDec
        injection hDec with hEq
        rw [hEq] at hU
        refine ⟨hU, ?_, ?_, ?_, ?_⟩ <;>
          (intro hBad; rw [hBad] at hU; cases hU)
      · rw [if_neg hU] at hDec; cases hDec

private theorem decodeRouteBytes_no_percent_aux :
    ∀ (fuel : Nat) (bs : List UInt8) (cs : List Char),
      decodeRouteBytesAux fuel bs = .ok cs → '%' ∉ cs
  | 0, [], cs, h => by
    injection h with hEq; subst hEq
    intro hMem; cases hMem
  | 0, _ :: _, _, h => by
    cases h
  | _ + 1, [], cs, h => by
    injection h with hEq; subst hEq
    intro hMem; cases hMem
  | k + 1, b :: rest, cs, h => by
    change (if isForbiddenRouteByte b then Except.error KernelErrorClass.originInvalid
      else if b == 37 then
        match rest with
        | hi :: lo :: tail =>
          match decodeUnreservedPercentByte hi lo with
          | none => Except.error KernelErrorClass.originInvalid
          | some dec =>
            match decodeRouteBytesAux k tail with
            | .error e => .error e
            | .ok tailChars => .ok (Char.ofNat dec.toNat :: tailChars)
        | _ => Except.error KernelErrorClass.originInvalid
      else if b.toNat < 0x80 then
        match decodeRouteBytesAux k rest with
        | .error e => .error e
        | .ok tailChars => .ok (Char.ofNat b.toNat :: tailChars)
      else Except.error KernelErrorClass.originInvalid) = .ok cs at h
    cases hBad : isForbiddenRouteByte b with
    | true => rw [hBad] at h; simp at h
    | false =>
      rw [hBad] at h; simp only [Bool.false_eq_true, ↓reduceIte] at h
      cases hPct : (b == 37) with
      | true =>
        rw [hPct] at h; simp only [↓reduceIte] at h
        cases rest with
        | nil => cases h
        | cons hi rest2 =>
          cases rest2 with
          | nil => cases h
          | cons lo tail =>
            dsimp only at h
            cases hDec : decodeUnreservedPercentByte hi lo with
            | none => rw [hDec] at h; cases h
            | some dec =>
              rw [hDec] at h; dsimp only at h
              cases hTail : decodeRouteBytesAux k tail with
              | error e => rw [hTail] at h; cases h
              | ok tcs =>
                rw [hTail] at h
                injection h with hEq; subst hEq
                have hNotTail := decodeRouteBytes_no_percent_aux k tail tcs hTail
                intro hMem
                rcases List.mem_cons.mp hMem with hHead | hIn
                · have hNe37 := (decodeUnreservedPercentByte_ne_percent hi lo dec hDec).2.2.2.2
                  have hValid : dec.toNat.isValidChar := by
                    unfold Nat.isValidChar
                    have hLt : dec.toNat < 256 := dec.toBitVec.isLt
                    omega
                  have hC : (Char.ofNat dec.toNat).toNat = dec.toNat := by
                    simp [Char.ofNat, Char.ofNatAux, Char.toNat, hValid, UInt32.toNat_ofNat]
                  have hNatEq := congrArg Char.toNat hHead
                  have hPctNat : ('%' : Char).toNat = 37 := rfl
                  have hNat37 : dec.toNat = 37 := by omega
                  exact hNe37 (UInt8.eq_of_toBitVec_eq (BitVec.eq_of_toNat_eq hNat37))
                · exact hNotTail hIn
      | false =>
        rw [hPct] at h; simp only [Bool.false_eq_true, ↓reduceIte] at h
        by_cases hAscii : b.toNat < 0x80
        · rw [if_pos hAscii] at h
          cases hTail : decodeRouteBytesAux k rest with
          | error e => rw [hTail] at h; cases h
          | ok tcs =>
            rw [hTail] at h
            injection h with hEq; subst hEq
            have hNotTail := decodeRouteBytes_no_percent_aux k rest tcs hTail
            intro hMem
            rcases List.mem_cons.mp hMem with hHead | hIn
            · have hValid : b.toNat.isValidChar := by
                unfold Nat.isValidChar; omega
              have hC : (Char.ofNat b.toNat).toNat = b.toNat := by
                simp [Char.ofNat, Char.ofNatAux, Char.toNat, hValid, UInt32.toNat_ofNat]
              have hNatEq := congrArg Char.toNat hHead
              have hPctNat : ('%' : Char).toNat = 37 := rfl
              have hNat37 : b.toNat = 37 := by omega
              have hB : b = 37 := UInt8.eq_of_toBitVec_eq (BitVec.eq_of_toNat_eq hNat37)
              rw [hB] at hPct; cases hPct
            · exact hNotTail hIn
        · rw [if_neg hAscii] at h; cases h

private theorem decodeRouteBytes_no_percent (bs : List UInt8) (cs : List Char)
    (h : decodeRouteBytes bs = .ok cs) : '%' ∉ cs :=
  decodeRouteBytes_no_percent_aux bs.length bs cs h

/-- **Theorem 24 (`canonical_route_path_no_percent_bypass`, `RT2-04`, `RT2-36`)**:
    1. `decodeUnreservedPercentByte` only ever produces RFC 3986 §2.3 unreserved bytes (never `/`, `\`, `;`, `?`, `#`, or `%`).
    2. For any `rawPath` admitted as non-locked-down (`isLockedDown = false`) by
       `canonicalizeAndClassifyRoutePath`, the canonicalized path contains zero `'%'` characters
       (making downstream RFC 3986 percent-decoding an exact no-op) and matches zero prefixes in
       `lockedDownPrefixes` on a segment boundary. -/
theorem canonical_route_path_no_percent_bypass :
    (∀ hi lo dec, decodeUnreservedPercentByte hi lo = some dec →
      isRfc3986UnreservedByte dec = true ∧ dec ≠ 47 ∧ dec ≠ 92 ∧ dec ≠ 59 ∧ dec ≠ 37) ∧
    (∀ (rawPath : String) (prefixes : List String) (cp : CanonicalRoutePath),
      canonicalizeAndClassifyRoutePath rawPath prefixes = .ok cp →
      cp.isLockedDown = false →
      '%' ∉ cp.canonicalPath.toList ∧
      ∀ p ∈ prefixes, matchesLockedPrefix (asciiLowerChars cp.canonicalPath.toList) p = false) := by
  refine ⟨decodeUnreservedPercentByte_ne_percent, ?_⟩
  · intro rawPath prefixes cp hOk hPass
    unfold canonicalizeAndClassifyRoutePath at hOk
    cases hBytes : rawPath.toUTF8.data.toList with
    | nil => rw [hBytes] at hOk; cases hOk
    | cons b0 rest =>
      rw [hBytes] at hOk
      dsimp only at hOk
      by_cases hSlash : (b0 != 47) = true
      · rw [if_pos hSlash] at hOk; cases hOk
      · rw [if_neg hSlash] at hOk
        cases hDec : decodeRouteBytes (b0 :: rest) with
        | error e => simp [hDec, Bind.bind, Except.bind] at hOk
        | ok dcs =>
          simp only [hDec, Bind.bind, Except.bind] at hOk
          by_cases hDot : ((splitOnSlash dcs).drop 1).any (fun s => s == ['.'] || s == ['.', '.']) = true
          · rw [if_pos hDot] at hOk; cases hOk
          · rw [if_neg hDot] at hOk
            by_cases hDbl : (dcs.length > 1 && containsDoubleSlash dcs) = true
            · rw [if_pos hDbl] at hOk; cases hOk
            · rw [if_neg hDbl] at hOk
              injection hOk with hCpEq
              subst hCpEq
              dsimp only at hPass ⊢
              refine ⟨decodeRouteBytes_no_percent _ _ hDec, ?_⟩
              intro p hMem
              cases hm : matchesLockedPrefix (asciiLowerChars dcs) p with
              | false => exact hm
              | true =>
                have hAny : prefixes.any (matchesLockedPrefix (asciiLowerChars dcs)) = true :=
                  List.any_eq_true.mpr ⟨p, hMem, hm⟩
                rw [hAny] at hPass
                cases hPass

/-- Pure zero-glue tool invocation kernel monitor mirroring `src/verified_kernel/decisions.rs::decide_tool_invocation`
    1-to-1 for `OracleMain` execution (`RT2-38`). -/
def decideToolInvocationOracleKernel
    (callerRaw : String)
    (forbiddenRaw : List String)
    (reqOrigRaw pinOrigRaw liveOrigRaw : String)
    (toolName expHex pinHex liveHex : String)
    (pinnedNavEpoch liveNavEpoch : UInt64)
    (sourceKind : ToolSourceKind)
    (readOnlyHint consequentialHint debugging : Bool)
    (annotationAutosubmit : Option Bool)
    (includeDebuggingTools readOnlyOnlyMvp enableAp2GatedSales hasVerifiedAp2Settlement : Bool) :
    Except KernelErrorClass (CanonicalOrigin × String × UInt64 × KernelSafetyTier) := do
  let caller ← canonicalizeCallerId callerRaw
  let forbidden ← canonicalizeForbiddenCallers forbiddenRaw
  let reqOrig ← parseCanonicalOrigin true none reqOrigRaw
  let pinOrig ← parseCanonicalOrigin true none pinOrigRaw
  let liveOrig ← parseCanonicalOrigin true none liveOrigRaw
  if !isValidHex64 expHex || !isValidHex64 pinHex || !isValidHex64 liveHex then
    .error .canonicalIdInvalid
  else if isCallerInList caller forbidden then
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
    let tier := classifySafetyTierFields
      toolName sourceKind readOnlyHint consequentialHint annotationAutosubmit
    if readOnlyOnlyMvp && tier != .readOnly then
      .error .safetyTierBlocked
    else if tier == .consequentialMandateGated && (!enableAp2GatedSales || !hasVerifiedAp2Settlement) then
      .error .safetyTierBlocked
    else
      .ok (reqOrig, toolName, liveNavEpoch, tier)

end WebMcpKernel.ToolAndOriginGuard
