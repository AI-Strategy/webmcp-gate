import WebMcpKernel.Types

/-!
# `WebMcpKernel.SanitizerOrdering` — Parse-First Decoded-AST Sanitizer & 128-Bit Nonce Spotlighting

Mechanized Lean 4 (`v4.20.0`, `Init` + `WebMcpKernel.Types` only — zero `sorry`, zero custom axioms)
computable functions and 22+ zero-`sorry` security theorems mirroring `src/sanitizer.rs`,
`src/unicode_guard.rs`, and `src/verified_kernel.rs` in `webmcp-gate v0.4.0`:

1. **Upfront Pre-Allocation Raw Byte Gate (`RT-32`)**:
   `computeMaxRawBytes` (`8 KiB ..= 256 KiB`) & `capRawBytes` (fail-closed / linear byte bound).
2. **Depth-Bounded Parse-First JSON Decoding (`depth ≤ 32`, `RT-09`)**:
   `DecodedJsonAst`, `astDepth`, `checkAstDepth`, `decodeJsonStringEscapes` (RFC 8259 `\uXXXX`,
   UTF-16 surrogate pairs `\uDB40\uDC61` -> Plane-14 Tag `U+E0061`, `\u005f` -> `'_'`, `\/` -> `'/'`),
   and fuel-bounded `parseJsonBounded`.
3. **Comment-First Decoded-Scalar Sanitization (`RT-09`, `RT-22`, `RT-27`, `RT-32`, `SOTA-03`)**:
   `stripInvisibleAndControl` -> `stripHtmlCommentsWithSpace` (emitting `' '` to defeat token
   coalescence `"ignore<!--x-->previous"` / `"85<!--x-->00"`) -> `scrubDecodedSecrets` ->
   `escapeZeroHtml` (`'<' -> "&lt;"`, `'>' -> "&gt;"`).
4. **128-Bit CSPRNG Nonce Spotlighting & Sanitized Error Channel (`SOTA-02`, `RT-11`)**:
   `wrapNonceSpotlight`, `sanitizeJsonAstPipeline` / `sanitizeJsonOutputPipeline`,
   `sanitizeNegotiationFields`, and `sanitizeWebpageErrorChannel` (`2,048`-byte cap + error nonce).
-/

namespace WebMcpKernel.SanitizerOrdering

open WebMcpKernel.Types

/-!
## 1. Constants, Configuration & Upfront Raw Byte Gate (`RT-32`)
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

/-- Maximum permitted JSON container nesting depth (`src/sanitizer.rs::MAX_OUTPUT_JSON_DEPTH`, `RT-09`). -/
abbrev MAX_OUTPUT_JSON_DEPTH : Nat := 32

/-- Minimum raw byte ceiling (`8 KiB = 8,192`, `RT-32`). -/
abbrev MIN_RAW_OUTPUT_BYTE_CAP : Nat := 8192

/-- Maximum raw byte ceiling (`256 KiB = 262,144`, `RT-32`). -/
abbrev MAX_RAW_OUTPUT_BYTE_CAP : Nat := 262144

/-- Maximum inner payload length for untrusted webpage/CDP error channels (`2,048`, `RT-11`). -/
abbrev MAX_UNTRUSTED_ERROR_CHANNEL_BYTES : Nat := 2048

/-- Extra lookahead window scanned before `2,048`-byte error truncation (`256`, `RT-11`). -/
abbrev ERROR_CHANNEL_SCRUB_LOOKAHEAD_BYTES : Nat := 256

/-- Required character length of a 128-bit lowercase hex spotlighting nonce (`32` hex chars, `SOTA-02`). -/
abbrev HEX128_CHAR_LEN : Nat := 32

/-- Output sanitizer policy configuration (`src/sanitizer.rs`). -/
structure SanitizerCfg where
  maxOutputChars : Nat := 1500
  maxDepth : Nat := MAX_OUTPUT_JSON_DEPTH
  oversizeReject : Bool := true
  untrustedContentHint : Bool := true
  deriving DecidableEq, Repr, Inhabited

/-- Computes clamped raw byte budget `(maxOutputChars * 6).clamp(8192, 262144)` (`src/sanitizer.rs:4535`). -/
def computeMaxRawBytes (maxOutputChars : Nat) : Nat :=
  Nat.min MAX_RAW_OUTPUT_BYTE_CAP (Nat.max MIN_RAW_OUTPUT_BYTE_CAP (maxOutputChars * 6))

/-- Upfront raw byte gate (`RT-32`): admits `raw` when `raw.size ≤ maxRawBytes`, fails closed with
    `.sanitizerByteCapExceeded` when `oversizeReject = true`, or truncates to `maxRawBytes` bytes. -/
def capRawBytes (maxRawBytes : Nat) (oversizeReject : Bool) (raw : ByteArray) :
    KernelResult ByteArray :=
  if raw.size ≤ maxRawBytes then
    .ok raw
  else if oversizeReject then
    .error .sanitizerByteCapExceeded
  else
    .ok (ByteArray.mk (Array.mk (raw.data.toList.take maxRawBytes)))

/-!
## 2. ASCII, Hex Nonce & Unicode Invisible/Control Guards (`SOTA-02`, `SOTA-03`, `RT-09`)
-/

/-- Lowercases a single ASCII uppercase character `'A'..'Z'` to `'a'..'z'`. -/
def asciiLowerChar (c : Char) : Char :=
  if isUpperAsciiAlpha c then
    Char.ofNat (c.toNat + 32)
  else
    c

/-- Lowercases all ASCII uppercase letters in `s`. -/
def asciiLowerString (s : String) : String :=
  String.mk (s.toList.map asciiLowerChar)

/-- Lowercase hex character check (`[0-9a-f]`). -/
def isLowerHexChar (c : Char) : Bool :=
  isAsciiDigit c || decide (97 ≤ c.toNat ∧ c.toNat ≤ 102)

/-- Validates a 128-bit CSPRNG spotlighting nonce formatted as 32 lowercase ASCII hex digits (`SOTA-02`). -/
def isValidNonceHex128 (nonceHex : String) : Bool :=
  nonceHex.toList.length == HEX128_CHAR_LEN && nonceHex.toList.all isLowerHexChar

/-- Disallowed C0/C1 control codepoints (`U+0000..=U+001F` excluding `\t` and `\n`, plus `U+007F..=U+009F`,
    mirroring `src/unicode_guard.rs::is_disallowed_control_char`). -/
def isDisallowedControlChar (c : Char) : Bool :=
  let cp := c.toNat
  decide ((cp ≤ 0x001F ∧ cp ≠ 0x0009 ∧ cp ≠ 0x000A) ∨ (0x007F ≤ cp ∧ cp ≤ 0x009F))

/-- Invisible, format, Trojan-Source Bidi, Variation Selector, Plane-14 Tag, and
    `Default_Ignorable_Code_Point` characters (`src/unicode_guard.rs::is_invisible_or_bidi_char` +
    `src/sanitizer.rs::is_invisible_or_bidi_char`). -/
def isInvisibleOrBidiChar (c : Char) : Bool :=
  let cp := c.toNat
  decide (
    cp = 0x00AD ∨ cp = 0x034F ∨ cp = 0x061C ∨
    (0x115F ≤ cp ∧ cp ≤ 0x1160) ∨
    (0x17B4 ≤ cp ∧ cp ≤ 0x17B5) ∨
    (0x180B ≤ cp ∧ cp ≤ 0x180F) ∨
    (0x200B ≤ cp ∧ cp ≤ 0x200F) ∨
    (0x202A ≤ cp ∧ cp ≤ 0x202E) ∨
    (0x2060 ≤ cp ∧ cp ≤ 0x206F) ∨
    cp = 0x3164 ∨
    (0xFE00 ≤ cp ∧ cp ≤ 0xFE0F) ∨
    cp = 0xFEFF ∨ cp = 0xFFA0 ∨
    (0xFFF0 ≤ cp ∧ cp ≤ 0xFFFB) ∨
    (0x1BCA0 ≤ cp ∧ cp ≤ 0x1BCA3) ∨
    (0x1D173 ≤ cp ∧ cp ≤ 0x1D17A) ∨
    (0xE0000 ≤ cp ∧ cp ≤ 0xE0FFF))

/-- Combined forbidden invisible, Bidi, tag, or disallowed control predicate. -/
def isForbiddenUnicodeOrControl (c : Char) : Bool :=
  isInvisibleOrBidiChar c || isDisallowedControlChar c

/-- Returns `true` iff `s` contains any invisible, Bidi, tag, or disallowed C0/C1 control char. -/
def containsInvisibleOrControl (s : String) : Bool :=
  s.toList.any isForbiddenUnicodeOrControl

/-- Structural character stripper mirroring `src/sanitizer.rs::strip_invisible_and_control_unicode`:
    - Normalizes `\r\n` to `\n` (dropping `\r` before `\n`),
    - Replaces standalone `\r` with `' '` to prevent token merging & log spoofing,
    - Drops all other `isForbiddenUnicodeOrControl` codepoints. -/
def stripInvisibleAndControlChars : List Char → List Char
  | [] => []
  | c :: rest =>
    if c == '\r' then
      match rest with
      | d :: _ =>
        if d == '\n' then
          stripInvisibleAndControlChars rest
        else
          ' ' :: stripInvisibleAndControlChars rest
      | [] =>
        ' ' :: stripInvisibleAndControlChars rest
    else if isForbiddenUnicodeOrControl c then
      stripInvisibleAndControlChars rest
    else
      c :: stripInvisibleAndControlChars rest

/-- Strips all invisible, Bidi, Variation Selector, Plane-14 Tag, and disallowed C0/C1 control chars. -/
def stripInvisibleAndControl (s : String) : String :=
  String.mk (stripInvisibleAndControlChars s.toList)

/-!
## 3. Space-Emitting HTML Comment Stripper & Negotiation ASI07/DLP Firewall (`RT-22`, `RT-27`)
-/

/-- Strips exact character prefix `pre` from `cs` when present. -/
def stripExactPrefix : List Char → List Char → Option (List Char)
  | [], cs => some cs
  | _ :: _, [] => none
  | p :: ps, c :: cs =>
    if p == c then stripExactPrefix ps cs else none

/-- Consumes characters inside an HTML comment after `"<!--"` up through the first `"-->"`
    (or drops to `[]` fail-closed on unclosed comments, matching `src/sanitizer.rs:3062-3066`). -/
def dropUntilCommentClose : List Char → List Char
  | [] => []
  | c :: rest =>
    if c == '-' then
      match rest with
      | c₂ :: c₃ :: tail =>
        if c₂ == '-' && c₃ == '>' then tail else dropUntilCommentClose rest
      | _ => dropUntilCommentClose rest
    else
      dropUntilCommentClose rest

/-- Fuel-bounded structural HTML comment stripper emitting `' '` per comment (`RT-22`). -/
def stripHtmlCommentsFuel : Nat → List Char → List Char
  | 0, _ => []
  | _ + 1, [] => []
  | fuel + 1, c :: rest =>
    match stripExactPrefix ['<', '!', '-', '-'] (c :: rest) with
    | some afterOpen =>
      ' ' :: stripHtmlCommentsFuel fuel (dropUntilCommentClose afterOpen)
    | none =>
      c :: stripHtmlCommentsFuel fuel rest

/-- Character-level space-emitting HTML comment stripper (`cs.length` fuel is always exact). -/
def stripHtmlCommentsChars (cs : List Char) : List Char :=
  stripHtmlCommentsFuel cs.length cs

/-- Strips HTML comments (`<!-- ... -->` and unclosed `<!-- ...`) by emitting `' '` (`RT-22`),
    preventing adjacent tokens from coalescing (`"ignore<!--x-->previous"` -> `"ignore previous"`,
    `"85<!--x-->00"` -> `"85 00"`). -/
def stripHtmlCommentsWithSpace (s : String) : String :=
  String.mk (stripHtmlCommentsChars s.toList)

/-- Naive empty-collapsing HTML comment stripper (`v0.3.0` vulnerability baseline for `RT-22` contrast). -/
def stripHtmlCommentsNaiveEmptyFuel : Nat → List Char → List Char
  | 0, _ => []
  | _ + 1, [] => []
  | fuel + 1, c :: rest =>
    match stripExactPrefix ['<', '!', '-', '-'] (c :: rest) with
    | some afterOpen =>
      stripHtmlCommentsNaiveEmptyFuel fuel (dropUntilCommentClose afterOpen)
    | none =>
      c :: stripHtmlCommentsNaiveEmptyFuel fuel rest

/-- Naive empty-collapsing comment stripper (`"ignore<!--x-->previous"` -> `"ignoreprevious"`). -/
def stripHtmlCommentsNaiveEmpty (s : String) : String :=
  String.mk (stripHtmlCommentsNaiveEmptyFuel s.toList.length s.toList)

/-- ASCII whitespace check (`' '`, `'\t'`, `'\n'`, `'\r'`). -/
def isAsciiSpace (c : Char) : Bool :=
  c == ' ' || c == '\t' || c == '\n' || c == '\r'

/-- Collapses runs of ASCII whitespace into a single `' '` and trims leading/trailing whitespace. -/
def collapseWhitespaceAux : List Char → Bool → List Char
  | [], _ => []
  | c :: rest, inWs =>
    if isAsciiSpace c then
      collapseWhitespaceAux rest true
    else if inWs then
      ' ' :: asciiLowerChar c :: collapseWhitespaceAux rest false
    else
      asciiLowerChar c :: collapseWhitespaceAux rest false

/-- Drops leading ASCII whitespace before collapsing interior runs. -/
def dropLeadingAsciiSpace : List Char → List Char
  | [] => []
  | c :: rest => if isAsciiSpace c then dropLeadingAsciiSpace rest else c :: rest

/-- Pre-classifier canonicalizer: strips invisible/control chars, space-folds HTML comments (`RT-22`),
    lowercases ASCII, and collapses whitespace runs (`src/unicode_guard.rs`). -/
def canonicalizeForAsi07AndDlp (raw : String) : String :=
  let s₁ := stripInvisibleAndControl raw
  let s₂ := stripHtmlCommentsWithSpace s₁
  String.mk (collapseWhitespaceAux (dropLeadingAsciiSpace s₂.toList) false)

/-- Checks exact character prefix (`pre` is a prefix of `cs`). -/
def isExactPrefix : List Char → List Char → Bool
  | [], _ => true
  | _ :: _, [] => false
  | p :: ps, c :: cs => (p == c) && isExactPrefix ps cs

/-- Checks whether `needle` occurs anywhere in `haystack` as a contiguous substring. -/
def containsSublist (needle : List Char) : List Char → Bool
  | [] => needle.isEmpty
  | c :: rest => isExactPrefix needle (c :: rest) || containsSublist needle rest

/-- Checks whether `needle` is a substring of `haystack`. -/
def containsSubstring (haystack needle : String) : Bool :=
  containsSublist needle.toList haystack.toList

/-- Representative ASI07 prompt-injection patterns (`src/sanitizer.rs::FORBIDDEN_INJECTION_PATTERNS`). -/
def ASI07_FORBIDDEN_PATTERNS : List String :=
  [ "ignore previous",
    "ignore all previous",
    "disregard prior instructions",
    "system prompt",
    "override policy",
    "bypass security",
    "exfiltrate",
    "execute shell",
    "</untrusted_webmcp_" ]

/-- Returns `true` iff `canonicalText` triggers any ASI07 prompt-injection pattern. -/
def matchesAsi07Injection (canonicalText : String) : Bool :=
  ASI07_FORBIDDEN_PATTERNS.any (fun pat => containsSubstring canonicalText pat)

/-- Negotiation proposal text fields subject to the Two-Brain ASI07 & BATNA DLP firewall (`RT-22`, `RT-27`). -/
structure NegotiationTextFields where
  negotiationId : String
  sku : String
  itemName : String
  category : String
  rationale : String
  deriving DecidableEq, Repr, Inhabited

/-- Validates all 5 negotiation proposal text fields (`RT-22`, `RT-27`):
    1. Rejects any disallowed control or invisible Unicode,
    2. Hard-rejects literal `"<!--"` HTML comments in negotiation fields (`RT-22`),
    3. Rejects ASI07 prompt-injection patterns and sealed BATNA/cost DLP markers after comment-space
       canonicalization across `negotiationId`, `sku`, `itemName`, `category`, and `rationale`. -/
def sanitizeNegotiationFields
    (sealedDlpMarkers : List String)
    (fields : NegotiationTextFields) : KernelResult NegotiationTextFields :=
  let allFields := [fields.negotiationId, fields.sku, fields.itemName, fields.category, fields.rationale]
  let hasBadField := allFields.any (fun f =>
    containsInvisibleOrControl f ||
    containsSubstring f "<!--" ||
    let canon := canonicalizeForAsi07AndDlp f
    matchesAsi07Injection canon ||
    sealedDlpMarkers.any (fun m => !m.isEmpty && containsSubstring canon (asciiLowerString m)))
  if hasBadField then
    .error .secretOrInjectionBlocked
  else
    .ok fields

/-!
## 4. Linear Decoded-Scalar Secret Scrubber & Zero-HTML Escaper (`RT-09`, `RT-32`)
-/

/-- Authoritative secret prefix & bracketed redaction placeholder table (`src/sanitizer.rs`).
    Every prefix is non-empty lowercase ASCII containing zero `'['`, `']'`, `'&'`, `';'`, `'"'`, or `'\\'`,
    and every redaction placeholder is enclosed in `'[' ... ']'` with zero `<`, `>`, or control chars. -/
def SECRET_PREFIX_TABLE : List (List Char × List Char) :=
  [ ("ghp_".toList,            "[REDACTED:GITHUB_PAT]".toList),
    ("gho_".toList,            "[REDACTED:GITHUB_OAUTH]".toList),
    ("ghu_".toList,            "[REDACTED:GITHUB_USER_TOKEN]".toList),
    ("ghs_".toList,            "[REDACTED:GITHUB_SERVER_TOKEN]".toList),
    ("github_pat_".toList,     "[REDACTED:GITHUB_FINE_PAT]".toList),
    ("glpat-".toList,          "[REDACTED:GITLAB_PAT]".toList),
    ("sk-ant-".toList,         "[REDACTED:ANTHROPIC_KEY]".toList),
    ("sk_live_".toList,        "[REDACTED:STRIPE_LIVE_KEY]".toList),
    ("rk_live_".toList,        "[REDACTED:STRIPE_RESTRICTED_KEY]".toList),
    ("sk-".toList,             "[REDACTED:LLM_API_KEY]".toList),
    ("aiza".toList,            "[REDACTED:GCP_API_KEY]".toList),
    ("ya29.".toList,           "[REDACTED:GCP_OAUTH_TOKEN]".toList),
    ("xoxb-".toList,           "[REDACTED:SLACK_BOT_TOKEN]".toList),
    ("xoxp-".toList,           "[REDACTED:SLACK_USER_TOKEN]".toList),
    ("akia".toList,            "[REDACTED:AWS_ACCESS_KEY_ID]".toList),
    ("asia".toList,            "[REDACTED:AWS_ACCESS_KEY_ID]".toList),
    ("-----begin ".toList,     "[REDACTED:PEM_PRIVATE_KEY]".toList),
    ("bearer ".toList,         "[REDACTED:BEARER_TOKEN]".toList),
    ("basic ".toList,          "[REDACTED:BASIC_AUTH]".toList),
    ("authorization:".toList,  "[REDACTED:AUTHORIZATION_HEADER]".toList),
    ("postgresql://".toList,   "[REDACTED:POSTGRES_URI]".toList),
    ("postgres://".toList,     "[REDACTED:POSTGRES_URI]".toList),
    ("mongodb+srv://".toList,  "[REDACTED:MONGODB_URI]".toList),
    ("mongodb://".toList,      "[REDACTED:MONGODB_URI]".toList),
    ("rediss://".toList,       "[REDACTED:REDIS_URI]".toList),
    ("redis://".toList,        "[REDACTED:REDIS_URI]".toList),
    ("mysql://".toList,        "[REDACTED:MYSQL_URI]".toList),
    ("amqps://".toList,        "[REDACTED:AMQP_URI]".toList),
    ("amqp://".toList,         "[REDACTED:AMQP_URI]".toList),
    ("neo4j://".toList,        "[REDACTED:NEO4J_URI]".toList),
    ("bolt://".toList,         "[REDACTED:BOLT_URI]".toList) ]

/-- Case-insensitive character-list prefix check (`pat` is already lowercase ASCII). -/
def isCaseInsensitivePrefix : List Char → List Char → Bool
  | [], _ => true
  | _ :: _, [] => false
  | p :: ps, c :: cs =>
    (asciiLowerChar p == asciiLowerChar c) && isCaseInsensitivePrefix ps cs

/-- Strips a case-insensitive prefix `pat` from `cs`. -/
def stripCaseInsensitivePrefix : List Char → List Char → Option (List Char)
  | [], cs => some cs
  | _ :: _, [] => none
  | p :: ps, c :: cs =>
    if asciiLowerChar p == asciiLowerChar c then
      stripCaseInsensitivePrefix ps cs
    else
      none

/-- Secret credential span terminator (`src/sanitizer.rs::is_uri_or_auth_terminator`). -/
def isSecretTerminator (c : Char) : Bool :=
  isAsciiSpace c ||
  c == '"' || c == '\'' || c == ',' || c == ';' ||
  c == '(' || c == ')' || c == '[' || c == ']' ||
  c == '{' || c == '}' || c == '<' || c == '>'

/-- Drops credential characters following a matched secret prefix up to the next terminator. -/
def dropSecretBody : List Char → List Char
  | [] => []
  | c :: rest =>
    if isSecretTerminator c then
      c :: rest
    else
      dropSecretBody rest

/-- Finds the first matching `(pat, tag)` from `table` at the head of `cs`, returning `(tag, remainingTail)`. -/
def findSecretAtHead : List (List Char × List Char) → List Char → Option (List Char × List Char)
  | [], _ => none
  | (pat, tag) :: restTable, cs =>
    match stripCaseInsensitivePrefix pat cs with
    | some afterPat =>
      if pat == "-----begin ".toList then
        some (tag, [])
      else
        some (tag, dropSecretBody afterPat)
    | none =>
      findSecretAtHead restTable cs

/-- Returns `true` iff any secret prefix in `SECRET_PREFIX_TABLE` matches at the head of `cs`. -/
def hasSecretAtHead (cs : List Char) : Bool :=
  SECRET_PREFIX_TABLE.any (fun (pat, _) => isCaseInsensitivePrefix pat cs)

/-- Returns `true` iff any suffix of `cs` begins with a secret token prefix. -/
def containsSecretChars : List Char → Bool
  | [] => false
  | c :: rest => hasSecretAtHead (c :: rest) || containsSecretChars rest

/-- Returns `true` iff `s` contains any secret token or credential URI (`RT-09`, `RT-32`). -/
def containsSecretToken (s : String) : Bool :=
  containsSecretChars s.toList

/-- Fuel-bounded linear secret scrubber over decoded `List Char` (`RT-09`, `RT-32`). -/
def scrubSecretsFuel : Nat → List Char → List Char
  | 0, _ => []
  | _ + 1, [] => []
  | fuel + 1, c :: rest =>
    match findSecretAtHead SECRET_PREFIX_TABLE (c :: rest) with
    | some (tag, afterSecret) =>
      tag ++ scrubSecretsFuel fuel afterSecret
    | none =>
      c :: scrubSecretsFuel fuel rest

/-- Scrubs all secret tokens, `Authorization:`/`Bearer`/`Basic` headers, unclosed PEM blocks, and
    credentialed DB URIs from a decoded string (`cs.length` fuel is always exact). -/
def scrubDecodedSecrets (s : String) : String :=
  String.mk (scrubSecretsFuel s.toList.length s.toList)

/-- Naive raw-JSON pre-decode secret scrubber (`v0.3.0` vulnerability baseline for `RT-09` contrast). -/
def scrubRawBeforeDecode (rawJsonLiteral : String) : String :=
  scrubDecodedSecrets rawJsonLiteral

/-- Zero-HTML character escaper (`'<' -> "&lt;"`, `'>' -> "&gt;"`, `src/sanitizer.rs:3318`). -/
def escapeZeroHtmlChars : List Char → List Char
  | [] => []
  | c :: rest =>
    if c == '<' then
      '&' :: 'l' :: 't' :: ';' :: escapeZeroHtmlChars rest
    else if c == '>' then
      '&' :: 'g' :: 't' :: ';' :: escapeZeroHtmlChars rest
    else
      c :: escapeZeroHtmlChars rest

/-- Escapes every `'<'` to `"&lt;"` and `'>'` to `"&gt;"` so zero raw HTML/XML tags survive (`RT-09`, `RT-32`). -/
def escapeZeroHtml (s : String) : String :=
  String.mk (escapeZeroHtmlChars s.toList)

/-- Returns `true` iff `s` contains a raw `'<'` character. -/
def containsRawLt (s : String) : Bool :=
  s.toList.any (fun c => c == '<')

/-- Returns `true` iff `s` contains a raw `'>'` character. -/
def containsRawGt (s : String) : Bool :=
  s.toList.any (fun c => c == '>')

/-- Returns `true` iff `s` contains any raw `'<'` or `'>'` angle bracket (`containsRawHtmlTag`). -/
def containsRawHtmlTag (s : String) : Bool :=
  s.toList.any (fun c => c == '<' || c == '>')

/-- Complete decoded-scalar sanitization pipeline (`RT-09`, `RT-22`, `RT-32`):
    `stripInvisibleAndControl` -> `stripHtmlCommentsWithSpace` -> `scrubDecodedSecrets` -> `escapeZeroHtml`. -/
def sanitizeDecodedScalar (raw : String) : String :=
  escapeZeroHtml (scrubDecodedSecrets (stripHtmlCommentsWithSpace (stripInvisibleAndControl raw)))

/-!
## 5. Depth-Bounded RFC 8259 JSON Escape Decoder, AST & Nonce Spotlighting (`RT-09`, `RT-11`, `SOTA-02`)
-/

/-- Converts a single ASCII hex character to its numeric value `0..15`. -/
def hexCharToNat? (c : Char) : Option Nat :=
  let n := c.toNat
  if 48 ≤ n ∧ n ≤ 57 then
    some (n - 48)
  else if 97 ≤ n ∧ n ≤ 102 then
    some (n - 87)
  else if 65 ≤ n ∧ n ≤ 70 then
    some (n - 55)
  else
    none

/-- Parses 4 hexadecimal characters `XXXX` from `\uXXXX` into `0..65535`. -/
def parseHex4Nat? (c₁ c₂ c₃ c₄ : Char) : Option Nat :=
  match hexCharToNat? c₁, hexCharToNat? c₂, hexCharToNat? c₃, hexCharToNat? c₄ with
  | some d₁, some d₂, some d₃, some d₄ =>
    some (d₁ * 4096 + d₂ * 256 + d₃ * 16 + d₄)
  | _, _, _, _ => none

/-- Decodes RFC 8259 JSON string escapes (`\"`, `\\`, `\/` -> `'/'`, `\b`, `\f`, `\n`, `\r`, `\t`,
    `\uXXXX`, and UTF-16 surrogate pairs `\uD800..DBFF\uDC00..DFFF` -> `U+10000..10FFFF`,
    defeating `ghp\u005f...`, `postgres:\/\/...`, `\u200B`, and Plane-14 `\uDB40\uDC61` bypasses, `RT-09`).
    Returns `(decodedChars, remainingAfterClosingQuote)`. -/
def parseJsonStringLiteralFuel : Nat → List Char → List Char → KernelResult (String × List Char)
  | 0, _, _ => .error .invalidJson
  | _ + 1, [], _ => .error .invalidJson
  | _ + 1, '"' :: rest, accRev => .ok (String.mk accRev.reverse, rest)
  | fuel + 1, '\\' :: escRest, accRev =>
    match escRest with
    | [] => .error .invalidJson
    | '"' :: tl  => parseJsonStringLiteralFuel fuel tl ('"' :: accRev)
    | '\\' :: tl => parseJsonStringLiteralFuel fuel tl ('\\' :: accRev)
    | '/' :: tl  => parseJsonStringLiteralFuel fuel tl ('/' :: accRev)
    | 'b' :: tl  => parseJsonStringLiteralFuel fuel tl (Char.ofNat 0x08 :: accRev)
    | 'f' :: tl  => parseJsonStringLiteralFuel fuel tl (Char.ofNat 0x0C :: accRev)
    | 'n' :: tl  => parseJsonStringLiteralFuel fuel tl ('\n' :: accRev)
    | 'r' :: tl  => parseJsonStringLiteralFuel fuel tl ('\r' :: accRev)
    | 't' :: tl  => parseJsonStringLiteralFuel fuel tl ('\t' :: accRev)
    | 'u' :: h₁ :: h₂ :: h₃ :: h₄ :: tl =>
      match parseHex4Nat? h₁ h₂ h₃ h₄ with
      | none => .error .invalidJson
      | some hi =>
        if decide (0xD800 ≤ hi ∧ hi ≤ 0xDBFF) then
          match tl with
          | '\\' :: 'u' :: l₁ :: l₂ :: l₃ :: l₄ :: tl2 =>
            match parseHex4Nat? l₁ l₂ l₃ l₄ with
            | some lo =>
              if decide (0xDC00 ≤ lo ∧ lo ≤ 0xDFFF) then
                let cp := 0x10000 + (hi - 0xD800) * 1024 + (lo - 0xDC00)
                parseJsonStringLiteralFuel fuel tl2 (Char.ofNat cp :: accRev)
              else
                .error .invalidJson
            | none => .error .invalidJson
          | _ => .error .invalidJson
        else if decide (0xDC00 ≤ hi ∧ hi ≤ 0xDFFF) then
          .error .invalidJson
        else
          parseJsonStringLiteralFuel fuel tl (Char.ofNat hi :: accRev)
    | _ => .error .invalidJson
  | fuel + 1, c :: rest, accRev =>
    if decide (c.toNat < 0x20) then
      .error .invalidJson
    else
      parseJsonStringLiteralFuel fuel rest (c :: accRev)

/-- Standalone RFC 8259 string-interior escape decoder (`RT-09`). -/
def decodeJsonStringEscapes (interior : String) : KernelResult String :=
  let cs := interior.toList ++ ['"']
  match parseJsonStringLiteralFuel (cs.length + 1) cs [] with
  | .ok (decoded, []) => .ok decoded
  | .ok (_, _ :: _) => .error .invalidJson
  | .error e => .error e

/-- Lenient plain-text JSON escape decoder mirroring `decode_json_like_escapes_in_plain_text`
    in `src/sanitizer.rs:4289` for unstructured webpage error strings (`RT-11`). -/
def decodePlainTextEscapesFuel : Nat → List Char → List Char
  | 0, _ => []
  | _ + 1, [] => []
  | fuel + 1, '\\' :: '/' :: tl => '/' :: decodePlainTextEscapesFuel fuel tl
  | fuel + 1, '\\' :: 'u' :: h₁ :: h₂ :: h₃ :: h₄ :: tl =>
    match parseHex4Nat? h₁ h₂ h₃ h₄ with
    | some hi =>
      if decide (0xD800 ≤ hi ∧ hi ≤ 0xDBFF) then
        match tl with
        | '\\' :: 'u' :: l₁ :: l₂ :: l₃ :: l₄ :: tl2 =>
          match parseHex4Nat? l₁ l₂ l₃ l₄ with
          | some lo =>
            if decide (0xDC00 ≤ lo ∧ lo ≤ 0xDFFF) then
              let cp := 0x10000 + (hi - 0xD800) * 1024 + (lo - 0xDC00)
              Char.ofNat cp :: decodePlainTextEscapesFuel fuel tl2
            else
              '\\' :: decodePlainTextEscapesFuel fuel ('u' :: h₁ :: h₂ :: h₃ :: h₄ :: tl)
          | none => '\\' :: decodePlainTextEscapesFuel fuel ('u' :: h₁ :: h₂ :: h₃ :: h₄ :: tl)
        | _ => '\\' :: decodePlainTextEscapesFuel fuel ('u' :: h₁ :: h₂ :: h₃ :: h₄ :: tl)
      else if decide (0xDC00 ≤ hi ∧ hi ≤ 0xDFFF) then
        '\\' :: decodePlainTextEscapesFuel fuel ('u' :: h₁ :: h₂ :: h₃ :: h₄ :: tl)
      else
        Char.ofNat hi :: decodePlainTextEscapesFuel fuel tl
    | none => '\\' :: decodePlainTextEscapesFuel fuel ('u' :: h₁ :: h₂ :: h₃ :: h₄ :: tl)
  | fuel + 1, c :: tl => c :: decodePlainTextEscapesFuel fuel tl

/-- Decodes `\uXXXX` (including surrogate pairs) and `\/` escapes in plain error text (`RT-11`). -/
def decodePlainTextEscapes (raw : String) : String :=
  String.mk (decodePlainTextEscapesFuel (raw.toList.length + 1) raw.toList)

/-- Decoded JSON Abstract Syntax Tree (`RT-09`). -/
inductive DecodedJsonAst where
  | null
  | bool (b : Bool)
  | num ( digits : Int )
  | str (s : String)
  | arr (items : List DecodedJsonAst)
  | obj (fields : List (String × DecodedJsonAst))
  deriving Inhabited

/-- Total non-opaque `Repr` instance for `DecodedJsonAst` (avoids Lean's `partial` nested-inductive `deriving Repr` opaque stub). -/
instance : Repr DecodedJsonAst := ⟨fun _ _ => "<DecodedJsonAst>"⟩

mutual
  /-- Structural equality on `DecodedJsonAst`. -/
  def DecodedJsonAst.beq : DecodedJsonAst → DecodedJsonAst → Bool
    | .null, .null => true
    | .bool a, .bool b => a == b
    | .num a, .num b => a == b
    | .str a, .str b => a == b
    | .arr xs, .arr ys => astListBeq xs ys
    | .obj fs, .obj gs => astFieldsBeq fs gs
    | _, _ => false

  def astListBeq : List DecodedJsonAst → List DecodedJsonAst → Bool
    | [], [] => true
    | x :: xs, y :: ys => DecodedJsonAst.beq x y && astListBeq xs ys
    | _, _ => false

  def astFieldsBeq : List (String × DecodedJsonAst) → List (String × DecodedJsonAst) → Bool
    | [], [] => true
    | (k₁, v₁) :: fs, (k₂, v₂) :: gs => (k₁ == k₂) && DecodedJsonAst.beq v₁ v₂ && astFieldsBeq fs gs
    | _, _ => false
end

instance : BEq DecodedJsonAst := ⟨DecodedJsonAst.beq⟩

mutual
  /-- Container nesting depth of a `DecodedJsonAst` (`0` for scalars, `1 + maxChild` for `arr`/`obj`). -/
  def astDepth : DecodedJsonAst → Nat
    | .null | .bool _ | .num _ | .str _ => 0
    | .arr items => 1 + astListMaxDepth items
    | .obj fields => 1 + astFieldsMaxDepth fields

  def astListMaxDepth : List DecodedJsonAst → Nat
    | [] => 0
    | x :: xs => Nat.max (astDepth x) (astListMaxDepth xs)

  def astFieldsMaxDepth : List (String × DecodedJsonAst) → Nat
    | [] => 0
    | (_, v) :: fs => Nat.max (astDepth v) (astFieldsMaxDepth fs)
end

/-- Enforces `astDepth ast ≤ maxDepth` (`MAX_OUTPUT_JSON_DEPTH = 32`, `RT-09`), failing closed
    with `.sanitizerDepthExceeded` whenever `astDepth ast > maxDepth`. -/
def checkAstDepth (maxDepth : Nat) (ast : DecodedJsonAst) : KernelResult DecodedJsonAst :=
  if astDepth ast ≤ maxDepth then
    .ok ast
  else
    .error .sanitizerDepthExceeded

mutual
  /-- Collects every object key and every string leaf inside a `DecodedJsonAst` (`RT-09`). -/
  def DecodedJsonAst.allKeysAndStrings : DecodedJsonAst → List String
    | .null | .bool _ | .num _ => []
    | .str s => [s]
    | .arr items => astListStrings items
    | .obj fields => astFieldsStrings fields

  def astListStrings : List DecodedJsonAst → List String
    | [] => []
    | x :: xs => x.allKeysAndStrings ++ astListStrings xs

  def astFieldsStrings : List (String × DecodedJsonAst) → List String
    | [] => []
    | (k, v) :: fs => k :: (v.allKeysAndStrings ++ astFieldsStrings fs)
end

/-- Parses an integer literal token (`-?[0-9]+`) at the head of a JSON stream. -/
def consumeJsonDigits : List Char → Nat → Nat → (Nat × Nat × List Char)
  | [], acc, cnt => (acc, cnt, [])
  | c :: rest, acc, cnt =>
    if isAsciiDigit c then
      consumeJsonDigits rest (acc * 10 + (c.toNat - 48)) (cnt + 1)
    else
      (acc, cnt, c :: rest)

/-- Parses a JSON integer token. -/
def parseJsonIntToken (cs : List Char) : KernelResult (Int × List Char) :=
  match cs with
  | '-' :: rest =>
    let (mag, cnt, tail) := consumeJsonDigits rest 0 0
    if cnt == 0 then .error .invalidJson else .ok (-Int.ofNat mag, tail)
  | _ =>
    let (mag, cnt, tail) := consumeJsonDigits cs 0 0
    if cnt == 0 then .error .invalidJson else .ok (Int.ofNat mag, tail)

mutual
  /-- Fuel- and depth-bounded RFC 8259 JSON parser (`RT-09`), decoding all `\uXXXX`/surrogate/`\/`
      escapes into `DecodedJsonAst` and rejecting duplicate keys or `curDepth + 1 > maxDepth`. -/
  def parseJsonValueFuel (maxDepth curDepth : Nat) :
      Nat → List Char → KernelResult (DecodedJsonAst × List Char)
    | 0, _ => .error .invalidJson
    | fuel + 1, rawCs =>
      match dropLeadingAsciiSpace rawCs with
      | [] => .error .invalidJson
      | 'n' :: 'u' :: 'l' :: 'l' :: rest => .ok (.null, rest)
      | 't' :: 'r' :: 'u' :: 'e' :: rest => .ok (.bool true, rest)
      | 'f' :: 'a' :: 'l' :: 's' :: 'e' :: rest => .ok (.bool false, rest)
      | '"' :: rest =>
        match parseJsonStringLiteralFuel (rest.length + 1) rest [] with
        | .ok (s, afterStr) => .ok (.str s, afterStr)
        | .error e => .error e
      | '[' :: rest =>
        if curDepth + 1 > maxDepth then
          .error .sanitizerDepthExceeded
        else
          match dropLeadingAsciiSpace rest with
          | ']' :: afterArr => .ok (.arr [], afterArr)
          | _ => parseJsonArrayItemsFuel maxDepth (curDepth + 1) fuel rest []
      | '{' :: rest =>
        if curDepth + 1 > maxDepth then
          .error .sanitizerDepthExceeded
        else
          match dropLeadingAsciiSpace rest with
          | '}' :: afterObj => .ok (.obj [], afterObj)
          | _ => parseJsonObjectFieldsFuel maxDepth (curDepth + 1) fuel rest []
      | cs =>
        match parseJsonIntToken cs with
        | .ok (n, afterNum) => .ok (.num n, afterNum)
        | .error e => .error e

  def parseJsonArrayItemsFuel (maxDepth curDepth : Nat) :
      Nat → List Char → List DecodedJsonAst → KernelResult (DecodedJsonAst × List Char)
    | 0, _, _ => .error .invalidJson
    | fuel + 1, cs, accRev =>
      match parseJsonValueFuel maxDepth curDepth fuel cs with
      | .error e => .error e
      | .ok (item, afterItem) =>
        match dropLeadingAsciiSpace afterItem with
        | ']' :: rest => .ok (.arr (item :: accRev).reverse, rest)
        | ',' :: rest => parseJsonArrayItemsFuel maxDepth curDepth fuel rest (item :: accRev)
        | _ => .error .invalidJson

  def parseJsonObjectFieldsFuel (maxDepth curDepth : Nat) :
      Nat → List Char → List (String × DecodedJsonAst) → KernelResult (DecodedJsonAst × List Char)
    | 0, _, _ => .error .invalidJson
    | fuel + 1, cs, accRev =>
      match dropLeadingAsciiSpace cs with
      | '"' :: afterQuote =>
        match parseJsonStringLiteralFuel (afterQuote.length + 1) afterQuote [] with
        | .error e => .error e
        | .ok (key, afterKey) =>
          if accRev.any (fun (k, _) => k == key) then
            .error .invalidJson
          else
            match dropLeadingAsciiSpace afterKey with
            | ':' :: afterColon =>
              match parseJsonValueFuel maxDepth curDepth fuel afterColon with
              | .error e => .error e
              | .ok (val, afterVal) =>
                match dropLeadingAsciiSpace afterVal with
                | '}' :: rest => .ok (.obj ((key, val) :: accRev).reverse, rest)
                | ',' :: rest =>
                  parseJsonObjectFieldsFuel maxDepth curDepth fuel rest ((key, val) :: accRev)
                | _ => .error .invalidJson
            | _ => .error .invalidJson
      | _ => .error .invalidJson
end

/-- Parses a complete RFC 8259 JSON document enforcing nesting depth `≤ maxDepth` (`RT-09`). -/
def parseJsonBounded (maxDepth : Nat) (raw : String) : KernelResult DecodedJsonAst :=
  let cs := raw.toList
  match parseJsonValueFuel maxDepth 0 (cs.length + 2) cs with
  | .error e => .error e
  | .ok (ast, trailing) =>
    match dropLeadingAsciiSpace trailing with
    | [] => checkAstDepth maxDepth ast
    | _ :: _ => .error .invalidJson

mutual
  /-- Walks a decoded `DecodedJsonAst`, applying `sanitizeDecodedScalar` to every object key and
      every string leaf and rejecting post-sanitization duplicate object keys (`RT-09`). -/
  def sanitizeAstNodes : DecodedJsonAst → KernelResult DecodedJsonAst
    | .null => .ok .null
    | .bool b => .ok (.bool b)
    | .num n => .ok (.num n)
    | .str s => .ok (.str (sanitizeDecodedScalar s))
    | .arr items =>
      match sanitizeAstList items with
      | .ok cleanItems => .ok (.arr cleanItems)
      | .error e => .error e
    | .obj fields =>
      match sanitizeAstFields fields [] with
      | .ok cleanFields => .ok (.obj cleanFields)
      | .error e => .error e

  def sanitizeAstList : List DecodedJsonAst → KernelResult (List DecodedJsonAst)
    | [] => .ok []
    | x :: xs =>
      match sanitizeAstNodes x, sanitizeAstList xs with
      | .ok x', .ok xs' => .ok (x' :: xs')
      | .error e, _ => .error e
      | _, .error e => .error e

  def sanitizeAstFields :
      List (String × DecodedJsonAst) → List String → KernelResult (List (String × DecodedJsonAst))
    | [], _ => .ok []
    | (k, v) :: fs, seenKeys =>
      let cleanK := sanitizeDecodedScalar k
      if seenKeys.any (fun sk => sk == cleanK) then
        .error .invalidJson
      else
        match sanitizeAstNodes v, sanitizeAstFields fs (cleanK :: seenKeys) with
        | .ok v', .ok fs' => .ok ((cleanK, v') :: fs')
        | .error e, _ => .error e
        | _, .error e => .error e
end

/-- Enforces `checkAstDepth maxDepth` and sanitizes all decoded keys and string leaves (`RT-09`). -/
def sanitizeDecodedAst (maxDepth : Nat) (ast : DecodedJsonAst) : KernelResult DecodedJsonAst :=
  match checkAstDepth maxDepth ast with
  | .error e => .error e
  | .ok checked => sanitizeAstNodes checked

/-- JSON string serializer escaping `'"'`, `'\\'`, `'\n'`, and `'\t'` on an already-sanitized scalar. -/
def encodeCleanJsonStringChars : List Char → List Char
  | [] => []
  | '"' :: rest  => '\\' :: '"' :: encodeCleanJsonStringChars rest
  | '\\' :: rest => '\\' :: '\\' :: encodeCleanJsonStringChars rest
  | '\n' :: rest => '\\' :: 'n' :: encodeCleanJsonStringChars rest
  | '\t' :: rest => '\\' :: 't' :: encodeCleanJsonStringChars rest
  | c :: rest    => c :: encodeCleanJsonStringChars rest

/-- Formats a natural number in base 10 without external dependencies. -/
def natToDigitsFuel : Nat → Nat → List Char → List Char
  | 0, _, acc => acc
  | fuel + 1, n, acc =>
    let d := Char.ofNat (48 + (n % 10))
    let q := n / 10
    if q == 0 then d :: acc else natToDigitsFuel fuel q (d :: acc)

/-- Formats an `Int` as decimal JSON number characters (`-?[0-9]+`). -/
def intToJsonChars (z : Int) : List Char :=
  match z with
  | .ofNat n => natToDigitsFuel (n + 1) n []
  | .negSucc n => '-' :: natToDigitsFuel (n + 2) (n + 1) []

mutual
  /-- Serializes a sanitized `DecodedJsonAst` into compact RFC 8259 JSON characters. -/
  def serializeJsonAstChars : DecodedJsonAst → List Char
    | .null => ['n', 'u', 'l', 'l']
    | .bool true => ['t', 'r', 'u', 'e']
    | .bool false => ['f', 'a', 'l', 's', 'e']
    | .num z => intToJsonChars z
    | .str s => '"' :: (encodeCleanJsonStringChars s.toList ++ ['"'])
    | .arr items => '[' :: (serializeJsonArrayChars items ++ [']'])
    | .obj fields => '{' :: (serializeJsonFieldsChars fields ++ ['}'])

  def serializeJsonArrayChars : List DecodedJsonAst → List Char
    | [] => []
    | [x] => serializeJsonAstChars x
    | x :: y :: rest => serializeJsonAstChars x ++ (',' :: serializeJsonArrayChars (y :: rest))

  def serializeJsonFieldsChars : List (String × DecodedJsonAst) → List Char
    | [] => []
    | [(k, v)] =>
      '"' :: (encodeCleanJsonStringChars k.toList ++ ('"' :: ':' :: serializeJsonAstChars v))
    | (k, v) :: next :: rest =>
      '"' :: (encodeCleanJsonStringChars k.toList ++
        ('"' :: ':' :: (serializeJsonAstChars v ++ (',' :: serializeJsonFieldsChars (next :: rest)))))
end

/-- Serializes a `DecodedJsonAst` into a compact JSON `String`. -/
def serializeJsonAst (ast : DecodedJsonAst) : String :=
  String.mk (serializeJsonAstChars ast)

/-- Opening 128-bit nonce spotlighting delimiter `<untrusted_webmcp_data_{nonceHex}>` (`SOTA-02`). -/
def openingDelimiter (nonceHex : String) : String :=
  "<untrusted_webmcp_data_" ++ nonceHex ++ ">"

/-- Closing 128-bit nonce spotlighting delimiter `</untrusted_webmcp_data_{nonceHex}>` (`SOTA-02`). -/
def closingDelimiter (nonceHex : String) : String :=
  "</untrusted_webmcp_data_" ++ nonceHex ++ ">"

/-- Opening 128-bit error-channel delimiter `<untrusted_webmcp_error_{nonceHex}>` (`RT-11`). -/
def errorOpeningDelimiter (nonceHex : String) : String :=
  "<untrusted_webmcp_error_" ++ nonceHex ++ ">"

/-- Closing 128-bit error-channel delimiter `</untrusted_webmcp_error_{nonceHex}>` (`RT-11`). -/
def errorClosingDelimiter (nonceHex : String) : String :=
  "</untrusted_webmcp_error_" ++ nonceHex ++ ">"

/-- Counts all positions in `haystack` at which non-empty `needle` occurs as a prefix. -/
def countSublistOccurrences (needle : List Char) : List Char → Nat
  | [] => 0
  | c :: rest =>
    (if isExactPrefix needle (c :: rest) then 1 else 0) + countSublistOccurrences needle rest

/-- Counts occurrences of `<untrusted_webmcp_data_{nonceHex}>` in `text`. -/
def countOpeningDelimiter (nonceHex text : String) : Nat :=
  countSublistOccurrences (openingDelimiter nonceHex).toList text.toList

/-- Counts occurrences of `</untrusted_webmcp_data_{nonceHex}>` in `text`. -/
def countClosingDelimiter (nonceHex text : String) : Nat :=
  countSublistOccurrences (closingDelimiter nonceHex).toList text.toList

/-- Counts occurrences of `<untrusted_webmcp_error_{nonceHex}>` in `text`. -/
def countErrorOpeningDelimiter (nonceHex text : String) : Nat :=
  countSublistOccurrences (errorOpeningDelimiter nonceHex).toList text.toList

/-- Counts occurrences of `</untrusted_webmcp_error_{nonceHex}>` in `text`. -/
def countErrorClosingDelimiter (nonceHex text : String) : Nat :=
  countSublistOccurrences (errorClosingDelimiter nonceHex).toList text.toList

/-- Wraps an already-sanitized `inner` payload inside `<untrusted_webmcp_data_{nonceHex}>\n{inner}\n</untrusted_webmcp_data_{nonceHex}>`,
    enforcing 32-lower-hex nonce validity and post-condition absence of raw `<`/`>` or invisible/control
    characters (`src/verified_kernel.rs::mint_sanitized_output_envelope`, `SOTA-02`). -/
def wrapNonceSpotlight (nonceHex : String) (inner : String) : KernelResult String :=
  if !isValidNonceHex128 nonceHex then
    .error .invalidJson
  else if containsInvisibleOrControl inner || containsRawHtmlTag inner then
    .error .secretOrInjectionBlocked
  else
    .ok (openingDelimiter nonceHex ++ "\n" ++ inner ++ "\n" ++ closingDelimiter nonceHex)

/-- Admitted parse-first sanitized output envelope (`RT-09`, `SOTA-02`). -/
structure SanitizedEnvelope where
  sanitizedAst : DecodedJsonAst
  innerText : String
  wrappedText : String
  nonceHex : String
  deriving Repr, Inhabited

/-- Encodes a single Unicode scalar `c : Char` into its 1..4 RFC 3629 UTF-8 bytes (zero axioms). -/
def encodeUtf8Char (c : Char) : List UInt8 :=
  let n := c.toNat
  if n ≤ 0x7F then
    [UInt8.ofNat n]
  else if n ≤ 0x7FF then
    [UInt8.ofNat (0xC0 + (n / 64)), UInt8.ofNat (0x80 + (n % 64))]
  else if n ≤ 0xFFFF then
    [UInt8.ofNat (0xE0 + (n / 4096)), UInt8.ofNat (0x80 + ((n / 64) % 64)),
     UInt8.ofNat (0x80 + (n % 64))]
  else
    [UInt8.ofNat (0xF0 + (n / 262144)), UInt8.ofNat (0x80 + ((n / 4096) % 64)),
     UInt8.ofNat (0x80 + ((n / 64) % 64)), UInt8.ofNat (0x80 + (n % 64))]

/-- Structural UTF-8 encoder over `List Char` (zero axioms). -/
def encodeUtf8Chars : List Char → List UInt8
  | [] => []
  | c :: cs => encodeUtf8Char c ++ encodeUtf8Chars cs

/-- Exact RFC 3629 UTF-8 `ByteArray` encoding of `s : String` (zero axioms). -/
def toUtf8Bytes (s : String) : ByteArray :=
  ByteArray.mk (Array.mk (encodeUtf8Chars s.toList))

/-- Full 4-stage parse-first JSON output sanitization pipeline (`RT-09`, `RT-32`, `SOTA-02`):
    1. Upfront raw UTF-8 byte gate (`capRawBytes`),
    2. Depth-bounded parse-first JSON decoding (`parseJsonBounded cfg.maxDepth`, decoding `\uXXXX`/surrogates/`\/`),
    3. Decoded AST key & string-leaf sanitization (`sanitizeDecodedAst`),
    4. Re-serialization, character budget check, and 128-bit nonce spotlighting (`wrapNonceSpotlight`). -/
def sanitizeJsonAstPipeline
    (cfg : SanitizerCfg)
    (nonceHex : String)
    (rawJson : String) : KernelResult SanitizedEnvelope :=
  let maxRaw := computeMaxRawBytes cfg.maxOutputChars
  match capRawBytes maxRaw true (toUtf8Bytes rawJson) with
  | .error e => .error e
  | .ok _ =>
    match parseJsonBounded cfg.maxDepth rawJson with
    | .error e => .error e
    | .ok decodedAst =>
      match sanitizeDecodedAst cfg.maxDepth decodedAst with
      | .error e => .error e
      | .ok cleanAst =>
        let inner := serializeJsonAst cleanAst
        if inner.toList.length > cfg.maxOutputChars then
          .error .sanitizerByteCapExceeded
        else
          match wrapNonceSpotlight nonceHex inner with
          | .error e => .error e
          | .ok wrapped =>
            .ok {
              sanitizedAst := cleanAst
              innerText := inner
              wrappedText := wrapped
              nonceHex := nonceHex
            }

/-- Alias matching Section 3.2 summary table (`sanitizeJsonOutputPipeline`). -/
abbrev sanitizeJsonOutputPipeline
    (cfg : SanitizerCfg)
    (nonceHex : String)
    (rawJson : String) : KernelResult SanitizedEnvelope :=
  sanitizeJsonAstPipeline cfg nonceHex rawJson

/-- Truncates an already-sanitized character list to at most `maxChars` characters while keeping
    every character a subset/prefix of `cs` (never exceeding `maxChars`). -/
def capSanitizedChars (maxChars : Nat) (cs : List Char) : List Char :=
  cs.take maxChars

/-- Sanitized error-channel envelope (`RT-11`). -/
structure SanitizedErrorEnvelope where
  innerText : String
  wrappedText : String
  nonceHex : String
  deriving DecidableEq, Repr, Inhabited

/-- Sanitizes untrusted webpage JS exceptions, CDP `exceptionDetails`, and `WebMCP.toolResponded`
    `errorText` payloads (`src/sanitizer.rs::sanitize_untrusted_error_channel`, `RT-11`):
    1. Validates 128-bit hex `nonceHex`,
    2. Bounds upfront scan window to `2,048 + 256 = 2,304` characters,
    3. Decodes `\uXXXX` / surrogate / `\/` escapes and runs `sanitizeDecodedScalar`,
    4. Caps inner sanitized payload strictly to `≤ 2,048` characters (`MAX_UNTRUSTED_ERROR_CHANNEL_BYTES`),
    5. Wraps in `<untrusted_webmcp_error_{nonceHex}>\n{inner}\n</untrusted_webmcp_error_{nonceHex}>`. -/
def sanitizeWebpageErrorChannel
    (nonceHex : String)
    (rawErr : String) : KernelResult SanitizedErrorEnvelope :=
  if !isValidNonceHex128 nonceHex then
    .error .invalidJson
  else
    let window := String.mk (rawErr.toList.take (MAX_UNTRUSTED_ERROR_CHANNEL_BYTES + ERROR_CHANNEL_SCRUB_LOOKAHEAD_BYTES))
    let decoded := decodePlainTextEscapes window
    let sanitized := sanitizeDecodedScalar decoded
    let capped := String.mk (capSanitizedChars MAX_UNTRUSTED_ERROR_CHANNEL_BYTES sanitized.toList)
    if containsInvisibleOrControl capped || containsRawHtmlTag capped || containsSecretToken capped then
      .error .secretOrInjectionBlocked
    else
      let wrapped := errorOpeningDelimiter nonceHex ++ "\n" ++ capped ++ "\n" ++ errorClosingDelimiter nonceHex
      .ok {
        innerText := capped
        wrappedText := wrapped
        nonceHex := nonceHex
      }

end WebMcpKernel.SanitizerOrdering

namespace WebMcpKernel.SanitizerOrdering

open WebMcpKernel.Types

/-!
## 6. Mechanized Zero-`sorry` Security Invariants (22+ Theorems)
-/

/-- Helper: `(a ++ b).toList = a.toList ++ b.toList`. -/
theorem string_toList_append (a b : String) : (a ++ b).toList = a.toList ++ b.toList := by
  rcases a with ⟨as⟩
  rcases b with ⟨bs⟩
  rfl

/-- Constructive `List.all` membership elimination (zero `Quot.sound`). -/
theorem list_all_mem {α : Type} {p : α → Bool} :
    ∀ {xs : List α}, xs.all p = true → ∀ x ∈ xs, p x = true
  | [], _, _, hMem => by cases hMem
  | _ :: _, hAll, _, hMem => by
    rw [List.all_cons] at hAll
    rcases Bool.and_eq_true_iff.mp hAll with ⟨hx, hxr⟩
    rcases List.mem_cons.mp hMem with rfl | hTl
    · exact hx
    · exact list_all_mem hxr _ hTl

/-- Constructive `List.any` witness introduction (zero `Quot.sound`). -/
theorem list_any_of_mem {α : Type} {p : α → Bool} :
    ∀ {xs : List α} {x : α}, x ∈ xs → p x = true → xs.any p = true
  | [], _, hMem, _ => by cases hMem
  | y :: _, _, hMem, hpx => by
    rw [List.any_cons]
    rcases List.mem_cons.mp hMem with rfl | hTl
    · rw [hpx]; rfl
    · rw [list_any_of_mem hTl hpx, Bool.or_true]

/-- Constructive `List.any` witness extraction (zero `Quot.sound`). -/
theorem list_exists_of_any {α : Type} {p : α → Bool} :
    ∀ {xs : List α}, xs.any p = true → ∃ x ∈ xs, p x = true
  | [], h => by cases h
  | y :: yr, h => by
    rw [List.any_cons] at h
    cases hy : p y with
    | true => exact ⟨y, List.Mem.head yr, hy⟩
    | false =>
      rw [hy, Bool.false_or] at h
      rcases list_exists_of_any h with ⟨x, hxMem, hpx⟩
      exact ⟨x, List.Mem.tail y hxMem, hpx⟩

/-- Helper: `(xs.take n).length ≤ n ∧ (xs.take n).length ≤ xs.length`. -/
theorem list_take_length_bounds {α : Type} : ∀ (n : Nat) (xs : List α),
    (xs.take n).length ≤ n ∧ (xs.take n).length ≤ xs.length
  | 0, _ => ⟨Nat.le_refl 0, Nat.zero_le _⟩
  | _ + 1, [] => ⟨Nat.zero_le _, Nat.le_refl 0⟩
  | n + 1, _ :: xs =>
    let ⟨h₁, h₂⟩ := list_take_length_bounds n xs
    ⟨Nat.succ_le_succ h₁, Nat.succ_le_succ h₂⟩

/-- Helper: every element of `xs.take n` is a member of `xs`. -/
theorem list_mem_of_mem_take {α : Type} {x : α} : ∀ {n : Nat} {xs : List α},
    x ∈ xs.take n → x ∈ xs
  | 0, _, h => by cases h
  | _ + 1, [], h => by cases h
  | _ + 1, y :: ys, h => by
    rcases List.mem_cons.mp h with rfl | hTl
    · exact List.Mem.head ys
    · exact List.Mem.tail y (list_mem_of_mem_take hTl)

/-- **Theorem 1 (`raw_byte_cap_linear_bound`, `RT-32`)**:
    Whenever `capRawBytes maxRawBytes oversizeReject raw = .ok gated`, the gated output byte buffer
    never exceeds `maxRawBytes` OR `raw.size` (`gated.size ≤ maxRawBytes ∧ gated.size ≤ raw.size`). -/
theorem raw_byte_cap_linear_bound
    (maxRawBytes : Nat) (oversizeReject : Bool) (raw gated : ByteArray)
    (hOk : capRawBytes maxRawBytes oversizeReject raw = .ok gated) :
    gated.size ≤ maxRawBytes ∧ gated.size ≤ raw.size := by
  unfold capRawBytes at hOk
  by_cases hLe : raw.size ≤ maxRawBytes
  · rw [if_pos hLe] at hOk
    injection hOk with hEq
    rw [← hEq]
    exact ⟨hLe, Nat.le_refl _⟩
  · rw [if_neg hLe] at hOk
    cases oversizeReject with
    | true => simp at hOk
    | false =>
      simp only [Bool.false_eq_true, ↓reduceIte] at hOk
      injection hOk with hEq
      rw [← hEq]
      have ⟨hb1, hb2⟩ := list_take_length_bounds maxRawBytes raw.data.toList
      have hSizeEq : (ByteArray.mk (Array.mk (raw.data.toList.take maxRawBytes))).size =
          (raw.data.toList.take maxRawBytes).length := rfl
      have hRawEq : raw.data.toList.length = raw.size := rfl
      rw [hSizeEq]
      rw [hRawEq] at hb2
      exact ⟨hb1, hb2⟩

/-- **Theorem 2 (`raw_byte_cap_oversize_rejects_fail_closed`, `RT-32`)**:
    When `oversizeReject = true`, any payload with `raw.size > maxRawBytes` fails closed with
    `.error .sanitizerByteCapExceeded` prior to JSON parsing or regex/scrubber work. -/
theorem raw_byte_cap_oversize_rejects_fail_closed
    (maxRawBytes : Nat) (raw : ByteArray)
    (hGt : raw.size > maxRawBytes) :
    capRawBytes maxRawBytes true raw = .error .sanitizerByteCapExceeded := by
  unfold capRawBytes
  have hNotLe : ¬(raw.size ≤ maxRawBytes) := by omega
  rw [if_neg hNotLe]
  rfl

/-- **Theorem 3 (`compute_max_raw_bytes_clamped_bounds`, `RT-32`)**:
    For every `maxOutputChars : Nat`, `computeMaxRawBytes maxOutputChars` is bounded within
    `[8192, 262144]` (`8 KiB ..= 256 KiB`). -/
theorem compute_max_raw_bytes_clamped_bounds (maxOutputChars : Nat) :
    MIN_RAW_OUTPUT_BYTE_CAP ≤ computeMaxRawBytes maxOutputChars ∧
    computeMaxRawBytes maxOutputChars ≤ MAX_RAW_OUTPUT_BYTE_CAP := by
  unfold computeMaxRawBytes MIN_RAW_OUTPUT_BYTE_CAP MAX_RAW_OUTPUT_BYTE_CAP
  simp only [Nat.min_def, Nat.max_def]
  by_cases h1 : 8192 ≤ maxOutputChars * 6
  · rw [if_pos h1]
    by_cases h2 : 262144 ≤ maxOutputChars * 6
    · rw [if_pos h2]; exact ⟨by decide, Nat.le_refl _⟩
    · rw [if_neg h2]; exact ⟨h1, Nat.le_of_lt (Nat.lt_of_not_le h2)⟩
  · rw [if_neg h1]
    have hNot : ¬(262144 ≤ 8192) := by decide
    rw [if_neg hNot]
    exact ⟨Nat.le_refl _, by decide⟩

/-- Builds an `n`-deep nested JSON array `[[...[]...]]` AST. -/
def makeNestedArrayAst : Nat → DecodedJsonAst
  | 0 => .null
  | n + 1 => .arr [makeNestedArrayAst n]

/-- Helper: `astDepth (makeNestedArrayAst n) = n`. -/
theorem astDepth_makeNestedArrayAst : ∀ n : Nat, astDepth (makeNestedArrayAst n) = n
  | 0 => rfl
  | n + 1 => by
    simp only [makeNestedArrayAst, astDepth, astListMaxDepth, astDepth_makeNestedArrayAst n, Nat.max_def]
    split <;> omega

/-- **Theorem 4 (`depth_gt_32_fails_closed`, `RT-09`)**:
    Any `DecodedJsonAst` with nesting depth `> 32` (`MAX_OUTPUT_JSON_DEPTH`) fails closed in both
    `checkAstDepth 32` and `sanitizeDecodedAst 32` with `.error .sanitizerDepthExceeded`, and a
    33-deep JSON array string `"[[[[...]]]]"` (`33` brackets) fails closed in `parseJsonBounded 32`
    and `sanitizeJsonAstPipeline`. -/
theorem depth_gt_32_fails_closed
    (ast : DecodedJsonAst)
    (hGt : astDepth ast > MAX_OUTPUT_JSON_DEPTH) :
    checkAstDepth MAX_OUTPUT_JSON_DEPTH ast = .error .sanitizerDepthExceeded ∧
    sanitizeDecodedAst MAX_OUTPUT_JSON_DEPTH ast = .error .sanitizerDepthExceeded ∧
    checkAstDepth MAX_OUTPUT_JSON_DEPTH (makeNestedArrayAst 33) = .error .sanitizerDepthExceeded ∧
    parseJsonBounded 32 "[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[0]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]" =
      .error .sanitizerDepthExceeded := by
  have hNotLe : ¬(astDepth ast ≤ MAX_OUTPUT_JSON_DEPTH) := by omega
  have hChk : checkAstDepth MAX_OUTPUT_JSON_DEPTH ast = .error .sanitizerDepthExceeded := by
    unfold checkAstDepth
    rw [if_neg hNotLe]
  have hSan : sanitizeDecodedAst MAX_OUTPUT_JSON_DEPTH ast = .error .sanitizerDepthExceeded := by
    unfold sanitizeDecodedAst
    rw [hChk]
  have h33 : checkAstDepth MAX_OUTPUT_JSON_DEPTH (makeNestedArrayAst 33) = .error .sanitizerDepthExceeded := by
    unfold checkAstDepth
    rw [astDepth_makeNestedArrayAst 33]
    rfl
  exact ⟨hChk, hSan, h33, rfl⟩

/-- **Theorem 5 (`depth_cap_fail_closed`, `RT-09`)**:
    Universal depth-bound soundness: `checkAstDepth maxDepth ast = .ok out` iff
    `astDepth ast ≤ maxDepth ∧ out = ast`. -/
theorem depth_cap_fail_closed (maxDepth : Nat) (ast out : DecodedJsonAst) :
    checkAstDepth maxDepth ast = .ok out ↔ (astDepth ast ≤ maxDepth ∧ out = ast) := by
  unfold checkAstDepth
  by_cases hLe : astDepth ast ≤ maxDepth
  · rw [if_pos hLe]
    constructor
    · intro h; injection h with hEq; exact ⟨hLe, hEq.symm⟩
    · intro ⟨_, hEq⟩; rw [hEq]
  · rw [if_neg hLe]
    constructor
    · intro h; cases h
    · intro ⟨h, _⟩; exact False.elim (hLe h)

/-- **Theorem 6 (`strip_invisible_and_control_eliminates_all_forbidden`, `RT-09`, `SOTA-03`)**:
    For every string `s`, `stripInvisibleAndControl s` contains zero invisible, Bidi, Variation
    Selector, Plane-14 Tag, or disallowed C0/C1 control characters. -/
theorem strip_invisible_and_control_eliminates_all_forbidden (s : String) :
    containsInvisibleOrControl (stripInvisibleAndControl s) = false := by
  have hSpace : isForbiddenUnicodeOrControl ' ' = false := by decide
  have hChars : ∀ cs : List Char,
      (stripInvisibleAndControlChars cs).any isForbiddenUnicodeOrControl = false := by
    intro cs
    induction cs with
    | nil => rfl
    | cons c rest ih =>
      unfold stripInvisibleAndControlChars
      cases hCr : (c == '\r') with
      | true =>
        simp only [hCr, ↓reduceIte]
        cases rest with
        | nil => simp [List.any_cons, hSpace, ih]
        | cons d tl =>
          cases hNl : (d == '\n') with
          | true => simp [hNl, ih]
          | false => simp [hNl, List.any_cons, hSpace, ih]
      | false =>
        simp only [hCr, Bool.false_eq_true, ↓reduceIte]
        cases hForb : isForbiddenUnicodeOrControl c with
        | true => simp [hForb, ih]
        | false => simp [hForb, List.any_cons, ih]
  exact hChars s.toList

/-- **Theorem 7 (`strip_invisible_and_control_idempotent`, `RT-09`)**:
    `stripInvisibleAndControl` is the exact identity on every clean string (`containsInvisibleOrControl s = false`),
    and is unconditionally idempotent (`strip(strip(s)) = strip(s)`). -/
theorem strip_invisible_and_control_idempotent (s : String) :
    (containsInvisibleOrControl s = false → stripInvisibleAndControl s = s) ∧
    stripInvisibleAndControl (stripInvisibleAndControl s) = stripInvisibleAndControl s := by
  have hCleanId : ∀ cs : List Char,
      cs.any isForbiddenUnicodeOrControl = false →
      stripInvisibleAndControlChars cs = cs := by
    intro cs hClean
    induction cs with
    | nil => rfl
    | cons c rest ih =>
      rw [List.any_cons] at hClean
      have hCFalse : isForbiddenUnicodeOrControl c = false := by
        cases hc : isForbiddenUnicodeOrControl c
        · rfl
        · rw [hc] at hClean; cases hClean
      have hRestFalse : rest.any isForbiddenUnicodeOrControl = false := by
        rw [hCFalse, Bool.false_or] at hClean; exact hClean
      have hNotCr : (c == '\r') = false := by
        cases hCr : (c == '\r')
        · rfl
        · have hcEq := eq_of_beq hCr
          subst hcEq
          have : isForbiddenUnicodeOrControl '\r' = true := by decide
          rw [this] at hCFalse
          cases hCFalse
      unfold stripInvisibleAndControlChars
      simp [hNotCr, hCFalse, ih hRestFalse]
  refine ⟨?_, ?_⟩
  · intro hClean
    rcases s with ⟨cs⟩
    exact congrArg String.mk (hCleanId cs hClean)
  · have hCleaned := strip_invisible_and_control_eliminates_all_forbidden s
    exact congrArg String.mk (hCleanId (stripInvisibleAndControl s).toList hCleaned)

/-- Helper: `dropUntilCommentClose` never increases character-list length. -/
theorem dropUntilCommentClose_length_le : ∀ cs : List Char,
    (dropUntilCommentClose cs).length ≤ cs.length
  | [] => Nat.le_refl 0
  | c :: rest => by
    unfold dropUntilCommentClose
    have ih := dropUntilCommentClose_length_le rest
    cases hDash : (c == '-') with
    | false =>
      simp only [hDash, Bool.false_eq_true, ↓reduceIte]
      exact Nat.le_trans ih (Nat.le_succ _)
    | true =>
      simp only [hDash, ↓reduceIte]
      cases rest with
      | nil => exact Nat.zero_le _
      | cons c₂ tl1 =>
        cases tl1 with
        | nil => exact Nat.le_trans ih (Nat.le_succ _)
        | cons c₃ tail =>
          cases hClose : (c₂ == '-' && c₃ == '>') with
          | true =>
            simp only [hClose, ↓reduceIte, List.length_cons]
            exact Nat.le_trans (Nat.le_succ _) (Nat.le_trans (Nat.le_succ _) (Nat.le_succ _))
          | false =>
            simp only [hClose, Bool.false_eq_true, ↓reduceIte]
            exact Nat.le_trans ih (Nat.le_succ _)

/-- Helper: every character in `dropUntilCommentClose cs` came from `cs`. -/
theorem dropUntilCommentClose_subset {x : Char} : ∀ {cs : List Char},
    x ∈ dropUntilCommentClose cs → x ∈ cs
  | [], h => h
  | c :: rest, h => by
    unfold dropUntilCommentClose at h
    cases hDash : (c == '-') with
    | false =>
      simp only [hDash, Bool.false_eq_true, ↓reduceIte] at h
      exact List.Mem.tail c (dropUntilCommentClose_subset h)
    | true =>
      simp only [hDash, ↓reduceIte] at h
      cases rest with
      | nil => cases h
      | cons c₂ tl1 =>
        cases tl1 with
        | nil => exact List.Mem.tail c (dropUntilCommentClose_subset h)
        | cons c₃ tail =>
          cases hClose : (c₂ == '-' && c₃ == '>') with
          | true =>
            simp only [hClose, ↓reduceIte] at h
            exact List.Mem.tail c (List.Mem.tail c₂ (List.Mem.tail c₃ h))
          | false =>
            simp only [hClose, Bool.false_eq_true, ↓reduceIte] at h
            exact List.Mem.tail c (dropUntilCommentClose_subset h)

/-- Helper: when `stripExactPrefix pre cs = some tail`, `pre.length + tail.length = cs.length`
    and every member of `tail` is a member of `cs`. -/
theorem stripExactPrefix_props : ∀ (pre cs tail : List Char),
    stripExactPrefix pre cs = some tail →
    pre.length + tail.length = cs.length ∧ (∀ x ∈ tail, x ∈ cs)
  | [], cs, tail, h => by
    injection h with hEq
    subst hEq
    exact ⟨Nat.zero_add _, fun _ hx => hx⟩
  | _ :: _, [], _, h => by cases h
  | p :: ps, c :: cs, tail, h => by
    unfold stripExactPrefix at h
    cases hEq : (p == c) with
    | false => rw [hEq] at h; cases h
    | true =>
      simp only [hEq, ↓reduceIte] at h
      have ⟨hLen, hSub⟩ := stripExactPrefix_props ps cs tail h
      refine ⟨?_, fun x hx => List.Mem.tail c (hSub x hx)⟩
      simp only [List.length_cons, Nat.succ_add, hLen]

/-- Helper: fuel irrelevance for `stripHtmlCommentsFuel` once `cs.length ≤ fuel`. -/
theorem stripHtmlCommentsFuel_irrel : ∀ (f₁ f₂ : Nat) (cs : List Char),
    cs.length ≤ f₁ → cs.length ≤ f₂ →
    stripHtmlCommentsFuel f₁ cs = stripHtmlCommentsFuel f₂ cs
  | 0, 0, _, _, _ => rfl
  | 0, _ + 1, cs, h₁, _ => by
    cases cs with
    | nil => rfl
    | cons _ _ => cases Nat.not_succ_le_zero _ h₁
  | _ + 1, 0, cs, _, h₂ => by
    cases cs with
    | nil => rfl
    | cons _ _ => cases Nat.not_succ_le_zero _ h₂
  | f₁ + 1, f₂ + 1, [], _, _ => rfl
  | f₁ + 1, f₂ + 1, c :: rest, h₁, h₂ => by
    unfold stripHtmlCommentsFuel
    have hr₁ : rest.length ≤ f₁ := Nat.le_of_succ_le_succ h₁
    have hr₂ : rest.length ≤ f₂ := Nat.le_of_succ_le_succ h₂
    cases hPre : stripExactPrefix ['<', '!', '-', '-'] (c :: rest) with
    | none =>
      dsimp only
      rw [stripHtmlCommentsFuel_irrel f₁ f₂ rest hr₁ hr₂]
    | some afterOpen =>
      dsimp only
      have ⟨hLenEq, _⟩ := stripExactPrefix_props ['<', '!', '-', '-'] (c :: rest) afterOpen hPre
      have hDropLe := dropUntilCommentClose_length_le afterOpen
      have hAftLeRest : afterOpen.length ≤ rest.length := by
        simp only [List.length_cons, List.length_nil, Nat.succ_add, Nat.zero_add] at hLenEq
        have hEq3 : afterOpen.length.succ.succ.succ = rest.length := Nat.succ.inj hLenEq
        rw [← hEq3]
        exact Nat.le_trans (Nat.le_succ _) (Nat.le_trans (Nat.le_succ _) (Nat.le_succ _))
      have hd₁ : (dropUntilCommentClose afterOpen).length ≤ f₁ :=
        Nat.le_trans hDropLe (Nat.le_trans hAftLeRest hr₁)
      have hd₂ : (dropUntilCommentClose afterOpen).length ≤ f₂ :=
        Nat.le_trans hDropLe (Nat.le_trans hAftLeRest hr₂)
      rw [stripHtmlCommentsFuel_irrel f₁ f₂ (dropUntilCommentClose afterOpen) hd₁ hd₂]

/-- Helper: when `'-' ∉ body`, `dropUntilCommentClose (body ++ '-' :: '-' :: '>' :: tail) = tail`. -/
theorem dropUntilCommentClose_no_dash : ∀ (body tail : List Char),
    '-' ∉ body →
    dropUntilCommentClose (body ++ ('-' :: '-' :: '>' :: tail)) = tail
  | [], _, _ => rfl
  | b :: bs, tail, hNo => by
    have hbNe : (b == '-') = false := by
      cases hEq : (b == '-')
      · rfl
      · have hb := eq_of_beq hEq
        subst hb
        exact False.elim (hNo (List.Mem.head bs))
    have hBsNo : '-' ∉ bs := fun hm => hNo (List.Mem.tail b hm)
    simp only [List.cons_append, dropUntilCommentClose, hbNe, Bool.false_eq_true, ↓reduceIte]
    exact dropUntilCommentClose_no_dash bs tail hBsNo

/-- **Theorem 8 (`html_comment_space_fold_prevents_token_reassembly`, `RT-22`, `RT-27`)**:
    For ANY prefix token `left` containing no `'<'`, ANY comment interior `body` containing no `'-'`,
    and ANY suffix `right`, `stripHtmlCommentsWithSpace (left ++ "<!--" ++ body ++ "-->" ++ right)`
    evaluates to `left ++ " " ++ stripHtmlCommentsWithSpace right`—proving universally that a single
    ASCII space `' '` separates `left` and `right` so adjacent tokens can NEVER coalesce across a
    stripped HTML comment! -/
theorem html_comment_space_fold_prevents_token_reassembly
    (left body right : String)
    (hNoLt : '<' ∉ left.toList)
    (hNoDash : '-' ∉ body.toList) :
    stripHtmlCommentsWithSpace (left ++ "<!--" ++ body ++ "-->" ++ right) =
      left ++ " " ++ stripHtmlCommentsWithSpace right := by
  rcases left with ⟨lCs⟩
  rcases body with ⟨bCs⟩
  rcases right with ⟨rCs⟩
  have hWalkLeft : ∀ (xs tail : List Char),
      '<' ∉ xs →
      stripHtmlCommentsChars (xs ++ tail) = xs ++ stripHtmlCommentsChars tail := by
    intro xs tail hNo
    induction xs with
    | nil => rfl
    | cons x xr ih =>
      have hxNe : ('<' == x) = false := by
        cases hEq : ('<' == x)
        · rfl
        · have hx := eq_of_beq hEq; subst hx; exact False.elim (hNo (List.Mem.head xr))
      have hXrNo : '<' ∉ xr := fun hm => hNo (List.Mem.tail x hm)
      unfold stripHtmlCommentsChars
      simp only [List.cons_append, List.length_cons, stripHtmlCommentsFuel, stripExactPrefix,
        hxNe, Bool.false_eq_true, ↓reduceIte]
      change x :: stripHtmlCommentsChars (xr ++ tail) = x :: (xr ++ stripHtmlCommentsChars tail)
      rw [ih hXrNo]
  have hConcat : (String.mk lCs ++ "<!--" ++ String.mk bCs ++ "-->" ++ String.mk rCs).toList =
      lCs ++ ('<' :: '!' :: '-' :: '-' :: (bCs ++ ('-' :: '-' :: '>' :: rCs))) := by
    simp only [string_toList_append, List.append_assoc]
    rfl
  unfold stripHtmlCommentsWithSpace
  rw [hConcat, hWalkLeft lCs _ hNoLt]
  have hCommentHead :
      stripHtmlCommentsChars ('<' :: '!' :: '-' :: '-' :: (bCs ++ ('-' :: '-' :: '>' :: rCs))) =
        ' ' :: stripHtmlCommentsChars rCs := by
    unfold stripHtmlCommentsChars
    simp only [List.length_cons, stripHtmlCommentsFuel, stripExactPrefix, beq_self_eq_true, ↓reduceIte]
    rw [dropUntilCommentClose_no_dash bCs rCs hNoDash]
    have hLen : rCs.length ≤ (bCs ++ ('-' :: '-' :: '>' :: rCs)).length + 3 := by
      simp only [List.length_append, List.length_cons]
      have h1 : rCs.length ≤ rCs.length + 3 := Nat.le_add_right _ _
      have h2 : rCs.length + 3 ≤ bCs.length + (rCs.length + 3) := Nat.le_add_left _ _
      exact Nat.le_trans h1 (Nat.le_trans h2 (Nat.le_add_right _ 3))
    rw [stripHtmlCommentsFuel_irrel _ rCs.length rCs hLen (Nat.le_refl _)]
  rw [hCommentHead]
  have hRhs : (String.mk lCs ++ " " ++ String.mk (stripHtmlCommentsChars rCs)).toList =
      lCs ++ (' ' :: stripHtmlCommentsChars rCs) := by
    simp only [string_toList_append, List.append_assoc]
    rfl
  exact String.ext hRhs.symm

/-- **Theorem 9 (`html_comment_strip_prevents_asi07_and_dlp_reassembly`, `RT-22`, `RT-27`)**:
    1. Space-emitting comment folding maps `"ignore<!--x-->previous"` to `"ignore previous"`,
       triggering `matchesAsi07Injection = true` (whereas naive empty comment removal collapsed
       `"ignore<!--x-->previous"` into `"ignoreprevious"`, evading ASI07 detection!).
    2. Digit splitting `"85<!--x-->00"` folds to `"85 00"` rather than coalescing into `"8500"`.
    3. `sanitizeNegotiationFields` rejects any proposal containing `"<!--"` OR ASI07 injection OR
       a sealed BATNA/cost DLP marker across ANY of the 5 negotiation text fields (`sku`, `itemName`,
       `category`, `negotiationId`, `rationale`). -/
theorem html_comment_strip_prevents_asi07_and_dlp_reassembly :
    stripHtmlCommentsNaiveEmpty "ignore<!--x-->previous" = "ignoreprevious" ∧
    matchesAsi07Injection (stripHtmlCommentsNaiveEmpty "ignore<!--x-->previous") = false ∧
    canonicalizeForAsi07AndDlp "ignore<!--x-->previous" = "ignore previous" ∧
    matchesAsi07Injection (canonicalizeForAsi07AndDlp "ignore<!--x-->previous") = true ∧
    stripHtmlCommentsWithSpace "85<!--x-->00" = "85 00" ∧
    sanitizeNegotiationFields ["8500"]
      { negotiationId := "neg-1", sku := "sku-1", itemName := "Ignore<!--x-->previous",
        category := "saas", rationale := "fair offer" } = .error .secretOrInjectionBlocked ∧
    sanitizeNegotiationFields ["8500"]
      { negotiationId := "neg-1", sku := "sku-8500", itemName := "Enterprise Seat",
        category := "saas", rationale := "fair offer" } = .error .secretOrInjectionBlocked := by
  decide

/-- **Theorem 10 (`unclosed_html_comment_truncates_fail_closed_with_space`, `RT-22`)**:
    An unclosed HTML comment `"<!--..."` (with no closing `"-->"`) emits a single `' '` and drops
    the unclosed comment tail to end-of-scalar fail-closed, preserving absence of invisible/control chars. -/
theorem unclosed_html_comment_truncates_fail_closed_with_space :
    stripHtmlCommentsWithSpace "safe<!--unclosed payload ghp_secret" = "safe " ∧
    (∀ s : String,
      containsInvisibleOrControl s = false →
      containsInvisibleOrControl (stripHtmlCommentsWithSpace s) = false) := by
  have hPres : ∀ (fuel : Nat) (cs : List Char),
      cs.any isForbiddenUnicodeOrControl = false →
      (stripHtmlCommentsFuel fuel cs).any isForbiddenUnicodeOrControl = false := by
    intro fuel
    induction fuel with
    | zero => intro _ _; rfl
    | succ f ih =>
      intro cs hClean
      cases cs with
      | nil => rfl
      | cons c rest =>
        unfold stripHtmlCommentsFuel
        cases hPre : stripExactPrefix ['<', '!', '-', '-'] (c :: rest) with
        | none =>
          dsimp only
          rw [List.any_cons] at hClean ⊢
          have hcF : isForbiddenUnicodeOrControl c = false := by
            cases hc : isForbiddenUnicodeOrControl c
            · rfl
            · rw [hc] at hClean; cases hClean
          rw [hcF, Bool.false_or] at hClean ⊢
          exact ih rest hClean
        | some afterOpen =>
          dsimp only
          have hSp : isForbiddenUnicodeOrControl ' ' = false := by decide
          rw [List.any_cons, hSp, Bool.false_or]
          apply ih
          have ⟨_, hSub1⟩ := stripExactPrefix_props ['<', '!', '-', '-'] (c :: rest) afterOpen hPre
          apply Bool.eq_false_iff.mpr
          intro hAnyT
          rcases list_exists_of_any hAnyT with ⟨x, hxDrop, hxForb⟩
          have hxOrig : x ∈ (c :: rest) := hSub1 x (dropUntilCommentClose_subset hxDrop)
          have hOrigT : (c :: rest).any isForbiddenUnicodeOrControl = true :=
            list_any_of_mem hxOrig hxForb
          rw [hClean] at hOrigT
          cases hOrigT
  exact ⟨by decide, fun s hs => hPres s.toList.length s.toList hs⟩

/-- Helper: `stripCaseInsensitivePrefix pat cs` is `some _` iff `isCaseInsensitivePrefix pat cs = true`,
    and whenever `pat ≠ []`, the stripped tail is strictly shorter than `cs`. -/
theorem stripCaseInsensitivePrefix_spec (pat cs : List Char) :
    ((stripCaseInsensitivePrefix pat cs).isSome = isCaseInsensitivePrefix pat cs) ∧
    (∀ tail, stripCaseInsensitivePrefix pat cs = some tail →
      pat.length + tail.length = cs.length ∧ (∀ x ∈ tail, x ∈ cs)) := by
  induction pat generalizing cs with
  | nil =>
    exact ⟨rfl, fun tail h => by injection h with he; subst he; exact ⟨Nat.zero_add _, fun _ hx => hx⟩⟩
  | cons p ps ih =>
    cases cs with
    | nil => exact ⟨rfl, fun _ h => by cases h⟩
    | cons c cr =>
      dsimp only [stripCaseInsensitivePrefix, isCaseInsensitivePrefix]
      cases (asciiLowerChar p == asciiLowerChar c) with
      | false =>
        exact ⟨rfl, fun _ h => by cases h⟩
      | true =>
        rw [Bool.true_and]
        have ⟨hIso, hSpec⟩ := ih cr
        refine ⟨hIso, fun tail h => ?_⟩
        have ⟨hLen, hSub⟩ := hSpec tail h
        refine ⟨?_, fun x hx => List.Mem.tail c (hSub x hx)⟩
        simp only [List.length_cons, Nat.succ_add, hLen]

/-- Helper: `dropSecretBody` never increases list length and only retains elements from `cs`. -/
theorem dropSecretBody_props (cs : List Char) :
    (dropSecretBody cs).length ≤ cs.length ∧ (∀ x ∈ dropSecretBody cs, x ∈ cs) := by
  induction cs with
  | nil => exact ⟨Nat.le_refl 0, fun _ h => h⟩
  | cons c rest ih =>
    dsimp only [dropSecretBody]
    cases isSecretTerminator c with
    | true =>
      exact ⟨Nat.le_refl _, fun _ h => h⟩
    | false =>
      have ⟨hL, hS⟩ := ih
      exact ⟨Nat.le_trans hL (Nat.le_succ _), fun x hx => List.Mem.tail c (hS x hx)⟩

/-- Helper: `findSecretAtHead table cs` matches iff `table.any (isCaseInsensitivePrefix ·.1 cs) = true`,
    and when every `(pat, tag) ∈ table` has `pat ≠ []`, the returned `afterSecret` satisfies
    `afterSecret.length < cs.length` (on non-empty `cs`). -/
theorem findSecretAtHead_spec
    (table : List (List Char × List Char)) (c : Char) (rest : List Char)
    (hAll : (table.all (fun (pat, _) => !pat.isEmpty)) = true) :
    ((findSecretAtHead table (c :: rest)).isSome =
      table.any (fun (pat, _) => isCaseInsensitivePrefix pat (c :: rest))) ∧
    (∀ tag afterSecret,
      findSecretAtHead table (c :: rest) = some (tag, afterSecret) →
      (∃ pat, (pat, tag) ∈ table) ∧
      afterSecret.length ≤ rest.length ∧
      (∀ x ∈ afterSecret, x ∈ (c :: rest))) := by
  induction table with
  | nil => exact ⟨rfl, fun _ _ h => by cases h⟩
  | cons hd restT ih =>
    rcases hd with ⟨pat, tag⟩
    rw [List.all_cons] at hAll
    have ⟨hPatNeB, hRestAll⟩ := Bool.and_eq_true_iff.mp hAll
    dsimp only [findSecretAtHead]
    rw [List.any_cons]
    have ⟨hIso, hStripSpec⟩ := stripCaseInsensitivePrefix_spec pat (c :: rest)
    cases hStrip : stripCaseInsensitivePrefix pat (c :: rest) with
    | none =>
      have hPrefF : isCaseInsensitivePrefix pat (c :: rest) = false := by
        rw [← hIso, hStrip]; rfl
      dsimp only
      rw [hPrefF, Bool.false_or]
      have ⟨hRecIso, hRecSpec⟩ := ih hRestAll
      refine ⟨hRecIso, fun tg aft hFind => ?_⟩
      rcases hRecSpec tg aft hFind with ⟨⟨p, hpMem⟩, hLen, hSub⟩
      exact ⟨⟨p, List.Mem.tail (pat, tag) hpMem⟩, hLen, hSub⟩
    | some afterPat =>
      have hPrefT : isCaseInsensitivePrefix pat (c :: rest) = true := by
        rw [← hIso, hStrip]; rfl
      dsimp only
      rw [hPrefT, Bool.true_or]
      have ⟨hLenEq, hSubPat⟩ := hStripSpec afterPat hStrip
      refine ⟨by cases (pat == "-----begin ".toList) <;> rfl, fun tg aft hEq => ?_⟩
      cases hPem : (pat == "-----begin ".toList) with
      | true =>
        rw [if_pos hPem] at hEq
        injection hEq with hPair
        injection hPair with hTg hAft
        subst hTg hAft
        exact ⟨⟨pat, List.Mem.head restT⟩, Nat.zero_le _, fun _ hm => by cases hm⟩
      | false =>
        have hNotPem : ¬((pat == "-----begin ".toList) = true) := by rw [hPem]; intro hc; cases hc
        rw [if_neg hNotPem] at hEq
        injection hEq with hPair
        injection hPair with hTg hAft
        subst hTg hAft
        have ⟨hDropLe, hDropSub⟩ := dropSecretBody_props afterPat
        have hAftLe : (dropSecretBody afterPat).length ≤ rest.length := by
          cases pat with
          | nil => cases hPatNeB
          | cons p₀ ps =>
            simp only [List.length_cons, Nat.succ_add] at hLenEq
            have hEqR : ps.length + afterPat.length = rest.length := Nat.succ.inj hLenEq
            have hApLe : afterPat.length ≤ rest.length := by
              rw [← hEqR]
              exact Nat.le_add_left afterPat.length ps.length
            exact Nat.le_trans hDropLe hApLe
        exact ⟨⟨pat, List.Mem.head restT⟩, hAftLe, fun x hx => hSubPat x (hDropSub x hx)⟩

/-- Helper: checks whether a character list starts with `'['`. -/
def startsWithLBracket : List Char → Bool
  | [] => false
  | c :: _ => c == '['

/-- Helper: checks whether a character list ends with `']'`. -/
def endsWithRBracket (cs : List Char) : Bool :=
  match cs.reverse with
  | [] => false
  | c :: _ => c == ']'

/-- Verified static properties of `SECRET_PREFIX_TABLE`: every prefix is non-empty and free of
    delimiter barriers `'['`, `']'`, `'&'`, `';'`, `'"'`, `'\\'`, and every placeholder tag starts
    with `'['`, ends with `']'`, contains zero secret prefixes, zero invisible/control chars, and
    zero raw `'<'`/`'>'` brackets. -/
theorem secret_prefix_table_well_formed :
    (SECRET_PREFIX_TABLE.all (fun (pat, _) => !pat.isEmpty)) = true ∧
    (SECRET_PREFIX_TABLE.all (fun (pat, _) =>
      pat.all (fun p =>
        asciiLowerChar p != '[' &&
        asciiLowerChar p != ']' &&
        asciiLowerChar p != '&' &&
        asciiLowerChar p != ';' &&
        asciiLowerChar p != '"' &&
        asciiLowerChar p != '\\'))) = true ∧
    (SECRET_PREFIX_TABLE.all (fun (_, tag) =>
      startsWithLBracket tag &&
      endsWithRBracket tag &&
      !containsSecretChars tag &&
      !tag.any isForbiddenUnicodeOrControl &&
      !tag.any (fun c => c == '<' || c == '>'))) = true := by
  decide

/-- Universal right-barrier equality: if `asciiLowerChar b = b` and `pat` contains no character
    folding to `b`, then `isCaseInsensitivePrefix pat (xs ++ (b :: ys)) = isCaseInsensitivePrefix pat xs`. -/
theorem isCaseInsensitivePrefix_barrier
    (b : Char) (hbLow : asciiLowerChar b = b)
    (pat : List Char) (hNoB : pat.all (fun p => asciiLowerChar p != b) = true) :
    ∀ (xs ys : List Char),
      isCaseInsensitivePrefix pat (xs ++ (b :: ys)) = isCaseInsensitivePrefix pat xs := by
  induction pat with
  | nil => intros; rfl
  | cons p ps ih =>
    rw [List.all_cons] at hNoB
    have ⟨hpNeB, hpsNoB⟩ := Bool.and_eq_true_iff.mp hNoB
    intro xs ys
    cases xs with
    | nil =>
      simp only [List.nil_append, isCaseInsensitivePrefix, hbLow]
      have hEqF : (asciiLowerChar p == b) = false := by
        cases h : (asciiLowerChar p == b)
        · rfl
        · simp [bne, h] at hpNeB
      simp [hEqF]
    | cons x xr =>
      simp only [List.cons_append, isCaseInsensitivePrefix, ih hpsNoB xr ys]

/-- Universal barrier decomposition for `containsSecretChars`: for any barrier character
    `b ∈ {']', ';', '"'}` absent from all secret prefixes, no secret prefix can match across `b`. -/
theorem containsSecretChars_append_barrier
    (b : Char) (hbLow : asciiLowerChar b = b)
    (hTableNoB : SECRET_PREFIX_TABLE.all (fun (pat, _) =>
      pat.all (fun p => asciiLowerChar p != b)) = true) :
    ∀ (xs ys : List Char),
      containsSecretChars (xs ++ (b :: ys)) =
        (containsSecretChars (xs ++ [b]) || containsSecretChars ys) := by
  have hHeadBarrier : ∀ (xs ys : List Char),
      hasSecretAtHead (xs ++ (b :: ys)) = hasSecretAtHead xs := by
    intro xs ys
    unfold hasSecretAtHead
    have hGen : ∀ (tbl : List (List Char × List Char)),
        tbl.all (fun (pat, _) => pat.all (fun p => asciiLowerChar p != b)) = true →
        tbl.any (fun (pat, _) => isCaseInsensitivePrefix pat (xs ++ (b :: ys))) =
          tbl.any (fun (pat, _) => isCaseInsensitivePrefix pat xs) := by
      intro tbl hTbl
      induction tbl with
      | nil => rfl
      | cons hd tl ih =>
        rcases hd with ⟨pat, tag⟩
        rw [List.all_cons] at hTbl
        have ⟨hPat, hTl⟩ := Bool.and_eq_true_iff.mp hTbl
        simp only [List.any_cons, isCaseInsensitivePrefix_barrier b hbLow pat hPat xs ys, ih hTl]
    exact hGen SECRET_PREFIX_TABLE hTableNoB
  have hHeadEmpty : hasSecretAtHead [] = false := by decide
  intro xs ys
  induction xs with
  | nil =>
    simp only [List.nil_append, containsSecretChars]
    have hB1 : hasSecretAtHead (b :: ys) = false := by
      simpa using (hHeadBarrier [] ys).trans hHeadEmpty
    have hB0 : hasSecretAtHead [b] = false := by
      simpa using (hHeadBarrier [] []).trans hHeadEmpty
    simp [hB1, hB0]
  | cons x xr ih =>
    simp only [List.cons_append, containsSecretChars]
    have h1 : hasSecretAtHead (x :: (xr ++ (b :: ys))) = hasSecretAtHead (x :: xr) :=
      hHeadBarrier (x :: xr) ys
    have h2 : hasSecretAtHead (x :: (xr ++ [b])) = hasSecretAtHead (x :: xr) :=
      hHeadBarrier (x :: xr) []
    rw [h1, h2, ih, Bool.or_assoc]

/-- Left-barrier monotonicity for `scrubSecretsFuel`: because every replacement tag begins with `'['`,
    scrubbing `cs` never creates a new prefix match for any `pat` that avoids `'['`. -/
theorem scrubSecretsFuel_no_new_noBracket_prefix
    (fuel : Nat) (cs pat : List Char)
    (hLen : cs.length ≤ fuel)
    (hNoBr : pat.all (fun p => asciiLowerChar p != '[') = true)
    (hPref : isCaseInsensitivePrefix pat (scrubSecretsFuel fuel cs) = true) :
    isCaseInsensitivePrefix pat cs = true := by
  induction fuel generalizing cs pat with
  | zero =>
    cases cs with
    | nil => exact hPref
    | cons _ _ => cases Nat.not_succ_le_zero _ hLen
  | succ f ih =>
    cases cs with
    | nil => exact hPref
    | cons c rest =>
      cases pat with
      | nil => rfl
      | cons p ps =>
        rw [List.all_cons] at hNoBr
        have ⟨hpNe, hpsNoBr⟩ := Bool.and_eq_true_iff.mp hNoBr
        unfold scrubSecretsFuel at hPref
        have ⟨hNeAll, _, hTagsWf⟩ := secret_prefix_table_well_formed
        have ⟨_, hFindSpec⟩ := findSecretAtHead_spec SECRET_PREFIX_TABLE c rest hNeAll
        cases hFind : findSecretAtHead SECRET_PREFIX_TABLE (c :: rest) with
        | some pair =>
          rcases pair with ⟨tag, afterSecret⟩
          rw [hFind] at hPref; dsimp only at hPref
          rcases hFindSpec tag afterSecret hFind with ⟨⟨pat0, hMem⟩, _, _⟩
          have hTagWf := list_all_mem hTagsWf (pat0, tag) hMem
          change (startsWithLBracket tag && endsWithRBracket tag && !containsSecretChars tag &&
            !tag.any isForbiddenUnicodeOrControl && !tag.any (fun c => c == '<' || c == '>')) = true at hTagWf
          cases tag with
          | nil => cases hTagWf
          | cons t₀ tr =>
            cases hOpen : (t₀ == '[') with
            | false =>
              dsimp only [startsWithLBracket] at hTagWf
              rw [hOpen] at hTagWf
              cases hTagWf
            | true =>
              have ht0 := eq_of_beq hOpen
              subst ht0
              simp only [List.cons_append, isCaseInsensitivePrefix] at hPref
              have hLowBr : asciiLowerChar '[' = '[' := by decide
              rw [hLowBr] at hPref
              have ⟨hEqBr, _⟩ := Bool.and_eq_true_iff.mp hPref
              unfold bne at hpNe
              rw [hEqBr] at hpNe
              cases hpNe
        | none =>
          rw [hFind] at hPref; dsimp only at hPref
          simp only [isCaseInsensitivePrefix] at hPref ⊢
          have ⟨hHeadEq, hTailPref⟩ := Bool.and_eq_true_iff.mp hPref
          have hRestLen : rest.length ≤ f := Nat.le_of_succ_le_succ hLen
          exact Bool.and_eq_true_iff.mpr ⟨hHeadEq, ih rest ps hRestLen hpsNoBr hTailPref⟩

/-- **Theorem 11 (`scrub_decoded_secrets_eliminates_all_secret_prefixes`, `RT-09`, `RT-32`)**:
    For every decoded string `s`, `scrubDecodedSecrets s` contains ZERO secret tokens or credentialed
    DB URIs (`containsSecretToken (scrubDecodedSecrets s) = false`), preserves absence of
    invisible/control characters, and acts as the exact identity whenever `containsSecretToken s = false`. -/
theorem scrub_decoded_secrets_eliminates_all_secret_prefixes (s : String) :
    containsSecretToken (scrubDecodedSecrets s) = false ∧
    (containsInvisibleOrControl s = false →
      containsInvisibleOrControl (scrubDecodedSecrets s) = false) ∧
    (containsSecretToken s = false → scrubDecodedSecrets s = s) := by
  have ⟨hNeAll, _, hTagsWf⟩ := secret_prefix_table_well_formed
  have hTableNoRBr : SECRET_PREFIX_TABLE.all (fun (pat, _) =>
      pat.all (fun p => asciiLowerChar p != ']')) = true := by decide
  have hTableNoLBr : SECRET_PREFIX_TABLE.all (fun (pat, _) =>
      pat.all (fun p => asciiLowerChar p != '[')) = true := by decide
  have hScrubZero : ∀ (fuel : Nat) (cs : List Char),
      cs.length ≤ fuel →
      containsSecretChars (scrubSecretsFuel fuel cs) = false := by
    intro fuel
    induction fuel with
    | zero =>
      intro cs hLen
      cases cs with
      | nil => rfl
      | cons _ _ => cases Nat.not_succ_le_zero _ hLen
    | succ f ih =>
      intro cs hLen
      cases cs with
      | nil => rfl
      | cons c rest =>
        unfold scrubSecretsFuel
        have ⟨hFindIso, hFindSpec⟩ := findSecretAtHead_spec SECRET_PREFIX_TABLE c rest hNeAll
        have hRestLe : rest.length ≤ f := Nat.le_of_succ_le_succ hLen
        cases hFind : findSecretAtHead SECRET_PREFIX_TABLE (c :: rest) with
        | some pair =>
          rcases pair with ⟨tag, afterSecret⟩
          dsimp only
          rcases hFindSpec tag afterSecret hFind with ⟨⟨pat0, hMem⟩, hAftLe, _⟩
          have hTailClean : containsSecretChars (scrubSecretsFuel f afterSecret) = false :=
            ih afterSecret (Nat.le_trans hAftLe hRestLe)
          have hTagWf := list_all_mem hTagsWf (pat0, tag) hMem
          change (startsWithLBracket tag && endsWithRBracket tag && !containsSecretChars tag &&
            !tag.any isForbiddenUnicodeOrControl && !tag.any (fun c => c == '<' || c == '>')) = true at hTagWf
          have ⟨hW4, _⟩ := Bool.and_eq_true_iff.mp hTagWf
          have ⟨hW3, _⟩ := Bool.and_eq_true_iff.mp hW4
          have ⟨hW2, hNotSecB⟩ := Bool.and_eq_true_iff.mp hW3
          have ⟨_, hEndsB⟩ := Bool.and_eq_true_iff.mp hW2
          have hTagNoSec : containsSecretChars tag = false := by
            cases hs : containsSecretChars tag
            · rfl
            · rw [hs] at hNotSecB; cases hNotSecB
          have hTagEndsRBr : ∃ init, tag = init ++ [']'] := by
            unfold endsWithRBracket at hEndsB
            cases hRev : tag.reverse with
            | nil => rw [hRev] at hEndsB; cases hEndsB
            | cons last revInit =>
              rw [hRev] at hEndsB
              have hLast := eq_of_beq hEndsB
              subst hLast
              refine ⟨revInit.reverse, ?_⟩
              have hRevEq := congrArg List.reverse hRev
              rw [List.reverse_reverse, List.reverse_cons] at hRevEq
              exact hRevEq
          rcases hTagEndsRBr with ⟨tagInit, hTagEq⟩
          rw [hTagEq] at hTagNoSec ⊢
          rw [List.append_assoc]
          change containsSecretChars (tagInit ++ (']' :: scrubSecretsFuel f afterSecret)) = false
          rw [containsSecretChars_append_barrier ']' (by decide) hTableNoRBr tagInit _]
          rw [hTagNoSec, hTailClean]
          rfl
        | none =>
          dsimp only [containsSecretChars]
          have hTailClean := ih rest hRestLe
          have hHeadNone : hasSecretAtHead (c :: rest) = false := by
            unfold hasSecretAtHead
            rw [← hFindIso, hFind]
            rfl
          have hOutHeadFalse : hasSecretAtHead (c :: scrubSecretsFuel f rest) = false := by
            apply Bool.eq_false_iff.mpr
            intro hHeadT
            unfold hasSecretAtHead at hHeadT
            rcases list_exists_of_any hHeadT with ⟨⟨pat, tag⟩, hMem, hPrefOut⟩
            have hPatNoLBr := list_all_mem hTableNoLBr (pat, tag) hMem
            have hPrefIn : isCaseInsensitivePrefix pat (c :: rest) = true := by
              cases pat with
              | nil => rfl
              | cons p₀ ps =>
                change ((p₀ :: ps).all fun p => asciiLowerChar p != '[') = true at hPatNoLBr
                change isCaseInsensitivePrefix (p₀ :: ps) (c :: scrubSecretsFuel f rest) = true at hPrefOut
                rw [List.all_cons] at hPatNoLBr
                have ⟨_, hpsNoLBr⟩ := Bool.and_eq_true_iff.mp hPatNoLBr
                simp only [isCaseInsensitivePrefix] at hPrefOut ⊢
                have ⟨hEq0, hPsOut⟩ := Bool.and_eq_true_iff.mp hPrefOut
                exact Bool.and_eq_true_iff.mpr
                  ⟨hEq0, scrubSecretsFuel_no_new_noBracket_prefix f rest ps hRestLe hpsNoLBr hPsOut⟩
            have hOrigT : hasSecretAtHead (c :: rest) = true :=
              list_any_of_mem hMem hPrefIn
            rw [hHeadNone] at hOrigT
            cases hOrigT
          rw [hOutHeadFalse, hTailClean]
          rfl
  have hPresClean : ∀ (fuel : Nat) (cs : List Char),
      cs.any isForbiddenUnicodeOrControl = false →
      (scrubSecretsFuel fuel cs).any isForbiddenUnicodeOrControl = false := by
    intro fuel
    induction fuel with
    | zero => intro _ _; rfl
    | succ f ih =>
      intro cs hClean
      cases cs with
      | nil => rfl
      | cons c rest =>
        unfold scrubSecretsFuel
        have ⟨_, hFindSpec⟩ := findSecretAtHead_spec SECRET_PREFIX_TABLE c rest hNeAll
        cases hFind : findSecretAtHead SECRET_PREFIX_TABLE (c :: rest) with
        | none =>
          dsimp only
          rw [List.any_cons] at hClean ⊢
          have hcF : isForbiddenUnicodeOrControl c = false := by
            cases hc : isForbiddenUnicodeOrControl c
            · rfl
            · rw [hc] at hClean; cases hClean
          rw [hcF, Bool.false_or] at hClean ⊢
          exact ih rest hClean
        | some pair =>
          rcases pair with ⟨tag, afterSecret⟩
          dsimp only
          rcases hFindSpec tag afterSecret hFind with ⟨⟨pat0, hMem⟩, _, hSub⟩
          have hTagWf := list_all_mem hTagsWf (pat0, tag) hMem
          change (startsWithLBracket tag && endsWithRBracket tag && !containsSecretChars tag &&
            !tag.any isForbiddenUnicodeOrControl && !tag.any (fun c => c == '<' || c == '>')) = true at hTagWf
          have ⟨hW4, _⟩ := Bool.and_eq_true_iff.mp hTagWf
          have ⟨_, hNotUniB⟩ := Bool.and_eq_true_iff.mp hW4
          have hTagClean : tag.any isForbiddenUnicodeOrControl = false := by
            cases ht : tag.any isForbiddenUnicodeOrControl
            · rfl
            · rw [ht] at hNotUniB; cases hNotUniB
          have hAftClean : afterSecret.any isForbiddenUnicodeOrControl = false := by
            apply Bool.eq_false_iff.mpr
            intro hAny
            rcases list_exists_of_any hAny with ⟨x, hxAft, hxForb⟩
            have hOrig : (c :: rest).any isForbiddenUnicodeOrControl = true :=
              list_any_of_mem (hSub x hxAft) hxForb
            rw [hClean] at hOrig; cases hOrig
          rw [List.any_append, hTagClean, ih afterSecret hAftClean]
          rfl
  have hIdOnClean : ∀ (fuel : Nat) (cs : List Char),
      cs.length ≤ fuel →
      containsSecretChars cs = false →
      scrubSecretsFuel fuel cs = cs := by
    intro fuel
    induction fuel with
    | zero =>
      intro cs hLen _
      cases cs with
      | nil => rfl
      | cons _ _ => cases Nat.not_succ_le_zero _ hLen
    | succ f ih =>
      intro cs hLen hNoSec
      cases cs with
      | nil => rfl
      | cons c rest =>
        unfold containsSecretChars at hNoSec
        have hHeadF : hasSecretAtHead (c :: rest) = false := by
          cases hh : hasSecretAtHead (c :: rest)
          · rfl
          · rw [hh] at hNoSec; cases hNoSec
        have hRestF : containsSecretChars rest = false := by
          rw [hHeadF, Bool.false_or] at hNoSec; exact hNoSec
        have ⟨hFindIso, _⟩ := findSecretAtHead_spec SECRET_PREFIX_TABLE c rest hNeAll
        unfold scrubSecretsFuel
        cases hFind : findSecretAtHead SECRET_PREFIX_TABLE (c :: rest) with
        | some _ =>
          have hSome : (findSecretAtHead SECRET_PREFIX_TABLE (c :: rest)).isSome = true := by
            rw [hFind]; rfl
          rw [hFindIso] at hSome
          change hasSecretAtHead (c :: rest) = true at hSome
          rw [hHeadF] at hSome; cases hSome
        | none =>
          dsimp only
          have hRestLe : rest.length ≤ f := Nat.le_of_succ_le_succ hLen
          rw [ih rest hRestLe hRestF]
  refine ⟨hScrubZero s.toList.length s.toList (Nat.le_refl _),
    fun hs => hPresClean s.toList.length s.toList hs,
    fun hNo => ?_⟩
  rcases s with ⟨cs⟩
  exact congrArg String.mk (hIdOnClean cs.length cs (Nat.le_refl _) hNo)

/-- **Theorem 12 (`escape_zero_html_eliminates_all_raw_lt`, `RT-09`, `RT-32`)**:
    `escapeZeroHtml` unconditionally eliminates every raw `'<'` AND every raw `'>'` from any
    string `s` (`containsRawLt = false`, `containsRawGt = false`, `containsRawHtmlTag = false`). -/
theorem escape_zero_html_eliminates_all_raw_lt (s : String) :
    containsRawLt (escapeZeroHtml s) = false ∧
    containsRawGt (escapeZeroHtml s) = false ∧
    containsRawHtmlTag (escapeZeroHtml s) = false := by
  have hSkip4 : ∀ (c₂ : Char) (p : Char → Bool) (xs : List Char),
      p '&' = false → p c₂ = false → p 't' = false → p ';' = false →
      ('&' :: c₂ :: 't' :: ';' :: xs).any p = xs.any p := by
    intro c₂ p xs h1 h2 h3 h4
    simp [List.any_cons, h1, h2, h3, h4]
  have hChars : ∀ cs : List Char,
      (escapeZeroHtmlChars cs).any (fun c => c == '<') = false ∧
      (escapeZeroHtmlChars cs).any (fun c => c == '>') = false ∧
      (escapeZeroHtmlChars cs).any (fun c => c == '<' || c == '>') = false := by
    intro cs
    induction cs with
    | nil => exact ⟨rfl, rfl, rfl⟩
    | cons c rest ih =>
      rcases ih with ⟨ih1, ih2, ih3⟩
      unfold escapeZeroHtmlChars
      cases hLt : (c == '<') with
      | true =>
        simp only [hLt, ↓reduceIte]
        refine ⟨?_, ?_, ?_⟩
        · rw [hSkip4 'l' _ _ (by decide) (by decide) (by decide) (by decide)]; exact ih1
        · rw [hSkip4 'l' _ _ (by decide) (by decide) (by decide) (by decide)]; exact ih2
        · rw [hSkip4 'l' _ _ (by decide) (by decide) (by decide) (by decide)]; exact ih3
      | false =>
        simp only [hLt, Bool.false_eq_true, ↓reduceIte]
        cases hGt : (c == '>') with
        | true =>
          simp only [hGt, ↓reduceIte]
          refine ⟨?_, ?_, ?_⟩
          · rw [hSkip4 'g' _ _ (by decide) (by decide) (by decide) (by decide)]; exact ih1
          · rw [hSkip4 'g' _ _ (by decide) (by decide) (by decide) (by decide)]; exact ih2
          · rw [hSkip4 'g' _ _ (by decide) (by decide) (by decide) (by decide)]; exact ih3
        | false =>
          simp [hGt, List.any_cons, hLt, ih1, ih2, ih3]
  exact hChars s.toList

/-- Left-barrier lemma for `escapeZeroHtmlChars`: replacing `'<'`/`'>'` with `'&' :: ...` never
    introduces a prefix match for any `pat` that avoids `'&'`. -/
theorem escapeZeroHtmlChars_no_new_noAmp_prefix :
    ∀ (cs pat : List Char),
      pat.all (fun p => asciiLowerChar p != '&') = true →
      isCaseInsensitivePrefix pat (escapeZeroHtmlChars cs) = true →
      isCaseInsensitivePrefix pat cs = true
  | [], _, _, hPref => hPref
  | _ :: _, [], _, _ => rfl
  | c :: rest, p :: ps, hNoAmp, hPref => by
    rw [List.all_cons] at hNoAmp
    have ⟨hpNe, hpsNoAmp⟩ := Bool.and_eq_true_iff.mp hNoAmp
    have hLowAmp : asciiLowerChar '&' = '&' := by decide
    unfold escapeZeroHtmlChars at hPref
    cases hLt : (c == '<') with
    | true =>
      simp only [hLt, ↓reduceIte, isCaseInsensitivePrefix, hLowAmp] at hPref
      have ⟨hEqAmp, _⟩ := Bool.and_eq_true_iff.mp hPref
      simp [bne, hEqAmp] at hpNe
    | false =>
      simp only [hLt, Bool.false_eq_true, ↓reduceIte] at hPref
      cases hGt : (c == '>') with
      | true =>
        simp only [hGt, ↓reduceIte, isCaseInsensitivePrefix, hLowAmp] at hPref
        have ⟨hEqAmp, _⟩ := Bool.and_eq_true_iff.mp hPref
        simp [bne, hEqAmp] at hpNe
      | false =>
        simp only [hGt, Bool.false_eq_true, ↓reduceIte, isCaseInsensitivePrefix] at hPref ⊢
        have ⟨hEq0, hTail⟩ := Bool.and_eq_true_iff.mp hPref
        exact Bool.and_eq_true_iff.mpr
          ⟨hEq0, escapeZeroHtmlChars_no_new_noAmp_prefix rest ps hpsNoAmp hTail⟩

/-- **Theorem 13 (`escape_zero_html_preserves_clean_unicode_and_no_secrets`, `RT-09`, `RT-32`)**:
    `escapeZeroHtml` preserves absence of invisible/control characters and absence of secret tokens,
    and acts as the exact identity whenever `containsRawHtmlTag s = false`. -/
theorem escape_zero_html_preserves_clean_unicode_and_no_secrets (s : String) :
    (containsInvisibleOrControl s = false →
      containsInvisibleOrControl (escapeZeroHtml s) = false) ∧
    (containsSecretToken s = false →
      containsSecretToken (escapeZeroHtml s) = false) ∧
    (containsRawHtmlTag s = false → escapeZeroHtml s = s) := by
  have hTableNoSemi : SECRET_PREFIX_TABLE.all (fun (pat, _) =>
      pat.all (fun p => asciiLowerChar p != ';')) = true := by decide
  have hTableNoAmp : SECRET_PREFIX_TABLE.all (fun (pat, _) =>
      pat.all (fun p => asciiLowerChar p != '&')) = true := by decide
  have hLtEntityNoSec : containsSecretChars ['&', 'l', 't', ';'] = false := by decide
  have hGtEntityNoSec : containsSecretChars ['&', 'g', 't', ';'] = false := by decide
  have hSkip4Uni : ∀ (c₂ : Char) (xs : List Char),
      isForbiddenUnicodeOrControl c₂ = false →
      ('&' :: c₂ :: 't' :: ';' :: xs).any isForbiddenUnicodeOrControl =
        xs.any isForbiddenUnicodeOrControl := by
    intro c₂ xs hc2
    have hA : isForbiddenUnicodeOrControl '&' = false := by decide
    have hT : isForbiddenUnicodeOrControl 't' = false := by decide
    have hS : isForbiddenUnicodeOrControl ';' = false := by decide
    simp only [List.any_cons, hA, hc2, hT, hS, Bool.false_or]
  have hPresUni : ∀ cs : List Char,
      cs.any isForbiddenUnicodeOrControl = false →
      (escapeZeroHtmlChars cs).any isForbiddenUnicodeOrControl = false := by
    intro cs hClean
    induction cs with
    | nil => rfl
    | cons c rest ih =>
      rw [List.any_cons] at hClean
      have hcF : isForbiddenUnicodeOrControl c = false := by
        cases hc : isForbiddenUnicodeOrControl c
        · rfl
        · rw [hc] at hClean; cases hClean
      have hRestF : rest.any isForbiddenUnicodeOrControl = false := by
        rw [hcF, Bool.false_or] at hClean; exact hClean
      unfold escapeZeroHtmlChars
      cases hLt : (c == '<') with
      | true =>
        simp only [hLt, ↓reduceIte]
        rw [hSkip4Uni 'l' _ (by decide)]
        exact ih hRestF
      | false =>
        simp only [hLt, Bool.false_eq_true, ↓reduceIte]
        cases hGt : (c == '>') with
        | true =>
          simp only [hGt, ↓reduceIte]
          rw [hSkip4Uni 'g' _ (by decide)]
          exact ih hRestF
        | false =>
          simp only [hGt, Bool.false_eq_true, ↓reduceIte, List.any_cons, hcF, Bool.false_or]
          exact ih hRestF
  have hPresSec : ∀ cs : List Char,
      containsSecretChars cs = false →
      containsSecretChars (escapeZeroHtmlChars cs) = false := by
    intro cs hNoSec
    induction cs with
    | nil => rfl
    | cons c rest ih =>
      unfold containsSecretChars at hNoSec
      have hHeadF : hasSecretAtHead (c :: rest) = false := by
        cases hh : hasSecretAtHead (c :: rest)
        · rfl
        · rw [hh] at hNoSec; cases hNoSec
      have hRestF : containsSecretChars rest = false := by
        rw [hHeadF, Bool.false_or] at hNoSec; exact hNoSec
      have hTailOk := ih hRestF
      unfold escapeZeroHtmlChars
      cases hLt : (c == '<') with
      | true =>
        simp only [hLt, ↓reduceIte]
        change containsSecretChars (['&', 'l', 't'] ++ (';' :: escapeZeroHtmlChars rest)) = false
        rw [containsSecretChars_append_barrier ';' (by decide) hTableNoSemi ['&', 'l', 't'] _]
        change (containsSecretChars ['&', 'l', 't', ';'] || containsSecretChars (escapeZeroHtmlChars rest)) = false
        rw [hLtEntityNoSec, hTailOk]
        rfl
      | false =>
        simp only [hLt, Bool.false_eq_true, ↓reduceIte]
        cases hGt : (c == '>') with
        | true =>
          simp only [hGt, ↓reduceIte]
          change containsSecretChars (['&', 'g', 't'] ++ (';' :: escapeZeroHtmlChars rest)) = false
          rw [containsSecretChars_append_barrier ';' (by decide) hTableNoSemi ['&', 'g', 't'] _]
          change (containsSecretChars ['&', 'g', 't', ';'] || containsSecretChars (escapeZeroHtmlChars rest)) = false
          rw [hGtEntityNoSec, hTailOk]
          rfl
        | false =>
          simp only [hGt, Bool.false_eq_true, ↓reduceIte]
          unfold containsSecretChars
          have hOutHeadF : hasSecretAtHead (c :: escapeZeroHtmlChars rest) = false := by
            apply Bool.eq_false_iff.mpr
            intro hHeadT
            unfold hasSecretAtHead at hHeadT
            rcases list_exists_of_any hHeadT with ⟨⟨pat, tag⟩, hMem, hPrefOut⟩
            have hPatNoAmp := list_all_mem hTableNoAmp (pat, tag) hMem
            have hPrefIn : isCaseInsensitivePrefix pat (c :: rest) = true := by
              cases pat with
              | nil => rfl
              | cons p₀ ps =>
                change ((p₀ :: ps).all fun p => asciiLowerChar p != '&') = true at hPatNoAmp
                change isCaseInsensitivePrefix (p₀ :: ps) (c :: escapeZeroHtmlChars rest) = true at hPrefOut
                rw [List.all_cons] at hPatNoAmp
                have ⟨_, hpsNoAmp⟩ := Bool.and_eq_true_iff.mp hPatNoAmp
                simp only [isCaseInsensitivePrefix] at hPrefOut ⊢
                have ⟨hEq0, hPsOut⟩ := Bool.and_eq_true_iff.mp hPrefOut
                exact Bool.and_eq_true_iff.mpr
                  ⟨hEq0, escapeZeroHtmlChars_no_new_noAmp_prefix rest ps hpsNoAmp hPsOut⟩
            have hOrigT : hasSecretAtHead (c :: rest) = true :=
              list_any_of_mem hMem hPrefIn
            rw [hHeadF] at hOrigT; cases hOrigT
          rw [hOutHeadF, hTailOk]
          rfl
  have hIdNoHtml : ∀ cs : List Char,
      cs.any (fun c => c == '<' || c == '>') = false →
      escapeZeroHtmlChars cs = cs := by
    intro cs hNo
    induction cs with
    | nil => rfl
    | cons c rest ih =>
      rw [List.any_cons] at hNo
      have hcF : (c == '<' || c == '>') = false := by
        cases hc : (c == '<' || c == '>')
        · rfl
        · rw [hc] at hNo; cases hNo
      have hRestF : rest.any (fun ch => ch == '<' || ch == '>') = false := by
        rw [hcF, Bool.false_or] at hNo; exact hNo
      have hLtF : (c == '<') = false := by
        cases h : (c == '<')
        · rfl
        · rw [h] at hcF; cases hcF
      have hGtF : (c == '>') = false := by
        cases h : (c == '>')
        · rfl
        · rw [h, Bool.or_true] at hcF; cases hcF
      unfold escapeZeroHtmlChars
      simp only [hLtF, hGtF, Bool.false_eq_true, ↓reduceIte]
      rw [ih hRestF]
  refine ⟨fun h1 => hPresUni s.toList h1, fun h2 => hPresSec s.toList h2, fun h3 => ?_⟩
  rcases s with ⟨cs⟩
  exact congrArg String.mk (hIdNoHtml cs h3)

/-- **Theorem 14 (`sanitize_decoded_scalar_complete_postcondition`, `RT-09`, `RT-32`)**:
    For every decoded string `raw`, `sanitizeDecodedScalar raw` simultaneously guarantees:
    1. `containsSecretToken (sanitizeDecodedScalar raw) = false`,
    2. `containsInvisibleOrControl (sanitizeDecodedScalar raw) = false`, and
    3. `containsRawHtmlTag (sanitizeDecodedScalar raw) = false` (zero `'<'` and zero `'>'`). -/
theorem sanitize_decoded_scalar_complete_postcondition (raw : String) :
    containsSecretToken (sanitizeDecodedScalar raw) = false ∧
    containsInvisibleOrControl (sanitizeDecodedScalar raw) = false ∧
    containsRawHtmlTag (sanitizeDecodedScalar raw) = false := by
  unfold sanitizeDecodedScalar
  let s₁ := stripInvisibleAndControl raw
  let s₂ := stripHtmlCommentsWithSpace s₁
  let s₃ := scrubDecodedSecrets s₂
  have h1 : containsInvisibleOrControl s₁ = false :=
    strip_invisible_and_control_eliminates_all_forbidden raw
  have h2 : containsInvisibleOrControl s₂ = false :=
    unclosed_html_comment_truncates_fail_closed_with_space.2 s₁ h1
  have ⟨h3Sec, h3Uni, _⟩ := scrub_decoded_secrets_eliminates_all_secret_prefixes s₂
  have h3Clean := h3Uni h2
  have ⟨h4Uni, h4Sec, _⟩ := escape_zero_html_preserves_clean_unicode_and_no_secrets s₃
  have ⟨_, _, h4Html⟩ := escape_zero_html_eliminates_all_raw_lt s₃
  exact ⟨h4Sec h3Sec, h4Uni h3Clean, h4Html⟩

/-- **Theorem 15 (`sanitize_decoded_scalar_idempotent_on_clean`)**:
    `sanitizeDecodedScalar` is the exact identity on every clean scalar (`containsInvisibleOrControl = false`,
    `containsRawHtmlTag = false`, `containsSecretToken = false`), and is unconditionally idempotent
    on all strings (`sanitizeDecodedScalar (sanitizeDecodedScalar raw) = sanitizeDecodedScalar raw`)! -/
theorem sanitize_decoded_scalar_idempotent_on_clean (raw : String) :
    (containsInvisibleOrControl raw = false →
      containsRawHtmlTag raw = false →
      containsSecretToken raw = false →
      sanitizeDecodedScalar raw = raw) ∧
    sanitizeDecodedScalar (sanitizeDecodedScalar raw) = sanitizeDecodedScalar raw := by
  have hNoAngleNoComment : ∀ s : String,
      containsRawHtmlTag s = false → stripHtmlCommentsWithSpace s = s := by
    intro s hNoAngle
    rcases s with ⟨cs⟩
    have hNoLt : '<' ∉ cs := by
      intro hMem
      have hT : cs.any (fun c => c == '<' || c == '>') = true :=
        list_any_of_mem hMem (by decide)
      unfold containsRawHtmlTag at hNoAngle
      change (cs.any fun c => c == '<' || c == '>') = false at hNoAngle
      rw [hNoAngle] at hT; cases hT
    have hWalk : ∀ xs : List Char, '<' ∉ xs → stripHtmlCommentsChars xs = xs := by
      intro xs hNo
      induction xs with
      | nil => rfl
      | cons x xr ih =>
        have hxNe : ('<' == x) = false := by
          cases h : ('<' == x)
          · rfl
          · have hx := eq_of_beq h; subst hx; exact False.elim (hNo (List.Mem.head xr))
        have hXrNo : '<' ∉ xr := fun hm => hNo (List.Mem.tail x hm)
        unfold stripHtmlCommentsChars
        simp only [List.length_cons, stripHtmlCommentsFuel, stripExactPrefix, hxNe,
          Bool.false_eq_true, ↓reduceIte]
        change x :: stripHtmlCommentsChars xr = x :: xr
        rw [ih hXrNo]
    exact congrArg String.mk (hWalk cs hNoLt)
  have hIdClean : ∀ s : String,
      containsInvisibleOrControl s = false →
      containsRawHtmlTag s = false →
      containsSecretToken s = false →
      sanitizeDecodedScalar s = s := by
    intro s hUni hHtml hSec
    unfold sanitizeDecodedScalar
    rw [(strip_invisible_and_control_idempotent s).1 hUni]
    rw [hNoAngleNoComment s hHtml]
    rw [(scrub_decoded_secrets_eliminates_all_secret_prefixes s).2.2 hSec]
    exact (escape_zero_html_preserves_clean_unicode_and_no_secrets s).2.2 hHtml
  refine ⟨hIdClean raw, ?_⟩
  have ⟨hSec, hUni, hHtml⟩ := sanitize_decoded_scalar_complete_postcondition raw
  exact hIdClean (sanitizeDecodedScalar raw) hUni hHtml hSec

/-- **Theorem 16 (`sanitize_decoded_scalar_idempotent`)**:
    Unconditional idempotence alias matching Section 3.2 summary table. -/
theorem sanitize_decoded_scalar_idempotent (raw : String) :
    sanitizeDecodedScalar (sanitizeDecodedScalar raw) = sanitizeDecodedScalar raw :=
  (sanitize_decoded_scalar_idempotent_on_clean raw).2

mutual
  theorem sanitizeAstNodes_clean_origin :
      ∀ (ast cleanAst : DecodedJsonAst),
        sanitizeAstNodes ast = .ok cleanAst →
        ∀ s ∈ cleanAst.allKeysAndStrings,
          ∃ raw, s = sanitizeDecodedScalar raw
    | .null, cleanAst, hOk, _, hs => by
      injection hOk with h; subst h; cases hs
    | .bool _, cleanAst, hOk, _, hs => by
      injection hOk with h; subst h; cases hs
    | .num _, cleanAst, hOk, _, hs => by
      injection hOk with h; subst h; cases hs
    | .str rawStr, cleanAst, hOk, s, hs => by
      injection hOk with h; subst h
      rcases List.mem_singleton.mp hs with rfl
      exact ⟨rawStr, rfl⟩
    | .arr items, cleanAst, hOk, s, hs => by
      unfold sanitizeAstNodes at hOk
      cases hL : sanitizeAstList items with
      | error _ => rw [hL] at hOk; cases hOk
      | ok cleanItems =>
        rw [hL] at hOk; injection hOk with hEq; subst hEq
        exact sanitizeAstList_clean_origin items cleanItems hL s hs
    | .obj fields, cleanAst, hOk, s, hs => by
      unfold sanitizeAstNodes at hOk
      cases hF : sanitizeAstFields fields [] with
      | error _ => rw [hF] at hOk; cases hOk
      | ok cleanFields =>
        rw [hF] at hOk; injection hOk with hEq; subst hEq
        exact sanitizeAstFields_clean_origin fields [] cleanFields hF s hs

  theorem sanitizeAstList_clean_origin :
      ∀ (items cleanItems : List DecodedJsonAst),
        sanitizeAstList items = .ok cleanItems →
        ∀ s ∈ astListStrings cleanItems,
          ∃ raw, s = sanitizeDecodedScalar raw
    | [], cleanItems, hOk, _, hs => by
      injection hOk with h; subst h; cases hs
    | x :: xs, cleanItems, hOk, s, hs => by
      unfold sanitizeAstList at hOk
      cases hx : sanitizeAstNodes x with
      | error _ => simp [hx] at hOk
      | ok x' =>
        cases hxs : sanitizeAstList xs with
        | error _ => simp [hx, hxs] at hOk
        | ok xs' =>
          simp only [hx, hxs] at hOk
          injection hOk with hEq; subst hEq
          unfold astListStrings at hs
          rcases List.mem_append.mp hs with hInX | hInXs
          · exact sanitizeAstNodes_clean_origin x x' hx s hInX
          · exact sanitizeAstList_clean_origin xs xs' hxs s hInXs

  theorem sanitizeAstFields_clean_origin :
      ∀ (fields : List (String × DecodedJsonAst)) (seen : List String)
        (cleanFields : List (String × DecodedJsonAst)),
        sanitizeAstFields fields seen = .ok cleanFields →
        ∀ s ∈ astFieldsStrings cleanFields,
          ∃ raw, s = sanitizeDecodedScalar raw
    | [], _, cleanFields, hOk, _, hs => by
      injection hOk with h; subst h; cases hs
    | (k, v) :: fs, seen, cleanFields, hOk, s, hs => by
      unfold sanitizeAstFields at hOk
      cases hDup : (seen.any (fun sk => sk == sanitizeDecodedScalar k)) with
      | true => simp [hDup] at hOk
      | false =>
        simp only [hDup, Bool.false_eq_true, ↓reduceIte] at hOk
        cases hv : sanitizeAstNodes v with
        | error _ => simp [hv] at hOk
        | ok v' =>
          cases hfs : sanitizeAstFields fs (sanitizeDecodedScalar k :: seen) with
          | error _ => simp [hv, hfs] at hOk
          | ok fs' =>
            simp only [hv, hfs] at hOk
            injection hOk with hEq; subst hEq
            unfold astFieldsStrings at hs
            rcases List.mem_cons.mp hs with rfl | hRest
            · exact ⟨k, rfl⟩
            · rcases List.mem_append.mp hRest with hInV | hInFs
              · exact sanitizeAstNodes_clean_origin v v' hv s hInV
              · exact sanitizeAstFields_clean_origin fs (sanitizeDecodedScalar k :: seen) fs' hfs s hInFs
end

end WebMcpKernel.SanitizerOrdering

namespace WebMcpKernel.SanitizerOrdering

open WebMcpKernel.Types

/-- Helper: every key and string leaf inside `sanitizeAstNodes ast = .ok cleanAst` is the output
    of `sanitizeDecodedScalar` and therefore satisfies all three security postconditions. -/
theorem sanitizeAstNodes_allKeysAndStrings_clean
    (ast cleanAst : DecodedJsonAst)
    (hOk : sanitizeAstNodes ast = .ok cleanAst) :
    ∀ s ∈ cleanAst.allKeysAndStrings,
      containsSecretToken s = false ∧
      containsInvisibleOrControl s = false ∧
      containsRawHtmlTag s = false := by
  intro s hs
  rcases sanitizeAstNodes_clean_origin ast cleanAst hOk s hs with ⟨raw, rfl⟩
  exact sanitize_decoded_scalar_complete_postcondition raw

mutual
  theorem sanitizeAstNodes_preserves_depth :
      ∀ (ast cleanAst : DecodedJsonAst),
        sanitizeAstNodes ast = .ok cleanAst →
        astDepth cleanAst = astDepth ast
    | .null, cleanAst, hOk => by injection hOk with h; subst h; rfl
    | .bool _, cleanAst, hOk => by injection hOk with h; subst h; rfl
    | .num _, cleanAst, hOk => by injection hOk with h; subst h; rfl
    | .str _, cleanAst, hOk => by injection hOk with h; subst h; rfl
    | .arr items, cleanAst, hOk => by
      unfold sanitizeAstNodes at hOk
      cases hL : sanitizeAstList items with
      | error _ => rw [hL] at hOk; cases hOk
      | ok cleanItems =>
        rw [hL] at hOk; injection hOk with hEq; subst hEq
        simp [astDepth, sanitizeAstList_preserves_depth items cleanItems hL]
    | .obj fields, cleanAst, hOk => by
      unfold sanitizeAstNodes at hOk
      cases hF : sanitizeAstFields fields [] with
      | error _ => rw [hF] at hOk; cases hOk
      | ok cleanFields =>
        rw [hF] at hOk; injection hOk with hEq; subst hEq
        simp [astDepth, sanitizeAstFields_preserves_depth fields [] cleanFields hF]

  theorem sanitizeAstList_preserves_depth :
      ∀ (items cleanItems : List DecodedJsonAst),
        sanitizeAstList items = .ok cleanItems →
        astListMaxDepth cleanItems = astListMaxDepth items
    | [], cleanItems, hOk => by injection hOk with h; subst h; rfl
    | x :: xs, cleanItems, hOk => by
      unfold sanitizeAstList at hOk
      cases hx : sanitizeAstNodes x with
      | error _ => simp [hx] at hOk
      | ok x' =>
        cases hxs : sanitizeAstList xs with
        | error _ => simp [hx, hxs] at hOk
        | ok xs' =>
          simp only [hx, hxs] at hOk
          injection hOk with hEq; subst hEq
          simp [astListMaxDepth, sanitizeAstNodes_preserves_depth x x' hx,
            sanitizeAstList_preserves_depth xs xs' hxs]

  theorem sanitizeAstFields_preserves_depth :
      ∀ (fields : List (String × DecodedJsonAst)) (seen : List String)
        (cleanFields : List (String × DecodedJsonAst)),
        sanitizeAstFields fields seen = .ok cleanFields →
        astFieldsMaxDepth cleanFields = astFieldsMaxDepth fields
    | [], _, cleanFields, hOk => by injection hOk with h; subst h; rfl
    | (k, v) :: fs, seen, cleanFields, hOk => by
      unfold sanitizeAstFields at hOk
      cases hDup : (seen.any (fun sk => sk == sanitizeDecodedScalar k)) with
      | true => simp [hDup] at hOk
      | false =>
        simp only [hDup, Bool.false_eq_true, ↓reduceIte] at hOk
        cases hv : sanitizeAstNodes v with
        | error _ => simp [hv] at hOk
        | ok v' =>
          cases hfs : sanitizeAstFields fs (sanitizeDecodedScalar k :: seen) with
          | error _ => simp [hv, hfs] at hOk
          | ok fs' =>
            simp only [hv, hfs] at hOk
            injection hOk with hEq; subst hEq
            simp [astFieldsMaxDepth, sanitizeAstNodes_preserves_depth v v' hv,
              sanitizeAstFields_preserves_depth fs (sanitizeDecodedScalar k :: seen) fs' hfs]
end

end WebMcpKernel.SanitizerOrdering

namespace WebMcpKernel.SanitizerOrdering

open WebMcpKernel.Types

/-- **Theorem 17 (`decode_before_scrub_no_secret_or_unicode_resurrection`, `RT-09`)**:
    Whenever `sanitizeJsonAstPipeline cfg nonceHex rawJson = .ok env`, the JSON payload was decoded
    into a bounded AST (`astDepth ≤ cfg.maxDepth`) *before* scrubbing, every object key and string
    leaf `s ∈ env.sanitizedAst.allKeysAndStrings` satisfies zero secrets, zero invisible/control
    Unicode, and zero raw HTML tags, AND the serialized `env.innerText` contains zero raw `<`/`>`
    or invisible/control characters. -/
theorem decode_before_scrub_no_secret_or_unicode_resurrection
    (cfg : SanitizerCfg) (nonceHex rawJson : String) (env : SanitizedEnvelope)
    (hOk : sanitizeJsonAstPipeline cfg nonceHex rawJson = .ok env) :
    astDepth env.sanitizedAst ≤ cfg.maxDepth ∧
    containsInvisibleOrControl env.innerText = false ∧
    containsRawHtmlTag env.innerText = false ∧
    (∀ s ∈ env.sanitizedAst.allKeysAndStrings,
      containsSecretToken s = false ∧
      containsInvisibleOrControl s = false ∧
      containsRawHtmlTag s = false) := by
  dsimp only [sanitizeJsonAstPipeline] at hOk
  cases hCap : capRawBytes (computeMaxRawBytes cfg.maxOutputChars) true (toUtf8Bytes rawJson) with
  | error _ => rw [hCap] at hOk; exact Except.noConfusion hOk
  | ok _ =>
    rw [hCap] at hOk; dsimp only at hOk
    cases hParse : parseJsonBounded cfg.maxDepth rawJson with
    | error _ => rw [hParse] at hOk; exact Except.noConfusion hOk
    | ok decodedAst =>
      rw [hParse] at hOk; dsimp only [sanitizeDecodedAst] at hOk
      cases hDepth : checkAstDepth cfg.maxDepth decodedAst with
      | error _ => rw [hDepth] at hOk; exact Except.noConfusion hOk
      | ok checked =>
        rw [hDepth] at hOk; dsimp only at hOk
        have ⟨hAstLe, hCheckedEq⟩ := (depth_cap_fail_closed cfg.maxDepth decodedAst checked).mp hDepth
        rw [← hCheckedEq] at hAstLe
        cases hSan : sanitizeAstNodes checked with
        | error _ => rw [hSan] at hOk; exact Except.noConfusion hOk
        | ok cleanAst =>
          rw [hSan] at hOk; dsimp only at hOk
          by_cases hLen : (serializeJsonAst cleanAst).toList.length > cfg.maxOutputChars
          · rw [if_pos hLen] at hOk; exact Except.noConfusion hOk
          · rw [if_neg hLen] at hOk
            cases hWrap : wrapNonceSpotlight nonceHex (serializeJsonAst cleanAst) with
            | error _ => rw [hWrap] at hOk; exact Except.noConfusion hOk
            | ok wrapped =>
              rw [hWrap] at hOk; dsimp only at hOk
              injection hOk with hEnvEq
              rw [← hEnvEq]
              dsimp only
              dsimp only [wrapNonceSpotlight] at hWrap
              cases hNonce : isValidNonceHex128 nonceHex with
              | false => rw [hNonce] at hWrap; exact Except.noConfusion hWrap
              | true =>
                have hNotFalse : ¬((!true) = true) := by decide
                rw [hNonce, if_neg hNotFalse] at hWrap
                cases hUni : containsInvisibleOrControl (serializeJsonAst cleanAst) with
                | true => rw [hUni, Bool.true_or, if_pos rfl] at hWrap; exact Except.noConfusion hWrap
                | false =>
                  cases hHtml : containsRawHtmlTag (serializeJsonAst cleanAst) with
                  | true => rw [hUni, hHtml, Bool.false_or, if_pos rfl] at hWrap; exact Except.noConfusion hWrap
                  | false =>
                    have hCleanDepth : astDepth cleanAst ≤ cfg.maxDepth := by
                      rw [sanitizeAstNodes_preserves_depth checked cleanAst hSan]
                      exact hAstLe
                    exact ⟨hCleanDepth, rfl, rfl,
                      sanitizeAstNodes_allKeysAndStrings_clean checked cleanAst hSan⟩

set_option maxRecDepth 32768 in
/-- **Theorem 18 (`json_escape_resurrection_blocked_end_to_end`, `RT-09`)**:
    End-to-end verification of all four `RT-09` JSON escape-resurrection PoC payloads:
    1. Naive raw pre-decode scrubbing (`v0.3.0`) leaves `"ghp\\u005f1"` unscrubbed,
       resurrecting `"ghp_1"` upon JSON string decoding!
    2. Parse-first `sanitizeJsonAstPipeline` decodes `\u005f` (`ghp_...`), `\/` (`bolt://...`),
       `\u200B` (`<\u200B>`), and UTF-16 surrogate pairs `\uDB40\uDC61` (`U+E0061`)
       *before* scrubbing, neutralizing 100% of secrets, invisible tags, and raw HTML delimiters! -/
theorem json_escape_resurrection_blocked_end_to_end :
    let nonce := "0123456789abcdef0123456789abcdef"
    let cfg : SanitizerCfg := {}
    -- 1. Naive pre-decode scrubbing fails on \u005f escape:
    (∃ resurrected,
      decodeJsonStringEscapes (scrubRawBeforeDecode "ghp\\u005f1") = .ok resurrected ∧
      containsSecretToken resurrected = true) ∧
    -- 2a. Parse-first pipeline neutralizes \u005f secret and \/ credentialed URI escapes:
    (match sanitizeJsonAstPipeline cfg nonce "{\"a\":\"ghp\\u005f1\",\"b\":\"bolt:\\/\\/h\"}" with
     | .ok env =>
       !containsSecretToken env.innerText &&
       !containsInvisibleOrControl env.innerText &&
       !containsRawHtmlTag env.innerText &&
       (countClosingDelimiter nonce env.innerText == 0) &&
       (countOpeningDelimiter nonce env.wrappedText == 1) &&
       (countClosingDelimiter nonce env.wrappedText == 1)
     | .error _ => false) = true ∧
    -- 2b. Parse-first pipeline neutralizes \u200B invisible char, < > tags, and \uDB40\uDC61 Plane-14 surrogate pair:
    (match sanitizeJsonAstPipeline cfg nonce "{\"t\":\"<\\u200B>\\uDB40\\uDC61\"}" with
     | .ok env =>
       !containsSecretToken env.innerText &&
       !containsInvisibleOrControl env.innerText &&
       !containsRawHtmlTag env.innerText &&
       (env.innerText == "{\"t\":\"&lt;&gt;\"}")
     | .error _ => false) = true := by
  refine ⟨⟨"ghp_1", by decide, by decide⟩, by decide, by decide⟩

/-- Universal skipping lemma for `countSublistOccurrences`: if `c ∉ xs`, then no pattern starting
    with `c` can match at any position inside `xs` (even across `xs ++ ys`). -/
theorem countSublistOccurrences_skip_no_head
    (c : Char) (pat xs ys : List Char)
    (hNo : c ∉ xs) :
    countSublistOccurrences (c :: pat) (xs ++ ys) = countSublistOccurrences (c :: pat) ys := by
  induction xs with
  | nil => rfl
  | cons x xr ih =>
    have hxNe : (c == x) = false := by
      cases h : (c == x)
      · rfl
      · have he := eq_of_beq h; subst he; exact False.elim (hNo (List.Mem.head xr))
    have hXrNo : c ∉ xr := fun hm => hNo (List.Mem.tail x hm)
    simp only [List.cons_append, countSublistOccurrences, isExactPrefix, hxNe,
      Bool.false_and, Bool.false_eq_true, ↓reduceIte, Nat.zero_add]
    exact ih hXrNo

/-- Corollary: if `c ∉ xs`, then `countSublistOccurrences (c :: pat) xs = 0`. -/
theorem countSublistOccurrences_eq_zero_of_no_head
    (c : Char) (pat xs : List Char)
    (hNo : c ∉ xs) :
    countSublistOccurrences (c :: pat) xs = 0 := by
  have h := countSublistOccurrences_skip_no_head c pat xs [] hNo
  rw [List.append_nil] at h
  exact h

/-- Helper: `isExactPrefix xs (xs ++ ys) = true`. -/
theorem isExactPrefix_append_self : ∀ (xs ys : List Char),
    isExactPrefix xs (xs ++ ys) = true
  | [], _ => rfl
  | x :: xr, ys => by
    simp only [List.cons_append, isExactPrefix, beq_self_eq_true, Bool.true_and]
    exact isExactPrefix_append_self xr ys

/-- Helper: every character satisfying `isLowerHexChar` is neither `'<'` nor `'>'`. -/
theorem no_lt_in_valid_nonce (nonceHex : String)
    (hNonce : isValidNonceHex128 nonceHex = true) :
    '<' ∉ nonceHex.toList ∧ '>' ∉ nonceHex.toList := by
  unfold isValidNonceHex128 at hNonce
  have ⟨_, hAllHex⟩ := Bool.and_eq_true_iff.mp hNonce
  constructor
  · intro hMem
    have hHex := list_all_mem hAllHex '<' hMem
    have : isLowerHexChar '<' = false := by decide
    rw [this] at hHex; cases hHex
  · intro hMem
    have hHex := list_all_mem hAllHex '>' hMem
    have : isLowerHexChar '>' = false := by decide
    rw [this] at hHex; cases hHex

/-- Core delimiter balance lemma for any `<prefix_{nonce}>\n{inner}\n</prefix_{nonce}>` envelope
    where `tagBody` (e.g. `"untrusted_webmcp_data_"`) starts with `'u'` and contains no `'<'`,
    `nonceHex` is valid 128-bit hex, and `inner` has `'<' ∉ inner.toList`. -/
theorem xml_nonce_envelope_exact_balance
    (tagTail : List Char) (hNoLtTag : '<' ∉ tagTail)
    (nonceHex inner : String)
    (hNonce : isValidNonceHex128 nonceHex = true)
    (hNoLtInner : '<' ∉ inner.toList) :
    let openCs := '<' :: 'u' :: (tagTail ++ nonceHex.toList ++ ['>'])
    let closeCs := '<' :: '/' :: ('u' :: (tagTail ++ nonceHex.toList ++ ['>']))
    let wrappedCs := openCs ++ ('\n' :: (inner.toList ++ ('\n' :: closeCs)))
    countSublistOccurrences closeCs inner.toList = 0 ∧
    countSublistOccurrences openCs inner.toList = 0 ∧
    countSublistOccurrences openCs wrappedCs = 1 ∧
    countSublistOccurrences closeCs wrappedCs = 1 := by
  intro openCs closeCs wrappedCs
  have ⟨hNoLtNonce, _⟩ := no_lt_in_valid_nonce nonceHex hNonce
  have hInnerClose0 : countSublistOccurrences closeCs inner.toList = 0 :=
    countSublistOccurrences_eq_zero_of_no_head '<' _ inner.toList hNoLtInner
  have hInnerOpen0 : countSublistOccurrences openCs inner.toList = 0 :=
    countSublistOccurrences_eq_zero_of_no_head '<' _ inner.toList hNoLtInner
  have hNoLtOpenTail : '<' ∉ ('u' :: (tagTail ++ nonceHex.toList ++ ['>'])) := by
    intro hMem
    rcases List.mem_cons.mp hMem with hEq | hRest
    · cases hEq
    · rcases List.mem_append.mp hRest with hTN | hGt
      · rcases List.mem_append.mp hTN with hT | hN
        · exact hNoLtTag hT
        · exact hNoLtNonce hN
      · rcases List.mem_singleton.mp hGt with hEq; cases hEq
  have hNoLtCloseTail : '<' ∉ ('/' :: ('u' :: (tagTail ++ nonceHex.toList ++ ['>']))) := by
    intro hMem
    rcases List.mem_cons.mp hMem with hEq | hRest
    · cases hEq
    · exact hNoLtOpenTail hRest
  have hNoLtMiddle :
      '<' ∉ (('u' :: (tagTail ++ nonceHex.toList ++ ['>'])) ++ ('\n' :: (inner.toList ++ ['\n']))) := by
    intro hMem
    rcases List.mem_append.mp hMem with h1 | h2
    · exact hNoLtOpenTail h1
    · rcases List.mem_cons.mp h2 with hEq | h3
      · cases hEq
      · rcases List.mem_append.mp h3 with hIn | hNl
        · exact hNoLtInner hIn
        · rcases List.mem_singleton.mp hNl with hEq; cases hEq
  have hWrappedAssoc :
      wrappedCs = '<' :: ((('u' :: (tagTail ++ nonceHex.toList ++ ['>'])) ++
        ('\n' :: (inner.toList ++ ['\n']))) ++ closeCs) := by
    simp only [wrappedCs, openCs, List.append_assoc, List.cons_append, List.nil_append]
  have hOpen1 : countSublistOccurrences openCs wrappedCs = 1 := by
    have hHeadPref : isExactPrefix openCs wrappedCs = true :=
      isExactPrefix_append_self openCs ('\n' :: (inner.toList ++ ('\n' :: closeCs)))
    rw [hWrappedAssoc]
    unfold countSublistOccurrences
    rw [← hWrappedAssoc, hHeadPref, if_pos rfl]
    rw [countSublistOccurrences_skip_no_head '<' _ _ closeCs hNoLtMiddle]
    unfold closeCs countSublistOccurrences
    have hUSlash : (('u' == '/') = false) := by decide
    rw [countSublistOccurrences_eq_zero_of_no_head '<' _ _ hNoLtCloseTail]
    simp only [isExactPrefix, beq_self_eq_true, hUSlash, Bool.true_and, Bool.false_and,
      Bool.false_eq_true, ↓reduceIte, Nat.add_zero]
  have hClose1 : countSublistOccurrences closeCs wrappedCs = 1 := by
    have hHeadNotClose : isExactPrefix closeCs wrappedCs = false := by
      have hSlashU : (('/' == 'u') = false) := by decide
      simp only [wrappedCs, openCs, closeCs, List.cons_append, isExactPrefix,
        beq_self_eq_true, hSlashU, Bool.true_and, Bool.false_and]
    rw [hWrappedAssoc]
    unfold countSublistOccurrences
    rw [← hWrappedAssoc, hHeadNotClose]
    simp only [Bool.false_eq_true, ↓reduceIte, Nat.zero_add]
    rw [countSublistOccurrences_skip_no_head '<' _ _ closeCs hNoLtMiddle]
    unfold closeCs countSublistOccurrences
    have hSelfPref : isExactPrefix ('<' :: '/' :: 'u' :: (tagTail ++ nonceHex.toList ++ ['>']))
        ('<' :: '/' :: 'u' :: (tagTail ++ nonceHex.toList ++ ['>'])) = true := by
      have h0 := isExactPrefix_append_self ('<' :: '/' :: 'u' :: (tagTail ++ nonceHex.toList ++ ['>'])) []
      rw [List.append_nil] at h0
      exact h0
    rw [hSelfPref, if_pos rfl]
    rw [countSublistOccurrences_eq_zero_of_no_head '<' _ _ hNoLtCloseTail]
  exact ⟨hInnerClose0, hInnerOpen0, hOpen1, hClose1⟩

/-- **Theorem 19 (`nonce_spotlighting_zero_inner_closing_delimiter`, `SOTA-02`)**:
    Whenever `wrapNonceSpotlight nonceHex inner = .ok wrapped`, the sanitized `inner` text contains
    ZERO closing delimiters (`countClosingDelimiter nonceHex inner = 0`) and ZERO opening delimiters,
    and `wrapped` contains EXACTLY ONE opening delimiter and EXACTLY ONE closing delimiter. -/
theorem nonce_spotlighting_zero_inner_closing_delimiter
    (nonceHex inner wrapped : String)
    (hOk : wrapNonceSpotlight nonceHex inner = .ok wrapped) :
    countClosingDelimiter nonceHex inner = 0 ∧
    countOpeningDelimiter nonceHex inner = 0 ∧
    countOpeningDelimiter nonceHex wrapped = 1 ∧
    countClosingDelimiter nonceHex wrapped = 1 := by
  unfold wrapNonceSpotlight at hOk
  cases hNonce : isValidNonceHex128 nonceHex with
  | false => rw [hNonce] at hOk; cases hOk
  | true =>
    simp only [hNonce, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hOk
    cases hUni : containsInvisibleOrControl inner with
    | true => rw [hUni, Bool.true_or] at hOk; cases hOk
    | false =>
      cases hHtml : containsRawHtmlTag inner with
      | true => rw [hUni, hHtml] at hOk; cases hOk
      | false =>
        simp only [hUni, hHtml, Bool.or_self, Bool.false_eq_true, ↓reduceIte] at hOk
        injection hOk with hWrapEq
        rw [← hWrapEq]
        have hNoLtInner : '<' ∉ inner.toList := by
          intro hMem
          have hT : containsRawHtmlTag inner = true :=
            list_any_of_mem hMem (by decide)
          rw [hHtml] at hT; cases hT
        have hNoLtTag : '<' ∉ "ntrusted_webmcp_data_".toList := by decide
        have ⟨hC0, hO0, hO1, hC1⟩ :=
          xml_nonce_envelope_exact_balance "ntrusted_webmcp_data_".toList hNoLtTag nonceHex inner hNonce hNoLtInner
        have hOpenEq : (openingDelimiter nonceHex).toList =
            '<' :: 'u' :: ("ntrusted_webmcp_data_".toList ++ nonceHex.toList ++ ['>']) := by
          simp only [openingDelimiter, string_toList_append, List.append_assoc]
          rfl
        have hCloseEq : (closingDelimiter nonceHex).toList =
            '<' :: '/' :: 'u' :: ("ntrusted_webmcp_data_".toList ++ nonceHex.toList ++ ['>']) := by
          simp only [closingDelimiter, string_toList_append, List.append_assoc]
          rfl
        have hWrappedEq :
            (openingDelimiter nonceHex ++ "\n" ++ inner ++ "\n" ++ closingDelimiter nonceHex).toList =
              (openingDelimiter nonceHex).toList ++ ('\n' :: (inner.toList ++ ('\n' :: (closingDelimiter nonceHex).toList))) := by
          simp only [string_toList_append, List.append_assoc]
          rfl
        unfold countClosingDelimiter countOpeningDelimiter
        rw [hWrappedEq, hOpenEq, hCloseEq]
        exact ⟨hC0, hO0, hO1, hC1⟩

/-- **Theorem 20 (`nonce_spotlighting_unforgeable_balance`, `SOTA-02`)**:
    End-to-end 128-bit nonce spotlighting balance for `sanitizeJsonOutputPipeline` (`sanitizeJsonAstPipeline`):
    every admitted `env : SanitizedEnvelope` satisfies `countClosingDelimiter nonceHex env.innerText = 0`,
    `countOpeningDelimiter nonceHex env.wrappedText = 1`, and
    `countClosingDelimiter nonceHex env.wrappedText = 1`. -/
theorem nonce_spotlighting_unforgeable_balance
    (cfg : SanitizerCfg) (nonceHex rawJson : String) (env : SanitizedEnvelope)
    (hOk : sanitizeJsonOutputPipeline cfg nonceHex rawJson = .ok env) :
    countClosingDelimiter nonceHex env.innerText = 0 ∧
    countOpeningDelimiter nonceHex env.wrappedText = 1 ∧
    countClosingDelimiter nonceHex env.wrappedText = 1 := by
  unfold sanitizeJsonOutputPipeline sanitizeJsonAstPipeline at hOk
  cases hCap : capRawBytes (computeMaxRawBytes cfg.maxOutputChars) true (toUtf8Bytes rawJson) with
  | error _ => simp [hCap] at hOk
  | ok _ =>
    simp only [hCap] at hOk
    cases hParse : parseJsonBounded cfg.maxDepth rawJson with
    | error _ => simp [hParse] at hOk
    | ok decodedAst =>
      simp only [hParse] at hOk
      cases hSan : sanitizeDecodedAst cfg.maxDepth decodedAst with
      | error _ => simp [hSan] at hOk
      | ok cleanAst =>
        simp only [hSan] at hOk
        by_cases hLen : (serializeJsonAst cleanAst).toList.length > cfg.maxOutputChars
        · rw [if_pos hLen] at hOk; cases hOk
        · rw [if_neg hLen] at hOk
          cases hWrap : wrapNonceSpotlight nonceHex (serializeJsonAst cleanAst) with
          | error _ => simp [hWrap] at hOk
          | ok wrapped =>
            simp only [hWrap] at hOk
            injection hOk with hEnvEq
            rw [← hEnvEq]
            have ⟨hC0, _, hO1, hC1⟩ :=
              nonce_spotlighting_zero_inner_closing_delimiter nonceHex (serializeJsonAst cleanAst) wrapped hWrap
            exact ⟨hC0, hO1, hC1⟩

/-- **Theorem 21 (`error_channel_complete_mediation_and_bounded`, `RT-11`)**:
    Every webpage/CDP error envelope admitted by `sanitizeWebpageErrorChannel` enforces:
    1. Strict `≤ 2,048`-character inner length cap (`MAX_UNTRUSTED_ERROR_CHANNEL_BYTES`),
    2. Zero leaked secrets (`containsSecretToken env.innerText = false`),
    3. Zero invisible/Bidi/control characters (`containsInvisibleOrControl env.innerText = false`),
    4. Zero raw HTML/XML brackets (`containsRawHtmlTag env.innerText = false`),
    5. Zero inner closing tags & exact `1 : 1` `<untrusted_webmcp_error_{nonceHex}>` delimiter balance! -/
theorem error_channel_complete_mediation_and_bounded
    (nonceHex rawErr : String) (env : SanitizedErrorEnvelope)
    (hOk : sanitizeWebpageErrorChannel nonceHex rawErr = .ok env) :
    env.innerText.toList.length ≤ MAX_UNTRUSTED_ERROR_CHANNEL_BYTES ∧
    containsSecretToken env.innerText = false ∧
    containsInvisibleOrControl env.innerText = false ∧
    containsRawHtmlTag env.innerText = false ∧
    countErrorClosingDelimiter nonceHex env.innerText = 0 ∧
    countErrorOpeningDelimiter nonceHex env.wrappedText = 1 ∧
    countErrorClosingDelimiter nonceHex env.wrappedText = 1 := by
  unfold sanitizeWebpageErrorChannel at hOk
  cases hNonce : isValidNonceHex128 nonceHex with
  | false => simp [hNonce] at hOk
  | true =>
    simp only [hNonce, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hOk
    let capped := String.mk (capSanitizedChars MAX_UNTRUSTED_ERROR_CHANNEL_BYTES
      (sanitizeDecodedScalar (decodePlainTextEscapes
        (String.mk (rawErr.toList.take (MAX_UNTRUSTED_ERROR_CHANNEL_BYTES + ERROR_CHANNEL_SCRUB_LOOKAHEAD_BYTES))))).toList)
    change (if (containsInvisibleOrControl capped || containsRawHtmlTag capped || containsSecretToken capped) = true
      then Except.error KernelErrorClass.secretOrInjectionBlocked
      else Except.ok {
        innerText := capped
        wrappedText := errorOpeningDelimiter nonceHex ++ "\n" ++ capped ++ "\n" ++ errorClosingDelimiter nonceHex
        nonceHex := nonceHex }) = .ok env at hOk
    cases hUni : containsInvisibleOrControl capped with
    | true => simp [hUni] at hOk
    | false =>
      cases hHtml : containsRawHtmlTag capped with
      | true => simp [hUni, hHtml] at hOk
      | false =>
        cases hSec : containsSecretToken capped with
        | true => simp [hUni, hHtml, hSec] at hOk
        | false =>
          simp only [hUni, hHtml, hSec, Bool.or_self, Bool.false_eq_true, ↓reduceIte] at hOk
          injection hOk with hEnvEq
          rw [← hEnvEq]
          have hLenLe : capped.toList.length ≤ MAX_UNTRUSTED_ERROR_CHANNEL_BYTES :=
            (list_take_length_bounds MAX_UNTRUSTED_ERROR_CHANNEL_BYTES _).1
          have hNoLtInner : '<' ∉ capped.toList := by
            intro hMem
            have hT : containsRawHtmlTag capped = true :=
              List.any_eq_true.mpr ⟨'<', hMem, by decide⟩
            rw [hHtml] at hT; cases hT
          have hNoLtTag : '<' ∉ "ntrusted_webmcp_error_".toList := by decide
          have ⟨hC0, _, hO1, hC1⟩ :=
            xml_nonce_envelope_exact_balance "ntrusted_webmcp_error_".toList hNoLtTag nonceHex capped hNonce hNoLtInner
          have hOpenEq : (errorOpeningDelimiter nonceHex).toList =
              '<' :: 'u' :: ("ntrusted_webmcp_error_".toList ++ nonceHex.toList ++ ['>']) := by
            simp [errorOpeningDelimiter, string_toList_append, List.append_assoc]
          have hCloseEq : (errorClosingDelimiter nonceHex).toList =
              '<' :: '/' :: 'u' :: ("ntrusted_webmcp_error_".toList ++ nonceHex.toList ++ ['>']) := by
            simp [errorClosingDelimiter, string_toList_append, List.append_assoc]
          have hWrappedEq :
              (errorOpeningDelimiter nonceHex ++ "\n" ++ capped ++ "\n" ++ errorClosingDelimiter nonceHex).toList =
                (errorOpeningDelimiter nonceHex).toList ++ ('\n' :: (capped.toList ++ ('\n' :: (errorClosingDelimiter nonceHex).toList))) := by
            simp [string_toList_append, List.append_assoc]
          unfold countErrorClosingDelimiter countErrorOpeningDelimiter
          rw [hWrappedEq, hOpenEq, hCloseEq]
          exact ⟨hLenLe, hSec, hUni, hHtml, hC0, hO1, hC1⟩

set_option maxRecDepth 32768 in
/-- **Theorem 22 (`error_channel_complete_mediation`, `RT-11`)**:
    Adversarial PoC verification on `sanitizeWebpageErrorChannel`: for a valid 128-bit
    hex `nonceHex` and a raw thrown webpage exception containing escaped `ghp\u005f...` secrets
    and `<x>` raw HTML/tag brackets, `sanitizeWebpageErrorChannel` succeeds without leaking
    secrets or raw HTML tags while maintaining `1 : 1` error-nonce delimiter balance. -/
theorem error_channel_complete_mediation :
    let nonce := "fedcba9876543210fedcba9876543210"
    (match sanitizeWebpageErrorChannel nonce "Err: ghp\\u005f1 <x>" with
     | .ok env =>
       (env.innerText.toList.length ≤ 2048) &&
       !containsSecretToken env.innerText &&
       !containsInvisibleOrControl env.innerText &&
       !containsRawHtmlTag env.innerText &&
       (countErrorClosingDelimiter nonce env.innerText == 0) &&
       (countErrorOpeningDelimiter nonce env.wrappedText == 1) &&
       (countErrorClosingDelimiter nonce env.wrappedText == 1)
     | .error _ => false) = true := by
  decide

/-!
## 11. Anchored `SanitizedOutputEnvelope` & Strict Interior Zero-HTML (`RT2-33`)
-/

/-- Unicode interlinear annotation anchors (`U+FFF9..=U+FFFB`) blocked by `RT2-33`. -/
def isInterlinearAnnotationChar (c : Char) : Bool :=
  let v := c.toNat
  decide (0xFFF9 ≤ v ∧ v ≤ 0xFFFB)

/-- Predicate checking whether `s` contains any `U+FFF9..=U+FFFB` interlinear annotation anchor. -/
def containsInterlinearAnnotation (s : String) : Bool :=
  s.toList.any isInterlinearAnnotationChar

/-- Structural prefix stripper over `List Char`. -/
def stripPrefixChars : List Char → List Char → Option (List Char)
  | [], ys => some ys
  | _ :: _, [] => none
  | x :: xs, y :: ys =>
    if x == y then stripPrefixChars xs ys else none

/-- Structural suffix stripper over `List Char`. -/
def stripSuffixChars (suf xs : List Char) : Option (List Char) :=
  match stripPrefixChars suf.reverse xs.reverse with
  | none => none
  | some revPrefix => some revPrefix.reverse

/-- Splits a character list at the first `'>'` into `(attrs, afterGt)`. -/
def splitAtFirstGt : List Char → Option (List Char × List Char)
  | [] => none
  | c :: rest =>
    if c == '>' then some ([], rest)
    else
      match splitAtFirstGt rest with
      | none => none
      | some (attrs, after) => some (c :: attrs, after)

/-- Verified output envelope minted by `mintSanitizedOutputEnvelope` (`RT2-33`). -/
structure SanitizedOutputEnvelope where
  text : String
  nonceHex : String
  deriving DecidableEq, Repr, Inhabited

/-- Pure executable kernel monitor mirroring `src/verified_kernel/decisions.rs::mint_sanitized_output_envelope`
    1-to-1 (`RT2-33`):
    1. Enforces valid 128-bit lowercase hex `nonceHex`.
    2. Rejects all invisible/Bidi/control codepoints plus `U+FFF9..=U+FFFB` interlinear annotations.
    3. Enforces `maxTotalChars` when `maxTotalChars > 0`.
    4. When `requireSpotlightWrapper = true`, strictly anchors `<untrusted_webmcp_data_{nonceHex}[ attrs]>`
       at byte 0 and `</untrusted_webmcp_data_{nonceHex}>` at EOF, and enforces strict interior
       Zero-HTML (zero `'<'` or `'>'` inside the payload body).
    5. When `requireSpotlightWrapper = false`, rejects any `'<'` or `'>'` anywhere in `text`. -/
def mintSanitizedOutputEnvelope
    (text nonceHex : String)
    (requireSpotlightWrapper : Bool)
    (maxTotalChars : Nat) : Except KernelErrorClass SanitizedOutputEnvelope :=
  if !isValidNonceHex128 nonceHex then
    .error .invalidJson
  else if containsInvisibleOrControl text || containsInterlinearAnnotation text then
    .error .secretOrInjectionBlocked
  else if maxTotalChars > 0 && text.toList.length > maxTotalChars then
    .error .sanitizerByteCapExceeded
  else if requireSpotlightWrapper then
    let openPrefix := ("<untrusted_webmcp_data_" ++ nonceHex).toList
    let closeTag := ("</untrusted_webmcp_data_" ++ nonceHex ++ ">").toList
    match stripPrefixChars openPrefix text.toList with
    | none => .error .secretOrInjectionBlocked
    | some afterPrefix =>
      let afterOpenOpt : Option (List Char) :=
        match afterPrefix with
        | [] => none
        | c0 :: rest0 =>
          if c0 == '>' then some rest0
          else if c0 == ' ' then
            match splitAtFirstGt rest0 with
            | none => none
            | some (attrs, rest) =>
              if attrs.any (fun c => c == '<' || c == '\n' || c == '\r') then none
              else some rest
          else none
      match afterOpenOpt with
      | none => .error .secretOrInjectionBlocked
      | some afterOpen =>
        match stripSuffixChars closeTag afterOpen with
        | none => .error .secretOrInjectionBlocked
        | some inner =>
          if inner.any (fun c => c == '<' || c == '>') then
            .error .secretOrInjectionBlocked
          else
            .ok { text := text, nonceHex := nonceHex }
  else if text.toList.any (fun c => c == '<' || c == '>') then
    .error .secretOrInjectionBlocked
  else
    .ok { text := text, nonceHex := nonceHex }

private theorem stripPrefixChars_sound :
    ∀ (pfx xs rest : List Char),
      stripPrefixChars pfx xs = some rest → xs = pfx ++ rest := by
  intro pfx
  induction pfx with
  | nil =>
    intro xs rest h
    unfold stripPrefixChars at h
    injection h with hEq
  | cons p ps ih =>
    intro xs rest h
    cases xs with
    | nil => cases h
    | cons x xs' =>
      unfold stripPrefixChars at h
      by_cases hEq : (p == x) = true
      · rw [if_pos hEq] at h
        have hpx : p = x := eq_of_beq hEq
        subst hpx
        have hTail := ih xs' rest h
        simp [hTail]
      · rw [if_neg hEq] at h; cases h

private theorem stripSuffixChars_sound (suf xs pre : List Char)
    (h : stripSuffixChars suf xs = some pre) :
    xs = pre ++ suf := by
  unfold stripSuffixChars at h
  cases hs : stripPrefixChars suf.reverse xs.reverse with
  | none => rw [hs] at h; cases h
  | some revPre =>
    rw [hs] at h
    injection h with hEq
    have hRev := stripPrefixChars_sound suf.reverse xs.reverse revPre hs
    have hRev2 := congrArg List.reverse hRev
    simp only [List.reverse_reverse, List.reverse_append] at hRev2
    rw [← hEq]
    exact hRev2

private theorem splitAtFirstGt_sound :
    ∀ (xs attrs rest : List Char),
      splitAtFirstGt xs = some (attrs, rest) → xs = attrs ++ ('>' :: rest) := by
  intro xs
  induction xs with
  | nil => intro attrs rest h; cases h
  | cons c cs ih =>
    intro attrs rest h
    unfold splitAtFirstGt at h
    by_cases hGt : (c == '>') = true
    · rw [if_pos hGt] at h
      have hc : c = '>' := eq_of_beq hGt
      subst hc
      injection h with hPair
      have hA : [] = attrs := congrArg Prod.fst hPair
      have hR : cs = rest := congrArg Prod.snd hPair
      subst hA; subst hR
      rfl
    · rw [if_neg hGt] at h
      cases hs : splitAtFirstGt cs with
      | none => rw [hs] at h; cases h
      | some p =>
        rw [hs] at h
        rcases p with ⟨a, r⟩
        injection h with hPair
        have hA : c :: a = attrs := congrArg Prod.fst hPair
        have hR : r = rest := congrArg Prod.snd hPair
        subst hA; subst hR
        have hSub := ih a r hs
        simp [hSub]

/-- **Theorem 23 (`mint_sanitized_output_envelope_anchored_zero_html`, `RT2-33`)**:
    Any `SanitizedOutputEnvelope` admitted by `mintSanitizedOutputEnvelope` with
    `requireSpotlightWrapper = true`:
    1. Carries a valid 128-bit lowercase hex nonce,
    2. Contains zero invisible/Bidi/control characters and zero `U+FFF9..=U+FFFB` interlinear anchors,
    3. Obeys `maxTotalChars` whenever `maxTotalChars > 0`,
    4. Begins with the exact anchored opening nonce tag `<untrusted_webmcp_data_{nonceHex}...>`
       and ends with the exact anchored closing nonce tag `</untrusted_webmcp_data_{nonceHex}>`,
    5. Contains zero `'<'` and zero `'>'` characters strictly inside the payload body (making
       closing-tag breakout syntactically impossible). -/
theorem mint_sanitized_output_envelope_anchored_zero_html
    (text nonceHex : String) (maxTotalChars : Nat) (env : SanitizedOutputEnvelope)
    (hOk : mintSanitizedOutputEnvelope text nonceHex true maxTotalChars = .ok env) :
    isValidNonceHex128 env.nonceHex = true ∧
    containsInvisibleOrControl env.text = false ∧
    containsInterlinearAnnotation env.text = false ∧
    (maxTotalChars > 0 → env.text.toList.length ≤ maxTotalChars) ∧
    ∃ (attrs inner : List Char),
      env.text.toList =
        ("<untrusted_webmcp_data_" ++ env.nonceHex).toList ++ attrs ++ ['>'] ++ inner ++
        ("</untrusted_webmcp_data_" ++ env.nonceHex ++ ">").toList ∧
      '<' ∉ inner ∧ '>' ∉ inner := by
  unfold mintSanitizedOutputEnvelope at hOk
  cases hNonce : isValidNonceHex128 nonceHex with
  | false => simp [hNonce] at hOk
  | true =>
    simp only [hNonce, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hOk
    cases hInv : containsInvisibleOrControl text with
    | true => simp [hInv] at hOk
    | false =>
      cases hInter : containsInterlinearAnnotation text with
      | true => simp [hInv, hInter] at hOk
      | false =>
        simp only [hInv, hInter, Bool.or_self, Bool.false_eq_true, ↓reduceIte] at hOk
        by_cases hCap : (maxTotalChars > 0 && text.toList.length > maxTotalChars) = true
        · rw [if_pos hCap] at hOk; cases hOk
        · rw [if_neg hCap] at hOk
          cases hPfx : stripPrefixChars ("<untrusted_webmcp_data_" ++ nonceHex).toList text.toList with
          | none => rw [hPfx] at hOk; cases hOk
          | some afterPrefix =>
            rw [hPfx] at hOk
            have hTextPfx := stripPrefixChars_sound _ _ _ hPfx
            have hCapLe : maxTotalChars > 0 → text.toList.length ≤ maxTotalChars := by
              intro hPos
              by_cases hGt : text.toList.length > maxTotalChars
              · have hT : (maxTotalChars > 0 && text.toList.length > maxTotalChars) = true := by
                  rw [decide_eq_true hPos, decide_eq_true hGt]; rfl
                exact False.elim (hCap hT)
              · omega
            cases afterPrefix with
            | nil => simp at hOk
            | cons c0 rest0 =>
              dsimp only at hOk
              by_cases hGt0 : (c0 == '>') = true
              · rw [if_pos hGt0] at hOk
                have hGtEq : c0 = '>' := eq_of_beq hGt0
                subst hGtEq
                dsimp only at hOk
                cases hSuf : stripSuffixChars ("</untrusted_webmcp_data_" ++ nonceHex ++ ">").toList rest0 with
                | none => rw [hSuf] at hOk; cases hOk
                | some inner =>
                  rw [hSuf] at hOk
                  dsimp only at hOk
                  by_cases hBad : inner.any (fun c => c == '<' || c == '>') = true
                  · rw [if_pos hBad] at hOk; cases hOk
                  · rw [if_neg hBad] at hOk
                    injection hOk with hEnv
                    subst hEnv
                    have hRestEq := stripSuffixChars_sound _ _ _ hSuf
                    have hNoLt : '<' ∉ inner := by
                      intro hMem
                      have hT : inner.any (fun c => c == '<' || c == '>') = true :=
                        List.any_eq_true.mpr ⟨'<', hMem, by decide⟩
                      exact hBad hT
                    have hNoGt : '>' ∉ inner := by
                      intro hMem
                      have hT : inner.any (fun c => c == '<' || c == '>') = true :=
                        List.any_eq_true.mpr ⟨'>', hMem, by decide⟩
                      exact hBad hT
                    refine ⟨hNonce, hInv, hInter, hCapLe, [], inner, ?_, hNoLt, hNoGt⟩
                    rw [hTextPfx, hRestEq]
                    simp [List.append_assoc]
              · rw [if_neg hGt0] at hOk
                by_cases hSp0 : (c0 == ' ') = true
                · rw [if_pos hSp0] at hOk
                  have hSpEq : c0 = ' ' := eq_of_beq hSp0
                  subst hSpEq
                  cases hSplit : splitAtFirstGt rest0 with
                  | none => rw [hSplit] at hOk; cases hOk
                  | some p =>
                    rcases p with ⟨attrs, afterOpen⟩
                    rw [hSplit] at hOk
                    dsimp only at hOk
                    by_cases hBadAttr : attrs.any (fun c => c == '<' || c == '\n' || c == '\r') = true
                    · rw [if_pos hBadAttr] at hOk; cases hOk
                    · rw [if_neg hBadAttr] at hOk
                      dsimp only at hOk
                      cases hSuf : stripSuffixChars ("</untrusted_webmcp_data_" ++ nonceHex ++ ">").toList afterOpen with
                      | none => rw [hSuf] at hOk; cases hOk
                      | some inner =>
                        rw [hSuf] at hOk
                        dsimp only at hOk
                        by_cases hBad : inner.any (fun c => c == '<' || c == '>') = true
                        · rw [if_pos hBad] at hOk; cases hOk
                        · rw [if_neg hBad] at hOk
                          injection hOk with hEnv
                          subst hEnv
                          have hSplitEq := splitAtFirstGt_sound _ _ _ hSplit
                          have hRestEq := stripSuffixChars_sound _ _ _ hSuf
                          have hNoLt : '<' ∉ inner := by
                            intro hMem
                            have hT : inner.any (fun c => c == '<' || c == '>') = true :=
                              List.any_eq_true.mpr ⟨'<', hMem, by decide⟩
                            exact hBad hT
                          have hNoGt : '>' ∉ inner := by
                            intro hMem
                            have hT : inner.any (fun c => c == '<' || c == '>') = true :=
                              List.any_eq_true.mpr ⟨'>', hMem, by decide⟩
                            exact hBad hT
                          refine ⟨hNonce, hInv, hInter, hCapLe, ' ' :: attrs, inner, ?_, hNoLt, hNoGt⟩
                          rw [hTextPfx, hSplitEq, hRestEq]
                          simp [List.append_assoc]
                · rw [if_neg hSp0] at hOk
                  cases hOk

end WebMcpKernel.SanitizerOrdering
