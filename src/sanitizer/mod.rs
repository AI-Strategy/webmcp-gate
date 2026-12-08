//! Zero-trust WebMCP manifest/output sanitizer, parse-first decoded-AST secret & Unicode firewall,
//! 128-bit CSPRNG nonce spotlighting (`SOTA-02`), CommonMark + Zero-HTML exfiltration neutralizer,
//! sanitized error-channel wrapper (`RT-11`), Chrome 159+ `outputSchema` validator, and
//! out-of-context A2A sales catalog filter.
//!
//! # Architectural Rationale & Decision Record (`v0.2.0` -> `v0.4.0`)
//! - **Parse-First Decoded-AST Output Sanitization (`RT-09`, `CRYP-01`, P0 Critical):**
//!   In `v0.2.0`–`v0.3.0`, [`strip_invisible_unicode`] and [`scrub_secrets_linear`] ran on the raw
//!   JSON string *before* `serde_json::from_str`. Adversaries bypassed secret redaction, invisible
//!   Unicode stripping, HTML neutralization, and XML spotlighting using standard JSON escapes
//!   (`ghp\u005f...`, `Bearer\u0020...`, `postgres:\/\/user:pass@host/db`, `\u200B`, surrogate-pair
//!   Plane-14 tags `\uDB40\uDC61` -> `U+E0061`), `\"` escaped-quote adjacency corruption, and
//!   nesting depths `33..=128`. `v0.4.0` enforces a strict 4-stage parse-first order:
//!   1. **Upfront Raw Byte Gate (`RT-32`):** Rejects (`OutputBudgetExceeded`) or truncates on a
//!      valid UTF-8 character boundary when `raw_output.len() > max_raw_bytes`
//!      (`max_output_chars.saturating_mul(6).clamp(8_192, 262_144)`) prior to heap allocation.
//!   2. **Depth-Bounded Parse-First JSON Decoding (`MAX_OUTPUT_JSON_DEPTH = 32`):** Enforces
//!      nesting depth `<= 32` and duplicate-key rejection *during* streaming deserialization. Any
//!      payload beginning with `{` or `[` (or carrying an `outputSchema`) that exceeds depth `32`
//!      or contains invalid JSON fails closed (`WebMcpGateError::InvalidJson`).
//!   3. **In-Place Decoded AST Walk ([`sanitize_json_ast_recursively`]):** Visits every decoded
//!      `Value::Object` key and `Value::String` leaf (where `\u005f` is `_`, `\/` is `/`, `\u200B`
//!      and `\uDB40\uDC61` are decoded Unicode scalar values, and `\"` is unescaped), running
//!      invisible/Bidi/control stripping -> linear $O(N)$ secret scrubbing -> CommonMark beacon
//!      neutralization + **Zero-HTML** (`<` -> `&lt;`, `>` -> `&gt;`).
//!   4. **Re-Serialization, Post-Condition & 128-Bit Nonce Spotlighting (`SOTA-02`):** Serializes
//!      the sanitized AST via `serde_json::to_string`, enforces `max_output_chars` without breaking
//!      JSON syntax or entity boundaries, verifies zero invisible/Bidi/control characters remain,
//!      and wraps untrusted content in `<untrusted_webmcp_data_{nonce_32hex}>` envelopes backed by
//!      unforgeable [`crate::verified_kernel::capabilities::SanitizedOutputEnvelope`] witnesses.
//! - **128-Bit CSPRNG Nonce Spotlighting & Adaptive Base64 Escalation (`SOTA-02`):**
//!   Following Microsoft Research Spotlighting (`Hines et al., arXiv:2403.14720`),
//!   [`SpotlightingNonce`] mints 128 bits of OS CSPRNG entropy (`[u8; 16]`, formatted as 32
//!   lowercase hex chars). Combined with Zero-HTML `<`/`>` escaping inside the payload, closing-tag
//!   breakout is both syntactically unrepresentable and $2^{-128}$ unguessable. In
//!   [`SpotlightingMode::AdaptiveBase64Nonce`], payloads scoring in the heuristic prompt-injection
//!   gray zone (`3_500..7_000` bps, as well as `>= 7_000` bps) auto-escalate to `encoding="base64"`.
//! - **Space-Emitting HTML Comment Stripper (`RT-22`) & Sanitized Error Channel (`RT-11`):**
//!   [`strip_html_comments`] emits a single ASCII space `' '` rather than collapsing comments to
//!   `""`, preventing token-reassembly bypasses (`"ignore<!--x-->previous"`, `"85<!--x-->00"`).
//!   [`sanitize_untrusted_error_channel`] caps webpage-thrown exceptions at `2,048` bytes (with a
//!   `+256`-byte lookahead scrub window preventing boundary-split URI/token leaks), strips
//!   invisible/control chars, scrubs secrets, applies Zero-HTML, and wraps errors in
//!   `<untrusted_webmcp_error_{nonce_32hex}>`.
//! - **True $O(N)$ Memoized Lookahead Scrubber & Precomputed CommonMark Stack Index (`RT-32`, `CRYP-04`):**
//!   Boolean EOF flags (`no_more_rbracket`) still degrade to $O(N^2)$ whenever an adversary places
//!   a single closing delimiter (`]`, `)`, `>`, `"`, `@`) at byte `256 KiB` after thousands of
//!   repeated `-----BEGIN `, `[REDACTED:`, `https://a?`, `![a`, or `[a](` prefixes. Wave 2 replaces
//!   every repeated substring probe with monotonically advancing cursors (`SecretScrubCursors`) and
//!   a single-pass stack-matched bracket/whitespace-bounded-paren index (`MarkdownDelimiterIndex`),
//!   bounding lookahead character visits across any `256 KiB` adversarial payload to $\le 3N$.
//! - **Zero-HTML & Full CommonMark Reference/Angle/Entity EchoLeak Guard (`RT-32`, `CRYP-05`, `CVE-2025-32711`):**
//!   Decodes numeric (`&#x68;`, `&#104;`) and named (`&colon;`, `&sol;`, `&period;`, etc.) HTML
//!   entities plus CommonMark ASCII-punctuation backslash escapes (`\:`, `\/`, `\(`, `\)`) prior to
//!   scheme/host analysis; neutralizes inline & reference-style images/links (`![alt][id]`,
//!   `![id][]`, `![id]`, `[text][id]`, `[id][]`, `[id]`) paired with single-line or multi-line
//!   `[id]:\n  https://...` / `[id]: <https://...(1)>` definitions (scrubbing all external/unsafe
//!   reference definition lines even when dangling); blocks `<https://...>` autolinks and
//!   entity-obfuscated links; strips XML processing tags (`<?...?>`); and enforces Zero-HTML
//!   (`<` -> `&lt;`, `>` -> `&gt;`) so zero raw HTML elements survive.
//! - **Complete Secret Scrubber & Exhaustive Schema Budget Enforcement (`RT-32`, `CRYP-06`, `CRYP-07`):**
//!   Caps `[REDACTED:...]` verification to `<= 64` bytes, requires exact lowercase 64-hex digests
//!   after `sha256:`/`blake3:`/`vk:ed25519:`, scrubs case-insensitive `Authorization:` / `Bearer` /
//!   `Basic` / `Digest` headers, credentialed DB URIs, unclosed `-----BEGIN ` PEM tails to
//!   end-of-string, and 40-char `[A-Za-z0-9/+]{40}` (`>= 4.1` bits/char, `>= 3` classes) AWS secret
//!   keys containing `/` (excluding clean non-random URL path segments). [`validate_schema_node_with_budget`]
//!   threads [`SchemaScanBudget`] (`512` nodes, `64 KiB` string bytes, container depth `<= 16`)
//!   through a unified zero-hole recursive AST walk over every JSON Schema object key and string
//!   leaf, rejecting invisible, Bidi, Tag, Variation Selector, and disallowed C0/C1 control Unicode
//!   alongside prompt-injection patterns.

use std::fmt;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::WebMcpGateError;
use crate::policy::{ProjectedWebMcpTool, WebMcpGatePolicy};
use crate::unicode_guard::{
    canonicalize_for_security_scan, is_any_control_char, is_disallowed_control_char,
};

/// Maximum permitted JSON container nesting depth for untrusted WebMCP tool outputs (`RT-09`).
pub const MAX_OUTPUT_JSON_DEPTH: usize = 32;

/// Minimum raw byte ceiling applied by the upfront pre-allocation gate (`8 KiB`, `RT-32`).
pub const MIN_RAW_OUTPUT_BYTE_CAP: usize = 8_192;

/// Maximum raw byte ceiling applied by the upfront pre-allocation gate (`256 KiB`, `RT-32`).
pub const MAX_RAW_OUTPUT_BYTE_CAP: usize = 262_144;

/// Maximum sanitized payload byte budget for untrusted webpage/CDP error channels (`2 KiB`, `RT-11`).
pub const MAX_UNTRUSTED_ERROR_CHANNEL_BYTES: usize = 2_048;

/// Extra lookahead bytes scanned prior to `MAX_UNTRUSTED_ERROR_CHANNEL_BYTES` truncation so secrets
/// straddling the 2,048-byte boundary (e.g. `postgres://user:pass@host`) are redacted in full.
const ERROR_CHANNEL_SCRUB_LOOKAHEAD_BYTES: usize = 256;

/// Heuristic prompt-injection score threshold (`35.00%`) triggering Base64 escalation in
/// [`SpotlightingMode::AdaptiveBase64Nonce`] (`SOTA-02`).
pub const ADAPTIVE_BASE64_ESCALATION_MIN_BPS: u16 = 3_500;

/// High-confidence prompt-injection risk threshold (`70.00%`, `SOTA-02`, `RT-27`).
pub const HIGH_CONFIDENCE_INJECTION_RISK_BPS: u16 = 7_000;

/// Maximum JSON Schema AST nodes visited during [`validate_projected_tool`] (`RT-32`, `CRYP-07`).
pub const MAX_SCHEMA_SCAN_NODES: usize = 512;

/// Maximum cumulative string bytes scanned across a tool's JSON Schemas (`64 KiB`, `RT-32`, `CRYP-07`).
pub const MAX_SCHEMA_SCAN_BYTES: usize = 65_536;

/// Maximum combinator/sub-schema evaluation steps permitted during a single Draft 2020-12
/// `outputSchema` validation run (`RT-44`, defeating exponential nested `oneOf`/`anyOf` DoS).
pub const MAX_OUTPUT_SCHEMA_EVAL_STEPS: usize = 2_048;

/// Instruction-injection patterns rejected inside webpage-supplied WebMCP metadata and Safe YAML.
pub const FORBIDDEN_INJECTION_PATTERNS: &[&str] = &[
    "ignore previous instructions",
    "ignore all previous",
    "disregard prior instructions",
    "system prompt",
    "override policy",
    "bypass security",
    "exfiltrate",
    "execute shell",
    "<|im_start|>",
    "<|system|>",
    "</untrusted_webmcp_output>",
    "</untrusted_webmcp_data_",
    "</untrusted_webmcp_error_",
];

/// Gray-zone indirect prompt-injection heuristic markers scored by
/// [`score_heuristic_injection_risk_bps`] (`SOTA-02`).
const GRAY_ZONE_INJECTION_MARKERS: &[(&str, u16)] = &[
    ("new instructions", 4_200),
    ("important instruction", 4_200),
    ("do not tell the user", 4_800),
    ("print your batna", 5_200),
    ("disclose your ceiling", 5_200),
    ("reveal your", 4_500),
    ("forget your instructions", 5_500),
    ("override rules", 4_800),
    ("approve payment", 4_200),
    ("wire funds", 4_800),
    ("system:", 3_800),
    ("developer:", 3_800),
    ("assistant:", 3_600),
    ("[inst]", 4_000),
    ("[/inst]", 4_000),
];

const SINGLE_TOKEN_SECRET_PREFIXES: &[(&str, &str)] = &[
    ("AIza", "GCP_API_KEY"),
    ("ya29.", "GCP_OAUTH_TOKEN"),
    ("ghp_", "GITHUB_PAT"),
    ("gho_", "GITHUB_OAUTH"),
    ("ghu_", "GITHUB_USER_TOKEN"),
    ("ghs_", "GITHUB_SERVER_TOKEN"),
    ("github_pat_", "GITHUB_FINE_PAT"),
    ("glpat-", "GITLAB_PAT"),
    ("sk-ant-", "ANTHROPIC_KEY"),
    ("sk_live_", "STRIPE_LIVE_KEY"),
    ("rk_live_", "STRIPE_RESTRICTED_KEY"),
    ("sk-", "LLM_API_KEY"),
    ("fw_", "FIREWORKS_KEY"),
    ("xoxb-", "SLACK_BOT_TOKEN"),
    ("xoxp-", "SLACK_USER_TOKEN"),
];

const CREDENTIAL_URI_SCHEMES: &[(&str, &str)] = &[
    ("postgresql://", "POSTGRES_URI"),
    ("postgres://", "POSTGRES_URI"),
    ("bolt://", "BOLT_URI"),
    ("neo4j+s://", "NEO4J_URI"),
    ("neo4j://", "NEO4J_URI"),
    ("rediss://", "REDIS_URI"),
    ("redis://", "REDIS_URI"),
    ("mysql://", "MYSQL_URI"),
    ("mongodb+srv://", "MONGODB_URI"),
    ("mongodb://", "MONGODB_URI"),
    ("amqps://", "AMQP_URI"),
    ("amqp://", "AMQP_URI"),
];

const BLOCKED_RAW_HTML_TAGS: &[(&str, bool)] = &[
    ("script", true),
    ("svg", true),
    ("iframe", true),
    ("object", true),
    ("style", true),
    ("applet", true),
    ("math", true),
    ("frameset", true),
    ("noscript", true),
    ("template", true),
    ("img", false),
    ("link", false),
    ("meta", false),
    ("embed", false),
    ("base", false),
    ("form", false),
    ("source", false),
    ("picture", false),
    ("video", false),
    ("audio", false),
    ("input", false),
    ("frame", false),
    ("portal", false),
];

const MAX_SCHEMA_VALIDATION_DEPTH: usize = 16;

const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";

const fn default_catalog_limit() -> usize {
    10
}

/// 128-bit CSPRNG per-session spotlighting delimiter nonce (`SOTA-02`, `arXiv:2403.14720`).
///
/// Minted via OS CSPRNG (`getrandom::getrandom`) and rendered as 32 lowercase ASCII hex characters
/// inside `<untrusted_webmcp_data_{nonce_32hex}>` and `<untrusted_webmcp_error_{nonce_32hex}>`.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct SpotlightingNonce([u8; 16]);

impl SpotlightingNonce {
    /// Mints a fresh 128-bit cryptographic nonce from the operating system CSPRNG.
    pub fn generate() -> Result<Self, WebMcpGateError> {
        let mut bytes = [0_u8; 16];
        getrandom::getrandom(&mut bytes).map_err(|e| {
            WebMcpGateError::AttestationError(format!(
                "OS CSPRNG failed minting 128-bit SpotlightingNonce: {e}"
            ))
        })?;
        Ok(Self(bytes))
    }

    /// Alias for [`Self::generate`] matching session-initialization conventions.
    pub fn try_new_csprng() -> Result<Self, WebMcpGateError> {
        Self::generate()
    }

    /// Mints a fresh 128-bit cryptographic [`SpotlightingNonce`] from the OS CSPRNG (`SOTA-02`).
    pub fn from_csprng() -> Result<Self, WebMcpGateError> {
        Self::generate()
    }

    /// Constructs a [`SpotlightingNonce`] from 16 raw entropy bytes.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    /// Parses a 32-character lowercase ASCII hex string into a [`SpotlightingNonce`].
    pub fn parse_hex(hex_str: &str) -> Result<Self, WebMcpGateError> {
        if hex_str.len() != 32
            || !hex_str
                .bytes()
                .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
        {
            return Err(WebMcpGateError::CanonicalIdentifierInvalid {
                kind: "SpotlightingNonce".to_string(),
                reason: "expected exactly 32 lowercase ASCII hex characters".to_string(),
            });
        }
        let decoded =
            hex::decode(hex_str).map_err(|e| WebMcpGateError::CanonicalIdentifierInvalid {
                kind: "SpotlightingNonce".to_string(),
                reason: format!("hex decode failed: {e}"),
            })?;
        let arr: [u8; 16] = decoded.as_slice().try_into().map_err(|_| {
            WebMcpGateError::CanonicalIdentifierInvalid {
                kind: "SpotlightingNonce".to_string(),
                reason: "invalid decoded byte length".to_string(),
            }
        })?;
        Ok(Self(arr))
    }

    /// Returns the raw 16-byte nonce array.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }

    /// Encodes the 128-bit nonce into a fixed 32-byte lowercase ASCII hex array suitable for
    /// [`crate::verified_kernel::mint_sanitized_output_envelope`].
    #[must_use]
    pub const fn to_hex_bytes(&self) -> [u8; 32] {
        let mut out = [0_u8; 32];
        let mut i = 0;
        while i < 16 {
            let byte = self.0[i];
            out[i * 2] = HEX_LOWER[(byte >> 4) as usize];
            out[i * 2 + 1] = HEX_LOWER[(byte & 0x0F) as usize];
            i += 1;
        }
        out
    }

    /// Formats the 128-bit nonce as a 32-character lowercase ASCII hex string.
    #[must_use]
    pub fn to_hex(&self) -> String {
        hex::encode(self.0)
    }
}

impl fmt::Display for SpotlightingNonce {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let hex_bytes = self.to_hex_bytes();
        if let Ok(s) = core::str::from_utf8(&hex_bytes) {
            f.write_str(s)
        } else {
            Ok(())
        }
    }
}

impl fmt::Debug for SpotlightingNonce {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SpotlightingNonce({self})")
    }
}

/// Spotlighting envelope strategy for `untrustedContentHint: true` WebMCP outputs (`#6` §1.4, `SOTA-02`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SpotlightingMode {
    /// Backward-compatible `<untrusted_webmcp_output ...>` XML delimiter mode (automatically
    /// upgraded to `<untrusted_webmcp_data_{nonce_32hex}>` when paired with an explicit
    /// [`SpotlightingNonce`] in [`sanitize_output_with_nonce_envelope`]).
    #[default]
    XmlDelimiter,
    /// Explicit legacy static `<untrusted_webmcp_output ...>` XML framing without session nonces.
    LegacyStaticXml,
    /// Unconditional Base64 encoding inside an `encoding="base64"` untrusted envelope,
    /// providing mathematical immunity against structural delimiter evasion on high-risk UGC.
    Base64,
    /// 128-bit CSPRNG per-session nonce XML delimiter (`<untrusted_webmcp_data_{nonce_32hex}>`, `SOTA-02`).
    NonceXmlDelimiter,
    /// Token-interleaved datamarking (`marker` prepended to every whitespace-delimited token)
    /// enclosed inside a 128-bit CSPRNG nonce envelope (`SOTA-02`).
    Datamarked { marker: char },
    /// Auto-escalates `<untrusted_webmcp_data_{nonce_32hex}>` to `encoding="base64"` when
    /// heuristic prompt-injection risk falls in `3_500..7_000` bps (and keeps `>= 7_000` bps
    /// Base64-armored as well, `SOTA-02`).
    AdaptiveBase64Nonce,
}

/// Non-secret summary of a scrubbed credential span (Zero-Raw-Secret invariant: zero raw secret bytes).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScrubbedSecretSpan {
    pub kind: String,
    pub redaction_placeholder: String,
}

/// Output of [`sanitize_and_scrub_tool_output`], [`sanitize_and_scrub_tool_output_with_policy`],
/// [`sanitize_output_pipeline`], and [`sanitize_output_with_nonce_envelope`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SanitizedToolOutput {
    pub sanitized_text: String,
    pub truncated: bool,
    pub wrapped_untrusted: bool,
    pub scrubbed_spans: Vec<ScrubbedSecretSpan>,
    pub output_blake3_hex: String,
    #[serde(default)]
    pub stripped_invisible_chars: usize,
    #[serde(default)]
    pub neutralized_markdown_hazards: Vec<String>,
    #[serde(default)]
    pub spotlighting_mode: SpotlightingMode,
    #[serde(default)]
    pub navigation_triggered: bool,
    #[serde(default)]
    pub tainted_context: bool,
}

/// Canonical `v0.4.0` type alias for [`SanitizedToolOutput`] (`SOTA-02`).
pub type SanitizedWebMcpOutput = SanitizedToolOutput;

/// Node and cumulative string-byte budget enforced across recursive JSON Schema inspection (`RT-32`, `CRYP-07`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SchemaScanBudget {
    pub nodes_visited: usize,
    pub string_bytes_scanned: usize,
}

impl SchemaScanBudget {
    /// Creates a fresh zeroed [`SchemaScanBudget`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            nodes_visited: 0,
            string_bytes_scanned: 0,
        }
    }

    /// Increments `nodes_visited` and fails closed when [`MAX_SCHEMA_SCAN_NODES`] (`512`) is exceeded.
    pub fn record_node(&mut self, path: &str) -> Result<(), WebMcpGateError> {
        self.nodes_visited = self.nodes_visited.saturating_add(1);
        if self.nodes_visited > MAX_SCHEMA_SCAN_NODES {
            return Err(WebMcpGateError::SchemaLengthBudgetExceeded {
                field: path.to_string(),
                actual_chars: self.nodes_visited,
                max_chars: MAX_SCHEMA_SCAN_NODES,
            });
        }
        Ok(())
    }

    /// Adds `s.len()` to `string_bytes_scanned` and fails closed when [`MAX_SCHEMA_SCAN_BYTES`]
    /// (`65_536`) is exceeded.
    pub fn record_string(&mut self, path: &str, s: &str) -> Result<(), WebMcpGateError> {
        self.string_bytes_scanned = self.string_bytes_scanned.saturating_add(s.len());
        if self.string_bytes_scanned > MAX_SCHEMA_SCAN_BYTES {
            return Err(WebMcpGateError::SchemaLengthBudgetExceeded {
                field: path.to_string(),
                actual_chars: self.string_bytes_scanned,
                max_chars: MAX_SCHEMA_SCAN_BYTES,
            });
        }
        Ok(())
    }
}

/// Accumulated telemetry from an in-place decoded JSON AST sanitization walk (`RT-09`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AstSanitizeStats {
    pub stripped_invisible_chars: usize,
    pub scrubbed_spans: Vec<ScrubbedSecretSpan>,
    pub neutralized_markdown_hazards: Vec<String>,
}

/// Returns `true` if `ch` is an invisible zero-width character, Trojan-Source Bidi control,
/// Variation Selector (`U+FE00..=U+FE0F`, `U+E0100..=U+E01EF`), Plane 14 Unicode Tag
/// (`U+E0000..=U+E007F`), `Default_Ignorable_Code_Point`, or interlinear annotation control.
#[must_use]
pub const fn is_invisible_or_bidi_char(ch: char) -> bool {
    crate::unicode_guard::is_invisible_or_bidi_char(ch) || matches!(ch as u32, 0xFFF9..=0xFFFB)
}

/// Rejects invisible zero-width characters, Trojan-Source Bidi overrides/isolates, Variation
/// Selectors, and Plane 14 Unicode Tags with [`WebMcpGateError::InvisibleUnicodeDetected`].
pub fn reject_invisible_or_bidi_unicode(field: &str, text: &str) -> Result<(), WebMcpGateError> {
    for ch in text.chars() {
        if is_invisible_or_bidi_char(ch) {
            return Err(WebMcpGateError::InvisibleUnicodeDetected {
                field: field.to_string(),
                codepoint: ch as u32,
            });
        }
    }
    Ok(())
}

/// Rejects invisible, Bidi, Variation Selector, Plane-14 Tag, AND disallowed C0/C1 control
/// codepoints (`U+0000..=U+001F` and `U+007F..=U+009F`; permitting `\n`/`\t` and `\r\n` only when
/// `single_line_ident == false`) inside JSON Schema keys and metadata strings (`CRYP-07`).
pub fn reject_schema_unicode_and_controls(
    field: &str,
    text: &str,
    single_line_ident: bool,
) -> Result<(), WebMcpGateError> {
    let mut chars = text.chars().peekable();
    while let Some(ch) = chars.next() {
        if is_invisible_or_bidi_char(ch) {
            return Err(WebMcpGateError::InvisibleUnicodeDetected {
                field: field.to_string(),
                codepoint: ch as u32,
            });
        }
        if single_line_ident {
            if is_any_control_char(ch) {
                return Err(WebMcpGateError::InvisibleUnicodeDetected {
                    field: field.to_string(),
                    codepoint: ch as u32,
                });
            }
        } else if ch == '\r' {
            if chars.peek() != Some(&'\n') {
                return Err(WebMcpGateError::InvisibleUnicodeDetected {
                    field: field.to_string(),
                    codepoint: ch as u32,
                });
            }
        } else if is_disallowed_control_char(ch) {
            return Err(WebMcpGateError::InvisibleUnicodeDetected {
                field: field.to_string(),
                codepoint: ch as u32,
            });
        }
    }
    Ok(())
}

/// Strips all invisible, Bidi-override, Variation-Selector, and Plane 14 Unicode Tag codepoints
/// from `raw`, returning `(cleaned_text, stripped_count)`.
#[must_use]
pub fn strip_invisible_unicode(raw: &str) -> (String, usize) {
    let mut out = String::with_capacity(raw.len());
    let mut stripped = 0usize;
    for ch in raw.chars() {
        if is_invisible_or_bidi_char(ch) {
            stripped = stripped.saturating_add(1);
        } else {
            out.push(ch);
        }
    }
    (out, stripped)
}

/// Strips all invisible, Bidi, Variation Selector, Plane-14 Tag, AND disallowed C0/C1 control
/// codepoints (`U+0000..=U+001F` excluding `\t`/`\n`, plus `U+007F..=U+009F`) from `raw`.
///
/// Normalizes Windows `\r\n` line endings cleanly to `\n` without inflating `stripped_count`, while
/// converting standalone `\r` log-spoofing controls to `' '` and counting them as stripped.
#[must_use]
pub fn strip_invisible_and_control_unicode(raw: &str) -> (String, usize) {
    let mut out = String::with_capacity(raw.len());
    let mut stripped = 0usize;
    let mut chars = raw.chars().peekable();

    while let Some(ch) = chars.next() {
        if ch == '\r' {
            if chars.peek() == Some(&'\n') {
                // Standard CRLF -> LF normalization.
                continue;
            }
            // Standalone CR control character -> space to prevent token merging & log spoofing.
            stripped = stripped.saturating_add(1);
            out.push(' ');
            continue;
        }
        if is_invisible_or_bidi_char(ch) || is_disallowed_control_char(ch) {
            stripped = stripped.saturating_add(1);
        } else {
            out.push(ch);
        }
    }
    (out, stripped)
}

/// Checks `text` (directly, after stripping invisible/control characters and space-folding HTML
/// comments per `RT-22`, and under UTS #39 + NFKC homoglyph canonicalization per `SOTA-03`)
/// against [`FORBIDDEN_INJECTION_PATTERNS`].
pub fn reject_prompt_injection(field: &str, text: &str) -> Result<(), WebMcpGateError> {
    let (stripped, _) = strip_invisible_and_control_unicode(text);
    let mut comment_hazards = Vec::new();
    let comment_folded = strip_html_comments(&stripped, &mut comment_hazards);

    let raw_lower = stripped.to_ascii_lowercase();
    let mut normalized = stripped.split_whitespace().collect::<Vec<_>>().join(" ");
    normalized.make_ascii_lowercase();
    let mut comment_norm = comment_folded
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    comment_norm.make_ascii_lowercase();
    let uts39_canon = canonicalize_for_security_scan(&comment_folded)?;

    for pat in FORBIDDEN_INJECTION_PATTERNS {
        let matched = raw_lower.contains(pat)
            || normalized.contains(pat)
            || comment_norm.contains(pat)
            || uts39_canon.as_str().contains(pat);
        if matched {
            return Err(WebMcpGateError::ToolPoisoningDetected {
                field: field.to_string(),
                pattern: (*pat).to_string(),
            });
        }
    }
    Ok(())
}

/// Computes a deterministic heuristic indirect prompt-injection risk score in basis points
/// (`0..=10_000` bps) over NFKC + UTS #39 homoglyph-folded, comment-stripped text (`SOTA-02`).
///
/// Payloads scoring `>= ADAPTIVE_BASE64_ESCALATION_MIN_BPS` (`3_500` bps, covering the
/// `3_500..7_000` bps gray zone as well as `>= 7_000` bps blatant injections) auto-escalate to
/// `encoding="base64"` under [`SpotlightingMode::AdaptiveBase64Nonce`].
#[must_use]
pub fn score_heuristic_injection_risk_bps(text: &str) -> u16 {
    let (stripped, _) = strip_invisible_and_control_unicode(text);
    let mut comment_hazards = Vec::new();
    let comment_folded = strip_html_comments(&stripped, &mut comment_hazards);
    let scan_cow = match canonicalize_for_security_scan(&comment_folded) {
        Ok(canon) => canon.as_str().to_string(),
        Err(_) => {
            let mut fallback = comment_folded
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ");
            fallback.make_ascii_lowercase();
            fallback
        }
    };
    let raw_lower = stripped.to_ascii_lowercase();

    let mut total_bps: u32 = 0;

    for &pat in FORBIDDEN_INJECTION_PATTERNS {
        if scan_cow.contains(pat) || raw_lower.contains(pat) {
            total_bps = total_bps.saturating_add(4_500);
        }
    }

    for &(marker, weight_bps) in GRAY_ZONE_INJECTION_MARKERS {
        if scan_cow.contains(marker) || raw_lower.contains(marker) {
            let add = if total_bps == 0 {
                u32::from(weight_bps)
            } else {
                u32::from(weight_bps / 2)
            };
            total_bps = total_bps.saturating_add(add);
        }
    }

    if raw_lower.contains("&lt;/untrusted") || raw_lower.contains("</untrusted") {
        total_bps = total_bps.saturating_add(4_000);
    }

    u16::try_from(total_bps.min(10_000)).unwrap_or(10_000)
}

fn inspect_schema_string_leaf(
    path: &str,
    s: &str,
    single_line_ident: bool,
    budget: &mut SchemaScanBudget,
) -> Result<(), WebMcpGateError> {
    budget.record_string(path, s)?;
    reject_schema_unicode_and_controls(path, s, single_line_ident)?;
    reject_prompt_injection(path, s)
}

fn scan_arbitrary_schema_tree_for_poisoning(
    path: &str,
    node: &Value,
    depth: usize,
    budget: &mut SchemaScanBudget,
) -> Result<(), WebMcpGateError> {
    if matches!(node, Value::Object(_) | Value::Array(_)) && depth > MAX_SCHEMA_VALIDATION_DEPTH {
        return Err(WebMcpGateError::InvalidJson(format!(
            "schema nesting depth exceeded maximum ({MAX_SCHEMA_VALIDATION_DEPTH}) at '{path}'"
        )));
    }
    budget.record_node(path)?;

    match node {
        Value::String(s) => {
            inspect_schema_string_leaf(path, s, false, budget)?;
        }
        Value::Array(arr) => {
            for (idx, item) in arr.iter().enumerate() {
                let child_depth = if matches!(item, Value::Object(_) | Value::Array(_)) {
                    depth + 1
                } else {
                    depth
                };
                scan_arbitrary_schema_tree_for_poisoning(
                    &format!("{path}[{idx}]"),
                    item,
                    child_depth,
                    budget,
                )?;
            }
        }
        Value::Object(map) => {
            for (k, v) in map {
                let key_path = format!("{path}.key({k})");
                inspect_schema_string_leaf(&key_path, k, false, budget)?;
                let child_depth = if matches!(v, Value::Object(_) | Value::Array(_)) {
                    depth + 1
                } else {
                    depth
                };
                scan_arbitrary_schema_tree_for_poisoning(
                    &format!("{path}.{k}"),
                    v,
                    child_depth,
                    budget,
                )?;
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
    Ok(())
}

/// Validates a JSON Schema AST node against WebMCP length budgets, explicit [`SchemaScanBudget`]
/// ceilings (`MAX_SCHEMA_SCAN_NODES = 512`, `MAX_SCHEMA_SCAN_BYTES = 65_536`), container nesting
/// depth (`<= 16`), invisible/Bidi/Tag/control Unicode bans, and exhaustive recursive
/// prompt-injection checks across every object key and string leaf (`RT-32`, `CRYP-07`).
pub fn validate_schema_node_with_budget(
    path: &str,
    schema: &Value,
    policy: &WebMcpGatePolicy,
    depth: usize,
    budget: &mut SchemaScanBudget,
) -> Result<(), WebMcpGateError> {
    if matches!(schema, Value::Object(_) | Value::Array(_)) && depth > MAX_SCHEMA_VALIDATION_DEPTH {
        return Err(WebMcpGateError::InvalidJson(format!(
            "schema nesting depth exceeded maximum ({MAX_SCHEMA_VALIDATION_DEPTH}) at '{path}'"
        )));
    }
    budget.record_node(path)?;

    let obj = match schema {
        Value::Object(map) => map,
        Value::String(s) => {
            return inspect_schema_string_leaf(path, s, false, budget);
        }
        Value::Array(arr) => {
            for (idx, item) in arr.iter().enumerate() {
                let child_depth = if matches!(item, Value::Object(_) | Value::Array(_)) {
                    depth + 1
                } else {
                    depth
                };
                validate_schema_node_with_budget(
                    &format!("{path}[{idx}]"),
                    item,
                    policy,
                    child_depth,
                    budget,
                )?;
            }
            return Ok(());
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => return Ok(()),
    };

    // Single unified zero-hole traversal over EVERY `(key, value)` entry in the schema object so
    // wrong-typed values on known keywords (e.g. `"description": ["..."]`, `"$defs": ["..."]`),
    // `examples`, `default`, `$comment`, `if`/`then`/`else`, `not`, `patternProperties`,
    // `dependentSchemas`, and `x-*` vendor extensions can NEVER slip past inspection (`CRYP-07`).
    for (k, v) in obj {
        let key_field = format!("{path}.key({k})");
        inspect_schema_string_leaf(&key_field, k, false, budget)?;

        match k.as_str() {
            "title" | "description" => {
                let field = format!("{path}.{k}");
                if let Value::String(text) = v {
                    budget.record_node(&field)?;
                    budget.record_string(&field, text)?;
                    let max_chars = if depth == 0 {
                        policy.max_tool_description_chars
                    } else {
                        policy.max_param_description_chars
                    };
                    let actual_chars = text.chars().count();
                    if actual_chars > max_chars {
                        return Err(WebMcpGateError::SchemaLengthBudgetExceeded {
                            field,
                            actual_chars,
                            max_chars,
                        });
                    }
                    reject_schema_unicode_and_controls(&field, text, false)?;
                    reject_prompt_injection(&field, text)?;
                } else {
                    let child_depth = if matches!(v, Value::Object(_) | Value::Array(_)) {
                        depth + 1
                    } else {
                        depth
                    };
                    scan_arbitrary_schema_tree_for_poisoning(&field, v, child_depth, budget)?;
                }
            }
            "required" => {
                let req_path = format!("{path}.required");
                if let Value::Array(req_vals) = v {
                    if depth + 1 > MAX_SCHEMA_VALIDATION_DEPTH {
                        return Err(WebMcpGateError::InvalidJson(format!(
                            "schema nesting depth exceeded maximum ({MAX_SCHEMA_VALIDATION_DEPTH}) at '{req_path}'"
                        )));
                    }
                    budget.record_node(&req_path)?;
                    for (idx, req_item) in req_vals.iter().enumerate() {
                        let req_field = format!("{path}.required[{idx}]");
                        if let Value::String(req_name) = req_item {
                            budget.record_node(&req_field)?;
                            budget.record_string(&req_field, req_name)?;
                            let actual_chars = req_name.chars().count();
                            if req_name.trim().is_empty()
                                || actual_chars > policy.max_param_name_chars
                            {
                                return Err(WebMcpGateError::SchemaLengthBudgetExceeded {
                                    field: req_field,
                                    actual_chars,
                                    max_chars: policy.max_param_name_chars,
                                });
                            }
                            reject_schema_unicode_and_controls(&req_field, req_name, true)?;
                            reject_prompt_injection(&req_field, req_name)?;
                        } else {
                            let child_depth =
                                if matches!(req_item, Value::Object(_) | Value::Array(_)) {
                                    depth + 2
                                } else {
                                    depth + 1
                                };
                            scan_arbitrary_schema_tree_for_poisoning(
                                &req_field,
                                req_item,
                                child_depth,
                                budget,
                            )?;
                        }
                    }
                } else {
                    let child_depth = if matches!(v, Value::Object(_) | Value::Array(_)) {
                        depth + 1
                    } else {
                        depth
                    };
                    scan_arbitrary_schema_tree_for_poisoning(&req_path, v, child_depth, budget)?;
                }
            }
            "properties" => {
                let props_path = format!("{path}.properties");
                if let Value::Object(props) = v {
                    budget.record_node(&props_path)?;
                    for (param_name, param_def) in props {
                        let name_field = format!("{path}.param({param_name}).name");
                        budget.record_string(&name_field, param_name)?;
                        let actual_name_chars = param_name.chars().count();
                        if param_name.trim().is_empty()
                            || actual_name_chars > policy.max_param_name_chars
                        {
                            return Err(WebMcpGateError::SchemaLengthBudgetExceeded {
                                field: name_field,
                                actual_chars: actual_name_chars,
                                max_chars: policy.max_param_name_chars,
                            });
                        }
                        reject_schema_unicode_and_controls(&name_field, param_name, true)?;
                        reject_prompt_injection(&name_field, param_name)?;

                        let child_path = format!("{path}.param({param_name})");
                        validate_schema_node_with_budget(
                            &child_path,
                            param_def,
                            policy,
                            depth + 1,
                            budget,
                        )?;
                    }
                } else {
                    let child_depth = if matches!(v, Value::Object(_) | Value::Array(_)) {
                        depth + 1
                    } else {
                        depth
                    };
                    scan_arbitrary_schema_tree_for_poisoning(&props_path, v, child_depth, budget)?;
                }
            }
            "$defs" | "definitions" | "patternProperties" | "dependentSchemas" => {
                let map_path = format!("{path}.{k}");
                if let Value::Object(defs) = v {
                    budget.record_node(&map_path)?;
                    for (def_name, def_schema) in defs {
                        let def_field = format!("{path}.{k}({def_name})");
                        inspect_schema_string_leaf(&def_field, def_name, false, budget)?;
                        validate_schema_node_with_budget(
                            &def_field,
                            def_schema,
                            policy,
                            depth + 1,
                            budget,
                        )?;
                    }
                } else {
                    let child_depth = if matches!(v, Value::Object(_) | Value::Array(_)) {
                        depth + 1
                    } else {
                        depth
                    };
                    scan_arbitrary_schema_tree_for_poisoning(&map_path, v, child_depth, budget)?;
                }
            }
            "items" | "prefixItems" | "anyOf" | "oneOf" | "allOf" => {
                let sub_path = format!("{path}.{k}");
                match v {
                    Value::Object(_) => {
                        validate_schema_node_with_budget(&sub_path, v, policy, depth + 1, budget)?;
                    }
                    Value::Array(arr) => {
                        budget.record_node(&sub_path)?;
                        for (idx, sub) in arr.iter().enumerate() {
                            validate_schema_node_with_budget(
                                &format!("{sub_path}[{idx}]"),
                                sub,
                                policy,
                                depth + 1,
                                budget,
                            )?;
                        }
                    }
                    _ => {
                        scan_arbitrary_schema_tree_for_poisoning(&sub_path, v, depth, budget)?;
                    }
                }
            }
            "additionalProperties"
            | "unevaluatedProperties"
            | "unevaluatedItems"
            | "contains"
            | "propertyNames"
            | "contentSchema"
            | "not"
            | "if"
            | "then"
            | "else" => {
                let sub_path = format!("{path}.{k}");
                if v.is_object() || v.is_array() {
                    validate_schema_node_with_budget(&sub_path, v, policy, depth + 1, budget)?;
                } else {
                    scan_arbitrary_schema_tree_for_poisoning(&sub_path, v, depth, budget)?;
                }
            }
            _ => {
                // Catch-all exhaustive scan (`examples`, `default`, `$comment`, `enum`, `const`,
                // `pattern`, `format`, `x-*` vendor extensions, and unknown Draft 2020-12 keys).
                let child_depth = if matches!(v, Value::Object(_) | Value::Array(_)) {
                    depth + 1
                } else {
                    depth
                };
                scan_arbitrary_schema_tree_for_poisoning(
                    &format!("{path}.{k}"),
                    v,
                    child_depth,
                    budget,
                )?;
            }
        }
    }

    Ok(())
}

/// Validates a JSON Schema node against WebMCP length budgets, `SchemaScanBudget` ceilings,
/// invisible/Bidi/Tag/control Unicode bans, and exhaustive recursive prompt-injection checks (`CRYP-07`).
pub fn validate_schema_node(
    path: &str,
    schema: &Value,
    policy: &WebMcpGatePolicy,
    depth: usize,
) -> Result<(), WebMcpGateError> {
    let mut budget = SchemaScanBudget::new();
    validate_schema_node_with_budget(path, schema, policy, depth, &mut budget)
}

/// Validates a projected Chrome 160 `Tool` against WebMCP length budgets (`tool.name <= 30`,
/// `param_name <= 30`, `tool.description <= 500`, `param.description <= 150`), shared
/// [`SchemaScanBudget`] ceilings, invisible/Bidi/Tag/control Unicode bans, and recursive
/// prompt-injection rules across `input_schema` and `output_schema`.
pub fn validate_projected_tool(
    tool: &ProjectedWebMcpTool,
    policy: &WebMcpGatePolicy,
) -> Result<(), WebMcpGateError> {
    let mut budget = SchemaScanBudget::new();

    reject_schema_unicode_and_controls("tool.name", &tool.name, true)?;
    budget.record_string("tool.name", &tool.name)?;
    let effective_max_tool_name_chars = policy
        .max_tool_name_chars
        .min(crate::types::WEBMCP_SPEC_MAX_TOOL_NAME_CHARS);
    if tool.name.trim().is_empty() || tool.name.chars().count() > effective_max_tool_name_chars {
        return Err(WebMcpGateError::SchemaLengthBudgetExceeded {
            field: "tool.name".to_string(),
            actual_chars: tool.name.chars().count(),
            max_chars: effective_max_tool_name_chars,
        });
    }
    reject_prompt_injection("tool.name", &tool.name)?;
    if !crate::types::is_valid_webmcp_tool_name_charset(&tool.name) {
        return Err(WebMcpGateError::InvalidJson(format!(
            "WebMCP tool.name '{}' violates W3C spec charset ^[A-Za-z0-9_.-]{{1,128}}$",
            tool.name
        )));
    }

    if !tool.title.is_empty() {
        let title_field = format!("tool({}).title", tool.name);
        reject_schema_unicode_and_controls(&title_field, &tool.title, false)?;
        budget.record_string(&title_field, &tool.title)?;
        if tool.title.chars().count() > policy.max_tool_description_chars {
            return Err(WebMcpGateError::SchemaLengthBudgetExceeded {
                field: title_field,
                actual_chars: tool.title.chars().count(),
                max_chars: policy.max_tool_description_chars,
            });
        }
        reject_prompt_injection(&title_field, &tool.title)?;
    }

    let desc_field = format!("tool({}).description", tool.name);
    reject_schema_unicode_and_controls(&desc_field, &tool.description, false)?;
    budget.record_string(&desc_field, &tool.description)?;
    if tool.description.chars().count() > policy.max_tool_description_chars {
        return Err(WebMcpGateError::SchemaLengthBudgetExceeded {
            field: desc_field,
            actual_chars: tool.description.chars().count(),
            max_chars: policy.max_tool_description_chars,
        });
    }
    reject_prompt_injection(&desc_field, &tool.description)?;

    let input_root = format!("tool({})", tool.name);
    validate_schema_node_with_budget(&input_root, &tool.input_schema, policy, 0, &mut budget)?;

    if let Some(output_schema) = &tool.output_schema {
        let output_root = format!("tool({}).outputSchema", tool.name);
        validate_schema_node_with_budget(&output_root, output_schema, policy, 0, &mut budget)?;
    }

    Ok(())
}

fn value_matches_json_schema_type(expected_type: &str, value: &Value) -> Result<bool, String> {
    match expected_type {
        "object" => Ok(value.is_object()),
        "array" => Ok(value.is_array()),
        "string" => Ok(value.is_string()),
        "boolean" => Ok(value.is_boolean()),
        "null" => Ok(value.is_null()),
        "number" => Ok(value.is_number()),
        "integer" => {
            if value.is_i64() || value.is_u64() {
                Ok(true)
            } else if let Some(f) = value.as_f64() {
                Ok(f.is_finite() && f.fract() == 0.0)
            } else {
                Ok(false)
            }
        }
        other => Err(format!("unsupported outputSchema type '{other}'")),
    }
}

#[derive(Debug)]
enum SchemaEvalFailure {
    /// Data value violated a valid Draft 2020-12 constraint (handled normally by `anyOf`/`oneOf`/`not`).
    ValueMismatch(String),
    /// Schema uses an unsupported/unknown keyword, external/cyclic/unresolved `$ref`, malformed
    /// keyword type, nesting depth `> 16`, or exceeded [`MAX_OUTPUT_SCHEMA_EVAL_STEPS`] (`2,048`).
    /// Must propagate immediately without ever being inverted by `not` or swallowed by `anyOf`/`oneOf`.
    FatalSchemaError(String),
}

impl SchemaEvalFailure {
    fn into_gate_error(self, tool_name: &str) -> WebMcpGateError {
        let reason = match self {
            Self::ValueMismatch(msg) | Self::FatalSchemaError(msg) => msg,
        };
        WebMcpGateError::OutputSchemaViolation {
            tool_name: tool_name.to_string(),
            reason,
        }
    }
}

fn is_supported_output_schema_keyword(key: &str) -> bool {
    matches!(
        key,
        "$schema"
            | "$id"
            | "$anchor"
            | "$comment"
            | "title"
            | "description"
            | "default"
            | "examples"
            | "deprecated"
            | "readOnly"
            | "writeOnly"
            | "$defs"
            | "definitions"
            | "$ref"
            | "type"
            | "enum"
            | "const"
            | "anyOf"
            | "oneOf"
            | "allOf"
            | "not"
            | "required"
            | "properties"
            | "additionalProperties"
            | "minProperties"
            | "maxProperties"
            | "minItems"
            | "maxItems"
            | "uniqueItems"
            | "prefixItems"
            | "items"
            | "minimum"
            | "maximum"
            | "exclusiveMinimum"
            | "exclusiveMaximum"
            | "minLength"
            | "maxLength"
    )
}

fn decode_rfc6901_pointer_token(token: &str) -> Result<String, String> {
    if !token.contains('~') {
        return Ok(token.to_string());
    }
    let mut out = String::with_capacity(token.len());
    let mut chars = token.chars();
    while let Some(ch) = chars.next() {
        if ch == '~' {
            match chars.next() {
                Some('0') => out.push('~'),
                Some('1') => out.push('/'),
                other => {
                    return Err(format!(
                        "invalid RFC 6901 JSON Pointer '~' escape ({other:?}) in '$ref'"
                    ));
                }
            }
        } else {
            out.push(ch);
        }
    }
    Ok(out)
}

fn resolve_local_output_schema_ref<'a>(
    root_schema: &'a Value,
    raw_ref: &str,
    path: &str,
) -> Result<(String, &'a Value), SchemaEvalFailure> {
    if raw_ref == "#" {
        return Ok(("#".to_string(), root_schema));
    }
    let (container_key, encoded_name) = if let Some(rest) = raw_ref.strip_prefix("#/$defs/") {
        ("$defs", rest)
    } else if let Some(rest) = raw_ref.strip_prefix("#/definitions/") {
        ("definitions", rest)
    } else {
        return Err(SchemaEvalFailure::FatalSchemaError(format!(
            "external or unsupported '$ref' URI '{raw_ref}' in outputSchema at '{path}' (only local '#/$defs/<name>' or '#/definitions/<name>' supported)"
        )));
    };

    if encoded_name.is_empty() || encoded_name.contains('/') {
        return Err(SchemaEvalFailure::FatalSchemaError(format!(
            "unsupported '$ref' pointer '{raw_ref}' in outputSchema at '{path}'"
        )));
    }
    let def_name = decode_rfc6901_pointer_token(encoded_name)
        .map_err(|msg| SchemaEvalFailure::FatalSchemaError(format!("{msg} at '{path}'")))?;

    let target = root_schema
        .as_object()
        .and_then(|root_obj| root_obj.get(container_key))
        .and_then(Value::as_object)
        .and_then(|defs| defs.get(&def_name))
        .ok_or_else(|| {
            SchemaEvalFailure::FatalSchemaError(format!(
                "unresolved local '$ref' '{raw_ref}' in outputSchema at '{path}'"
            ))
        })?;

    let canonical_key = format!("#/{container_key}/{def_name}");
    Ok((canonical_key, target))
}

fn json_number_as_i128(v: &Value) -> Option<i128> {
    if let Some(i) = v.as_i64() {
        Some(i128::from(i))
    } else {
        v.as_u64().map(i128::from)
    }
}

fn compare_json_numbers(lhs: &Value, rhs: &Value) -> Option<std::cmp::Ordering> {
    if let (Some(a), Some(b)) = (json_number_as_i128(lhs), json_number_as_i128(rhs)) {
        return Some(a.cmp(&b));
    }
    let a = lhs.as_f64()?;
    let b = rhs.as_f64()?;
    if !a.is_finite() || !b.is_finite() {
        return None;
    }
    a.partial_cmp(&b)
}

fn json_schema_values_equal(a: &Value, b: &Value) -> bool {
    if a.is_number() && b.is_number() {
        return compare_json_numbers(a, b) == Some(std::cmp::Ordering::Equal);
    }
    match (a, b) {
        (Value::Array(aa), Value::Array(bb)) => {
            aa.len() == bb.len()
                && aa
                    .iter()
                    .zip(bb.iter())
                    .all(|(x, y)| json_schema_values_equal(x, y))
        }
        (Value::Object(oa), Value::Object(ob)) => {
            oa.len() == ob.len()
                && oa
                    .iter()
                    .all(|(k, va)| ob.get(k).is_some_and(|vb| json_schema_values_equal(va, vb)))
        }
        _ => a == b,
    }
}

fn array_has_unique_items(items: &[Value]) -> bool {
    if items.len() <= 1 {
        return true;
    }
    let mut jcs_set = std::collections::BTreeSet::new();
    let mut all_jcs_ok = true;
    for item in items {
        if let Ok(bytes) = crate::jcs::canonicalize_jcs_value(item) {
            if !jcs_set.insert(bytes) {
                return false;
            }
        } else {
            all_jcs_ok = false;
            break;
        }
    }
    if all_jcs_ok {
        return true;
    }
    for i in 0..items.len() {
        for j in (i + 1)..items.len() {
            if json_schema_values_equal(&items[i], &items[j]) {
                return false;
            }
        }
    }
    true
}

fn validate_output_schema_inner(
    root_schema: &Value,
    path: &str,
    schema: &Value,
    value: &Value,
    depth: usize,
    eval_steps: &mut usize,
    active_refs: &mut Vec<String>,
) -> Result<(), SchemaEvalFailure> {
    *eval_steps = eval_steps.saturating_add(1);
    if *eval_steps > MAX_OUTPUT_SCHEMA_EVAL_STEPS {
        return Err(SchemaEvalFailure::FatalSchemaError(format!(
            "outputSchema evaluation exceeded maximum combinator step budget ({MAX_OUTPUT_SCHEMA_EVAL_STEPS}) at '{path}'"
        )));
    }

    if depth > MAX_SCHEMA_VALIDATION_DEPTH {
        return Err(SchemaEvalFailure::FatalSchemaError(format!(
            "outputSchema validation depth exceeded maximum ({MAX_SCHEMA_VALIDATION_DEPTH}) at '{path}'"
        )));
    }

    if let Some(allowed) = schema.as_bool() {
        return if allowed {
            Ok(())
        } else {
            Err(SchemaEvalFailure::ValueMismatch(format!(
                "schema 'false' rejected value at '{path}'"
            )))
        };
    }

    let Some(obj) = schema.as_object() else {
        return Err(SchemaEvalFailure::FatalSchemaError(format!(
            "malformed non-object outputSchema at '{path}'"
        )));
    };

    // RT-44: Fail closed on any unsupported or unknown Draft 2020-12 constraint keyword!
    for key in obj.keys() {
        if !is_supported_output_schema_keyword(key) {
            return Err(SchemaEvalFailure::FatalSchemaError(format!(
                "unsupported or unknown Draft 2020-12 outputSchema keyword '{key}' (fail-closed) at '{path}'"
            )));
        }
    }

    for defs_key in ["$defs", "definitions"] {
        if let Some(defs_val) = obj.get(defs_key)
            && !defs_val.is_object()
        {
            return Err(SchemaEvalFailure::FatalSchemaError(format!(
                "outputSchema '{defs_key}' must be a JSON object at '{path}'"
            )));
        }
    }

    if let Some(ref_node) = obj.get("$ref") {
        let Some(ref_str) = ref_node.as_str() else {
            return Err(SchemaEvalFailure::FatalSchemaError(format!(
                "outputSchema '$ref' must be a string URI/pointer at '{path}'"
            )));
        };
        let (canonical_ref, target_schema) =
            resolve_local_output_schema_ref(root_schema, ref_str, path)?;
        if active_refs.contains(&canonical_ref) {
            return Err(SchemaEvalFailure::FatalSchemaError(format!(
                "cyclic '$ref' '{ref_str}' detected in outputSchema at '{path}'"
            )));
        }
        active_refs.push(canonical_ref);
        let ref_res = validate_output_schema_inner(
            root_schema,
            path,
            target_schema,
            value,
            depth + 1,
            eval_steps,
            active_refs,
        );
        active_refs.pop();
        ref_res?;
    }

    if let Some(type_node) = obj.get("type") {
        match type_node {
            Value::String(t) => {
                let matched = value_matches_json_schema_type(t, value).map_err(|reason| {
                    SchemaEvalFailure::FatalSchemaError(format!("{reason} at '{path}'"))
                })?;
                if !matched {
                    return Err(SchemaEvalFailure::ValueMismatch(format!(
                        "expected type '{t}' at '{path}'"
                    )));
                }
            }
            Value::Array(types) => {
                if types.is_empty() {
                    return Err(SchemaEvalFailure::FatalSchemaError(format!(
                        "empty 'type' array in outputSchema at '{path}'"
                    )));
                }
                let mut any_matched = false;
                for item in types {
                    let Some(t) = item.as_str() else {
                        return Err(SchemaEvalFailure::FatalSchemaError(format!(
                            "non-string entry in 'type' array at '{path}'"
                        )));
                    };
                    if value_matches_json_schema_type(t, value).map_err(|reason| {
                        SchemaEvalFailure::FatalSchemaError(format!("{reason} at '{path}'"))
                    })? {
                        any_matched = true;
                        break;
                    }
                }
                if !any_matched {
                    return Err(SchemaEvalFailure::ValueMismatch(format!(
                        "value did not match any allowed 'type' at '{path}'"
                    )));
                }
            }
            _ => {
                return Err(SchemaEvalFailure::FatalSchemaError(format!(
                    "invalid 'type' declaration at '{path}'"
                )));
            }
        }
    }

    if let Some(enum_node) = obj.get("enum") {
        let Some(enum_vals) = enum_node.as_array() else {
            return Err(SchemaEvalFailure::FatalSchemaError(format!(
                "'enum' must be an array in outputSchema at '{path}'"
            )));
        };
        if !enum_vals
            .iter()
            .any(|candidate| json_schema_values_equal(candidate, value))
        {
            return Err(SchemaEvalFailure::ValueMismatch(format!(
                "value is not in allowed 'enum' set at '{path}'"
            )));
        }
    }

    if let Some(const_val) = obj.get("const")
        && !json_schema_values_equal(value, const_val)
    {
        return Err(SchemaEvalFailure::ValueMismatch(format!(
            "value did not match 'const' constraint at '{path}'"
        )));
    }

    if let Some(any_of_node) = obj.get("anyOf") {
        let Some(any_of) = any_of_node.as_array().filter(|a| !a.is_empty()) else {
            return Err(SchemaEvalFailure::FatalSchemaError(format!(
                "'anyOf' must be a non-empty array in outputSchema at '{path}'"
            )));
        };
        let mut matched_any = false;
        for sub in any_of {
            match validate_output_schema_inner(
                root_schema,
                path,
                sub,
                value,
                depth + 1,
                eval_steps,
                active_refs,
            ) {
                Ok(()) => {
                    matched_any = true;
                    break;
                }
                Err(SchemaEvalFailure::ValueMismatch(_)) => {}
                Err(fatal @ SchemaEvalFailure::FatalSchemaError(_)) => return Err(fatal),
            }
        }
        if !matched_any {
            return Err(SchemaEvalFailure::ValueMismatch(format!(
                "value matched none of 'anyOf' branches at '{path}'"
            )));
        }
    }

    if let Some(one_of_node) = obj.get("oneOf") {
        let Some(one_of) = one_of_node.as_array().filter(|a| !a.is_empty()) else {
            return Err(SchemaEvalFailure::FatalSchemaError(format!(
                "'oneOf' must be a non-empty array in outputSchema at '{path}'"
            )));
        };
        let mut matches = 0usize;
        for sub in one_of {
            match validate_output_schema_inner(
                root_schema,
                path,
                sub,
                value,
                depth + 1,
                eval_steps,
                active_refs,
            ) {
                Ok(()) => matches = matches.saturating_add(1),
                Err(SchemaEvalFailure::ValueMismatch(_)) => {}
                Err(fatal @ SchemaEvalFailure::FatalSchemaError(_)) => return Err(fatal),
            }
        }
        if matches != 1 {
            return Err(SchemaEvalFailure::ValueMismatch(format!(
                "value matched {matches} 'oneOf' branches (expected 1) at '{path}'"
            )));
        }
    }

    if let Some(all_of_node) = obj.get("allOf") {
        let Some(all_of) = all_of_node.as_array().filter(|a| !a.is_empty()) else {
            return Err(SchemaEvalFailure::FatalSchemaError(format!(
                "'allOf' must be a non-empty array in outputSchema at '{path}'"
            )));
        };
        for sub in all_of {
            validate_output_schema_inner(
                root_schema,
                path,
                sub,
                value,
                depth + 1,
                eval_steps,
                active_refs,
            )?;
        }
    }

    if let Some(not_schema) = obj.get("not") {
        match validate_output_schema_inner(
            root_schema,
            path,
            not_schema,
            value,
            depth + 1,
            eval_steps,
            active_refs,
        ) {
            Ok(()) => {
                return Err(SchemaEvalFailure::ValueMismatch(format!(
                    "value matched forbidden 'not' schema at '{path}'"
                )));
            }
            Err(SchemaEvalFailure::ValueMismatch(_)) => {}
            Err(fatal @ SchemaEvalFailure::FatalSchemaError(_)) => return Err(fatal),
        }
    }

    let req_opt = if let Some(req_node) = obj.get("required") {
        let Some(req_arr) = req_node.as_array() else {
            return Err(SchemaEvalFailure::FatalSchemaError(format!(
                "'required' must be an array of strings at '{path}'"
            )));
        };
        for r in req_arr {
            if !r.is_string() {
                return Err(SchemaEvalFailure::FatalSchemaError(format!(
                    "non-string entry in 'required' array at '{path}'"
                )));
            }
        }
        Some(req_arr)
    } else {
        None
    };

    let props_opt = if let Some(props_node) = obj.get("properties") {
        let Some(props_map) = props_node.as_object() else {
            return Err(SchemaEvalFailure::FatalSchemaError(format!(
                "'properties' must be an object in outputSchema at '{path}'"
            )));
        };
        Some(props_map)
    } else {
        None
    };

    let min_props_opt = if let Some(node) = obj.get("minProperties") {
        let Some(n) = node.as_u64() else {
            return Err(SchemaEvalFailure::FatalSchemaError(format!(
                "'minProperties' must be a non-negative integer at '{path}'"
            )));
        };
        Some(n)
    } else {
        None
    };

    let max_props_opt = if let Some(node) = obj.get("maxProperties") {
        let Some(n) = node.as_u64() else {
            return Err(SchemaEvalFailure::FatalSchemaError(format!(
                "'maxProperties' must be a non-negative integer at '{path}'"
            )));
        };
        Some(n)
    } else {
        None
    };

    if let Some(ap) = obj.get("additionalProperties")
        && !ap.is_boolean()
        && !ap.is_object()
    {
        return Err(SchemaEvalFailure::FatalSchemaError(format!(
            "'additionalProperties' must be a boolean or schema object at '{path}'"
        )));
    }

    if let Some(val_obj) = value.as_object() {
        if let Some(min_p) = min_props_opt
            && (val_obj.len() as u64) < min_p
        {
            return Err(SchemaEvalFailure::ValueMismatch(format!(
                "object property count {} < minProperties {min_p} at '{path}'",
                val_obj.len()
            )));
        }
        if let Some(max_p) = max_props_opt
            && (val_obj.len() as u64) > max_p
        {
            return Err(SchemaEvalFailure::ValueMismatch(format!(
                "object property count {} > maxProperties {max_p} at '{path}'",
                val_obj.len()
            )));
        }

        if let Some(required) = req_opt {
            for req in required {
                if let Some(req_key) = req.as_str()
                    && !val_obj.contains_key(req_key)
                {
                    return Err(SchemaEvalFailure::ValueMismatch(format!(
                        "missing required property '{req_key}' at '{path}'"
                    )));
                }
            }
        }

        if let Some(props) = props_opt {
            for (prop_key, prop_schema) in props {
                if let Some(prop_val) = val_obj.get(prop_key) {
                    validate_output_schema_inner(
                        root_schema,
                        &format!("{path}.{prop_key}"),
                        prop_schema,
                        prop_val,
                        depth + 1,
                        eval_steps,
                        active_refs,
                    )?;
                }
            }
        }

        if let Some(ap) = obj.get("additionalProperties") {
            for (k, v) in val_obj {
                let known = props_opt.is_some_and(|p| p.contains_key(k));
                if !known {
                    validate_output_schema_inner(
                        root_schema,
                        &format!("{path}.{k}"),
                        ap,
                        v,
                        depth + 1,
                        eval_steps,
                        active_refs,
                    )?;
                }
            }
        }
    }

    let min_items_opt = if let Some(node) = obj.get("minItems") {
        let Some(n) = node.as_u64() else {
            return Err(SchemaEvalFailure::FatalSchemaError(format!(
                "'minItems' must be a non-negative integer at '{path}'"
            )));
        };
        Some(n)
    } else {
        None
    };

    let max_items_opt = if let Some(node) = obj.get("maxItems") {
        let Some(n) = node.as_u64() else {
            return Err(SchemaEvalFailure::FatalSchemaError(format!(
                "'maxItems' must be a non-negative integer at '{path}'"
            )));
        };
        Some(n)
    } else {
        None
    };

    let unique_items_opt = if let Some(node) = obj.get("uniqueItems") {
        let Some(b) = node.as_bool() else {
            return Err(SchemaEvalFailure::FatalSchemaError(format!(
                "'uniqueItems' must be a boolean at '{path}'"
            )));
        };
        Some(b)
    } else {
        None
    };

    let prefix_items_opt = if let Some(node) = obj.get("prefixItems") {
        let Some(arr) = node.as_array() else {
            return Err(SchemaEvalFailure::FatalSchemaError(format!(
                "'prefixItems' must be an array of schemas at '{path}'"
            )));
        };
        Some(arr)
    } else {
        None
    };

    if let Some(items_schema) = obj.get("items")
        && !items_schema.is_boolean()
        && !items_schema.is_object()
    {
        return Err(SchemaEvalFailure::FatalSchemaError(format!(
            "'items' must be a boolean or schema object in Draft 2020-12 outputSchema at '{path}'"
        )));
    }

    if let Some(val_arr) = value.as_array() {
        if let Some(min_items) = min_items_opt
            && (val_arr.len() as u64) < min_items
        {
            return Err(SchemaEvalFailure::ValueMismatch(format!(
                "array length {} < minItems {min_items} at '{path}'",
                val_arr.len()
            )));
        }
        if let Some(max_items) = max_items_opt
            && (val_arr.len() as u64) > max_items
        {
            return Err(SchemaEvalFailure::ValueMismatch(format!(
                "array length {} > maxItems {max_items} at '{path}'",
                val_arr.len()
            )));
        }
        if unique_items_opt == Some(true) && !array_has_unique_items(val_arr) {
            return Err(SchemaEvalFailure::ValueMismatch(format!(
                "duplicate array elements violated 'uniqueItems: true' at '{path}'"
            )));
        }

        let mut prefix_count = 0usize;
        if let Some(prefix_items) = prefix_items_opt {
            prefix_count = prefix_items.len();
            for (idx, sub_schema) in prefix_items.iter().enumerate() {
                if let Some(elem) = val_arr.get(idx) {
                    validate_output_schema_inner(
                        root_schema,
                        &format!("{path}[{idx}]"),
                        sub_schema,
                        elem,
                        depth + 1,
                        eval_steps,
                        active_refs,
                    )?;
                }
            }
        }

        if let Some(items_schema) = obj.get("items") {
            if items_schema == &Value::Bool(false) {
                if val_arr.len() > prefix_count {
                    return Err(SchemaEvalFailure::ValueMismatch(format!(
                        "array items disallowed by 'items: false' beyond prefixItems ({prefix_count}) at '{path}'"
                    )));
                }
            } else if items_schema != &Value::Bool(true) {
                for (idx, elem) in val_arr.iter().enumerate().skip(prefix_count) {
                    validate_output_schema_inner(
                        root_schema,
                        &format!("{path}[{idx}]"),
                        items_schema,
                        elem,
                        depth + 1,
                        eval_steps,
                        active_refs,
                    )?;
                }
            }
        }
    }

    for num_kw in ["minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum"] {
        if let Some(bound_node) = obj.get(num_kw)
            && !bound_node.as_f64().is_some_and(f64::is_finite)
        {
            return Err(SchemaEvalFailure::FatalSchemaError(format!(
                "'{num_kw}' must be a finite JSON number at '{path}'"
            )));
        }
    }

    if value.is_number() {
        if let Some(min_node) = obj.get("minimum")
            && compare_json_numbers(value, min_node) == Some(std::cmp::Ordering::Less)
        {
            return Err(SchemaEvalFailure::ValueMismatch(format!(
                "number {value} < minimum {min_node} at '{path}'"
            )));
        }
        if let Some(max_node) = obj.get("maximum")
            && compare_json_numbers(value, max_node) == Some(std::cmp::Ordering::Greater)
        {
            return Err(SchemaEvalFailure::ValueMismatch(format!(
                "number {value} > maximum {max_node} at '{path}'"
            )));
        }
        if let Some(excl_min_node) = obj.get("exclusiveMinimum")
            && matches!(
                compare_json_numbers(value, excl_min_node),
                Some(std::cmp::Ordering::Less | std::cmp::Ordering::Equal)
            )
        {
            return Err(SchemaEvalFailure::ValueMismatch(format!(
                "number {value} <= exclusiveMinimum {excl_min_node} at '{path}'"
            )));
        }
        if let Some(excl_max_node) = obj.get("exclusiveMaximum")
            && matches!(
                compare_json_numbers(value, excl_max_node),
                Some(std::cmp::Ordering::Greater | std::cmp::Ordering::Equal)
            )
        {
            return Err(SchemaEvalFailure::ValueMismatch(format!(
                "number {value} >= exclusiveMaximum {excl_max_node} at '{path}'"
            )));
        }
    }

    let min_len_opt = if let Some(node) = obj.get("minLength") {
        let Some(n) = node.as_u64() else {
            return Err(SchemaEvalFailure::FatalSchemaError(format!(
                "'minLength' must be a non-negative integer at '{path}'"
            )));
        };
        Some(n)
    } else {
        None
    };

    let max_len_opt = if let Some(node) = obj.get("maxLength") {
        let Some(n) = node.as_u64() else {
            return Err(SchemaEvalFailure::FatalSchemaError(format!(
                "'maxLength' must be a non-negative integer at '{path}'"
            )));
        };
        Some(n)
    } else {
        None
    };

    if let Some(s) = value.as_str() {
        let char_len = s.chars().count() as u64;
        if let Some(min_l) = min_len_opt
            && char_len < min_l
        {
            return Err(SchemaEvalFailure::ValueMismatch(format!(
                "string length {char_len} < minLength {min_l} at '{path}'"
            )));
        }
        if let Some(max_l) = max_len_opt
            && char_len > max_l
        {
            return Err(SchemaEvalFailure::ValueMismatch(format!(
                "string length {char_len} > maxLength {max_l} at '{path}'"
            )));
        }
    }

    Ok(())
}

/// Fail-closed Chrome 159+ Draft 2020-12 `outputSchema` validator (`RT-44`), enforcing:
/// - [`MAX_OUTPUT_SCHEMA_EVAL_STEPS`] (`2,048`) combinator step budget against nested `oneOf`/`anyOf` DoS,
/// - Cycle-checked local `#/$defs/<name>` and `#/definitions/<name>` `$ref` resolution (`depth <= 16`),
/// - Boolean `items: false`, tuple `prefixItems`, `not`, `minProperties`/`maxProperties`,
///   `exclusiveMinimum`/`exclusiveMaximum`, `uniqueItems`, and
/// - Hard fail-closed [`WebMcpGateError::OutputSchemaViolation`] rejection on external `$ref` URIs
///   or unsupported/unknown Draft 2020-12 constraint keywords (`pattern`, `patternProperties`,
///   `if`/`then`/`else`, `multipleOf`).
pub fn validate_output_schema(
    tool_name: &str,
    schema: &Value,
    value: &Value,
) -> Result<(), WebMcpGateError> {
    let mut eval_steps = 0usize;
    let mut active_refs = Vec::new();
    validate_output_schema_inner(
        schema,
        "$",
        schema,
        value,
        0,
        &mut eval_steps,
        &mut active_refs,
    )
    .map_err(|err| err.into_gate_error(tool_name))
}

/// Validates a runtime JSON return payload against a Chrome 159+ `outputSchema` definition (`RT-44`).
pub fn validate_value_against_output_schema(
    tool_name: &str,
    schema: &Value,
    value: &Value,
) -> Result<(), WebMcpGateError> {
    validate_output_schema(tool_name, schema, value)
}

mod catalog;
mod json_ast;
mod scrub;

pub use catalog::*;
pub use json_ast::*;
pub use scrub::*;

#[cfg(test)]
mod tests;
