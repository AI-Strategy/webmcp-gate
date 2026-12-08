//! Zero-dependency, bomb-proof Safe YAML Subset Parser for `SKILL.md` frontmatter (`agentskills.io`
//! / `SEP-2640`), declarative A2A sales guardrails (`sales-policy.yaml`), and `v0.3.0` commercial
//! negotiation / business governance rules (`governance-rules.yaml`).
//!
//! # Architectural Rationale & Decision Record (`v0.2.0` -> `v0.3.0`)
//! Full YAML 1.2 parsers introduce severe parser-differential and resource-exhaustion attack
//! surfaces (Billion Laughs `&anchor` / `*alias` expansion bombs, `<<:` merge-key prototype
//! overrides, `!!` arbitrary type tags, multi-document smuggling, and duplicate-key shadowing), and
//! `serde_yaml` is archived. This module implements a strict, deterministic Safe YAML subset:
//! - **Hard Resource Caps:** `<= 16 KiB` (`16,384` bytes) for Safe YAML mappings (`<= 64 KiB` /
//!   `65,536` bytes total for `SKILL.md` documents), `max_depth <= 3`, `max_keys <= 64`.
//! - **Zero Dynamic Graph / Tag / Polyglot Constructs (`RT-42`):** Hard-rejects `&` anchors, `*`
//!   aliases, `!`/`!!` tags, `<<:` merge keys, `%` directives, multi-document `---`/`...` markers,
//!   flow mappings `{...}`, all block scalars (`|`, `>`, `|2`, `|-`, `>+`), tab indentation,
//!   duplicate keys, unescaped interior single quotes, quoted integer/boolean type confusion
//!   (`"50000"`, `"true"`), and YAML 1.1/1.2 leading-zero octal polyglots (`01000`, `0777`).
//! - **Pre-Parse & Body Hygiene:** Enforces [`crate::sanitizer::reject_schema_unicode_and_controls`]
//!   and [`crate::sanitizer::reject_prompt_injection`] across every parsed key, scalar value, and
//!   `SKILL.md` Markdown body, and enforces strict unquoted unsigned integer literals (never floats,
//!   strings, or leading-zero octals) on [`DeclarativeSalesYamlPolicy`] and [`GovernanceYamlRules`].
//! - **Cryptographic Policy Binding (`v0.3.0` -> `v0.4.0`):** [`GovernanceYamlRules`] seals its 11
//!   deterministic commercial workflow parameters via [`crate::jcs::jcs_blake3_hex`] into
//!   `policy_jcs_blake3` (always recomputed on JSON deserialization so untrusted snapshots cannot
//!   spoof digests).

mod parser;
mod schemas;
#[cfg(test)]
mod tests;

pub use self::parser::*;
pub use self::schemas::*;


use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Deserializer, Serialize};

use crate::error::WebMcpGateError;
use crate::jcs::jcs_blake3_hex;
use crate::sanitizer::{reject_prompt_injection, reject_schema_unicode_and_controls};
use crate::types::CanonicalHex64;

/// Maximum byte budget permitted for any Safe YAML frontmatter or policy document (`16 KiB`).
pub const MAX_SAFE_YAML_BYTES: usize = 16 * 1024;

/// Maximum total byte budget permitted for an entire `SKILL.md` document (frontmatter + Markdown body, `64 KiB`, `RT-42`).
pub const MAX_SAFE_SKILL_MARKDOWN_BYTES: usize = 64 * 1024;

/// Maximum structural nesting depth permitted (`root map = 1`, `nested map/list = 2`, `leaf = 3`).
pub const MAX_SAFE_YAML_DEPTH: usize = 3;

/// Maximum total keys + list items permitted in a single Safe YAML document.
pub const MAX_SAFE_YAML_KEYS: usize = 64;

/// Parsed Safe YAML scalar preserving quote provenance (`was_quoted`) to prevent string-to-integer
/// and string-to-boolean YAML type confusion (`RT-42`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SafeYamlScalar {
    pub value: String,
    pub was_quoted: bool,
}

/// Restricted AST node produced by [`parse_safe_yaml_mapping`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SafeYamlValue {
    Scalar { value: String, was_quoted: bool },
    List(Vec<SafeYamlScalar>),
    Map(BTreeMap<String, SafeYamlValue>),
}

impl SafeYamlValue {
    /// Returns the underlying string slice if this node is a `Scalar` (quoted or unquoted).
    #[must_use]
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::Scalar { value, .. } => Some(value.as_str()),
            Self::List(_) | Self::Map(_) => None,
        }
    }

    /// Returns `true` iff this node is a `Scalar` that was enclosed in single or double quotes.
    #[must_use]
    pub const fn is_quoted_scalar(&self) -> bool {
        matches!(
            self,
            Self::Scalar {
                was_quoted: true,
                ..
            }
        )
    }
}

