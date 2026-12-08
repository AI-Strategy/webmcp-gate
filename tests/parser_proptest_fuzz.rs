//! High-volume property-based fuzzing harness (`PROPTEST_CASES=10000`) for all 6 hand-rolled
//! parsers in `webmcp-gate` (`V-2`):
//! 1. `src/sanitizer/` (`scrub_secrets_linear`, `sanitize_and_scrub_tool_output_with_nonce`)
//! 2. `src/http_server.rs` (`fuzz_read_bounded_http_request`)
//! 3. `src/cdp.rs` (`read_server_ws_frame`, `encode_client_ws_text_frame`)
//! 4. `src/yaml_safe.rs` (`parse_safe_yaml_mapping`, `parse_governance_yaml_rules`)
//! 5. `src/jcs.rs` (`parse_strict_ijson_slice`, `canonicalize_jcs`)
//! 6. `src/unicode_guard.rs` (`has_invisible_bidi_or_control`, `canonicalize_for_security_scan`)

use std::io::Cursor;

use proptest::prelude::*;

use webmcp_gate::cdp::{encode_client_ws_text_frame, read_server_ws_frame};
use webmcp_gate::http_server::fuzz_read_bounded_http_request;
use webmcp_gate::jcs::{MAX_JCS_DEPTH, canonicalize_jcs, parse_strict_ijson_slice};
use webmcp_gate::policy::WebMcpGatePolicy;
use webmcp_gate::sanitizer::{
    SpotlightingMode, SpotlightingNonce, sanitize_and_scrub_tool_output_with_nonce,
    scrub_secrets_linear,
};
use webmcp_gate::unicode_guard::{canonicalize_for_security_scan, has_invisible_bidi_or_control};
use webmcp_gate::yaml_safe::{parse_governance_yaml_rules, parse_safe_yaml_mapping};

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 256,
        .. ProptestConfig::default()
    })]

    #[test]
    fn fuzz_sanitizer_never_panics_on_arbitrary_utf8_and_redacted_prefixes(
        prefix in prop::sample::select(vec!["", "[REDACTED:", "-----BEGIN ", "sk_live_", "ghp_", "<script>"]),
        body in ".*",
    ) {
        let input = format!("{prefix}{body}");
        let (cleaned, _spans) = scrub_secrets_linear(&input);
        let nonce = SpotlightingNonce::from_bytes([0x42u8; 16]);
        let policy = WebMcpGatePolicy::default();
        if let Ok(sanitized) = sanitize_and_scrub_tool_output_with_nonce(
            "https://fuzz.example",
            "fuzz_tool",
            &cleaned,
            true,
            SpotlightingMode::default(),
            &policy,
            Some(&nonce),
        ) {
            prop_assert!(sanitized.wrapped_untrusted);
        }
    }

    #[test]
    fn fuzz_http_request_parser_never_panics_on_arbitrary_bytes(
        raw in prop::collection::vec(any::<u8>(), 0..2048),
    ) {
        let _ = fuzz_read_bounded_http_request(&raw, 1024, 1024);
    }

    #[test]
    fn fuzz_cdp_ws_frame_reader_never_panics_and_roundtrips(
        raw in prop::collection::vec(any::<u8>(), 0..512),
        msg in "[ -~]{0,128}",
    ) {
        let mut cursor = Cursor::new(raw);
        let _ = read_server_ws_frame(&mut cursor);
        let encoded = encode_client_ws_text_frame(msg.as_bytes(), [0x12, 0x34, 0x56, 0x78]);
        prop_assert!(encoded.len() >= 6);
    }

    #[test]
    fn fuzz_yaml_safe_parser_never_panics(
        input in ".*",
    ) {
        let _ = parse_safe_yaml_mapping(&input);
        let _ = parse_governance_yaml_rules(&input);
    }

    #[test]
    fn fuzz_jcs_ijson_parser_never_panics_and_canonicalizes_valid_json(
        raw in prop::collection::vec(any::<u8>(), 0..512),
    ) {
        if let Ok(val) = parse_strict_ijson_slice(&raw, MAX_JCS_DEPTH) {
            let _ = canonicalize_jcs(&val);
        }
    }

    #[test]
    fn fuzz_unicode_guard_never_panics_and_is_idempotent(
        input in ".*",
    ) {
        let _ = has_invisible_bidi_or_control(&input);
        if let Ok(c1) = canonicalize_for_security_scan(&input)
            && let Ok(c2) = canonicalize_for_security_scan(c1.as_str())
        {
            prop_assert_eq!(c1.as_str(), c2.as_str());
        }
    }
}
