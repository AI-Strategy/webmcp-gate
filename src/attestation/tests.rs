use serde_json::json;

use crate::types::{BoundedLruMap, CanonicalHex64};
use super::*;

#[test]
fn prefixed_hashes_and_base64url_roundtrip_without_padding() -> Result<(), WebMcpGateError> {
    let data = b"webmcp-gate-v0.4.0-ap2-mandate";
    let s256 = sha256_prefixed(data);
    let b3 = blake3_prefixed(data);
    assert!(s256.starts_with("sha256:"));
    assert_eq!(s256.len(), 71);
    assert!(b3.starts_with("blake3:"));
    assert_eq!(b3.len(), 71);

    let encoded = base64url_encode(data);
    assert!(!encoded.contains('='));
    assert!(!encoded.contains('+'));
    assert!(!encoded.contains('/'));
    let decoded = base64url_decode(&encoded)?;
    assert_eq!(decoded, data);
    Ok(())
}

#[test]
fn jws_artifact_typ_registry_enforces_18_distinct_domain_separators_rt30()
-> Result<(), WebMcpGateError> {
    assert_eq!(JwsArtifactTyp::ALL.len(), 18);
    let signer = Ed25519Identity::try_from_secret_bytes(
        "vk:ed25519:typ-test",
        Zeroizing::new([0x37_u8; 32]),
    )?;
    let vk = signer.verifying_key_bytes();
    let payload = json!({"id": "artifact-1"});

    for (i, &typ_a) in JwsArtifactTyp::ALL.iter().enumerate() {
        assert_eq!(JwsArtifactTyp::from_typ_header(typ_a.as_str())?, typ_a);
        let jws = signer.sign_detached_jws_typed(&payload, typ_a)?;
        verify_detached_jws_with_typ(&jws, &payload, &vk, typ_a)?;

        let other = JwsArtifactTyp::ALL[(i + 1) % JwsArtifactTyp::ALL.len()];
        assert!(matches!(
            verify_detached_jws_with_typ(&jws, &payload, &vk, other),
            Err(WebMcpGateError::JwsTypMismatch { .. })
        ));
    }

    // Empty or whitespace typ rejected on sign.
    for bad_typ in [
        "",
        "   ",
        "ap2-mandate+jws ",
        " ap2-mandate+jws",
        "ap2 mandate",
    ] {
        assert!(
            signer
                .sign_detached_jws_with_typ(&payload, bad_typ)
                .is_err()
        );
    }
    Ok(())
}

#[test]
fn hardened_zeroizing_key_custody_rejects_zero_and_short_seeds_rt44()
-> Result<(), WebMcpGateError> {
    assert!(
        Ed25519Identity::try_from_secret_bytes("kid-1", Zeroizing::new([0_u8; 32])).is_err()
    );
    assert!(
        Ed25519Identity::try_from_secret_bytes("  ", Zeroizing::new([0x11_u8; 32])).is_err()
    );

    let pid = PrincipalId::parse("buyer-agent-01")?;
    assert!(
        Ed25519Identity::try_derive_scoped("webmcp-gate.v4", &pid, &[0x42_u8; 31]).is_err()
    );
    assert!(Ed25519Identity::try_derive_scoped("webmcp-gate.v4", &pid, &[0_u8; 32]).is_err());

    let custody = IdentityCustodyProvider::from_csprng()?;
    assert_eq!(custody.source(), IdentityCustodySource::EphemeralBootCsprng);
    assert!(!format!("{custody:?}").contains("master_seed"));
    let derived = custody.derive_scoped_identity("webmcp-gate.a2a.v4", &pid)?;
    assert!(derived.kid().starts_with("vk:ed25519:"));
    Ok(())
}

#[test]
fn deterministic_derive_scoped_and_detached_jws_sign_verify_with_1bit_tamper_rejection()
-> Result<(), WebMcpGateError> {
    let master_seed = [0x42_u8; 32];
    let buyer_a1 =
        Ed25519Identity::derive_scoped("webmcp-gate.a2a.v1", "buyer_agent", &master_seed);
    let buyer_a2 =
        Ed25519Identity::derive_scoped("webmcp-gate.a2a.v1", "buyer_agent", &master_seed);
    let merchant =
        Ed25519Identity::derive_scoped("webmcp-gate.a2a.v1", "merchant_agent", &master_seed);

    assert_eq!(
        buyer_a1.verifying_key_bytes(),
        buyer_a2.verifying_key_bytes()
    );
    assert_ne!(
        buyer_a1.verifying_key_bytes(),
        merchant.verifying_key_bytes()
    );
    assert!(buyer_a1.kid().starts_with("vk:ed25519:"));
    assert!(!format!("{buyer_a1:?}").contains("66"));

    let mandate_payload = json!({
        "vct": "mandate.checkout.1",
        "merchantOrigin": "https://shop.example.com",
        "stateVersion": 1,
        "totalAmountMinor": 25990,
        "currency": "USD"
    });
    let jws = buyer_a1.sign_detached_jws(&mandate_payload)?;
    assert_eq!(jws.matches('.').count(), 2);
    assert!(jws.contains(".."));

    let reordered_payload: serde_json::Value = serde_json::from_str(
        r#"{"currency":"USD","totalAmountMinor":25990.0,"stateVersion":1,"merchantOrigin":"https://shop.example.com","vct":"mandate.checkout.1"}"#,
    )
    .map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;
    let header =
        verify_detached_jws(&jws, &reordered_payload, &buyer_a1.verifying_key_bytes())?;
    assert_eq!(header.alg, "EdDSA");
    assert_eq!(header.kid, buyer_a1.kid());

    assert!(matches!(
        verify_detached_jws(&jws, &mandate_payload, &merchant.verifying_key_bytes()),
        Err(WebMcpGateError::AttestationError(_))
    ));

    let tampered_payload = json!({
        "vct": "mandate.checkout.1",
        "merchantOrigin": "https://shop.example.com",
        "stateVersion": 1,
        "totalAmountMinor": 25991,
        "currency": "USD"
    });
    assert!(matches!(
        verify_detached_jws(&jws, &tampered_payload, &buyer_a1.verifying_key_bytes()),
        Err(WebMcpGateError::AttestationError(_))
    ));

    let mut parts = jws.split("..");
    let hdr_part = parts.next().unwrap_or("");
    let sig_part = parts.next().unwrap_or("");
    let mut sig_bytes = base64url_decode(sig_part)?;
    if let Some(first_byte) = sig_bytes.first_mut() {
        *first_byte ^= 0x01;
    }
    let bit_flipped_jws = format!("{hdr_part}..{}", base64url_encode(&sig_bytes));
    assert!(matches!(
        verify_detached_jws(
            &bit_flipped_jws,
            &mandate_payload,
            &buyer_a1.verifying_key_bytes()
        ),
        Err(WebMcpGateError::AttestationError(_))
    ));
    Ok(())
}

#[test]
fn anchored_worm_chain_rejects_empty_prefix_truncation_seq_gaps_and_sim_typ_rt31_rt45()
-> Result<(), WebMcpGateError> {
    let gate_signer = Ed25519Identity::try_from_secret_bytes(
        "vk:ed25519:gate-01",
        Zeroizing::new([0x19_u8; 32]),
    )?;
    let vk = gate_signer.verifying_key_bytes();

    // Empty slice MUST fail closed!
    assert!(matches!(
        verify_worm_receipt_chain_anchored(&[], WormChainAnchor::Genesis, &vk),
        Err(WebMcpGateError::WormChainIntegrityError(_))
    ));

    let r0 = SignedAuditReceipt::seal_json_and_sign_sequenced(
        0,
        1_700_000_000,
        "discover_tools",
        "sales_buyer_agent",
        "https://seller.example.com",
        None,
        true,
        true,
        &json!({"toolCount": 3}),
        None,
        &gate_signer,
    )?;
    let r1 = SignedAuditReceipt::seal_json_and_sign_sequenced(
        1,
        1_700_000_010,
        "invoke_gated_sales_tool",
        "sales_buyer_agent",
        "https://seller.example.com",
        Some("complete_checkout"),
        false,
        true,
        &json!({"orderId": "ORD-9001", "amountMinor": 4900}),
        Some(r0.worm_chain_hash()),
        &gate_signer,
    )?;

    verify_worm_receipt_chain_anchored(
        &[r0.clone(), r1.clone()],
        WormChainAnchor::Genesis,
        &vk,
    )?;
    r1.verify_against_json_payload(&json!({"amountMinor": 4900, "orderId": "ORD-9001"}), &vk)?;

    // Prefix truncation ([r1] presented as Genesis) MUST fail closed!
    assert!(matches!(
        verify_worm_receipt_chain_anchored(
            std::slice::from_ref(&r1),
            WormChainAnchor::Genesis,
            &vk
        ),
        Err(WebMcpGateError::WormChainIntegrityError(_))
    ));

    // Checkpoint anchor succeeds when pinned to r0's hash and expected_start_seq = 1.
    let r0_hex = CanonicalHex64::parse(&r0.receipt_blake3_hex)?;
    verify_worm_receipt_chain_anchored(
        &[r1],
        WormChainAnchor::Checkpoint {
            expected_start_seq: 1,
            expected_prev_hash: &r0_hex,
        },
        &vk,
    )?;

    // Simulation receipt (`WebMcpSimulationReceipt`) MUST be rejected by production WORM & Reputation checks!
    let sim_r0 = SignedAuditReceipt::seal_json_and_sign_typed(
        0,
        1_700_000_000,
        "invoke_gated_sales_tool",
        "sim_buyer",
        "https://seller.example.com",
        Some("complete_checkout"),
        false,
        true,
        &json!({"sim": true}),
        None,
        JwsArtifactTyp::WebMcpSimulationReceipt,
        &gate_signer,
    )?;
    assert!(matches!(
        verify_worm_receipt_chain_anchored(&[sim_r0], WormChainAnchor::Genesis, &vk),
        Err(WebMcpGateError::JwsTypMismatch { .. })
    ));
    Ok(())
}

#[test]
fn merkle_worm_log_inclusion_and_prefix_consistency_proofs_sota11()
-> Result<(), WebMcpGateError> {
    let gate_signer = Ed25519Identity::try_from_secret_bytes(
        "vk:ed25519:tlog-01",
        Zeroizing::new([0x2B_u8; 32]),
    )?;
    let vk = gate_signer.verifying_key_bytes();

    let mut log = CheckpointedMerkleWormLog::new("webmcp-gate.worm.v1");
    let cp_empty = log.issue_checkpoint(1_700_000_000, &gate_signer)?;
    cp_empty.verify(&vk)?;

    let mut checkpoints = Vec::new();
    for i in 0..7_u64 {
        let _ = log.append_json_and_sign(
            "invoke_gated_sales_tool",
            "buyer_agent",
            "https://seller.example.com",
            Some("complete_checkout"),
            false,
            true,
            &json!({"seq": i, "amountMinor": (i + 1) * 1000}),
            1_700_000_100 + i,
            &gate_signer,
        )?;
        checkpoints.push(log.issue_checkpoint(1_700_000_200 + i, &gate_signer)?);
    }

    let cp_7 = checkpoints
        .last()
        .ok_or_else(|| WebMcpGateError::WormChainIntegrityError("missing cp".to_string()))?;

    // Every leaf 0..7 verifies inclusion in O(log N) against cp_7, and fails against tampered leaf index.
    for idx in 0..7_u64 {
        let proof = log.build_inclusion_proof(idx)?;
        let receipt = &log.receipts()[usize::try_from(idx).unwrap_or(0)];
        CheckpointedMerkleWormLog::verify_receipt_inclusion(receipt, &proof, cp_7, &vk)?;

        let wrong_idx = (idx + 1) % 7;
        let wrong_receipt = &log.receipts()[usize::try_from(wrong_idx).unwrap_or(0)];
        assert!(
            CheckpointedMerkleWormLog::verify_receipt_inclusion(
                wrong_receipt,
                &proof,
                cp_7,
                &vk
            )
            .is_err()
        );
    }

    // Prefix consistency verifies from empty -> 7 and from every intermediate size (1..=7) -> 7.
    let empty_to_7 = log.build_consistency_proof(0)?;
    CheckpointedMerkleWormLog::verify_checkpoint_consistency(
        &cp_empty,
        cp_7,
        &empty_to_7,
        &vk,
    )?;

    for (idx, older_cp) in checkpoints.iter().enumerate() {
        let older_size = u64::try_from(idx + 1).unwrap_or(1);
        let cproof = log.build_consistency_proof(older_size)?;
        CheckpointedMerkleWormLog::verify_checkpoint_consistency(older_cp, cp_7, &cproof, &vk)?;
    }

    // Split-view equivocation detection: another log with diverging entry at seq=2 fails consistency!
    let mut forked_log = CheckpointedMerkleWormLog::new("webmcp-gate.worm.v1");
    for i in 0..3_u64 {
        let _ = forked_log.append_json_and_sign(
            "invoke_gated_sales_tool",
            "buyer_agent",
            "https://seller.example.com",
            Some("complete_checkout"),
            false,
            true,
            &json!({"seq": i, "forked": i == 2}),
            1_700_000_100 + i,
            &gate_signer,
        )?;
    }
    let forked_cp_3 = forked_log.issue_checkpoint(1_700_000_202, &gate_signer)?;
    let cproof_3_to_7 = log.build_consistency_proof(3)?;
    assert!(
        CheckpointedMerkleWormLog::verify_checkpoint_consistency(
            &forked_cp_3,
            cp_7,
            &cproof_3_to_7,
            &vk
        )
        .is_err()
    );
    Ok(())
}

#[test]
fn rfc9449_dpop_proof_binds_jkt_htm_htu_ath_freshness_and_blocks_jti_replay_sota09()
-> Result<(), WebMcpGateError> {
    let agent_key = Ed25519Identity::try_from_secret_bytes(
        "vk:ed25519:dpop-buyer",
        Zeroizing::new([0x73_u8; 32]),
    )?;
    let expected_jkt = agent_key.jwk_thumbprint_rfc7638()?;
    let access_token = "eyJhbGciOiJFZERTQSJ9.a2a-access-token-v1.sig";

    let claims = DpopProofClaims {
        jti: "dpop-jti-0001".to_string(),
        htm: "POST".to_string(),
        htu: "https://Seller.Example.com:443/a2a/v1/rpc".to_string(),
        iat: 1_750_000_000,
        ath: Some(compute_dpop_access_token_hash(access_token)),
        nonce: None,
    };
    let dpop_jws = sign_dpop_proof(&agent_key, &claims)?;

    let mut replay_cache = BoundedLruMap::new(1_024, 300);
    let verified = verify_dpop_proof(
        &dpop_jws,
        "POST",
        "https://seller.example.com/a2a/v1/rpc",
        Some(access_token),
        Some(&expected_jkt),
        1_750_000_010,
        60,
        &mut replay_cache,
    )?;
    assert_eq!(verified.jkt, expected_jkt);
    assert_eq!(
        verified.verifying_key_bytes,
        agent_key.verifying_key_bytes()
    );

    // Immediate replay of identical jti MUST fail closed!
    assert!(matches!(
        verify_dpop_proof(
            &dpop_jws,
            "POST",
            "https://seller.example.com/a2a/v1/rpc",
            Some(access_token),
            Some(&expected_jkt),
            1_750_000_011,
            60,
            &mut replay_cache,
        ),
        Err(WebMcpGateError::DpopVerificationFailed(_))
    ));

    // Wrong method, wrong URI, wrong token (`ath`), stale `iat`, or wrong `cnf.jkt` all fail closed.
    let mut fresh_cache = BoundedLruMap::new(1_024, 300);
    assert!(
        verify_dpop_proof(
            &dpop_jws,
            "GET",
            "https://seller.example.com/a2a/v1/rpc",
            Some(access_token),
            Some(&expected_jkt),
            1_750_000_010,
            60,
            &mut fresh_cache,
        )
        .is_err()
    );

    assert!(
        verify_dpop_proof(
            &dpop_jws,
            "POST",
            "https://other.example.com/a2a/v1/rpc",
            Some(access_token),
            Some(&expected_jkt),
            1_750_000_010,
            60,
            &mut fresh_cache,
        )
        .is_err()
    );

    assert!(
        verify_dpop_proof(
            &dpop_jws,
            "POST",
            "https://seller.example.com/a2a/v1/rpc",
            Some("stolen-different-access-token"),
            Some(&expected_jkt),
            1_750_000_010,
            60,
            &mut fresh_cache,
        )
        .is_err()
    );

    assert!(
        verify_dpop_proof(
            &dpop_jws,
            "POST",
            "https://seller.example.com/a2a/v1/rpc",
            Some(access_token),
            Some(&expected_jkt),
            1_750_000_500,
            60,
            &mut fresh_cache,
        )
        .is_err()
    );
    Ok(())
}

#[test]
fn rejects_alg_confusion_non_detached_payload_empty_kid_and_short_sig() {
    let signer = Ed25519Identity::from_secret_bytes("kid-1", [0x55_u8; 32]);
    let vk = signer.verifying_key_bytes();
    let payload = json!({"amountMinor": 100});

    let empty_kid_signer = Ed25519Identity::from_secret_bytes("   ", [0x55_u8; 32]);
    assert!(matches!(
        empty_kid_signer.sign_detached_jws(&payload),
        Err(WebMcpGateError::AttestationError(_))
    ));

    assert!(matches!(
        verify_detached_jws(
            "eyJhbGciOiJFZERTQSIsImtpZCI6ImtpZC0xIn0.e30.c2ln",
            &payload,
            &vk
        ),
        Err(WebMcpGateError::AttestationError(_))
    ));

    assert!(matches!(
        verify_detached_jws("only.two", &payload, &vk),
        Err(WebMcpGateError::AttestationError(_))
    ));

    let none_hdr = base64url_encode(br#"{"alg":"none","kid":"kid-1"}"#);
    let dummy_sig = base64url_encode(&[0u8; 64]);
    let alg_none_jws = format!("{none_hdr}..{dummy_sig}");
    assert!(matches!(
        verify_detached_jws(&alg_none_jws, &payload, &vk),
        Err(WebMcpGateError::AttestationError(_))
    ));

    let ed_hdr = base64url_encode(br#"{"alg":"EdDSA","kid":"kid-1"}"#);
    let short_sig = base64url_encode(&[0u8; 32]);
    let short_sig_jws = format!("{ed_hdr}..{short_sig}");
    assert!(matches!(
        verify_detached_jws(&short_sig_jws, &payload, &vk),
        Err(WebMcpGateError::AttestationError(_))
    ));
}

#[test]
fn rt2_12_and_rt2_48_webauthn_passkey_record_merkle_worm_origin_and_dpop_htu_ath_hardening()
-> Result<(), WebMcpGateError> {
    let gate_signer = Ed25519Identity::try_from_secret_bytes(
        "vk:ed25519:rt2-48-gate",
        Zeroizing::new([0x3A_u8; 32]),
    )?;
    let passkey_signer = Ed25519Identity::try_from_secret_bytes(
        "vk:ed25519:rt2-12-hw",
        Zeroizing::new([0x3B_u8; 32]),
    )?;
    let vk = gate_signer.verifying_key_bytes();

    // 1. WebAuthnPasskeyRecord validates key separation and rejects invalid rp_id.
    let company = crate::types::CompanyId::parse("tenant_rt2_12")?;
    let rec = WebAuthnPasskeyRecord::from_identity(
        b"cred-rt2-12",
        "cfo-01",
        company.clone(),
        "seller.example.com",
        &passkey_signer,
    )?;
    rec.validate_separated_from_surface(&vk)?;
    assert!(
        rec.validate_separated_from_surface(&passkey_signer.verifying_key_bytes())
            .is_err()
    );
    assert!(
        WebAuthnPasskeyRecord::from_identity(
            b"cred-rt2-12",
            "cfo-01",
            company,
            "https://seller.example.com",
            &passkey_signer,
        )
        .is_err()
    );

    // 2. Merkle-WORM origin pinning, monotonic checkpoint timestamps, and head_receipt_hash check.
    let mut log = CheckpointedMerkleWormLog::new("https://seller.example.com/worm");
    let r0 = log.append_json_and_sign(
        "invoke_gated_sales_tool",
        "buyer_01",
        "https://seller.example.com",
        Some("complete_checkout"),
        false,
        true,
        &json!({"seq": 0}),
        1_700_000_100,
        &gate_signer,
    )?;
    // Checkpoint timestamp preceding head receipt timestamp MUST fail closed!
    assert!(log.issue_checkpoint(1_700_000_050, &gate_signer).is_err());

    let cp0 = log.issue_checkpoint_monotonic(1_700_000_200, &gate_signer)?;
    // Regressing checkpoint timestamp MUST fail closed!
    assert!(
        log.issue_checkpoint_monotonic(1_700_000_150, &gate_signer)
            .is_err()
    );
    cp0.verify_for_origin("https://seller.example.com/worm", &vk)?;
    assert!(
        cp0.verify_for_origin("https://evil.example.com/worm", &vk)
            .is_err()
    );

    let proof0 = log.build_inclusion_proof(0)?;
    CheckpointedMerkleWormLog::verify_receipt_inclusion_for_origin(
        &r0,
        &proof0,
        &cp0,
        "https://seller.example.com/worm",
        &vk,
    )?;
    assert!(
        CheckpointedMerkleWormLog::verify_receipt_inclusion_for_origin(
            &r0,
            &proof0,
            &cp0,
            "https://other.example.com/worm",
            &vk,
        )
        .is_err()
    );

    // 3. DPoP `htu` rejects dot-segments, leading-zero ports, unnormalized `%XX`, and unexpected `ath`.
    let mut jti_cache = BoundedLruMap::new(2, 600);
    for bad_htu in [
        "https://seller.example.com/a2a/../admin",
        "https://seller.example.com/a2a/./v1",
        "https://seller.example.com:0443/a2a/v1/rpc",
        "https://seller.example.com/%612a/v1/rpc",
        "https://seller.example.com/a2a%2fv1",
        "https://seller.example.com/a2a//v1",
    ] {
        let bad_claims = DpopProofClaims {
            jti: "jti-bad-htu".to_string(),
            htm: "POST".to_string(),
            htu: bad_htu.to_string(),
            iat: 1_700_000_100,
            ath: None,
            nonce: None,
        };
        assert!(
            sign_dpop_proof(&gate_signer, &bad_claims).is_err(),
            "expected DPoP htu rejection for '{bad_htu}'"
        );
    }

    // Unexpected `ath` when `expected_access_token == None` MUST fail closed (`RT2-48`).
    let unexpected_ath_claims = DpopProofClaims {
        jti: "jti-unexpected-ath".to_string(),
        htm: "POST".to_string(),
        htu: "https://seller.example.com/a2a/v1/rpc".to_string(),
        iat: 1_700_000_100,
        ath: Some(compute_dpop_access_token_hash("unsolicited-token")),
        nonce: None,
    };
    let ath_jws = sign_dpop_proof(&gate_signer, &unexpected_ath_claims)?;
    assert!(
        verify_dpop_proof(
            &ath_jws,
            "POST",
            "https://seller.example.com/a2a/v1/rpc",
            None,
            None,
            1_700_000_100,
            60,
            &mut jti_cache,
        )
        .is_err()
    );

    // Non-evicting `jti_replay_cache` fails closed at capacity instead of evicting live JTIs.
    for jti in ["jti-1", "jti-2"] {
        let claims = DpopProofClaims {
            jti: jti.to_string(),
            htm: "POST".to_string(),
            htu: "https://seller.example.com/a2a/v1/rpc".to_string(),
            iat: 1_700_000_100,
            ath: None,
            nonce: None,
        };
        let jws = sign_dpop_proof(&gate_signer, &claims)?;
        verify_dpop_proof(
            &jws,
            "POST",
            "https://seller.example.com/a2a/v1/rpc",
            None,
            None,
            1_700_000_100,
            60,
            &mut jti_cache,
        )?;
    }
    let claims3 = DpopProofClaims {
        jti: "jti-3".to_string(),
        htm: "POST".to_string(),
        htu: "https://seller.example.com/a2a/v1/rpc".to_string(),
        iat: 1_700_000_100,
        ath: None,
        nonce: None,
    };
    let jws3 = sign_dpop_proof(&gate_signer, &claims3)?;
    assert!(matches!(
        verify_dpop_proof(
            &jws3,
            "POST",
            "https://seller.example.com/a2a/v1/rpc",
            None,
            None,
            1_700_000_100,
            60,
            &mut jti_cache,
        ),
        Err(WebMcpGateError::CapacityExceeded { .. })
    ));

    Ok(())
}
