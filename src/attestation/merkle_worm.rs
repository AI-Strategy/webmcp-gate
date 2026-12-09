use serde::{Deserialize, Serialize};

use crate::error::WebMcpGateError;
use crate::types::CanonicalHex64;

use super::worm::SignedAuditReceipt;
use super::{Ed25519Identity, JwsArtifactTyp, JwsHeader, verify_detached_jws_with_typ_and_kid};

// ============================================================================
// 2. RFC 9162 Domain-Separated BLAKE3 Merkle-WORM Transparency Log (`SOTA-11`)
// ============================================================================

/// Computes the RFC 9162 §2.1 domain-separated leaf hash `BLAKE3(0x00 || leaf_bytes)`.
#[must_use]
pub fn merkle_leaf_hash_blake3(leaf_bytes: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(&[0x00]);
    hasher.update(leaf_bytes);
    *hasher.finalize().as_bytes()
}

/// Computes the RFC 9162 §2.1 domain-separated internal node hash `BLAKE3(0x01 || left || right)`.
#[must_use]
pub fn merkle_node_hash_blake3(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(&[0x01]);
    hasher.update(left);
    hasher.update(right);
    *hasher.finalize().as_bytes()
}

/// Computes the canonical RFC 9162 leaf hash for a [`SignedAuditReceipt`] over its 32-byte
/// decoded `receipt_blake3_hex`.
pub fn merkle_leaf_hash_for_receipt(
    receipt: &SignedAuditReceipt,
) -> Result<[u8; 32], WebMcpGateError> {
    let digest = CanonicalHex64::parse(&receipt.receipt_blake3_hex)?;
    Ok(merkle_leaf_hash_blake3(&digest.to_bytes()))
}

pub(super) const fn largest_power_of_two_less_than(n: usize) -> usize {
    if n <= 1 {
        return 0;
    }
    let prev = n - 1;
    1_usize << ((usize::BITS - 1) - prev.leading_zeros())
}

pub(super) fn compute_mth_from_leaf_hashes(leaves: &[[u8; 32]]) -> [u8; 32] {
    match leaves.len() {
        0 => *blake3::hash(&[]).as_bytes(),
        1 => leaves[0],
        n => {
            let k = largest_power_of_two_less_than(n);
            let left = compute_mth_from_leaf_hashes(&leaves[..k]);
            let right = compute_mth_from_leaf_hashes(&leaves[k..]);
            merkle_node_hash_blake3(&left, &right)
        }
    }
}

pub(super) fn build_inclusion_audit_path(
    m: usize,
    leaves: &[[u8; 32]],
    out: &mut Vec<CanonicalHex64>,
) {
    let n = leaves.len();
    if n <= 1 {
        return;
    }
    let k = largest_power_of_two_less_than(n);
    if m < k {
        build_inclusion_audit_path(m, &leaves[..k], out);
        let right_root = compute_mth_from_leaf_hashes(&leaves[k..]);
        out.push(CanonicalHex64::from_bytes(&right_root));
    } else {
        build_inclusion_audit_path(m - k, &leaves[k..], out);
        let left_root = compute_mth_from_leaf_hashes(&leaves[..k]);
        out.push(CanonicalHex64::from_bytes(&left_root));
    }
}

pub(super) fn build_consistency_subproof(
    m: usize,
    leaves: &[[u8; 32]],
    is_complete_subtree: bool,
    out: &mut Vec<CanonicalHex64>,
) {
    let n = leaves.len();
    if m == n {
        if !is_complete_subtree {
            let sub_root = compute_mth_from_leaf_hashes(leaves);
            out.push(CanonicalHex64::from_bytes(&sub_root));
        }
        return;
    }
    let k = largest_power_of_two_less_than(n);
    if m <= k {
        build_consistency_subproof(m, &leaves[..k], is_complete_subtree, out);
        let right_root = compute_mth_from_leaf_hashes(&leaves[k..]);
        out.push(CanonicalHex64::from_bytes(&right_root));
    } else {
        build_consistency_subproof(m - k, &leaves[k..], false, out);
        let left_root = compute_mth_from_leaf_hashes(&leaves[..k]);
        out.push(CanonicalHex64::from_bytes(&left_root));
    }
}

pub(super) fn verify_consistency_subproof<'a, I>(
    m: usize,
    n: usize,
    is_complete_subtree: bool,
    old_root: &[u8; 32],
    proof_iter: &mut I,
) -> Result<([u8; 32], [u8; 32]), WebMcpGateError>
where
    I: Iterator<Item = &'a CanonicalHex64>,
{
    if m == n {
        if is_complete_subtree {
            return Ok((*old_root, *old_root));
        }
        let node = proof_iter.next().ok_or_else(|| {
            WebMcpGateError::WormChainIntegrityError(
                "truncated Merkle consistency proof".to_string(),
            )
        })?;
        let bytes = node.to_bytes();
        return Ok((bytes, bytes));
    }
    let k = largest_power_of_two_less_than(n);
    if m <= k {
        let (old_sub, new_left) =
            verify_consistency_subproof(m, k, is_complete_subtree, old_root, proof_iter)?;
        let right_node = proof_iter.next().ok_or_else(|| {
            WebMcpGateError::WormChainIntegrityError(
                "truncated Merkle consistency proof (missing right sibling)".to_string(),
            )
        })?;
        let right_bytes = right_node.to_bytes();
        Ok((old_sub, merkle_node_hash_blake3(&new_left, &right_bytes)))
    } else {
        let (old_right, new_right) =
            verify_consistency_subproof(m - k, n - k, false, old_root, proof_iter)?;
        let left_node = proof_iter.next().ok_or_else(|| {
            WebMcpGateError::WormChainIntegrityError(
                "truncated Merkle consistency proof (missing left sibling)".to_string(),
            )
        })?;
        let left_bytes = left_node.to_bytes();
        Ok((
            merkle_node_hash_blake3(&left_bytes, &old_right),
            merkle_node_hash_blake3(&left_bytes, &new_right),
        ))
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct UnsignedWormCheckpointClaims<'a> {
    log_origin: &'a str,
    tree_size: u64,
    root_blake3_hex: &'a CanonicalHex64,
    head_receipt_hash: Option<&'a CanonicalHex64>,
    issued_at_unix: u64,
    signer_kid: &'a str,
}

/// Signed C2SP `tlog-checkpoint`-style Merkle-WORM transparency checkpoint (`SOTA-11`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WormLogCheckpoint {
    pub log_origin: String,
    pub tree_size: u64,
    pub root_blake3_hex: CanonicalHex64,
    pub head_receipt_hash: Option<CanonicalHex64>,
    pub issued_at_unix: u64,
    pub signer_kid: String,
    pub ed25519_detached_jws: String,
}

impl WormLogCheckpoint {
    /// Verifies the checkpoint's detached Ed25519 JWS signature with explicit
    /// [`JwsArtifactTyp::WebMcpWormCheckpoint`] header typing.
    pub fn verify(&self, expected_vk_bytes: &[u8; 32]) -> Result<JwsHeader, WebMcpGateError> {
        if self.log_origin.trim().is_empty()
            || self.log_origin != self.log_origin.trim()
            || self.log_origin.chars().any(char::is_control)
        {
            return Err(WebMcpGateError::WormChainIntegrityError(
                "WormLogCheckpoint log_origin must be non-empty trimmed printable text".to_string(),
            ));
        }
        if (self.tree_size == 0) != self.head_receipt_hash.is_none() {
            return Err(WebMcpGateError::WormChainIntegrityError(
                "WormLogCheckpoint tree_size/head_receipt_hash presence mismatch".to_string(),
            ));
        }
        let claims = UnsignedWormCheckpointClaims {
            log_origin: &self.log_origin,
            tree_size: self.tree_size,
            root_blake3_hex: &self.root_blake3_hex,
            head_receipt_hash: self.head_receipt_hash.as_ref(),
            issued_at_unix: self.issued_at_unix,
            signer_kid: &self.signer_kid,
        };
        verify_detached_jws_with_typ_and_kid(
            &self.ed25519_detached_jws,
            &claims,
            expected_vk_bytes,
            JwsArtifactTyp::WebMcpWormCheckpoint,
            &self.signer_kid,
        )
        .map_err(|e| match e {
            WebMcpGateError::JwsTypMismatch { .. } => e,
            other => WebMcpGateError::WormChainIntegrityError(format!(
                "checkpoint JWS verification failed: {other}"
            )),
        })
    }

    /// Verifies the checkpoint signature AND enforces exact `log_origin == expected_log_origin`
    /// parity (`RT2-48`).
    pub fn verify_for_origin(
        &self,
        expected_log_origin: &str,
        expected_vk_bytes: &[u8; 32],
    ) -> Result<JwsHeader, WebMcpGateError> {
        let header = self.verify(expected_vk_bytes)?;
        if self.log_origin != expected_log_origin {
            return Err(WebMcpGateError::WormChainIntegrityError(format!(
                "WormLogCheckpoint log_origin '{}' != expected '{}'",
                self.log_origin, expected_log_origin
            )));
        }
        Ok(header)
    }
}

/// $O(\log N)$ RFC 9162 Merkle audit path proving receipt inclusion in a [`WormLogCheckpoint`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MerkleInclusionProof {
    pub leaf_index: u64,
    pub tree_size: u64,
    pub audit_path: Vec<CanonicalHex64>,
}

/// $O(\log N)$ RFC 9162 Merkle consistency proof proving an older [`WormLogCheckpoint`] is an
/// append-only prefix of a newer [`WormLogCheckpoint`] (non-equivocation, `SOTA-11`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MerkleConsistencyProof {
    pub older_tree_size: u64,
    pub newer_tree_size: u64,
    pub subproof: Vec<CanonicalHex64>,
}

/// Append-only RFC 9162 BLAKE3 Merkle-WORM transparency log (`SOTA-11`, `RT-31`, `RT2-48`).
#[derive(Debug, Clone)]
pub struct CheckpointedMerkleWormLog {
    log_origin: String,
    receipts: Vec<SignedAuditReceipt>,
    leaf_hashes: Vec<[u8; 32]>,
    last_checkpoint_issued_at: Option<u64>,
}

impl CheckpointedMerkleWormLog {
    /// Initializes an empty transparency log identified by `log_origin`.
    #[must_use]
    pub fn new(log_origin: impl Into<String>) -> Self {
        Self {
            log_origin: log_origin.into(),
            receipts: Vec::new(),
            leaf_hashes: Vec::new(),
            last_checkpoint_issued_at: None,
        }
    }

    #[must_use]
    pub fn log_origin(&self) -> &str {
        &self.log_origin
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.receipts.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.receipts.is_empty()
    }

    #[must_use]
    pub fn tree_size(&self) -> u64 {
        u64::try_from(self.leaf_hashes.len()).unwrap_or(u64::MAX)
    }

    #[must_use]
    pub fn receipts(&self) -> &[SignedAuditReceipt] {
        &self.receipts
    }

    /// Returns `"blake3:<head_receipt_blake3_hex>"` of the latest appended receipt, or `None` at genesis.
    #[must_use]
    pub fn head_worm_chain_hash(&self) -> Option<String> {
        self.receipts
            .last()
            .map(SignedAuditReceipt::worm_chain_hash)
    }

    /// Computes the current 32-byte RFC 9162 BLAKE3 Merkle root.
    #[must_use]
    pub fn root_hash(&self) -> [u8; 32] {
        compute_mth_from_leaf_hashes(&self.leaf_hashes)
    }

    /// Returns the current 64-character lowercase hex RFC 9162 BLAKE3 Merkle root.
    #[must_use]
    pub fn root_hex(&self) -> CanonicalHex64 {
        CanonicalHex64::from_bytes(&self.root_hash())
    }

    /// Seals, signs, and appends the next sequenced production [`SignedAuditReceipt`] to the log.
    #[allow(clippy::too_many_arguments)]
    pub fn append_json_and_sign<T: Serialize + ?Sized>(
        &mut self,
        operation: &str,
        caller_id: &str,
        origin: &str,
        tool_name: Option<&str>,
        read_only_only_mvp: bool,
        admitted: bool,
        payload: &T,
        issued_at_unix: u64,
        signer: &Ed25519Identity,
    ) -> Result<SignedAuditReceipt, WebMcpGateError> {
        if let Some(last) = self.receipts.last()
            && issued_at_unix < last.issued_at_unix
        {
            return Err(WebMcpGateError::WormChainIntegrityError(format!(
                "non-monotonic issued_at_unix {} < previous {}",
                issued_at_unix, last.issued_at_unix
            )));
        }
        let seq = self.tree_size();
        let prev_hash = self.head_worm_chain_hash();
        let receipt = SignedAuditReceipt::seal_json_and_sign_sequenced(
            seq,
            issued_at_unix,
            operation,
            caller_id,
            origin,
            tool_name,
            read_only_only_mvp,
            admitted,
            payload,
            prev_hash,
            signer,
        )?;
        let leaf = merkle_leaf_hash_for_receipt(&receipt)?;
        self.leaf_hashes.push(leaf);
        self.receipts.push(receipt.clone());
        Ok(receipt)
    }

    /// Verifies `receipt` (`WebMcpAuditReceipt`, contiguous `seq`, `previous_receipt_hash`,
    /// monotonic `issued_at_unix`) against `expected_vk_bytes` and appends it to the log.
    pub fn append_verified_receipt(
        &mut self,
        receipt: SignedAuditReceipt,
        expected_vk_bytes: &[u8; 32],
    ) -> Result<u64, WebMcpGateError> {
        receipt.verify_with_typ(expected_vk_bytes, JwsArtifactTyp::WebMcpAuditReceipt)?;
        let expected_seq = self.tree_size();
        if receipt.seq != expected_seq {
            return Err(WebMcpGateError::WormChainIntegrityError(format!(
                "cannot append receipt seq={} to log of size {expected_seq}",
                receipt.seq
            )));
        }
        let expected_prev = self.head_worm_chain_hash();
        if receipt.previous_receipt_hash != expected_prev {
            return Err(WebMcpGateError::WormChainIntegrityError(format!(
                "receipt previous_receipt_hash {:?} does not match log head {:?}",
                receipt.previous_receipt_hash, expected_prev
            )));
        }
        if let Some(last) = self.receipts.last()
            && receipt.issued_at_unix < last.issued_at_unix
        {
            return Err(WebMcpGateError::WormChainIntegrityError(
                "non-monotonic receipt timestamp rejected by Merkle-WORM log".to_string(),
            ));
        }

        let leaf = merkle_leaf_hash_for_receipt(&receipt)?;
        self.leaf_hashes.push(leaf);
        self.receipts.push(receipt);
        Ok(expected_seq)
    }

    /// Emits a signed [`WormLogCheckpoint`] (`JwsArtifactTyp::WebMcpWormCheckpoint`) over the
    /// current Merkle tree state, enforcing monotonic `issued_at_unix >= last_receipt.issued_at_unix`
    /// (`RT2-48`).
    pub fn issue_checkpoint(
        &self,
        issued_at_unix: u64,
        signer: &Ed25519Identity,
    ) -> Result<WormLogCheckpoint, WebMcpGateError> {
        if self.log_origin.trim().is_empty()
            || self.log_origin != self.log_origin.trim()
            || self.log_origin.chars().any(char::is_control)
        {
            return Err(WebMcpGateError::WormChainIntegrityError(
                "log_origin must be non-empty trimmed printable text when issuing checkpoint"
                    .to_string(),
            ));
        }
        if let Some(last) = self.receipts.last()
            && issued_at_unix < last.issued_at_unix
        {
            return Err(WebMcpGateError::WormChainIntegrityError(format!(
                "checkpoint issued_at_unix ({issued_at_unix}) precedes head receipt timestamp ({}) (RT2-48)",
                last.issued_at_unix
            )));
        }
        if let Some(prev_cp_ts) = self.last_checkpoint_issued_at
            && issued_at_unix < prev_cp_ts
        {
            return Err(WebMcpGateError::WormChainIntegrityError(format!(
                "checkpoint issued_at_unix ({issued_at_unix}) precedes previous checkpoint timestamp ({prev_cp_ts}) (RT2-48)"
            )));
        }
        let tree_size = self.tree_size();
        let root_blake3_hex = self.root_hex();
        let head_receipt_hash = match self.receipts.last() {
            Some(r) => Some(CanonicalHex64::parse(&r.receipt_blake3_hex)?),
            None => None,
        };
        let signer_kid = signer.kid().to_string();

        let claims = UnsignedWormCheckpointClaims {
            log_origin: &self.log_origin,
            tree_size,
            root_blake3_hex: &root_blake3_hex,
            head_receipt_hash: head_receipt_hash.as_ref(),
            issued_at_unix,
            signer_kid: &signer_kid,
        };
        let ed25519_detached_jws =
            signer.sign_detached_jws_typed(&claims, JwsArtifactTyp::WebMcpWormCheckpoint)?;

        Ok(WormLogCheckpoint {
            log_origin: self.log_origin.clone(),
            tree_size,
            root_blake3_hex,
            head_receipt_hash,
            issued_at_unix,
            signer_kid,
            ed25519_detached_jws,
        })
    }

    /// Emits a signed [`WormLogCheckpoint`] and records `last_checkpoint_issued_at` so subsequent
    /// checkpoints cannot regress in timestamp (`RT2-48`).
    pub fn issue_checkpoint_monotonic(
        &mut self,
        issued_at_unix: u64,
        signer: &Ed25519Identity,
    ) -> Result<WormLogCheckpoint, WebMcpGateError> {
        let cp = self.issue_checkpoint(issued_at_unix, signer)?;
        self.last_checkpoint_issued_at = Some(issued_at_unix);
        Ok(cp)
    }

    /// Builds an $O(\log N)$ RFC 9162 Merkle inclusion proof for `leaf_index` against the current tree.
    pub fn build_inclusion_proof(
        &self,
        leaf_index: u64,
    ) -> Result<MerkleInclusionProof, WebMcpGateError> {
        let n = self.leaf_hashes.len();
        let idx = usize::try_from(leaf_index).map_err(|_| {
            WebMcpGateError::WormChainIntegrityError("leaf_index exceeds usize".to_string())
        })?;
        if idx >= n {
            return Err(WebMcpGateError::WormChainIntegrityError(format!(
                "leaf_index {leaf_index} out of bounds for tree_size {n}"
            )));
        }
        let mut audit_path = Vec::new();
        build_inclusion_audit_path(idx, &self.leaf_hashes, &mut audit_path);
        Ok(MerkleInclusionProof {
            leaf_index,
            tree_size: self.tree_size(),
            audit_path,
        })
    }

    /// Builds an $O(\log N)$ RFC 9162 prefix consistency proof from `older_tree_size` to `self.tree_size()`.
    pub fn build_consistency_proof(
        &self,
        older_tree_size: u64,
    ) -> Result<MerkleConsistencyProof, WebMcpGateError> {
        let newer_tree_size = self.tree_size();
        if older_tree_size > newer_tree_size {
            return Err(WebMcpGateError::WormChainIntegrityError(format!(
                "older_tree_size ({older_tree_size}) exceeds current tree_size ({newer_tree_size})"
            )));
        }
        let mut subproof = Vec::new();
        if older_tree_size > 0 && older_tree_size < newer_tree_size {
            let m = usize::try_from(older_tree_size).map_err(|_| {
                WebMcpGateError::WormChainIntegrityError(
                    "older_tree_size exceeds usize".to_string(),
                )
            })?;
            build_consistency_subproof(m, &self.leaf_hashes, true, &mut subproof);
        }
        Ok(MerkleConsistencyProof {
            older_tree_size,
            newer_tree_size,
            subproof,
        })
    }

    /// Verifies $O(\log N)$ inclusion of `receipt` inside a signed [`WormLogCheckpoint`] (`SOTA-11`).
    pub fn verify_receipt_inclusion(
        receipt: &SignedAuditReceipt,
        proof: &MerkleInclusionProof,
        checkpoint: &WormLogCheckpoint,
        expected_vk_bytes: &[u8; 32],
    ) -> Result<(), WebMcpGateError> {
        checkpoint.verify(expected_vk_bytes)?;
        receipt.verify_with_typ(expected_vk_bytes, JwsArtifactTyp::WebMcpAuditReceipt)?;

        if proof.tree_size != checkpoint.tree_size || checkpoint.tree_size == 0 {
            return Err(WebMcpGateError::WormChainIntegrityError(
                "inclusion proof tree_size mismatch or empty checkpoint".to_string(),
            ));
        }
        if proof.leaf_index >= proof.tree_size || receipt.seq != proof.leaf_index {
            return Err(WebMcpGateError::WormChainIntegrityError(
                "inclusion proof leaf_index out of bounds or receipt.seq mismatch".to_string(),
            ));
        }

        let m = usize::try_from(proof.leaf_index).map_err(|_| {
            WebMcpGateError::WormChainIntegrityError("leaf_index exceeds usize".to_string())
        })?;
        let n = usize::try_from(proof.tree_size).map_err(|_| {
            WebMcpGateError::WormChainIntegrityError("tree_size exceeds usize".to_string())
        })?;

        let mut directions_is_right = Vec::new();
        let mut lo = 0_usize;
        let mut hi = n;
        while hi - lo > 1 {
            let k = largest_power_of_two_less_than(hi - lo);
            if m < lo + k {
                directions_is_right.push(false);
                hi = lo + k;
            } else {
                directions_is_right.push(true);
                lo += k;
            }
        }

        if directions_is_right.len() != proof.audit_path.len() {
            return Err(WebMcpGateError::WormChainIntegrityError(format!(
                "inclusion proof path length {} does not match expected tree depth {}",
                proof.audit_path.len(),
                directions_is_right.len()
            )));
        }

        let mut acc = merkle_leaf_hash_for_receipt(receipt)?;
        for (&is_right, sibling_hex) in directions_is_right.iter().rev().zip(&proof.audit_path) {
            let sibling = sibling_hex.to_bytes();
            acc = if is_right {
                merkle_node_hash_blake3(&sibling, &acc)
            } else {
                merkle_node_hash_blake3(&acc, &sibling)
            };
        }

        if acc != checkpoint.root_blake3_hex.to_bytes() {
            return Err(WebMcpGateError::WormChainIntegrityError(
                "Merkle inclusion proof reconstructed root does not match signed checkpoint"
                    .to_string(),
            ));
        }
        // RT2-48: When verifying the head leaf (`tree_size - 1`), enforce exact `head_receipt_hash` parity.
        if proof.leaf_index + 1 == checkpoint.tree_size
            && checkpoint
                .head_receipt_hash
                .as_ref()
                .map(CanonicalHex64::as_str)
                != Some(receipt.receipt_blake3_hex.as_str())
        {
            return Err(WebMcpGateError::WormChainIntegrityError(
                "Merkle inclusion proof head leaf receipt_blake3_hex does not match checkpoint head_receipt_hash (RT2-48)"
                    .to_string(),
            ));
        }
        Ok(())
    }

    /// Verifies $O(\log N)$ inclusion of `receipt` inside `checkpoint` while pinning
    /// `checkpoint.log_origin == expected_log_origin` (`RT2-48`).
    pub fn verify_receipt_inclusion_for_origin(
        receipt: &SignedAuditReceipt,
        proof: &MerkleInclusionProof,
        checkpoint: &WormLogCheckpoint,
        expected_log_origin: &str,
        expected_vk_bytes: &[u8; 32],
    ) -> Result<(), WebMcpGateError> {
        checkpoint.verify_for_origin(expected_log_origin, expected_vk_bytes)?;
        Self::verify_receipt_inclusion(receipt, proof, checkpoint, expected_vk_bytes)
    }

    /// Verifies that `older` is an append-only prefix of `newer` (non-equivocation, `SOTA-11`).
    pub fn verify_checkpoint_consistency(
        older: &WormLogCheckpoint,
        newer: &WormLogCheckpoint,
        proof: &MerkleConsistencyProof,
        expected_vk_bytes: &[u8; 32],
    ) -> Result<(), WebMcpGateError> {
        older.verify(expected_vk_bytes)?;
        newer.verify(expected_vk_bytes)?;

        if older.log_origin != newer.log_origin {
            return Err(WebMcpGateError::WormChainIntegrityError(
                "checkpoint log_origin mismatch".to_string(),
            ));
        }
        if older.tree_size != proof.older_tree_size || newer.tree_size != proof.newer_tree_size {
            return Err(WebMcpGateError::WormChainIntegrityError(
                "consistency proof tree sizes do not match checkpoints".to_string(),
            ));
        }
        if older.tree_size > newer.tree_size || newer.issued_at_unix < older.issued_at_unix {
            return Err(WebMcpGateError::WormChainIntegrityError(
                "checkpoint tree_size or issued_at_unix regression detected".to_string(),
            ));
        }

        if older.tree_size == 0 {
            if !proof.subproof.is_empty()
                || older.root_blake3_hex.to_bytes() != *blake3::hash(&[]).as_bytes()
            {
                return Err(WebMcpGateError::WormChainIntegrityError(
                    "invalid empty-tree checkpoint consistency proof".to_string(),
                ));
            }
            return Ok(());
        }

        if older.tree_size == newer.tree_size {
            if !proof.subproof.is_empty()
                || older.root_blake3_hex != newer.root_blake3_hex
                || older.head_receipt_hash != newer.head_receipt_hash
            {
                return Err(WebMcpGateError::WormChainIntegrityError(
                    "equivocating checkpoints detected at identical tree_size".to_string(),
                ));
            }
            return Ok(());
        }

        let m = usize::try_from(older.tree_size).map_err(|_| {
            WebMcpGateError::WormChainIntegrityError("older_tree_size exceeds usize".to_string())
        })?;
        let n = usize::try_from(newer.tree_size).map_err(|_| {
            WebMcpGateError::WormChainIntegrityError("newer_tree_size exceeds usize".to_string())
        })?;

        let old_root_bytes = older.root_blake3_hex.to_bytes();
        let mut iter = proof.subproof.iter();
        let (rec_old, rec_new) =
            verify_consistency_subproof(m, n, true, &old_root_bytes, &mut iter)?;
        if iter.next().is_some() {
            return Err(WebMcpGateError::WormChainIntegrityError(
                "trailing extra nodes in Merkle consistency proof".to_string(),
            ));
        }
        if rec_old != old_root_bytes || rec_new != newer.root_blake3_hex.to_bytes() {
            return Err(WebMcpGateError::WormChainIntegrityError(
                "Merkle consistency proof root mismatch (split-view equivocation detected)"
                    .to_string(),
            ));
        }
        Ok(())
    }

    /// Verifies append-only prefix consistency between `older` and `newer` while pinning
    /// `log_origin == expected_log_origin` (`RT2-48`).
    pub fn verify_checkpoint_consistency_for_origin(
        older: &WormLogCheckpoint,
        newer: &WormLogCheckpoint,
        proof: &MerkleConsistencyProof,
        expected_log_origin: &str,
        expected_vk_bytes: &[u8; 32],
    ) -> Result<(), WebMcpGateError> {
        older.verify_for_origin(expected_log_origin, expected_vk_bytes)?;
        newer.verify_for_origin(expected_log_origin, expected_vk_bytes)?;
        Self::verify_checkpoint_consistency(older, newer, proof, expected_vk_bytes)
    }
}
