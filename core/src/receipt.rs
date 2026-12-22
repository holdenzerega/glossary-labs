//! Merkle checkpoint trees and Ed25519-signed offline-verifiable read receipts
//! (`docs/spec.md` § Serving -> Receipts).
//!
//! Each snapshot commits to active `(scope, term_id)` definitions via salted leaf hashes
//! `H(0x00 || scope || term_id || ver_id || tier || salt || payload_hash)` and RFC 6962
//! internal node hashes `H(0x01 || left || right)`. Because sibling hashes in an inclusion
//! proof are salted digests—never plaintext—an auditor needs only the tenant's public key
//! and signed checkpoint root to verify a receipt years later, even after sibling terms in
//! that snapshot have been cryptographically erased.

use std::collections::BTreeMap;

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};

use crate::kernel::serve_term_with_engine;
use crate::policy::CedarEngine;
use crate::types::{
    CanonicalHasher, CoreState, Digest, GENESIS_HASH, PayloadOpt, ReadOutcome, Scope,
    ServedVersion, Tier, VersionStatus,
};

/// Conformance label attached to `verify_sql` attestations (`docs/spec.md` line 185:
/// "`verify_sql` checks structure, not full semantic equivalence... so receipts label it a conformance check").
pub const SQL_CONFORMANCE_CHECK_KIND: &str = "structural_conformance_check";

/// Deterministic per-version salt derivation helper when explicit per-term random salts are not supplied.
pub fn derive_commitment_salt(tenant_id: &str, term_id: &str, ver_id: i64) -> [u8; 16] {
    let mut h = CanonicalHasher::new(b"glossary-labs:leaf-salt:v1");
    h.update_str(tenant_id);
    h.update_str(term_id);
    h.update_i64(ver_id);
    let digest = h.finalize();
    let mut salt = [0u8; 16];
    salt.copy_from_slice(&digest.as_bytes()[..16]);
    salt
}

/// Canonical leaf data committed in a snapshot checkpoint Merkle tree.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MerkleLeaf {
    pub scope: Scope,
    pub term_id: String,
    pub ver_id: i64,
    pub tier: Tier,
    pub salt: [u8; 16],
    pub payload_hash: Digest,
    pub git_sha: Option<String>,
    pub pr_approver: Option<String>,
}

impl MerkleLeaf {
    /// RFC 6962 domain-separated leaf hash `H(0x00 || scope || term_id || ver_id || tier || salt || payload_hash)`.
    pub fn leaf_hash(&self) -> Digest {
        let mut h = CanonicalHasher::new(b"glossary-labs:merkle-leaf:v1");
        h.update_u8(0x00);
        self.scope.encode_into(&mut h);
        h.update_str(&self.term_id);
        h.update_i64(self.ver_id);
        h.update_u8(self.tier.rank());
        h.update_raw_fixed(&self.salt);
        h.update_raw_fixed(self.payload_hash.as_bytes());
        h.finalize()
    }
}

/// RFC 6962 domain-separated internal node hash `H(0x01 || left || right)`.
pub fn hash_internal_node(left: Digest, right: Digest) -> Digest {
    let mut h = CanonicalHasher::new(b"glossary-labs:merkle-node:v1");
    h.update_u8(0x01);
    h.update_raw_fixed(left.as_bytes());
    h.update_raw_fixed(right.as_bytes());
    h.finalize()
}

/// One sibling step along a binary Merkle inclusion path.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MerkleStep {
    pub sibling: Digest,
    /// `true` if `sibling` sits on the left (`H(0x01 || sibling || acc)`), `false` if on the right.
    pub sibling_is_left: bool,
}

/// Inclusion proof binding one served term version to a signed checkpoint Merkle root.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TermInclusionProof {
    pub leaf: MerkleLeaf,
    pub path: Vec<MerkleStep>,
}

impl TermInclusionProof {
    /// Recompute the candidate root from `self.leaf` and `self.path`.
    pub fn compute_root(&self) -> Digest {
        self.path.iter().fold(self.leaf.leaf_hash(), |acc, step| {
            if step.sibling_is_left {
                hash_internal_node(step.sibling, acc)
            } else {
                hash_internal_node(acc, step.sibling)
            }
        })
    }
}

/// Deterministic binary Merkle snapshot over all active, non-erased `(scope, term_id, ver_id)` versions.
#[derive(Clone, Debug)]
pub struct SnapshotMerkleTree {
    leaves: Vec<MerkleLeaf>,
    index_by_ver_id: BTreeMap<i64, usize>,
    levels: Vec<Vec<Digest>>,
    root: Digest,
    /// Log position the snapshot was taken at, so an outdated tree cannot be signed as current.
    log_len: i64,
    log_head_hash: Digest,
}

impl SnapshotMerkleTree {
    /// Build a canonical Merkle snapshot from `CoreState` (sorted by `(scope, term_id, ver_id)`).
    pub fn from_core_state(tenant_id: &str, st: &CoreState) -> Self {
        Self::from_core_state_with_provenance(tenant_id, st, &BTreeMap::new(), &BTreeMap::new())
    }

    /// Build a canonical Merkle snapshot with optional per-version salts and git provenance metadata.
    pub fn from_core_state_with_provenance(
        tenant_id: &str,
        st: &CoreState,
        salts: &BTreeMap<i64, [u8; 16]>,
        provenance: &BTreeMap<i64, (Option<String>, Option<String>)>,
    ) -> Self {
        let mut leaves: Vec<MerkleLeaf> = st
            .versions
            .values()
            .filter(|v| {
                v.status == VersionStatus::Active && v.readable_payload != PayloadOpt::Erased
            })
            .map(|v| {
                let salt = salts
                    .get(&v.ver_id)
                    .copied()
                    .unwrap_or_else(|| derive_commitment_salt(tenant_id, &v.term_id, v.ver_id));
                let (git_sha, pr_approver) =
                    provenance.get(&v.ver_id).cloned().unwrap_or((None, None));
                MerkleLeaf {
                    scope: v.scope.clone(),
                    term_id: v.term_id.clone(),
                    ver_id: v.ver_id,
                    tier: v.tier,
                    salt,
                    payload_hash: v.payload_commitment.to_digest(),
                    git_sha,
                    pr_approver,
                }
            })
            .collect();

        leaves.sort_by(|a, b| {
            (&a.scope, &a.term_id, a.ver_id).cmp(&(&b.scope, &b.term_id, b.ver_id))
        });

        Self::from_sorted_leaves(leaves, st.log_len, st.head_hash)
    }

    fn from_sorted_leaves(leaves: Vec<MerkleLeaf>, log_len: i64, log_head_hash: Digest) -> Self {
        let mut index_by_ver_id = BTreeMap::new();
        for (idx, leaf) in leaves.iter().enumerate() {
            index_by_ver_id.insert(leaf.ver_id, idx);
        }

        if leaves.is_empty() {
            let empty_root = CanonicalHasher::new(b"glossary-labs:merkle-empty:v1").finalize();
            return Self {
                leaves,
                index_by_ver_id,
                levels: Vec::new(),
                root: empty_root,
                log_len,
                log_head_hash,
            };
        }

        let mut levels: Vec<Vec<Digest>> = Vec::new();
        let level0: Vec<Digest> = leaves.iter().map(MerkleLeaf::leaf_hash).collect();
        levels.push(level0);

        while levels.last().unwrap().len() > 1 {
            let prev = levels.last().unwrap();
            let mut next_level = Vec::with_capacity(prev.len().div_ceil(2));
            let mut i = 0;
            while i < prev.len() {
                if i + 1 < prev.len() {
                    next_level.push(hash_internal_node(prev[i], prev[i + 1]));
                } else {
                    // Odd trailing node is promoted without self-duplication (prevents CVE-2012-2459 duplicate-leaf ambiguity).
                    next_level.push(prev[i]);
                }
                i += 2;
            }
            levels.push(next_level);
        }

        let root = levels.last().unwrap()[0];
        Self {
            leaves,
            index_by_ver_id,
            levels,
            root,
            log_len,
            log_head_hash,
        }
    }

    /// Fail unless this snapshot was taken at exactly `st`'s log position.
    fn check_current(&self, st: &CoreState) -> Result<(), ReceiptVerifyError> {
        if self.log_len != st.log_len || self.log_head_hash != st.head_hash {
            return Err(ReceiptVerifyError::StaleSnapshot {
                tree_seq: self.log_len,
                state_seq: st.log_len,
            });
        }
        Ok(())
    }

    pub fn root(&self) -> Digest {
        self.root
    }

    pub fn leaf_count(&self) -> usize {
        self.leaves.len()
    }

    /// Generate an inclusion proof (`~500 bytes` at 10k terms) for an active `ver_id`.
    pub fn prove_version(&self, ver_id: i64) -> Option<TermInclusionProof> {
        let mut idx = *self.index_by_ver_id.get(&ver_id)?;
        let leaf = self.leaves[idx].clone();
        let mut path = Vec::new();

        for level in &self.levels[..self.levels.len().saturating_sub(1)] {
            if idx % 2 == 0 {
                if idx + 1 < level.len() {
                    path.push(MerkleStep {
                        sibling: level[idx + 1],
                        sibling_is_left: false,
                    });
                }
            } else {
                path.push(MerkleStep {
                    sibling: level[idx - 1],
                    sibling_is_left: true,
                });
            }
            idx /= 2;
        }

        Some(TermInclusionProof { leaf, path })
    }
}

/// Signed checkpoint root published per tenant log position.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedCheckpoint {
    pub tenant_id: String,
    pub checkpoint_seq: i64,
    pub log_head_hash: Digest,
    pub state_merkle_root: Digest,
    pub signature_hex: String,
}

impl SignedCheckpoint {
    /// Sign `tree`'s root as the checkpoint at `st`'s log position. Fails if `tree` is outdated.
    pub fn sign(
        tenant_id: &str,
        st: &CoreState,
        tree: &SnapshotMerkleTree,
        signing_key: &SigningKey,
    ) -> Result<Self, ReceiptVerifyError> {
        tree.check_current(st)?;
        let msg = checkpoint_signing_message(tenant_id, st.log_len, st.head_hash, tree.root());
        let sig = signing_key.sign(msg.as_bytes());
        Ok(Self {
            tenant_id: tenant_id.to_string(),
            checkpoint_seq: st.log_len,
            log_head_hash: st.head_hash,
            state_merkle_root: tree.root(),
            signature_hex: hex::encode(sig.to_bytes()),
        })
    }

    pub fn verify(&self, verifying_key: &VerifyingKey) -> Result<(), ReceiptVerifyError> {
        let sig = decode_signature(&self.signature_hex)?;
        let msg = checkpoint_signing_message(
            &self.tenant_id,
            self.checkpoint_seq,
            self.log_head_hash,
            self.state_merkle_root,
        );
        verifying_key
            .verify(msg.as_bytes(), &sig)
            .map_err(|_| ReceiptVerifyError::InvalidCheckpointSignature)
    }
}

fn checkpoint_signing_message(
    tenant_id: &str,
    checkpoint_seq: i64,
    log_head_hash: Digest,
    state_merkle_root: Digest,
) -> Digest {
    let mut h = CanonicalHasher::new(b"glossary-labs:checkpoint-sig:v1");
    h.update_str(tenant_id);
    h.update_i64(checkpoint_seq);
    h.update_raw_fixed(log_head_hash.as_bytes());
    h.update_raw_fixed(state_merkle_root.as_bytes());
    h.finalize()
}

/// Signed policy-decision commitment embedded inside every read receipt.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyDecisionCommitment {
    pub principal_hash: Digest,
    pub resolved_scope: Scope,
    pub policy_bundle_hash: Digest,
    pub policy_epoch: i64,
    pub timestamp_unix_ms: i64,
}

impl PolicyDecisionCommitment {
    pub fn new(
        caller_id: &str,
        resolved_scope: Scope,
        policy_bundle_hash: Digest,
        policy_epoch: i64,
        timestamp_unix_ms: i64,
    ) -> Self {
        let mut h = CanonicalHasher::new(b"glossary-labs:principal-id:v1");
        h.update_str(caller_id);
        Self {
            principal_hash: h.finalize(),
            resolved_scope,
            policy_bundle_hash,
            policy_epoch,
            timestamp_unix_ms,
        }
    }

    fn encode_into(&self, h: &mut CanonicalHasher) {
        h.update_raw_fixed(self.principal_hash.as_bytes());
        self.resolved_scope.encode_into(h);
        h.update_raw_fixed(self.policy_bundle_hash.as_bytes());
        h.update_i64(self.policy_epoch);
        h.update_i64(self.timestamp_unix_ms);
    }
}

/// Structural SQL conformance check attestation (`verify_sql`) signed into a receipt.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SqlConformanceAttestation {
    /// Always `"structural_conformance_check"` — never claims full semantic SQL equivalence or prose compliance.
    pub check_kind: String,
    pub sql_sha256: Digest,
    pub conforms: bool,
    pub expression_present: bool,
    pub mandatory_filters_present: bool,
    pub grain_matches: bool,
    pub notes: Vec<String>,
}

impl SqlConformanceAttestation {
    pub fn new(
        sql: &str,
        expression_present: bool,
        mandatory_filters_present: bool,
        grain_matches: bool,
        notes: Vec<String>,
    ) -> Self {
        let mut h = CanonicalHasher::new(b"glossary-labs:verified-sql:v1");
        h.update_str(sql);
        let conforms = expression_present && mandatory_filters_present && grain_matches;
        Self {
            check_kind: SQL_CONFORMANCE_CHECK_KIND.to_string(),
            sql_sha256: h.finalize(),
            conforms,
            expression_present,
            mandatory_filters_present,
            grain_matches,
            notes,
        }
    }

    fn encode_into(&self, h: &mut CanonicalHasher) {
        h.update_str(&self.check_kind);
        h.update_raw_fixed(self.sql_sha256.as_bytes());
        h.update_bool(self.conforms);
        h.update_bool(self.expression_present);
        h.update_bool(self.mandatory_filters_present);
        h.update_bool(self.grain_matches);
        h.update_u64(self.notes.len() as u64);
        for note in &self.notes {
            h.update_str(note);
        }
    }
}

/// Offline-verifiable read receipt returned by `lookup_term`, `ground_question`, and `verify_sql`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReadReceipt {
    pub tenant_id: String,
    pub checkpoint_seq: i64,
    pub log_head_hash: Digest,
    pub state_merkle_root: Digest,
    pub term_proofs: Vec<TermInclusionProof>,
    pub policy_decision: PolicyDecisionCommitment,
    pub sql_conformance: Option<SqlConformanceAttestation>,
    pub signature_hex: String,
}

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum ReceiptVerifyError {
    #[error("malformed Ed25519 signature encoding")]
    MalformedSignature,
    #[error("invalid Ed25519 checkpoint signature")]
    InvalidCheckpointSignature,
    #[error("invalid Ed25519 receipt signature")]
    InvalidReceiptSignature,
    #[error("receipt checkpoint root does not match expected signed checkpoint root")]
    CheckpointRootMismatch,
    #[error("Merkle inclusion proof failed for term '{term_id}' (ver_id {ver_id})")]
    MerkleProofMismatch { term_id: String, ver_id: i64 },
    #[error("sql_conformance check_kind must be 'structural_conformance_check'")]
    InvalidConformanceLabel,
    #[error("served version {0} is missing from the snapshot Merkle tree")]
    MissingServedVersion(i64),
    #[error("caller '{caller_id}' is unknown or revoked and cannot be issued a receipt")]
    UnauthorizedCaller { caller_id: String },
    #[error("caller '{caller_id}' is not authorized to read term '{term_id}' (ver_id {ver_id})")]
    UnauthorizedTermRead {
        caller_id: String,
        term_id: String,
        ver_id: i64,
    },
    #[error("resolved_scope in policy decision does not match caller home_scope or served scope")]
    InvalidResolvedScope,
    #[error("Merkle snapshot was taken at seq {tree_seq}, but the state is at seq {state_seq}")]
    StaleSnapshot { tree_seq: i64, state_seq: i64 },
}

impl ReadReceipt {
    /// Construct and sign a [`ReadReceipt`] for one or more served term versions at the current snapshot.
    ///
    /// Fails closed if `caller_id` is unknown, revoked, or not authorized to read every entry in `served`
    /// under `cedar` and `st` (`serve_term_with_engine`), or if `tree` is not a snapshot of `st`.
    #[allow(clippy::too_many_arguments)]
    pub fn issue(
        tenant_id: &str,
        st: &CoreState,
        tree: &SnapshotMerkleTree,
        cedar: &CedarEngine,
        caller_id: &str,
        resolved_scope: Scope,
        served: &[ServedVersion],
        timestamp_unix_ms: i64,
        sql_conformance: Option<SqlConformanceAttestation>,
        signing_key: &SigningKey,
    ) -> Result<Self, ReceiptVerifyError> {
        tree.check_current(st)?;
        let Some(caller) = st.principals.get(caller_id) else {
            return Err(ReceiptVerifyError::UnauthorizedCaller {
                caller_id: caller_id.to_string(),
            });
        };
        if st.policy.revoked.contains(caller_id) {
            return Err(ReceiptVerifyError::UnauthorizedCaller {
                caller_id: caller_id.to_string(),
            });
        }
        let valid_scope = resolved_scope == caller.home_scope
            || (served.len() == 1 && resolved_scope == served[0].scope);
        if !valid_scope {
            return Err(ReceiptVerifyError::InvalidResolvedScope);
        }

        let mut term_proofs = Vec::with_capacity(served.len());
        for s in served {
            let Some(ver) = st.versions.get(&s.ver_id) else {
                return Err(ReceiptVerifyError::MissingServedVersion(s.ver_id));
            };
            match serve_term_with_engine(st, caller_id, &ver.term_id, cedar) {
                ReadOutcome::Served(actual) if &actual == s => {}
                _ => {
                    return Err(ReceiptVerifyError::UnauthorizedTermRead {
                        caller_id: caller_id.to_string(),
                        term_id: ver.term_id.clone(),
                        ver_id: s.ver_id,
                    });
                }
            }
            let proof = tree
                .prove_version(s.ver_id)
                .ok_or(ReceiptVerifyError::MissingServedVersion(s.ver_id))?;
            term_proofs.push(proof);
        }

        let policy_decision = PolicyDecisionCommitment::new(
            caller_id,
            resolved_scope,
            cedar.policy_bundle_hash(&st.policy),
            st.policy.policy_epoch,
            timestamp_unix_ms,
        );

        let mut receipt = Self {
            tenant_id: tenant_id.to_string(),
            checkpoint_seq: st.log_len,
            log_head_hash: st.head_hash,
            state_merkle_root: tree.root(),
            term_proofs,
            policy_decision,
            sql_conformance,
            signature_hex: String::new(),
        };
        receipt.re_sign(signing_key);
        Ok(receipt)
    }

    /// Attach a [`SqlConformanceAttestation`] from `verify_sql` and re-sign the receipt.
    pub fn attach_sql_conformance(
        &mut self,
        attestation: SqlConformanceAttestation,
        signing_key: &SigningKey,
    ) {
        self.sql_conformance = Some(attestation);
        self.re_sign(signing_key);
    }

    fn re_sign(&mut self, signing_key: &SigningKey) {
        let digest = self.signing_digest();
        let sig = signing_key.sign(digest.as_bytes());
        self.signature_hex = hex::encode(sig.to_bytes());
    }

    fn signing_digest(&self) -> Digest {
        let mut h = CanonicalHasher::new(b"glossary-labs:read-receipt:v1");
        h.update_str(&self.tenant_id);
        h.update_i64(self.checkpoint_seq);
        h.update_raw_fixed(self.log_head_hash.as_bytes());
        h.update_raw_fixed(self.state_merkle_root.as_bytes());
        h.update_u64(self.term_proofs.len() as u64);
        for p in &self.term_proofs {
            h.update_raw_fixed(p.leaf.leaf_hash().as_bytes());
            p.leaf.scope.encode_into(&mut h);
            h.update_str(&p.leaf.term_id);
            h.update_i64(p.leaf.ver_id);
            h.update_u8(p.leaf.tier.rank());
            if let Some(sha) = &p.leaf.git_sha {
                h.update_u8(1);
                h.update_str(sha);
            } else {
                h.update_u8(0);
            }
            if let Some(approver) = &p.leaf.pr_approver {
                h.update_u8(1);
                h.update_str(approver);
            } else {
                h.update_u8(0);
            }
        }
        self.policy_decision.encode_into(&mut h);
        if let Some(conf) = &self.sql_conformance {
            h.update_u8(1);
            conf.encode_into(&mut h);
        } else {
            h.update_u8(0);
        }
        h.finalize()
    }
}

/// Offline auditor verification requiring ONLY the tenant's public [`VerifyingKey`] and
/// `expected_checkpoint_root` (`docs/spec.md` § Serving -> Receipts).
pub fn verify_receipt_offline(
    receipt: &ReadReceipt,
    verifying_key: &VerifyingKey,
    expected_checkpoint_root: Digest,
) -> Result<(), ReceiptVerifyError> {
    if expected_checkpoint_root == GENESIS_HASH
        || receipt.state_merkle_root != expected_checkpoint_root
    {
        return Err(ReceiptVerifyError::CheckpointRootMismatch);
    }

    if let Some(conf) = &receipt.sql_conformance
        && conf.check_kind != SQL_CONFORMANCE_CHECK_KIND
    {
        return Err(ReceiptVerifyError::InvalidConformanceLabel);
    }

    let sig = decode_signature(&receipt.signature_hex)?;
    let msg = receipt.signing_digest();
    verifying_key
        .verify(msg.as_bytes(), &sig)
        .map_err(|_| ReceiptVerifyError::InvalidReceiptSignature)?;

    for proof in &receipt.term_proofs {
        if proof.compute_root() != expected_checkpoint_root {
            return Err(ReceiptVerifyError::MerkleProofMismatch {
                term_id: proof.leaf.term_id.clone(),
                ver_id: proof.leaf.ver_id,
            });
        }
    }

    Ok(())
}

fn decode_signature(hex_str: &str) -> Result<Signature, ReceiptVerifyError> {
    let mut bytes = [0u8; 64];
    hex::decode_to_slice(hex_str, &mut bytes)
        .map_err(|_| ReceiptVerifyError::MalformedSignature)?;
    Ok(Signature::from_bytes(&bytes))
}
