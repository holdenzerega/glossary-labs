//! Real Cedar policy evaluation (`cedar-policy`) for write authorization and read tier gating,
//! plus the independent role-table cross-check from `spec/glossary_invariants.qnt`.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::str::FromStr;
use std::sync::LazyLock;

use cedar_policy::{
    Authorizer, Context, Decision, Entities, Entity, EntityId, EntityTypeName, EntityUid,
    PolicySet, Request, RestrictedExpression,
};
use serde::{Deserialize, Serialize};

use crate::types::{
    CanonicalHasher, CmdOp, CoreState, Digest, PayloadCommitment, PolicyState, Principal, Role,
    Tier,
};

/// Embedded canonical Cedar policy set (`core/policies/default.cedar`).
pub const DEFAULT_CEDAR_POLICY: &str = include_str!("../policies/default.cedar");

/// Policy evaluation error when constructing or parsing custom Cedar bundles.
#[derive(Debug, thiserror::Error)]
pub enum PolicyError {
    #[error("failed to parse Cedar policy set: {0}")]
    Parse(String),
    #[error("failed to construct Cedar authorization context/entities: {0}")]
    Evaluation(String),
}

/// Compiled, deterministic Cedar policy engine.
#[derive(Clone, Debug)]
pub struct CedarEngine {
    policy_source: String,
    policy_set: PolicySet,
    source_hash: Digest,
}

static DEFAULT_ENGINE: LazyLock<CedarEngine> = LazyLock::new(|| {
    CedarEngine::from_cedar_str(DEFAULT_CEDAR_POLICY)
        .expect("embedded core/policies/default.cedar must always parse cleanly")
});

impl Default for CedarEngine {
    fn default() -> Self {
        DEFAULT_ENGINE.clone()
    }
}

impl CedarEngine {
    /// Return a reference to the pre-parsed singleton default Cedar engine (zero per-call parse cost).
    pub fn global_default() -> &'static Self {
        &DEFAULT_ENGINE
    }

    /// Compile a custom Cedar policy bundle from source text.
    pub fn from_cedar_str(src: &str) -> Result<Self, PolicyError> {
        let policy_set =
            PolicySet::from_str(src).map_err(|errs| PolicyError::Parse(errs.to_string()))?;
        let mut h = CanonicalHasher::new(b"glossary-labs:cedar-bundle-source:v1");
        h.update_str(src);
        Ok(Self {
            policy_source: src.to_string(),
            policy_set,
            source_hash: h.finalize(),
        })
    }

    pub fn policy_source(&self) -> &str {
        &self.policy_source
    }

    pub fn source_hash(&self) -> Digest {
        self.source_hash
    }

    /// The commitment [`PolicyState::bundle_hash`] holds while this bundle is in force.
    pub fn bundle_commitment(&self) -> PayloadCommitment {
        PayloadCommitment::Sha256(self.source_hash)
    }

    /// Whether this engine is the bundle `state` says is in force. Model states carry a symbolic
    /// bundle hash that names no real Cedar source, so any engine matches them.
    pub fn is_in_force(&self, state: &PolicyState) -> bool {
        match state.bundle_hash {
            PayloadCommitment::Sha256(h) => h == self.source_hash,
            PayloadCommitment::Symbolic(_) => true,
        }
    }

    /// This bundle as the persisted record taking effect at `effective_from_seq`.
    pub fn to_record(&self, effective_from_seq: i64) -> CedarPolicyBundleRecord {
        CedarPolicyBundleRecord {
            effective_from_seq,
            policy_source: self.policy_source.clone(),
            source_sha256: self.source_hash,
        }
    }

    /// Compute the deterministic commitment over both the compiled Cedar rules and dynamic [`PolicyState`].
    pub fn policy_bundle_hash(&self, state: &PolicyState) -> Digest {
        let mut h = CanonicalHasher::new(b"glossary-labs:cedar-policy-state:v1");
        h.update_raw_fixed(self.source_hash.as_bytes());
        h.update_i64(state.policy_epoch);
        h.update_bool(state.analyst_allows_draft);
        h.update_u64(state.revoked.len() as u64);
        for id in &state.revoked {
            h.update_str(id);
        }
        h.finalize()
    }

    /// Evaluate whether `actor` is authorized to submit `op` under `policy_state` using the real Cedar engine.
    pub fn allows_op(&self, policy_state: &PolicyState, actor: &Principal, op: &CmdOp) -> bool {
        let action_name = op.action_name();
        self.evaluate_request(policy_state, actor, action_name, "glossary", HashMap::new())
    }

    /// Evaluate whether `caller` is permitted to read a term at `tier` under `policy_state` using Cedar.
    pub fn allows_read_tier(
        &self,
        policy_state: &PolicyState,
        caller: &Principal,
        tier: Tier,
    ) -> bool {
        let mut resource_attrs = HashMap::new();
        resource_attrs.insert(
            "tier_rank".to_string(),
            RestrictedExpression::new_long(i64::from(tier.rank())),
        );
        self.evaluate_request(policy_state, caller, "ReadTerm", "term", resource_attrs)
    }

    /// Compute the minimum allowed [`Tier`] rank (`1..=3`) for `caller` by querying Cedar across tiers.
    pub fn min_tier_for_principal(&self, policy_state: &PolicyState, caller: &Principal) -> u8 {
        for candidate in [Tier::Draft, Tier::SourceAnchored, Tier::Certified] {
            if self.allows_read_tier(policy_state, caller, candidate) {
                return candidate.rank();
            }
        }
        // Revoked principals cannot read any tier; `serve_term` short-circuits them to `DeniedPrincipal`.
        u8::MAX
    }

    fn evaluate_request(
        &self,
        policy_state: &PolicyState,
        principal: &Principal,
        action_name: &str,
        resource_id: &str,
        resource_attrs: HashMap<String, RestrictedExpression>,
    ) -> bool {
        let Ok(principal_uid) = make_uid("Principal", &principal.id) else {
            return false;
        };
        let Ok(action_uid) = make_uid("Action", action_name) else {
            return false;
        };
        let Ok(resource_uid) = make_uid("Resource", resource_id) else {
            return false;
        };

        let mut principal_attrs = HashMap::new();
        principal_attrs.insert(
            "role".to_string(),
            RestrictedExpression::new_string(principal.role.as_cedar_str().to_string()),
        );
        principal_attrs.insert(
            "is_human".to_string(),
            RestrictedExpression::new_bool(principal.is_human),
        );

        let Ok(principal_entity) =
            Entity::new(principal_uid.clone(), principal_attrs, HashSet::new())
        else {
            return false;
        };
        let Ok(resource_entity) = Entity::new(resource_uid.clone(), resource_attrs, HashSet::new())
        else {
            return false;
        };
        let Ok(entities) = Entities::from_entities([principal_entity, resource_entity], None)
        else {
            return false;
        };

        let mut ctx_map = HashMap::new();
        ctx_map.insert(
            "principal_revoked".to_string(),
            RestrictedExpression::new_bool(policy_state.revoked.contains(&principal.id)),
        );
        ctx_map.insert(
            "analyst_allows_draft".to_string(),
            RestrictedExpression::new_bool(policy_state.analyst_allows_draft),
        );
        ctx_map.insert(
            "policy_epoch".to_string(),
            RestrictedExpression::new_long(policy_state.policy_epoch),
        );
        let Ok(context) = Context::from_pairs(ctx_map) else {
            return false;
        };

        let Ok(request) = Request::new(principal_uid, action_uid, resource_uid, context, None)
        else {
            return false;
        };

        let authorizer = Authorizer::new();
        authorizer
            .is_authorized(&request, &self.policy_set, &entities)
            .decision()
            == Decision::Allow
    }
}

fn make_uid(type_name: &str, id: &str) -> Result<EntityUid, PolicyError> {
    let ty =
        EntityTypeName::from_str(type_name).map_err(|e| PolicyError::Evaluation(e.to_string()))?;
    let eid = EntityId::new(id);
    Ok(EntityUid::from_type_name_and_id(ty, eid))
}

/// Evaluate write authorization under the default Cedar policy (`cedar_allows_op` in `spec/glossary_core.qnt`).
pub fn cedar_allows_op(policy: &PolicyState, actor: &Principal, op: &CmdOp) -> bool {
    CedarEngine::global_default().allows_op(policy, actor, op)
}

/// Minimum tier rank (`1..=3`) for a role under `policy` (`min_tier_for_role` in `spec/glossary_core.qnt`).
pub fn min_tier_for_role(policy: &PolicyState, caller: &Principal) -> u8 {
    CedarEngine::global_default().min_tier_for_principal(policy, caller)
}

/// Independent role-table predicate from `spec/glossary_invariants.qnt` (`role_permits_op`),
/// intentionally written in plain Rust without invoking Cedar so any divergence between the
/// `.cedar` rules and the specification role table fails invariant and unit checks immediately.
pub fn role_permits_op(p: &Principal, op: &CmdOp) -> bool {
    let steward = p.role == Role::Steward && p.is_human;
    let admin = p.role == Role::Admin && p.is_human;
    let system = p.role == Role::System;
    let agent = p.role == Role::RegulatedAgent || p.role == Role::AnalystAgent;
    match op {
        CmdOp::ProposeDraft(_) | CmdOp::RequestReview(_) | CmdOp::ResubmitDraft(_) => {
            steward || agent || system
        }
        CmdOp::ProposeSourceAnchored(_) | CmdOp::ApplySchemaDiff(_) => system,
        CmdOp::SignCertification(_)
        | CmdOp::RejectVersion(_)
        | CmdOp::RequestChanges(_)
        | CmdOp::DeprecateVersion(_)
        | CmdOp::ReinstateVersion(_) => steward,
        CmdOp::ApproveTermErasure(_)
        | CmdOp::ApproveSourceErasure(_)
        | CmdOp::RevokePrincipal(_)
        | CmdOp::SetAnalystDraftPolicy(_)
        | CmdOp::ActivatePolicyBundle(_) => admin,
    }
}

/// Pre-state independent authorization check (`command_authorized` in `spec/glossary_invariants.qnt`).
pub fn command_authorized(before: &CoreState, actor_id: &str, op: &CmdOp) -> bool {
    let Some(principal) = before.principals.get(actor_id) else {
        return false;
    };
    !before.policy.revoked.contains(actor_id) && role_permits_op(principal, op)
}

/// Persisted Cedar policy bundle activated at a specific log sequence threshold (`effective_from_seq`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CedarPolicyBundleRecord {
    pub effective_from_seq: i64,
    pub policy_source: String,
    pub source_sha256: Digest,
}

/// Historical schedule of Cedar policy sets indexed by `effective_from_seq` (`>= 1`),
/// allowing deterministic replay to evaluate each log entry under the exact Cedar policy
/// that was in force at that log position (`docs/spec.md` § Trusted core -> Invariant 4).
#[derive(Clone, Debug)]
pub struct CedarPolicySchedule {
    by_effective_seq: BTreeMap<i64, CedarEngine>,
}

impl Default for CedarPolicySchedule {
    fn default() -> Self {
        let mut by_effective_seq = BTreeMap::new();
        by_effective_seq.insert(1, CedarEngine::global_default().clone());
        Self { by_effective_seq }
    }
}

impl CedarPolicySchedule {
    /// Reconstruct a historical [`CedarPolicySchedule`] from persisted bundle records.
    ///
    /// The records must include the tenant's starting bundle (`effective_from_seq == 1`). Falling
    /// back to the compiled-in default would replay old entries under whatever policy this build
    /// ships with, not the one they were accepted under.
    pub fn from_records(records: &[CedarPolicyBundleRecord]) -> Result<Self, PolicyError> {
        let mut schedule = Self {
            by_effective_seq: BTreeMap::new(),
        };
        for rec in records {
            if rec.effective_from_seq < 1 {
                return Err(PolicyError::Evaluation(format!(
                    "invalid effective_from_seq {} (must be >= 1)",
                    rec.effective_from_seq
                )));
            }
            let engine = CedarEngine::from_cedar_str(&rec.policy_source)?;
            if engine.source_hash() != rec.source_sha256 {
                return Err(PolicyError::Evaluation(format!(
                    "Cedar policy bundle hash mismatch at effective_from_seq {}",
                    rec.effective_from_seq
                )));
            }
            schedule
                .by_effective_seq
                .insert(rec.effective_from_seq, engine);
        }
        if !schedule.by_effective_seq.contains_key(&1) {
            return Err(PolicyError::Evaluation(
                "tenant has no starting Cedar policy bundle (effective_from_seq 1)".to_string(),
            ));
        }
        Ok(schedule)
    }

    /// Activate a new compiled [`CedarEngine`] starting at `effective_from_seq` (`>= 1`).
    pub fn activate_at_seq(&mut self, effective_from_seq: i64, engine: CedarEngine) {
        self.by_effective_seq.insert(effective_from_seq, engine);
    }

    /// Return the [`CedarEngine`] that was in force at 1-indexed log position `seq`.
    pub fn engine_at_seq(&self, seq: i64) -> &CedarEngine {
        self.by_effective_seq
            .range(..=seq)
            .next_back()
            .map(|(_, eng)| eng)
            .unwrap_or_else(|| CedarEngine::global_default())
    }

    /// Return the latest active [`CedarEngine`] for new commands and reads.
    pub fn current_engine(&self) -> &CedarEngine {
        self.by_effective_seq
            .values()
            .next_back()
            .unwrap_or_else(|| CedarEngine::global_default())
    }
}
