//! Domain-agnostic types, cryptographic commitments, and hash-chain primitives
//! mirroring `spec/glossary_core.qnt` and the logical data model in `docs/spec.md`.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest as _, Sha256};

/// 256-bit collision-resistant SHA-256 digest used for log hash chains, Merkle trees,
/// policy bundle hashes, and salted payload commitments.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Digest(pub [u8; 32]);

/// All-zero genesis digest (`GENESIS_HASH` in `spec/glossary_core.qnt`).
pub const GENESIS_HASH: Digest = Digest([0u8; 32]);

impl Digest {
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    pub fn to_hex(&self) -> String {
        hex::encode(self.0)
    }

    pub fn from_hex(s: &str) -> Result<Self, hex::FromHexError> {
        let mut out = [0u8; 32];
        hex::decode_to_slice(s, &mut out)?;
        Ok(Self(out))
    }
}

impl fmt::Debug for Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Digest({})", self.to_hex())
    }
}

impl fmt::Display for Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

impl Serialize for Digest {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_hex())
    }
}

impl<'de> Deserialize<'de> for Digest {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        Self::from_hex(&s).map_err(serde::de::Error::custom)
    }
}

/// Canonical deterministic length-prefixed hash builder to prevent boundary-ambiguity collisions.
pub(crate) struct CanonicalHasher {
    hasher: Sha256,
}

impl CanonicalHasher {
    pub fn new(domain_tag: &[u8]) -> Self {
        let mut hasher = Sha256::new();
        hasher.update((domain_tag.len() as u32).to_be_bytes());
        hasher.update(domain_tag);
        Self { hasher }
    }

    pub fn update_u8(&mut self, v: u8) {
        self.hasher.update([v]);
    }

    pub fn update_bool(&mut self, v: bool) {
        self.hasher.update([u8::from(v)]);
    }

    pub fn update_i64(&mut self, v: i64) {
        self.hasher.update(v.to_be_bytes());
    }

    pub fn update_u64(&mut self, v: u64) {
        self.hasher.update(v.to_be_bytes());
    }

    pub fn update_bytes(&mut self, bytes: &[u8]) {
        self.hasher.update((bytes.len() as u64).to_be_bytes());
        self.hasher.update(bytes);
    }

    pub fn update_str(&mut self, s: &str) {
        self.update_bytes(s.as_bytes());
    }

    pub fn update_raw_fixed(&mut self, bytes: &[u8]) {
        self.hasher.update(bytes);
    }

    pub fn finalize(self) -> Digest {
        let out = self.hasher.finalize();
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&out);
        Digest(arr)
    }
}

/// Salted payload commitment stored in `TermVersion` and `LogBody`.
///
/// - Production writes use [`PayloadCommitment::Sha256`] (`H("glossary-labs:payload:v1" || salt || payload)`).
/// - Quint model / ITF replay writes use [`PayloadCommitment::Symbolic`], preserving an exact
///   bijection with Quint's integer commitments (including negative sentinel rejection).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value")]
pub enum PayloadCommitment {
    Sha256(Digest),
    Symbolic(i64),
}

impl PayloadCommitment {
    /// Compute a salted 256-bit cryptographic commitment over arbitrary canonical payload bytes.
    pub fn from_salted_bytes(salt: &[u8; 16], payload_bytes: &[u8]) -> Self {
        let mut h = CanonicalHasher::new(b"glossary-labs:payload-commitment:v1");
        h.update_raw_fixed(salt);
        h.update_bytes(payload_bytes);
        Self::Sha256(h.finalize())
    }

    /// Compute a salted 256-bit commitment over a structured [`TermPayload`].
    pub fn from_term_payload(salt: &[u8; 16], payload: &TermPayload) -> Self {
        let canonical = serde_json::to_vec(payload)
            .expect("TermPayload with BTreeMap fields always serializes deterministically");
        Self::from_salted_bytes(salt, &canonical)
    }

    /// Matches Quint's `p.payload_commitment >= 0` validity rule while rejecting all-zero raw digests.
    pub fn is_valid_proposal_commitment(&self) -> bool {
        match self {
            Self::Sha256(d) => *d != GENESIS_HASH,
            Self::Symbolic(n) => *n >= 0,
        }
    }

    pub(crate) fn encode_into(&self, h: &mut CanonicalHasher) {
        match self {
            Self::Sha256(d) => {
                h.update_u8(0x01);
                h.update_raw_fixed(d.as_bytes());
            }
            Self::Symbolic(n) => {
                h.update_u8(0x02);
                h.update_i64(*n);
            }
        }
    }

    /// Project any commitment to a uniform 32-byte digest for Merkle leaves.
    pub fn to_digest(&self) -> Digest {
        match self {
            Self::Sha256(d) => *d,
            Self::Symbolic(n) => {
                let mut h = CanonicalHasher::new(b"glossary-labs:symbolic-commitment:v1");
                h.update_i64(*n);
                h.finalize()
            }
        }
    }
}

/// Resolution scope (`OrgScope` default or team-specific override).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", content = "team")]
pub enum Scope {
    Org,
    Team(String),
}

impl Scope {
    pub fn team_a() -> Self {
        Self::Team("team_a".to_string())
    }

    pub(crate) fn encode_into(&self, h: &mut CanonicalHasher) {
        match self {
            Self::Org => h.update_u8(0x00),
            Self::Team(name) => {
                h.update_u8(0x01);
                h.update_str(name);
            }
        }
    }
}

/// Organizational team membership used for distinct-team `HighBlast` certification quorums.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", content = "name")]
pub enum Team {
    NoTeam,
    Named(String),
}

impl Team {
    pub fn team_a() -> Self {
        Self::Named("team_a".to_string())
    }

    pub fn team_b() -> Self {
        Self::Named("team_b".to_string())
    }
}

/// Principal role evaluated by Cedar on writes and reads.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Role {
    Steward,
    Admin,
    RegulatedAgent,
    AnalystAgent,
    System,
}

impl Role {
    pub const fn as_cedar_str(&self) -> &'static str {
        match self {
            Self::Steward => "Steward",
            Self::Admin => "Admin",
            Self::RegulatedAgent => "RegulatedAgent",
            Self::AnalystAgent => "AnalystAgent",
            Self::System => "System",
        }
    }
}

/// Authenticated caller or actor identity.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Principal {
    pub id: String,
    pub role: Role,
    pub team: Team,
    pub home_scope: Scope,
    pub is_human: bool,
}

/// Assurance tier (`Draft`, `SourceAnchored`, `Certified`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Tier {
    Draft,
    SourceAnchored,
    Certified,
}

impl Tier {
    pub const fn rank(&self) -> u8 {
        match self {
            Self::Draft => 1,
            Self::SourceAnchored => 2,
            Self::Certified => 3,
        }
    }
}

/// Version lifecycle status (`spec/glossary_core.qnt`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum VersionStatus {
    Active,
    InReview,
    Drifted,
    Superseded,
    Deprecated,
    Rejected,
    Erased,
}

/// Blast-radius classification controlling single-steward vs distinct-team two-steward quorum.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum BlastRadius {
    Standard,
    High,
}

/// Scoped encryption key lifecycle state (`ActiveKey` vs `RevokedKey`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum KeyStatus {
    Active,
    Revoked,
}

/// Erasable payload reference inside `TermVersion`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum PayloadOpt {
    Present(PayloadCommitment),
    Erased,
}

/// Human steward approval signature bound to exact payload commitment and column schema epochs,
/// preventing TOCTOU races across mid-quorum edits or warehouse schema drift.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ApprovalSig {
    pub signer: String,
    pub team: Team,
    pub payload_commitment: PayloadCommitment,
    pub col_epochs: BTreeMap<String, i64>,
}

/// Immutable-id version record for a `(term_id, scope)` lineage.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TermVersion {
    pub ver_id: i64,
    pub term_id: String,
    pub scope: Scope,
    pub tier: Tier,
    pub status: VersionStatus,
    pub proposer: String,
    pub source_id: String,
    pub payload_commitment: PayloadCommitment,
    pub readable_payload: PayloadOpt,
    pub referenced_cols: BTreeSet<String>,
    pub attested_cols: BTreeMap<String, i64>,
    pub approvals: BTreeSet<ApprovalSig>,
}

impl TermVersion {
    pub fn is_active_certified(&self) -> bool {
        self.tier == Tier::Certified && self.status == VersionStatus::Active
    }

    pub fn has_drifted(&self, cur_cols: &BTreeMap<String, i64>) -> bool {
        self.referenced_cols.iter().any(|c| {
            let attested = self.attested_cols.get(c).copied().unwrap_or(0);
            let current = cur_cols.get(c).copied().unwrap_or(0);
            attested < current
        })
    }
}

/// Dynamic Cedar policy state governed via the tenant log.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyState {
    pub policy_epoch: i64,
    /// Hash of the Cedar bundle in force ([`crate::policy::CedarEngine::source_hash`]). Changes only
    /// through a logged [`CmdOp::ActivatePolicyBundle`]. Symbolic only in Quint model states.
    pub bundle_hash: PayloadCommitment,
    pub revoked: BTreeSet<String>,
    pub analyst_allows_draft: bool,
}

/// Proposal parameters shared by `ProposeDraft` and `ProposeSourceAnchored`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProposalParams {
    pub term_id: String,
    pub scope: Scope,
    pub source_id: String,
    pub payload_commitment: PayloadCommitment,
    pub referenced_cols: BTreeSet<String>,
}

/// State-mutating governance operations (`CmdOp` in `spec/glossary_core.qnt`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", content = "args")]
pub enum CmdOp {
    ProposeDraft(ProposalParams),
    ProposeSourceAnchored(ProposalParams),
    RequestReview(i64),
    SignCertification(i64),
    RejectVersion(i64),
    RequestChanges(i64),
    ResubmitDraft(i64),
    DeprecateVersion(i64),
    ReinstateVersion(i64),
    ApplySchemaDiff(BTreeSet<String>),
    ApproveTermErasure(String),
    ApproveSourceErasure(String),
    RevokePrincipal(String),
    SetAnalystDraftPolicy(bool),
    /// Replace the Cedar bundle with the one that has this hash, from the next log entry on.
    ActivatePolicyBundle(PayloadCommitment),
}

impl CmdOp {
    pub const fn action_name(&self) -> &'static str {
        match self {
            Self::ProposeDraft(_) => "ProposeDraft",
            Self::ProposeSourceAnchored(_) => "ProposeSourceAnchored",
            Self::RequestReview(_) => "RequestReview",
            Self::SignCertification(_) => "SignCertification",
            Self::RejectVersion(_) => "RejectVersion",
            Self::RequestChanges(_) => "RequestChanges",
            Self::ResubmitDraft(_) => "ResubmitDraft",
            Self::DeprecateVersion(_) => "DeprecateVersion",
            Self::ReinstateVersion(_) => "ReinstateVersion",
            Self::ApplySchemaDiff(_) => "ApplySchemaDiff",
            Self::ApproveTermErasure(_) => "ApproveTermErasure",
            Self::ApproveSourceErasure(_) => "ApproveSourceErasure",
            Self::RevokePrincipal(_) => "RevokePrincipal",
            Self::SetAnalystDraftPolicy(_) => "SetAnalystDraftPolicy",
            Self::ActivatePolicyBundle(_) => "ActivatePolicyBundle",
        }
    }

    pub(crate) fn encode_into(&self, h: &mut CanonicalHasher) {
        let encode_proposal = |h: &mut CanonicalHasher, tag: u8, p: &ProposalParams| {
            h.update_u8(tag);
            h.update_str(&p.term_id);
            p.scope.encode_into(h);
            h.update_str(&p.source_id);
            p.payload_commitment.encode_into(h);
            h.update_u64(p.referenced_cols.len() as u64);
            for col in &p.referenced_cols {
                h.update_str(col);
            }
        };

        match self {
            Self::ProposeDraft(p) => encode_proposal(h, 0x01, p),
            Self::ProposeSourceAnchored(p) => encode_proposal(h, 0x02, p),
            Self::RequestReview(vid) => {
                h.update_u8(0x03);
                h.update_i64(*vid);
            }
            Self::SignCertification(vid) => {
                h.update_u8(0x04);
                h.update_i64(*vid);
            }
            Self::RejectVersion(vid) => {
                h.update_u8(0x05);
                h.update_i64(*vid);
            }
            Self::RequestChanges(vid) => {
                h.update_u8(0x06);
                h.update_i64(*vid);
            }
            Self::ResubmitDraft(vid) => {
                h.update_u8(0x07);
                h.update_i64(*vid);
            }
            Self::DeprecateVersion(vid) => {
                h.update_u8(0x08);
                h.update_i64(*vid);
            }
            Self::ReinstateVersion(vid) => {
                h.update_u8(0x09);
                h.update_i64(*vid);
            }
            Self::ApplySchemaDiff(cols) => {
                h.update_u8(0x0A);
                h.update_u64(cols.len() as u64);
                for c in cols {
                    h.update_str(c);
                }
            }
            Self::ApproveTermErasure(term_id) => {
                h.update_u8(0x0B);
                h.update_str(term_id);
            }
            Self::ApproveSourceErasure(source_id) => {
                h.update_u8(0x0C);
                h.update_str(source_id);
            }
            Self::RevokePrincipal(target_id) => {
                h.update_u8(0x0D);
                h.update_str(target_id);
            }
            Self::SetAnalystDraftPolicy(allow) => {
                h.update_u8(0x0E);
                h.update_bool(*allow);
            }
            Self::ActivatePolicyBundle(bundle_hash) => {
                h.update_u8(0x0F);
                bundle_hash.encode_into(h);
            }
        }
    }
}

/// Cleartext metadata body of one hash-chained log entry (`LogBody` in `spec/glossary_core.qnt`).
///
/// Contains only opaque identifiers and salted payload commitments—never plaintext definitions—so
/// destroying a term or source key never invalidates hash-chain replay or checkpoint verification.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogBody {
    pub seq: i64,
    pub lease_epoch: i64,
    pub writer_id: String,
    pub actor_id: String,
    pub op: CmdOp,
    pub payload_commitment: PayloadCommitment,
}

impl LogBody {
    pub(crate) fn encode_into(&self, h: &mut CanonicalHasher) {
        h.update_i64(self.seq);
        h.update_i64(self.lease_epoch);
        h.update_str(&self.writer_id);
        h.update_str(&self.actor_id);
        self.op.encode_into(h);
        self.payload_commitment.encode_into(h);
    }
}

/// Compute `H("glossary-labs:log-entry:v1" || prev_hash || encode(body))`.
///
/// Implements the cryptographic counterpart to `next_entry_hash(prev_hash, body)` in
/// `spec/glossary_core.qnt` over the exact same committed fields.
pub fn next_entry_hash(prev_hash: Digest, body: &LogBody) -> Digest {
    let mut h = CanonicalHasher::new(b"glossary-labs:log-entry:v1");
    h.update_raw_fixed(prev_hash.as_bytes());
    body.encode_into(&mut h);
    h.finalize()
}

/// Compute the chain digest for a sequence of [`LogBody`] records starting from [`GENESIS_HASH`].
pub fn compute_chain_hash(bodies: &[LogBody]) -> Digest {
    bodies.iter().fold(GENESIS_HASH, next_entry_hash)
}

/// Append-only hash-chained log entry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogEntry {
    pub body: LogBody,
    pub prev_hash: Digest,
    pub entry_hash: Digest,
}

/// Command envelope submitted by a writer holding `(writer_id, lease_epoch)`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Command {
    pub writer_id: String,
    pub lease_epoch: i64,
    pub expected_prev_hash: Digest,
    pub actor_id: String,
    pub op: CmdOp,
}

/// Deterministic rejection reason returned by `apply()`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, thiserror::Error)]
pub enum Rejection {
    #[error("writer lease or expected head hash mismatch (fenced out)")]
    FencedOut,
    #[error("unknown actor principal")]
    UnknownActor,
    #[error("actor unauthorized under active Cedar policy")]
    Unauthorized,
    #[error("unknown term id")]
    UnknownTerm,
    #[error("unknown source id")]
    UnknownSource,
    #[error("unknown version id")]
    UnknownVersion,
    #[error("invalid lifecycle state transition")]
    InvalidTransition,
    #[error("term has been cryptographically erased")]
    TermErased,
    #[error("source has been cryptographically erased")]
    SourceErased,
    #[error("referenced warehouse column schema has drifted")]
    SchemaDrifted,
    #[error("distinct-team steward certification quorum not met")]
    QuorumNotMet,
}

/// Served version metadata returned on authorized reads.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServedVersion {
    pub ver_id: i64,
    pub tier: Tier,
    pub scope: Scope,
    pub payload: PayloadCommitment,
    pub checkpoint_seq: i64,
}

/// Outcome of `serve_term(state, caller_id, term_id)`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ReadOutcome {
    Served(ServedVersion),
    NotCertified,
    NotFound,
    Erased,
    DeniedPrincipal,
}

/// Complete deterministic per-tenant state (`CoreState` in `spec/glossary_core.qnt`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoreState {
    pub lease_holder: String,
    pub lease_epoch: i64,
    pub principals: BTreeMap<String, Principal>,
    pub policy: PolicyState,
    pub term_blast: BTreeMap<String, BlastRadius>,
    pub term_keys: BTreeMap<String, KeyStatus>,
    pub source_keys: BTreeMap<String, KeyStatus>,
    pub erased_terms: BTreeSet<String>,
    pub erased_sources: BTreeSet<String>,
    pub pending_term_erasures: BTreeMap<String, BTreeSet<String>>,
    pub pending_source_erasures: BTreeMap<String, BTreeSet<String>>,
    pub erasure_checkpoints: BTreeMap<String, i64>,
    pub col_epochs: BTreeMap<String, i64>,
    pub versions: BTreeMap<i64, TermVersion>,
    pub next_ver_id: i64,
    pub log_entries: BTreeMap<i64, LogEntry>,
    pub log_len: i64,
    pub head_hash: Digest,
}

// ---------------------------------------------------------------------------
// Rich logical data model (docs/spec.md § Trusted core -> Data model)
// Encrypted under per-term or per-source keys outside the cleartext log body.
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TermKind {
    BusinessTerm,
    Metric,
    Enum,
    Rule,
    Acronym,
    Mapping,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequiredDimension {
    pub name: String,
    pub allowed_values: Vec<String>,
    pub default: Option<String>,
    pub must_clarify: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MetricSpec {
    pub expression: String,
    pub grain: String,
    pub joins: Vec<String>,
    pub mandatory_filters: Vec<String>,
    pub required_dimensions: Vec<RequiredDimension>,
    pub dialect_sql: BTreeMap<String, String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EdgeKind {
    DependsOn,
    SynonymOf,
    ConflictsWith,
    MapsTo,
    BackedByColumn,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Edge {
    pub from: String,
    pub to: String,
    pub kind: EdgeKind,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Evidence {
    pub term_id: String,
    pub source_uri: String,
    pub git_sha: Option<String>,
    pub pr_approver: Option<String>,
    pub span: String,
    pub extractor_version: String,
    /// Confidence in basis points (`0..=10_000`) to keep payloads float-free and deterministic.
    pub confidence_bps: u16,
}

/// Logical term payload encrypted under its scoped term/source key and committed via [`PayloadCommitment`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TermPayload {
    pub term_id: String,
    pub kind: TermKind,
    pub name: String,
    pub aliases: Vec<String>,
    pub definition: String,
    pub metric: Option<MetricSpec>,
    pub owner_id: String,
    pub tags: Vec<String>,
    pub edges: Vec<Edge>,
    pub evidence: Vec<Evidence>,
}
