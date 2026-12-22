//! Per-tenant hash-chained log storage abstraction, fenced writer coordinator,
//! RLS-enforced in-memory reference store, and embedded Postgres DDL (`0001_tenant_log.sql`).

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};

use crate::kernel::{ReplayError, apply_with_engine, replay_log_with_schedule};
use crate::policy::{CedarEngine, CedarPolicyBundleRecord, CedarPolicySchedule, PolicyError};
use crate::receipt::SignedCheckpoint;
use crate::types::{
    CmdOp, Command, CoreState, Digest, GENESIS_HASH, LogEntry, PayloadCommitment, Rejection, Tier,
};

/// Embedded Postgres 17 DDL migration (`core/migrations/0001_tenant_log.sql`).
pub const POSTGRES_TENANT_LOG_MIGRATION_SQL: &str =
    include_str!("../migrations/0001_tenant_log.sql");

/// Custom non-retryable SQLSTATE raised when a writer has lost its lease (`lease_holder` or `lease_epoch` mismatch).
pub const SQLSTATE_WRITER_DEPOSED: &str = "GF001";

/// Custom SQLSTATE raised when the active lease holder presents a stale `head_seq` / `prev_hash`.
/// Its `DETAIL` is the actual `head_seq`.
pub const SQLSTATE_HEAD_CONFLICT: &str = "GF002";

/// Tenant-scoped database session context mirroring `SET LOCAL app.current_tenant_id = ...` under RLS.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TenantSession {
    pub current_tenant_id: String,
}

impl TenantSession {
    pub fn new(tenant_id: impl Into<String>) -> Self {
        Self {
            current_tenant_id: tenant_id.into(),
        }
    }
}

/// Active writer lease state persisted in `tenant_writer_leases`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WriterLease {
    pub tenant_id: String,
    pub lease_holder: String,
    pub lease_epoch: i64,
    pub head_seq: i64,
    pub head_hash: Digest,
}

/// Persisted row in `tenant_log`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistedLogRecord {
    pub tenant_id: String,
    pub entry: LogEntry,
    pub ver_id: Option<i64>,
    pub term_id: Option<String>,
    pub source_id: Option<String>,
    pub tier: Option<Tier>,
    /// Ciphertext encrypted under term/source key; purged to `None` on erasure without mutating `entry`.
    pub encrypted_payload: Option<Vec<u8>>,
}

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum StorageError {
    #[error(
        "RLS tenant isolation violation: session tenant '{session_tenant}' cannot access '{target_tenant}'"
    )]
    RlsTenantViolation {
        session_tenant: String,
        target_tenant: String,
    },
    #[error(
        "writer '{writer_id}' at epoch {lease_epoch} has been permanently deposed (SQLSTATE {SQLSTATE_WRITER_DEPOSED})"
    )]
    WriterDeposed { writer_id: String, lease_epoch: i64 },
    #[error(
        "active writer '{writer_id}' head conflict at seq {expected_seq} (actual head_seq {actual_head_seq}, SQLSTATE {SQLSTATE_HEAD_CONFLICT})"
    )]
    HeadConflict {
        writer_id: String,
        expected_seq: i64,
        actual_head_seq: i64,
    },
    #[error(
        "corrupt or truncated tenant log: lease expects head (seq={expected_seq}, hash={expected_hash}), replayed (seq={actual_seq}, hash={actual_hash})"
    )]
    CorruptOrTruncatedLog {
        expected_seq: i64,
        actual_seq: i64,
        expected_hash: Digest,
        actual_hash: Digest,
    },
    #[error(
        "encrypted_payload cannot be attached to non-term operation '{action}' (would escape scoped term erasure)"
    )]
    UnattributedPayload { action: &'static str },
    #[error("transaction kept conflicting with concurrent ones and was rolled back; retry it: {0}")]
    SerializationConflict(String),
    #[error(
        "writer's last append has an unknown outcome or a stale head; call `resync` before writing again"
    )]
    ResyncRequired,
    #[error("Cedar policy bundle error: {0}")]
    Policy(String),
    #[error("core command rejected: {0}")]
    Rejected(#[from] Rejection),
    #[error("log replay verification failed: {0}")]
    Replay(#[from] ReplayError),
    #[error("storage backend error: {0}")]
    Backend(String),
}

impl From<PolicyError> for StorageError {
    fn from(err: PolicyError) -> Self {
        Self::Policy(err.to_string())
    }
}

impl StorageError {
    /// Returns `true` only if the transaction certainly did not commit and repeating the same call
    /// can succeed. `HeadConflict` is not retryable: the writer's state is behind the log, so it
    /// needs [`FencedTenantWriter::resync`] first.
    pub const fn is_retryable(&self) -> bool {
        matches!(self, Self::SerializationConflict(_))
    }

    /// Whether, after a failed append, the writer can no longer tell what the log's head is.
    const fn leaves_head_unknown(&self) -> bool {
        matches!(self, Self::HeadConflict { .. } | Self::Backend(_))
    }
}

/// Transactional storage interface matching `tenant_writer_leases`, `tenant_log`,
/// `tenant_policy_bundles`, and `tenant_checkpoints`.
pub trait TenantLogStore: Send + Sync {
    /// Atomically acquire or bump the monotonic writer lease for `tenant_id` (`acquire_tenant_writer_lease`),
    /// immediately fencing out any prior writer.
    fn acquire_writer_lease(
        &self,
        session: &TenantSession,
        tenant_id: &str,
        writer_id: &str,
    ) -> Result<WriterLease, StorageError>;

    /// Atomically check `(writer_id, lease_epoch)` (`WriterDeposed`) and `(prev_hash, seq)` (`HeadConflict`),
    /// append `record`, promote newly certified `ver_id`s to term-key protection, and purge erased ciphertexts.
    ///
    /// `policy_bundle` must be present exactly when `record` is an `ActivatePolicyBundle` entry, and is
    /// stored in the same transaction ([`check_policy_bundle`]).
    fn append_fenced(
        &self,
        session: &TenantSession,
        record: PersistedLogRecord,
        promoted_certified_vid: Option<i64>,
        purge_term_ciphertext: Option<&str>,
        purge_source_uncertified_ciphertext: Option<&str>,
        policy_bundle: Option<&CedarPolicyBundleRecord>,
    ) -> Result<(), StorageError>;

    /// Read the contiguous hash-chained log for `tenant_id` under RLS.
    fn read_log(
        &self,
        session: &TenantSession,
        tenant_id: &str,
    ) -> Result<Vec<PersistedLogRecord>, StorageError>;

    /// Read all historical Cedar policy bundles for `tenant_id` ordered by `effective_from_seq`.
    fn read_policy_bundles(
        &self,
        session: &TenantSession,
        tenant_id: &str,
    ) -> Result<Vec<CedarPolicyBundleRecord>, StorageError>;

    /// Persist a signed Merkle checkpoint root.
    fn put_checkpoint(
        &self,
        session: &TenantSession,
        checkpoint: SignedCheckpoint,
    ) -> Result<(), StorageError>;

    /// Fetch a signed Merkle checkpoint root at `checkpoint_seq`.
    fn get_checkpoint(
        &self,
        session: &TenantSession,
        tenant_id: &str,
        checkpoint_seq: i64,
    ) -> Result<Option<SignedCheckpoint>, StorageError>;

    /// Atomically acquire the monotonic writer lease and read the full `(log, policy_bundles)` snapshot
    /// inside one lock/transaction so no concurrent writer can interleave between lease bump and log read.
    ///
    /// If the tenant has no log and no bundles yet, `starting_bundle` is saved as its bundle at
    /// sequence 1 in the same transaction.
    fn acquire_lease_and_read_snapshot(
        &self,
        session: &TenantSession,
        tenant_id: &str,
        writer_id: &str,
        starting_bundle: &CedarPolicyBundleRecord,
    ) -> Result<TenantSnapshot, StorageError>;

    /// Read the current lease and the full `(log, policy_bundles)` in one consistent snapshot, without
    /// touching the lease. `None` if the tenant has never had a writer.
    fn read_snapshot(
        &self,
        session: &TenantSession,
        tenant_id: &str,
    ) -> Result<Option<TenantSnapshot>, StorageError>;
}

/// One consistent view of a tenant's lease, log, and Cedar bundles.
#[derive(Clone, Debug)]
pub struct TenantSnapshot {
    pub lease: WriterLease,
    pub records: Vec<PersistedLogRecord>,
    pub policy_bundles: Vec<CedarPolicyBundleRecord>,
}

/// Check that `bundle` is present exactly when `record` activates one, and is the bundle it names,
/// in force from the entry after it.
pub fn check_policy_bundle(
    record: &PersistedLogRecord,
    bundle: Option<&CedarPolicyBundleRecord>,
) -> Result<(), StorageError> {
    let ok = match (&record.entry.body.op, bundle) {
        (CmdOp::ActivatePolicyBundle(hash), Some(b)) => {
            *hash == PayloadCommitment::Sha256(b.source_sha256)
                && b.effective_from_seq == record.entry.body.seq + 1
        }
        (CmdOp::ActivatePolicyBundle(_), None) | (_, Some(_)) => false,
        (_, None) => true,
    };
    if ok {
        Ok(())
    } else {
        Err(StorageError::Policy(format!(
            "policy bundle does not match log entry {} ({})",
            record.entry.body.seq,
            record.entry.body.op.action_name()
        )))
    }
}

#[derive(Default)]
struct TenantPartition {
    lease: Option<WriterLease>,
    log: Vec<PersistedLogRecord>,
    policy_bundles: BTreeMap<i64, CedarPolicyBundleRecord>,
    checkpoints: BTreeMap<i64, SignedCheckpoint>,
}

impl TenantPartition {
    fn bump_lease(&mut self, tenant_id: &str, writer_id: &str) -> WriterLease {
        let (epoch, head_seq, head_hash) = match &self.lease {
            None => (0, 0, GENESIS_HASH),
            Some(cur) => (cur.lease_epoch, cur.head_seq, cur.head_hash),
        };
        let next = WriterLease {
            tenant_id: tenant_id.to_string(),
            lease_holder: writer_id.to_string(),
            lease_epoch: epoch + 1,
            head_seq,
            head_hash,
        };
        self.lease = Some(next.clone());
        next
    }

    fn snapshot(&self, lease: WriterLease) -> TenantSnapshot {
        TenantSnapshot {
            lease,
            records: self.log.clone(),
            policy_bundles: self.policy_bundles.values().cloned().collect(),
        }
    }
}

/// Thread-safe, RLS-enforcing in-memory reference implementation of [`TenantLogStore`].
#[derive(Clone, Default)]
pub struct MemoryTenantLogStore {
    partitions: Arc<Mutex<BTreeMap<String, TenantPartition>>>,
}

impl MemoryTenantLogStore {
    pub fn new() -> Self {
        Self::default()
    }

    fn enforce_rls(session: &TenantSession, target_tenant: &str) -> Result<(), StorageError> {
        if session.current_tenant_id.trim().is_empty() || session.current_tenant_id != target_tenant
        {
            return Err(StorageError::RlsTenantViolation {
                session_tenant: session.current_tenant_id.clone(),
                target_tenant: target_tenant.to_string(),
            });
        }
        Ok(())
    }

    /// Test helper simulating storage corruption / tail truncation by dropping the last persisted log row
    /// without rolling back `tenant_writer_leases`.
    #[doc(hidden)]
    pub fn simulate_tail_truncation(&self, tenant_id: &str) {
        let mut guard = self.partitions.lock().unwrap();
        if let Some(part) = guard.get_mut(tenant_id) {
            part.log.pop();
        }
    }
}

impl TenantLogStore for MemoryTenantLogStore {
    fn acquire_writer_lease(
        &self,
        session: &TenantSession,
        tenant_id: &str,
        writer_id: &str,
    ) -> Result<WriterLease, StorageError> {
        Self::enforce_rls(session, tenant_id)?;
        let mut guard = self.partitions.lock().unwrap();
        let part = guard.entry(tenant_id.to_string()).or_default();
        Ok(part.bump_lease(tenant_id, writer_id))
    }

    fn append_fenced(
        &self,
        session: &TenantSession,
        record: PersistedLogRecord,
        promoted_certified_vid: Option<i64>,
        purge_term_ciphertext: Option<&str>,
        purge_source_uncertified_ciphertext: Option<&str>,
        policy_bundle: Option<&CedarPolicyBundleRecord>,
    ) -> Result<(), StorageError> {
        Self::enforce_rls(session, &record.tenant_id)?;
        if record.encrypted_payload.is_some()
            && record.term_id.as_deref().unwrap_or("").trim().is_empty()
        {
            return Err(StorageError::UnattributedPayload {
                action: record.entry.body.op.action_name(),
            });
        }
        check_policy_bundle(&record, policy_bundle)?;

        let mut guard = self.partitions.lock().unwrap();
        let part = guard.entry(record.tenant_id.clone()).or_default();

        let Some(lease) = &mut part.lease else {
            return Err(StorageError::WriterDeposed {
                writer_id: record.entry.body.writer_id.clone(),
                lease_epoch: record.entry.body.lease_epoch,
            });
        };

        if lease.lease_holder != record.entry.body.writer_id
            || lease.lease_epoch != record.entry.body.lease_epoch
        {
            return Err(StorageError::WriterDeposed {
                writer_id: record.entry.body.writer_id.clone(),
                lease_epoch: record.entry.body.lease_epoch,
            });
        }

        if lease.head_seq + 1 != record.entry.body.seq || lease.head_hash != record.entry.prev_hash
        {
            return Err(StorageError::HeadConflict {
                writer_id: record.entry.body.writer_id.clone(),
                expected_seq: record.entry.body.seq,
                actual_head_seq: lease.head_seq,
            });
        }

        lease.head_seq = record.entry.body.seq;
        lease.head_hash = record.entry.entry_hash;
        part.log.push(record);
        if let Some(bundle) = policy_bundle {
            part.policy_bundles
                .insert(bundle.effective_from_seq, bundle.clone());
        }

        if let Some(vid) = promoted_certified_vid {
            for row in &mut part.log {
                if row.ver_id == Some(vid) {
                    row.tier = Some(Tier::Certified);
                }
            }
        }

        if let Some(erased_term) = purge_term_ciphertext {
            for row in &mut part.log {
                if row.term_id.as_deref() == Some(erased_term) {
                    row.encrypted_payload = None;
                }
            }
        }

        if let Some(erased_src) = purge_source_uncertified_ciphertext {
            for row in &mut part.log {
                if row.source_id.as_deref() == Some(erased_src) && row.tier != Some(Tier::Certified)
                {
                    row.encrypted_payload = None;
                }
            }
        }

        Ok(())
    }

    fn read_log(
        &self,
        session: &TenantSession,
        tenant_id: &str,
    ) -> Result<Vec<PersistedLogRecord>, StorageError> {
        Self::enforce_rls(session, tenant_id)?;
        let guard = self.partitions.lock().unwrap();
        Ok(guard
            .get(tenant_id)
            .map(|p| p.log.clone())
            .unwrap_or_default())
    }

    fn read_policy_bundles(
        &self,
        session: &TenantSession,
        tenant_id: &str,
    ) -> Result<Vec<CedarPolicyBundleRecord>, StorageError> {
        Self::enforce_rls(session, tenant_id)?;
        let guard = self.partitions.lock().unwrap();
        Ok(guard
            .get(tenant_id)
            .map(|p| p.policy_bundles.values().cloned().collect())
            .unwrap_or_default())
    }

    fn put_checkpoint(
        &self,
        session: &TenantSession,
        checkpoint: SignedCheckpoint,
    ) -> Result<(), StorageError> {
        Self::enforce_rls(session, &checkpoint.tenant_id)?;
        let mut guard = self.partitions.lock().unwrap();
        let part = guard.entry(checkpoint.tenant_id.clone()).or_default();
        part.checkpoints
            .insert(checkpoint.checkpoint_seq, checkpoint);
        Ok(())
    }

    fn get_checkpoint(
        &self,
        session: &TenantSession,
        tenant_id: &str,
        checkpoint_seq: i64,
    ) -> Result<Option<SignedCheckpoint>, StorageError> {
        Self::enforce_rls(session, tenant_id)?;
        let guard = self.partitions.lock().unwrap();
        Ok(guard
            .get(tenant_id)
            .and_then(|p| p.checkpoints.get(&checkpoint_seq).cloned()))
    }

    fn acquire_lease_and_read_snapshot(
        &self,
        session: &TenantSession,
        tenant_id: &str,
        writer_id: &str,
        starting_bundle: &CedarPolicyBundleRecord,
    ) -> Result<TenantSnapshot, StorageError> {
        Self::enforce_rls(session, tenant_id)?;
        let mut guard = self.partitions.lock().unwrap();
        let part = guard.entry(tenant_id.to_string()).or_default();
        let lease = part.bump_lease(tenant_id, writer_id);
        if lease.head_seq == 0 && part.policy_bundles.is_empty() {
            part.policy_bundles.insert(1, starting_bundle.clone());
        }
        Ok(part.snapshot(lease))
    }

    fn read_snapshot(
        &self,
        session: &TenantSession,
        tenant_id: &str,
    ) -> Result<Option<TenantSnapshot>, StorageError> {
        Self::enforce_rls(session, tenant_id)?;
        let guard = self.partitions.lock().unwrap();
        Ok(guard
            .get(tenant_id)
            .and_then(|part| part.lease.clone().map(|lease| part.snapshot(lease))))
    }
}

/// Single-tenant fenced writer coordinating pure `apply()` transitions over a [`TenantLogStore`].
pub struct FencedTenantWriter<S: TenantLogStore> {
    tenant_id: String,
    writer_id: String,
    lease_epoch: i64,
    initial_template: CoreState,
    state: CoreState,
    policy_schedule: CedarPolicySchedule,
    /// Set when an append failed in a way that leaves the log's head unknown; holds that entry.
    unresolved: Option<LogEntry>,
    store: S,
}

/// Replay `snapshot` from `initial_template` under its own historical bundles, and check the result
/// against the lease's head and the bundle the log puts in force.
fn rebuild_state(
    initial_template: &CoreState,
    snapshot: TenantSnapshot,
) -> Result<(CoreState, CedarPolicySchedule), StorageError> {
    let schedule = CedarPolicySchedule::from_records(&snapshot.policy_bundles)?;
    let mut initial = initial_template.clone();
    initial.policy.bundle_hash = schedule.engine_at_seq(1).bundle_commitment();

    let entries: Vec<LogEntry> = snapshot.records.into_iter().map(|r| r.entry).collect();
    let mut state = replay_log_with_schedule(&initial, &entries, &schedule)?;

    // Reject truncated or corrupted logs whose tail does not match the lease head commitment.
    let lease = snapshot.lease;
    if state.log_len != lease.head_seq || state.head_hash != lease.head_hash {
        return Err(StorageError::CorruptOrTruncatedLog {
            expected_seq: lease.head_seq,
            actual_seq: state.log_len,
            expected_hash: lease.head_hash,
            actual_hash: state.head_hash,
        });
    }
    if !schedule.current_engine().is_in_force(&state.policy) {
        return Err(ReplayError::PolicyBundleMismatch {
            seq: state.log_len + 1,
        }
        .into());
    }

    state.lease_holder = lease.lease_holder;
    state.lease_epoch = lease.lease_epoch;
    Ok((state, schedule))
}

impl<S: TenantLogStore> FencedTenantWriter<S> {
    /// Atomically acquire the monotonic writer lease and read `(log, policy_bundles)` in one
    /// fenced snapshot, replay the log under its historical [`CedarPolicySchedule`], and verify
    /// `(log_len, head_hash)` against the lease head commitment.
    ///
    /// A new tenant starts under the compiled-in default bundle, which is saved with it, so later
    /// changes to that default never affect how its log replays.
    pub fn recover_and_acquire(
        tenant_id: impl Into<String>,
        writer_id: impl Into<String>,
        initial_template: &CoreState,
        store: S,
    ) -> Result<Self, StorageError> {
        let tenant_id = tenant_id.into();
        let writer_id = writer_id.into();
        let session = TenantSession::new(&tenant_id);

        let snapshot = store.acquire_lease_and_read_snapshot(
            &session,
            &tenant_id,
            &writer_id,
            &CedarEngine::global_default().to_record(1),
        )?;
        let lease_epoch = snapshot.lease.lease_epoch;
        let (state, policy_schedule) = rebuild_state(initial_template, snapshot)?;

        Ok(Self {
            tenant_id,
            writer_id,
            lease_epoch,
            initial_template: initial_template.clone(),
            state,
            policy_schedule,
            unresolved: None,
            store,
        })
    }

    /// Rebuild this writer's state from the store after an append whose outcome is unknown.
    ///
    /// Returns the entry of that append if it did commit, so the caller knows not to repeat the
    /// command. Never takes the lease back: fails with `WriterDeposed` if another writer has it.
    pub fn resync(&mut self) -> Result<Option<LogEntry>, StorageError> {
        let session = TenantSession::new(&self.tenant_id);
        let snapshot = self
            .store
            .read_snapshot(&session, &self.tenant_id)?
            .filter(|s| {
                s.lease.lease_holder == self.writer_id && s.lease.lease_epoch == self.lease_epoch
            })
            .ok_or_else(|| StorageError::WriterDeposed {
                writer_id: self.writer_id.clone(),
                lease_epoch: self.lease_epoch,
            })?;
        let (state, policy_schedule) = rebuild_state(&self.initial_template, snapshot)?;
        self.state = state;
        self.policy_schedule = policy_schedule;
        Ok(self
            .unresolved
            .take()
            .filter(|e| self.state.log_entries.get(&e.body.seq) == Some(e)))
    }

    pub fn state(&self) -> &CoreState {
        &self.state
    }

    pub fn lease_epoch(&self) -> i64 {
        self.lease_epoch
    }

    pub fn current_cedar_engine(&self) -> &CedarEngine {
        self.policy_schedule.current_engine()
    }

    /// Replace the Cedar bundle, as `actor_id`, through a logged [`CmdOp::ActivatePolicyBundle`].
    ///
    /// Only an unrevoked human admin may do this, and the bundle in force must allow it too. The
    /// new bundle governs every entry after the logged one. Rejects a bundle that would stop
    /// `actor_id` from activating another, since nobody could then be sure of undoing it.
    pub fn activate_cedar_policy(
        &mut self,
        actor_id: &str,
        cedar_source: &str,
    ) -> Result<LogEntry, StorageError> {
        let engine = CedarEngine::from_cedar_str(cedar_source)?;
        let op = CmdOp::ActivatePolicyBundle(engine.bundle_commitment());
        self.submit(actor_id, op, None, Some(engine))
    }

    /// Execute `op` as `actor_id` through pure `apply_with_engine()` and atomically persist the fenced log entry.
    ///
    /// To replace the Cedar bundle use [`Self::activate_cedar_policy`], which has the bundle itself.
    pub fn execute(
        &mut self,
        actor_id: &str,
        op: CmdOp,
        encrypted_payload: Option<Vec<u8>>,
    ) -> Result<LogEntry, StorageError> {
        self.submit(actor_id, op, encrypted_payload, None)
    }

    fn submit(
        &mut self,
        actor_id: &str,
        op: CmdOp,
        encrypted_payload: Option<Vec<u8>>,
        new_engine: Option<CedarEngine>,
    ) -> Result<LogEntry, StorageError> {
        if self.unresolved.is_some() {
            return Err(StorageError::ResyncRequired);
        }
        let cmd = Command {
            writer_id: self.writer_id.clone(),
            lease_epoch: self.lease_epoch,
            expected_prev_hash: self.state.head_hash,
            actor_id: actor_id.to_string(),
            op,
        };

        let (next_state, entry) =
            apply_with_engine(&self.state, &cmd, self.policy_schedule.current_engine())?;

        if let Some(engine) = &new_engine
            && !next_state
                .principals
                .get(actor_id)
                .is_some_and(|p| engine.allows_op(&next_state.policy, p, &cmd.op))
        {
            return Err(StorageError::Policy(format!(
                "the new bundle would stop '{actor_id}' from activating another one"
            )));
        }

        let (ver_id, term_id, source_id, tier, promoted_certified_vid) = match &entry.body.op {
            CmdOp::ProposeDraft(p) => (
                Some(self.state.next_ver_id),
                Some(p.term_id.clone()),
                Some(p.source_id.clone()),
                Some(Tier::Draft),
                None,
            ),
            CmdOp::ProposeSourceAnchored(p) => (
                Some(self.state.next_ver_id),
                Some(p.term_id.clone()),
                Some(p.source_id.clone()),
                Some(Tier::SourceAnchored),
                None,
            ),
            CmdOp::RequestReview(vid)
            | CmdOp::SignCertification(vid)
            | CmdOp::RejectVersion(vid)
            | CmdOp::RequestChanges(vid)
            | CmdOp::ResubmitDraft(vid)
            | CmdOp::DeprecateVersion(vid)
            | CmdOp::ReinstateVersion(vid) => {
                let v = &next_state.versions[vid];
                let promoted = if matches!(
                    entry.body.op,
                    CmdOp::SignCertification(_) | CmdOp::ReinstateVersion(_)
                ) && v.tier == Tier::Certified
                {
                    Some(*vid)
                } else {
                    None
                };
                (
                    Some(*vid),
                    Some(v.term_id.clone()),
                    Some(v.source_id.clone()),
                    Some(v.tier),
                    promoted,
                )
            }
            CmdOp::ApplySchemaDiff(_)
            | CmdOp::ApproveTermErasure(_)
            | CmdOp::ApproveSourceErasure(_)
            | CmdOp::RevokePrincipal(_)
            | CmdOp::SetAnalystDraftPolicy(_)
            | CmdOp::ActivatePolicyBundle(_) => (None, None, None, None, None),
        };

        if encrypted_payload.is_some() && term_id.is_none() {
            return Err(StorageError::UnattributedPayload {
                action: entry.body.op.action_name(),
            });
        }

        let purge_term = match &entry.body.op {
            CmdOp::ApproveTermErasure(t) if next_state.erased_terms.contains(t) => Some(t.as_str()),
            _ => None,
        };
        let purge_source = match &entry.body.op {
            CmdOp::ApproveSourceErasure(s) if next_state.erased_sources.contains(s) => {
                Some(s.as_str())
            }
            _ => None,
        };

        let bundle = new_engine.as_ref().map(|e| e.to_record(entry.body.seq + 1));
        let session = TenantSession::new(&self.tenant_id);
        let appended = self.store.append_fenced(
            &session,
            PersistedLogRecord {
                tenant_id: self.tenant_id.clone(),
                entry: entry.clone(),
                ver_id,
                term_id,
                source_id,
                tier,
                encrypted_payload,
            },
            promoted_certified_vid,
            purge_term,
            purge_source,
            bundle.as_ref(),
        );
        if let Err(err) = appended {
            if err.leaves_head_unknown() {
                self.unresolved = Some(entry);
            }
            return Err(err);
        }

        if let Some(engine) = new_engine {
            self.policy_schedule
                .activate_at_seq(entry.body.seq + 1, engine);
        }
        self.state = next_state;
        Ok(entry)
    }
}
