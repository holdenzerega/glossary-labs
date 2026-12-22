//! Per-tenant hash-chained log storage abstraction, fenced writer coordinator,
//! RLS-enforced in-memory reference store, and embedded Postgres DDL (`0001_tenant_log.sql`).

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};

use crate::kernel::{ReplayError, acquire_lease, apply_with_engine, replay_log_with_schedule};
use crate::policy::{CedarEngine, CedarPolicyBundleRecord, CedarPolicySchedule, PolicyError};
use crate::receipt::SignedCheckpoint;
use crate::types::{CmdOp, Command, CoreState, Digest, GENESIS_HASH, LogEntry, Rejection, Tier};

/// Embedded Postgres 17 DDL migration (`core/migrations/0001_tenant_log.sql`).
pub const POSTGRES_TENANT_LOG_MIGRATION_SQL: &str =
    include_str!("../migrations/0001_tenant_log.sql");

/// Custom non-retryable SQLSTATE raised when a writer has lost its lease (`lease_holder` or `lease_epoch` mismatch).
pub const SQLSTATE_WRITER_DEPOSED: &str = "GF001";

/// Custom SQLSTATE raised when the active lease holder presents a stale `head_seq` / `prev_hash`.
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
    /// Returns `true` only for transient optimistic head conflicts under an active lease,
    /// and `false` for permanently deposed writers (`WriterDeposed`), RLS violations, or core rejections.
    pub const fn is_retryable(&self) -> bool {
        matches!(self, Self::HeadConflict { .. })
    }
}

/// Transactional storage interface matching `tenant_writer_leases`, `tenant_log`,
/// `tenant_policy_bundles`, and `tenant_checkpoints`.
pub trait TenantLogStore: Send + Sync {
    /// Atomically acquire or bump the monotonic writer lease for `tenant_id` (`acquire_tenant_writer_lease`),
    /// immediately fencing out any prior writer before the caller reads and replays the log.
    fn acquire_writer_lease(
        &self,
        session: &TenantSession,
        tenant_id: &str,
        writer_id: &str,
    ) -> Result<WriterLease, StorageError>;

    /// Atomically check `(writer_id, lease_epoch)` (`WriterDeposed`) and `(prev_hash, seq)` (`HeadConflict`),
    /// append `record`, promote newly certified `ver_id`s to term-key protection, and purge erased ciphertexts.
    fn append_fenced(
        &self,
        session: &TenantSession,
        record: PersistedLogRecord,
        promoted_certified_vid: Option<i64>,
        purge_term_ciphertext: Option<&str>,
        purge_source_uncertified_ciphertext: Option<&str>,
    ) -> Result<(), StorageError>;

    /// Read the contiguous hash-chained log for `tenant_id` under RLS.
    fn read_log(
        &self,
        session: &TenantSession,
        tenant_id: &str,
    ) -> Result<Vec<PersistedLogRecord>, StorageError>;

    /// Persist a fenced historical Cedar policy bundle taking effect at `bundle.effective_from_seq`.
    fn put_policy_bundle(
        &self,
        session: &TenantSession,
        tenant_id: &str,
        writer_id: &str,
        lease_epoch: i64,
        bundle: CedarPolicyBundleRecord,
    ) -> Result<(), StorageError>;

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
    fn acquire_lease_and_read_snapshot(
        &self,
        session: &TenantSession,
        tenant_id: &str,
        writer_id: &str,
    ) -> Result<
        (
            WriterLease,
            Vec<PersistedLogRecord>,
            Vec<CedarPolicyBundleRecord>,
        ),
        StorageError,
    > {
        let lease = self.acquire_writer_lease(session, tenant_id, writer_id)?;
        let records = self.read_log(session, tenant_id)?;
        let bundles = self.read_policy_bundles(session, tenant_id)?;
        Ok((lease, records, bundles))
    }
}

#[derive(Default)]
struct TenantPartition {
    lease: Option<WriterLease>,
    log: Vec<PersistedLogRecord>,
    policy_bundles: BTreeMap<i64, CedarPolicyBundleRecord>,
    checkpoints: BTreeMap<i64, SignedCheckpoint>,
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
        let next_lease = match &part.lease {
            None => WriterLease {
                tenant_id: tenant_id.to_string(),
                lease_holder: writer_id.to_string(),
                lease_epoch: 1,
                head_seq: 0,
                head_hash: GENESIS_HASH,
            },
            Some(cur) => WriterLease {
                tenant_id: tenant_id.to_string(),
                lease_holder: writer_id.to_string(),
                lease_epoch: cur.lease_epoch + 1,
                head_seq: cur.head_seq,
                head_hash: cur.head_hash,
            },
        };
        part.lease = Some(next_lease.clone());
        Ok(next_lease)
    }

    fn append_fenced(
        &self,
        session: &TenantSession,
        record: PersistedLogRecord,
        promoted_certified_vid: Option<i64>,
        purge_term_ciphertext: Option<&str>,
        purge_source_uncertified_ciphertext: Option<&str>,
    ) -> Result<(), StorageError> {
        Self::enforce_rls(session, &record.tenant_id)?;
        if record.encrypted_payload.is_some()
            && record.term_id.as_deref().unwrap_or("").trim().is_empty()
        {
            return Err(StorageError::UnattributedPayload {
                action: record.entry.body.op.action_name(),
            });
        }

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

    fn put_policy_bundle(
        &self,
        session: &TenantSession,
        tenant_id: &str,
        writer_id: &str,
        lease_epoch: i64,
        bundle: CedarPolicyBundleRecord,
    ) -> Result<(), StorageError> {
        Self::enforce_rls(session, tenant_id)?;
        let mut guard = self.partitions.lock().unwrap();
        let part = guard.entry(tenant_id.to_string()).or_default();
        let Some(lease) = &part.lease else {
            return Err(StorageError::WriterDeposed {
                writer_id: writer_id.to_string(),
                lease_epoch,
            });
        };
        if lease.lease_holder != writer_id || lease.lease_epoch != lease_epoch {
            return Err(StorageError::WriterDeposed {
                writer_id: writer_id.to_string(),
                lease_epoch,
            });
        }
        if bundle.effective_from_seq != lease.head_seq + 1 {
            return Err(StorageError::HeadConflict {
                writer_id: writer_id.to_string(),
                expected_seq: bundle.effective_from_seq,
                actual_head_seq: lease.head_seq,
            });
        }
        part.policy_bundles
            .insert(bundle.effective_from_seq, bundle);
        Ok(())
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
    ) -> Result<
        (
            WriterLease,
            Vec<PersistedLogRecord>,
            Vec<CedarPolicyBundleRecord>,
        ),
        StorageError,
    > {
        Self::enforce_rls(session, tenant_id)?;
        let mut guard = self.partitions.lock().unwrap();
        let part = guard.entry(tenant_id.to_string()).or_default();
        let next_lease = match &part.lease {
            None => WriterLease {
                tenant_id: tenant_id.to_string(),
                lease_holder: writer_id.to_string(),
                lease_epoch: 1,
                head_seq: 0,
                head_hash: GENESIS_HASH,
            },
            Some(cur) => WriterLease {
                tenant_id: tenant_id.to_string(),
                lease_holder: writer_id.to_string(),
                lease_epoch: cur.lease_epoch + 1,
                head_seq: cur.head_seq,
                head_hash: cur.head_hash,
            },
        };
        part.lease = Some(next_lease.clone());
        let records = part.log.clone();
        let bundles = part.policy_bundles.values().cloned().collect();
        Ok((next_lease, records, bundles))
    }
}

/// Single-tenant fenced writer coordinating pure `apply()` transitions over a [`TenantLogStore`].
pub struct FencedTenantWriter<S: TenantLogStore> {
    tenant_id: String,
    writer_id: String,
    lease_epoch: i64,
    state: CoreState,
    policy_schedule: CedarPolicySchedule,
    store: S,
}

impl<S: TenantLogStore> FencedTenantWriter<S> {
    /// Atomically acquire the monotonic writer lease and read `(log, policy_bundles)` in one
    /// fenced snapshot, replay the log under its historical [`CedarPolicySchedule`], and verify
    /// `(log_len, head_hash)` against the lease head commitment.
    pub fn recover_and_acquire(
        tenant_id: impl Into<String>,
        writer_id: impl Into<String>,
        initial_template: &CoreState,
        store: S,
    ) -> Result<Self, StorageError> {
        let tenant_id = tenant_id.into();
        let writer_id = writer_id.into();
        let session = TenantSession::new(&tenant_id);

        let (lease, records, bundles) =
            store.acquire_lease_and_read_snapshot(&session, &tenant_id, &writer_id)?;
        let policy_schedule = CedarPolicySchedule::from_records(&bundles)?;

        let entries: Vec<LogEntry> = records.into_iter().map(|r| r.entry).collect();
        let mut recovered = replay_log_with_schedule(initial_template, &entries, &policy_schedule)?;

        // Reject truncated or corrupted logs whose tail does not match the lease head commitment.
        if recovered.log_len != lease.head_seq || recovered.head_hash != lease.head_hash {
            return Err(StorageError::CorruptOrTruncatedLog {
                expected_seq: lease.head_seq,
                actual_seq: recovered.log_len,
                expected_hash: lease.head_hash,
                actual_hash: recovered.head_hash,
            });
        }

        if recovered.log_len == 0 && lease.lease_epoch == 1 {
            recovered.lease_holder = writer_id.clone();
            recovered.lease_epoch = 1;
        } else {
            recovered = acquire_lease(&recovered, &writer_id);
            recovered.lease_epoch = lease.lease_epoch;
        }

        Ok(Self {
            tenant_id,
            writer_id,
            lease_epoch: lease.lease_epoch,
            state: recovered,
            policy_schedule,
            store,
        })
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

    /// Activate a new Cedar policy bundle taking effect at the next log sequence (`log_len + 1`),
    /// preserving earlier bundles so historical log entries continue to replay cleanly.
    pub fn activate_cedar_policy(
        &mut self,
        cedar_source: &str,
    ) -> Result<CedarPolicyBundleRecord, StorageError> {
        let engine = CedarEngine::from_cedar_str(cedar_source)?;
        let effective_from_seq = self.state.log_len + 1;
        let record = CedarPolicyBundleRecord {
            effective_from_seq,
            policy_source: engine.policy_source().to_string(),
            source_sha256: engine.source_hash(),
        };
        let session = TenantSession::new(&self.tenant_id);
        self.store.put_policy_bundle(
            &session,
            &self.tenant_id,
            &self.writer_id,
            self.lease_epoch,
            record.clone(),
        )?;
        self.policy_schedule
            .activate_at_seq(effective_from_seq, engine);
        Ok(record)
    }

    /// Execute `op` as `actor_id` through pure `apply_with_engine()` and atomically persist the fenced log entry.
    pub fn execute(
        &mut self,
        actor_id: &str,
        op: CmdOp,
        encrypted_payload: Option<Vec<u8>>,
    ) -> Result<LogEntry, StorageError> {
        let cmd = Command {
            writer_id: self.writer_id.clone(),
            lease_epoch: self.lease_epoch,
            expected_prev_hash: self.state.head_hash,
            actor_id: actor_id.to_string(),
            op,
        };

        let (next_state, entry) =
            apply_with_engine(&self.state, &cmd, self.policy_schedule.current_engine())?;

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
            | CmdOp::SetAnalystDraftPolicy(_) => (None, None, None, None, None),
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

        let session = TenantSession::new(&self.tenant_id);
        self.store.append_fenced(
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
        )?;

        self.state = next_state;
        Ok(entry)
    }
}
