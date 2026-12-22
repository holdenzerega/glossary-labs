//! Per-tenant hash-chained log storage abstraction, fenced writer coordinator,
//! RLS-enforced in-memory reference store, and embedded Postgres DDL (`0001_tenant_log.sql`).

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};

use crate::kernel::{ReplayError, acquire_lease, apply, replay_log};
use crate::receipt::SignedCheckpoint;
use crate::types::{CmdOp, Command, CoreState, Digest, GENESIS_HASH, LogEntry, Rejection, Tier};

/// Embedded Postgres 17 DDL migration (`core/migrations/0001_tenant_log.sql`).
pub const POSTGRES_TENANT_LOG_MIGRATION_SQL: &str =
    include_str!("../migrations/0001_tenant_log.sql");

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
        "storage fencing rejection: writer '{writer_id}' at epoch {lease_epoch} is deposed or stale"
    )]
    FencedOut { writer_id: String, lease_epoch: i64 },
    #[error("core command rejected: {0}")]
    Rejected(#[from] Rejection),
    #[error("log replay verification failed: {0}")]
    Replay(#[from] ReplayError),
}

/// Transactional storage interface matching `tenant_writer_leases`, `tenant_log`, and `tenant_checkpoints`.
pub trait TenantLogStore: Send + Sync {
    /// Acquire or bump the monotonic writer lease for `tenant_id` (`acquire_tenant_writer_lease`).
    fn acquire_writer_lease(
        &self,
        session: &TenantSession,
        tenant_id: &str,
        writer_id: &str,
    ) -> Result<WriterLease, StorageError>;

    /// Atomically check `(writer_id, lease_epoch, prev_hash, seq)` and append `record` (`SERIALIZABLE`).
    /// Promotes newly certified `ver_id`s to term-key protection and purges erased ciphertexts.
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
}

#[derive(Default)]
struct TenantPartition {
    lease: Option<WriterLease>,
    log: Vec<PersistedLogRecord>,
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
        if session.current_tenant_id != target_tenant {
            return Err(StorageError::RlsTenantViolation {
                session_tenant: session.current_tenant_id.clone(),
                target_tenant: target_tenant.to_string(),
            });
        }
        Ok(())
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
        let mut guard = self.partitions.lock().unwrap();
        let part = guard.entry(record.tenant_id.clone()).or_default();

        let Some(lease) = &mut part.lease else {
            return Err(StorageError::FencedOut {
                writer_id: record.entry.body.writer_id.clone(),
                lease_epoch: record.entry.body.lease_epoch,
            });
        };

        if lease.lease_holder != record.entry.body.writer_id
            || lease.lease_epoch != record.entry.body.lease_epoch
            || lease.head_seq + 1 != record.entry.body.seq
            || lease.head_hash != record.entry.prev_hash
        {
            return Err(StorageError::FencedOut {
                writer_id: record.entry.body.writer_id.clone(),
                lease_epoch: record.entry.body.lease_epoch,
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
}

/// Single-tenant fenced writer coordinating pure `apply()` transitions over a [`TenantLogStore`].
pub struct FencedTenantWriter<S: TenantLogStore> {
    tenant_id: String,
    writer_id: String,
    lease_epoch: i64,
    state: CoreState,
    store: S,
}

impl<S: TenantLogStore> FencedTenantWriter<S> {
    /// Recover or initialize a writer by replaying the tenant's persisted log from `initial_template`
    /// and acquiring the monotonic writer lease.
    pub fn recover_and_acquire(
        tenant_id: impl Into<String>,
        writer_id: impl Into<String>,
        initial_template: &CoreState,
        store: S,
    ) -> Result<Self, StorageError> {
        let tenant_id = tenant_id.into();
        let writer_id = writer_id.into();
        let session = TenantSession::new(&tenant_id);

        let records = store.read_log(&session, &tenant_id)?;
        let entries: Vec<LogEntry> = records.into_iter().map(|r| r.entry).collect();
        let mut recovered = replay_log(initial_template, &entries)?;

        let lease = store.acquire_writer_lease(&session, &tenant_id, &writer_id)?;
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
            store,
        })
    }

    pub fn state(&self) -> &CoreState {
        &self.state
    }

    pub fn lease_epoch(&self) -> i64 {
        self.lease_epoch
    }

    /// Execute `op` as `actor_id` through pure `apply()` and atomically persist the fenced log entry.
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

        let (next_state, entry) = apply(&self.state, &cmd)?;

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
            CmdOp::SignCertification(vid) | CmdOp::ReinstateVersion(vid) => {
                let v = &next_state.versions[vid];
                let promoted = if v.tier == Tier::Certified {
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
            _ => (None, None, None, None, None),
        };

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
