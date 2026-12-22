//! `glossary-core`: Formally verified domain-agnostic trusted core for `glossary-labs`.
//!
//! Mirrors `spec/glossary_core.qnt` and `spec/glossary_invariants.qnt` step for step:
//! - Pure deterministic state machine [`kernel::apply`] and [`kernel::serve_term`]
//! - Real Cedar policy authorization and tier gating ([`policy::CedarEngine`])
//! - Offline-verifiable SHA-256 Merkle snapshot checkpoints and Ed25519 receipts ([`receipt`])
//! - Partitioned Postgres 17 hash-chained log DDL + RLS storage abstraction ([`storage`])
//! - Quint `.itf.json` trace-replay equivalence driver ([`itf`])

pub mod itf;
pub mod kernel;
pub mod policy;
pub mod postgres_store;
pub mod receipt;
pub mod storage;
pub mod types;

use serde::Serialize;

use crate::types::{Digest, LogEntry, PayloadCommitment};

/// Payload-free structured audit/telemetry log record (`docs/spec.md` § Security -> Derived data:
/// "Logs and traces: A logging type that cannot hold term payloads, only ids and hashes").
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct SafeAuditEvent {
    pub tenant_id: String,
    pub seq: i64,
    pub lease_epoch: i64,
    pub writer_id: String,
    pub actor_id: String,
    pub action: &'static str,
    pub payload_commitment: PayloadCommitment,
    pub prev_hash: Digest,
    pub entry_hash: Digest,
}

impl SafeAuditEvent {
    pub fn from_log_entry(tenant_id: impl Into<String>, entry: &LogEntry) -> Self {
        Self {
            tenant_id: tenant_id.into(),
            seq: entry.body.seq,
            lease_epoch: entry.body.lease_epoch,
            writer_id: entry.body.writer_id.clone(),
            actor_id: entry.body.actor_id.clone(),
            action: entry.body.op.action_name(),
            payload_commitment: entry.body.payload_commitment,
            prev_hash: entry.prev_hash,
            entry_hash: entry.entry_hash,
        }
    }
}
