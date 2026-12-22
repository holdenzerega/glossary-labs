//! Real PostgreSQL 17 implementation of [`TenantLogStore`] executing `SERIALIZABLE`
//! transactions under `SET LOCAL ROLE glossary_app` (`NOSUPERUSER NOBYPASSRLS`) and
//! `app.current_tenant_id` Row-Level Security (`core/migrations/0001_tenant_log.sql`).

use std::sync::{Arc, Mutex};

use postgres::{Client, Config, IsolationLevel, NoTls, Row, Transaction};

use crate::policy::CedarPolicyBundleRecord;
use crate::receipt::SignedCheckpoint;
use crate::storage::{
    POSTGRES_TENANT_LOG_MIGRATION_SQL, PersistedLogRecord, SQLSTATE_HEAD_CONFLICT,
    SQLSTATE_WRITER_DEPOSED, StorageError, TenantLogStore, TenantSession, TenantSnapshot,
    WriterLease, check_policy_bundle,
};
use crate::types::{Digest, LogBody, LogEntry, Tier};

/// How often a transaction is run before a serialization conflict is reported to the caller.
const MAX_TX_ATTEMPTS: u32 = 5;

/// PostgreSQL-backed [`TenantLogStore`] enforcing `SERIALIZABLE` isolation, `glossary_app`
/// non-superuser role demotion, and partition-level Row-Level Security on every call.
///
/// The login role needs permission to `SET ROLE glossary_app`. The migration grants it to the role
/// that runs it; grant it to any other login role with
/// `GRANT glossary_app TO <login> WITH INHERIT FALSE, SET TRUE`.
#[derive(Clone)]
pub struct PostgresTenantLogStore {
    config: Config,
    client: Arc<Mutex<Client>>,
}

impl PostgresTenantLogStore {
    /// Connect to a PostgreSQL 17 database URL (e.g. `postgres://postgres:postgres@127.0.0.1:5432/glossary_test`).
    pub fn connect(database_url: &str) -> Result<Self, StorageError> {
        Self::connect_with(database_url.parse().map_err(backend_err)?)
    }

    /// Connect with an already parsed [`Config`].
    pub fn connect_with(config: Config) -> Result<Self, StorageError> {
        let client = config.connect(NoTls).map_err(backend_err)?;
        Ok(Self {
            config,
            client: Arc::new(Mutex::new(client)),
        })
    }

    /// Apply the idempotent `0001_tenant_log.sql` DDL migration as the database owner.
    pub fn apply_migration(&self) -> Result<(), StorageError> {
        let mut client = self.client.lock().unwrap();
        client
            .batch_execute(POSTGRES_TENANT_LOG_MIGRATION_SQL)
            .map_err(backend_err)
    }

    /// Run `body` in a `SERIALIZABLE` transaction as `glossary_app` (`NOBYPASSRLS`) scoped to
    /// `session.current_tenant_id`, and commit it.
    ///
    /// A serialization failure means Postgres rolled the whole transaction back, so it is run again
    /// from the start with a fresh snapshot. No other error is retried: in particular, a connection
    /// lost during `COMMIT` leaves the outcome unknown. A closed connection is reopened first.
    fn with_tx<T>(
        &self,
        session: &TenantSession,
        map_err: impl Fn(postgres::Error) -> StorageError,
        mut body: impl FnMut(&mut Transaction<'_>) -> Result<T, TxError>,
    ) -> Result<T, StorageError> {
        let mut client = self.client.lock().unwrap();
        if client.is_closed() {
            *client = self.config.connect(NoTls).map_err(backend_err)?;
        }

        let mut attempt = 1;
        loop {
            let result = (|| {
                let mut tx = client
                    .build_transaction()
                    .isolation_level(IsolationLevel::Serializable)
                    .start()?;
                tx.batch_execute("SET LOCAL ROLE glossary_app;")?;
                tx.query_one(
                    "SELECT set_config('app.current_tenant_id', $1, true)",
                    &[&session.current_tenant_id],
                )?;
                let out = body(&mut tx)?;
                tx.commit()?;
                Ok(out)
            })();
            match result {
                Ok(out) => return Ok(out),
                Err(TxError::Storage(e)) => return Err(e),
                Err(TxError::Postgres(e)) if is_serialization_failure(&e) => {
                    if attempt == MAX_TX_ATTEMPTS {
                        return Err(StorageError::SerializationConflict(describe(&e)));
                    }
                    attempt += 1;
                }
                Err(TxError::Postgres(e)) => return Err(map_err(e)),
            }
        }
    }
}

/// Error inside a transaction body: from Postgres (perhaps retryable), or from decoding its rows.
enum TxError {
    Postgres(postgres::Error),
    Storage(StorageError),
}

impl From<postgres::Error> for TxError {
    fn from(e: postgres::Error) -> Self {
        Self::Postgres(e)
    }
}

impl From<StorageError> for TxError {
    fn from(e: StorageError) -> Self {
        Self::Storage(e)
    }
}

/// `40001` serialization_failure or `40P01` deadlock_detected: rolled back, safe to run again.
fn is_serialization_failure(err: &postgres::Error) -> bool {
    err.as_db_error()
        .is_some_and(|e| matches!(e.code().code(), "40001" | "40P01"))
}

/// The server's message and SQLSTATE, since `postgres::Error` itself prints only "db error".
fn describe(err: &postgres::Error) -> String {
    match err.as_db_error() {
        Some(e) => format!("{} (SQLSTATE {})", e.message(), e.code().code()),
        None => err.to_string(),
    }
}

fn backend_err(err: postgres::Error) -> StorageError {
    StorageError::Backend(describe(&err))
}

/// Reject a session for another (or no) tenant before querying, as RLS would only return no rows.
fn check_session(session: &TenantSession, tenant_id: &str) -> Result<(), StorageError> {
    if session.current_tenant_id.trim().is_empty() || session.current_tenant_id != tenant_id {
        return Err(StorageError::RlsTenantViolation {
            session_tenant: session.current_tenant_id.clone(),
            target_tenant: tenant_id.to_string(),
        });
    }
    Ok(())
}

fn tier_to_str(tier: Tier) -> &'static str {
    match tier {
        Tier::Draft => "Draft",
        Tier::SourceAnchored => "SourceAnchored",
        Tier::Certified => "Certified",
    }
}

fn str_to_tier(s: &str) -> Result<Tier, StorageError> {
    match s {
        "Draft" => Ok(Tier::Draft),
        "SourceAnchored" => Ok(Tier::SourceAnchored),
        "Certified" => Ok(Tier::Certified),
        other => Err(StorageError::Backend(format!(
            "unknown tier '{other}' in tenant_log"
        ))),
    }
}

fn bytes_to_digest(bytes: &[u8]) -> Result<Digest, StorageError> {
    let arr: [u8; 32] = bytes.try_into().map_err(|_| {
        StorageError::Backend(format!("expected 32-byte digest, got {}", bytes.len()))
    })?;
    Ok(Digest::from_bytes(arr))
}

fn map_pg_err(
    err: postgres::Error,
    session_tenant: &str,
    target_tenant: &str,
    writer_id: &str,
    lease_epoch: i64,
    expected_seq: i64,
    action_name: &'static str,
) -> StorageError {
    if let Some(db_err) = err.as_db_error() {
        match db_err.code().code() {
            SQLSTATE_WRITER_DEPOSED => {
                return StorageError::WriterDeposed {
                    writer_id: writer_id.to_string(),
                    lease_epoch,
                };
            }
            SQLSTATE_HEAD_CONFLICT => {
                return StorageError::HeadConflict {
                    writer_id: writer_id.to_string(),
                    expected_seq,
                    actual_head_seq: db_err.detail().and_then(|d| d.parse().ok()).unwrap_or(-1),
                };
            }
            // 42501 = insufficient_privilege (raised by PostgreSQL on RLS WITH CHECK violation).
            "42501" => {
                return StorageError::RlsTenantViolation {
                    session_tenant: session_tenant.to_string(),
                    target_tenant: target_tenant.to_string(),
                };
            }
            // 23514 = check_violation (`chk_encrypted_payload_bound_to_term`).
            "23514"
                if db_err
                    .constraint()
                    .is_some_and(|c| c == "chk_encrypted_payload_bound_to_term") =>
            {
                return StorageError::UnattributedPayload {
                    action: action_name,
                };
            }
            _ => {}
        }
    }
    backend_err(err)
}

fn read_log_rows(
    tx: &mut Transaction<'_>,
    tenant_id: &str,
) -> Result<Vec<PersistedLogRecord>, TxError> {
    let rows = tx.query(
        "SELECT tenant_id, prev_hash, entry_hash, body_json, ver_id, term_id, source_id, tier, encrypted_payload
           FROM tenant_log
          WHERE tenant_id = $1
          ORDER BY seq ASC",
        &[&tenant_id],
    )?;
    Ok(rows
        .iter()
        .map(decode_log_row)
        .collect::<Result<_, StorageError>>()?)
}

fn decode_log_row(row: &Row) -> Result<PersistedLogRecord, StorageError> {
    let body: LogBody =
        serde_json::from_value(row.get(3)).map_err(|e| StorageError::Backend(e.to_string()))?;
    let tier: Option<String> = row.get(7);
    Ok(PersistedLogRecord {
        tenant_id: row.get(0),
        entry: LogEntry {
            body,
            prev_hash: bytes_to_digest(row.get(1))?,
            entry_hash: bytes_to_digest(row.get(2))?,
        },
        ver_id: row.get(4),
        term_id: row.get(5),
        source_id: row.get(6),
        tier: tier.as_deref().map(str_to_tier).transpose()?,
        encrypted_payload: row.get(8),
    })
}

fn read_bundle_rows(
    tx: &mut Transaction<'_>,
    tenant_id: &str,
) -> Result<Vec<CedarPolicyBundleRecord>, TxError> {
    let rows = tx.query(
        "SELECT effective_from_seq, policy_source, source_sha256
           FROM tenant_policy_bundles
          WHERE tenant_id = $1
          ORDER BY effective_from_seq ASC",
        &[&tenant_id],
    )?;
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        out.push(CedarPolicyBundleRecord {
            effective_from_seq: row.get(0),
            policy_source: row.get(1),
            source_sha256: bytes_to_digest(row.get(2))?,
        });
    }
    Ok(out)
}

fn acquire_lease_row(
    tx: &mut Transaction<'_>,
    tenant_id: &str,
    writer_id: &str,
) -> Result<WriterLease, TxError> {
    let row = tx.query_one(
        "SELECT out_lease_epoch, out_head_seq, out_head_hash FROM acquire_tenant_writer_lease($1, $2)",
        &[&tenant_id, &writer_id],
    )?;
    Ok(WriterLease {
        tenant_id: tenant_id.to_string(),
        lease_holder: writer_id.to_string(),
        lease_epoch: row.get(0),
        head_seq: row.get(1),
        head_hash: bytes_to_digest(row.get(2))?,
    })
}

impl TenantLogStore for PostgresTenantLogStore {
    fn acquire_writer_lease(
        &self,
        session: &TenantSession,
        tenant_id: &str,
        writer_id: &str,
    ) -> Result<WriterLease, StorageError> {
        self.with_tx(
            session,
            |e| {
                let session_tenant = &session.current_tenant_id;
                map_pg_err(
                    e,
                    session_tenant,
                    tenant_id,
                    writer_id,
                    0,
                    0,
                    "acquire_writer_lease",
                )
            },
            |tx| acquire_lease_row(tx, tenant_id, writer_id),
        )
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
        check_policy_bundle(&record, policy_bundle)?;
        let body = &record.entry.body;
        let body_json =
            serde_json::to_value(body).map_err(|e| StorageError::Backend(e.to_string()))?;
        let prev_bytes: &[u8] = record.entry.prev_hash.as_bytes();
        let entry_bytes: &[u8] = record.entry.entry_hash.as_bytes();
        let tier_str = record.tier.map(tier_to_str);
        let policy_source = policy_bundle.map(|b| b.policy_source.as_str());
        let policy_sha: Option<&[u8]> =
            policy_bundle.map(|b| b.source_sha256.as_bytes().as_slice());

        self.with_tx(
            session,
            |e| {
                map_pg_err(
                    e,
                    &session.current_tenant_id,
                    &record.tenant_id,
                    &body.writer_id,
                    body.lease_epoch,
                    body.seq,
                    body.op.action_name(),
                )
            },
            |tx| {
                tx.execute(
                    "SELECT append_fenced_tenant_log($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18)",
                    &[
                        &record.tenant_id,
                        &body.writer_id,
                        &body.lease_epoch,
                        &body.seq,
                        &body.actor_id,
                        &prev_bytes,
                        &entry_bytes,
                        &body_json,
                        &record.ver_id,
                        &record.term_id,
                        &record.source_id,
                        &tier_str,
                        &record.encrypted_payload,
                        &promoted_certified_vid,
                        &purge_term_ciphertext,
                        &purge_source_uncertified_ciphertext,
                        &policy_source,
                        &policy_sha,
                    ],
                )?;
                Ok(())
            },
        )
    }

    fn read_log(
        &self,
        session: &TenantSession,
        tenant_id: &str,
    ) -> Result<Vec<PersistedLogRecord>, StorageError> {
        check_session(session, tenant_id)?;
        self.with_tx(session, backend_err, |tx| read_log_rows(tx, tenant_id))
    }

    fn read_policy_bundles(
        &self,
        session: &TenantSession,
        tenant_id: &str,
    ) -> Result<Vec<CedarPolicyBundleRecord>, StorageError> {
        check_session(session, tenant_id)?;
        self.with_tx(session, backend_err, |tx| read_bundle_rows(tx, tenant_id))
    }

    fn put_checkpoint(
        &self,
        session: &TenantSession,
        checkpoint: SignedCheckpoint,
    ) -> Result<(), StorageError> {
        let head_bytes: &[u8] = checkpoint.log_head_hash.as_bytes();
        let root_bytes: &[u8] = checkpoint.state_merkle_root.as_bytes();
        self.with_tx(
            session,
            |e| {
                map_pg_err(
                    e,
                    &session.current_tenant_id,
                    &checkpoint.tenant_id,
                    "",
                    0,
                    checkpoint.checkpoint_seq,
                    "put_checkpoint",
                )
            },
            |tx| {
                tx.execute(
                    "INSERT INTO tenant_checkpoints (tenant_id, checkpoint_seq, log_head_hash, state_merkle_root, signature_hex)
                     VALUES ($1, $2, $3, $4, $5)
                     ON CONFLICT (tenant_id, checkpoint_seq) DO UPDATE
                         SET log_head_hash     = EXCLUDED.log_head_hash,
                             state_merkle_root = EXCLUDED.state_merkle_root,
                             signature_hex     = EXCLUDED.signature_hex",
                    &[
                        &checkpoint.tenant_id,
                        &checkpoint.checkpoint_seq,
                        &head_bytes,
                        &root_bytes,
                        &checkpoint.signature_hex,
                    ],
                )?;
                Ok(())
            },
        )
    }

    fn get_checkpoint(
        &self,
        session: &TenantSession,
        tenant_id: &str,
        checkpoint_seq: i64,
    ) -> Result<Option<SignedCheckpoint>, StorageError> {
        check_session(session, tenant_id)?;
        self.with_tx(session, backend_err, |tx| {
            let row = tx.query_opt(
                "SELECT tenant_id, checkpoint_seq, log_head_hash, state_merkle_root, signature_hex
                   FROM tenant_checkpoints
                  WHERE tenant_id = $1 AND checkpoint_seq = $2",
                &[&tenant_id, &checkpoint_seq],
            )?;
            let Some(row) = row else {
                return Ok(None);
            };
            Ok(Some(SignedCheckpoint {
                tenant_id: row.get(0),
                checkpoint_seq: row.get(1),
                log_head_hash: bytes_to_digest(row.get(2))?,
                state_merkle_root: bytes_to_digest(row.get(3))?,
                signature_hex: row.get(4),
            }))
        })
    }

    fn acquire_lease_and_read_snapshot(
        &self,
        session: &TenantSession,
        tenant_id: &str,
        writer_id: &str,
        starting_bundle: &CedarPolicyBundleRecord,
    ) -> Result<TenantSnapshot, StorageError> {
        check_session(session, tenant_id)?;
        self.with_tx(
            session,
            |e| {
                map_pg_err(
                    e,
                    &session.current_tenant_id,
                    tenant_id,
                    writer_id,
                    0,
                    0,
                    "acquire_lease_and_read_snapshot",
                )
            },
            |tx| {
                let lease = acquire_lease_row(tx, tenant_id, writer_id)?;
                let records = read_log_rows(tx, tenant_id)?;
                let mut policy_bundles = read_bundle_rows(tx, tenant_id)?;
                if lease.head_seq == 0 && policy_bundles.is_empty() {
                    let sha: &[u8] = starting_bundle.source_sha256.as_bytes();
                    tx.execute(
                        "INSERT INTO tenant_policy_bundles (tenant_id, effective_from_seq, policy_source, source_sha256)
                         VALUES ($1, 1, $2, $3)",
                        &[&tenant_id, &starting_bundle.policy_source, &sha],
                    )?;
                    policy_bundles.push(starting_bundle.clone());
                }
                Ok(TenantSnapshot {
                    lease,
                    records,
                    policy_bundles,
                })
            },
        )
    }

    fn read_snapshot(
        &self,
        session: &TenantSession,
        tenant_id: &str,
    ) -> Result<Option<TenantSnapshot>, StorageError> {
        check_session(session, tenant_id)?;
        self.with_tx(session, backend_err, |tx| {
            let row = tx.query_opt(
                "SELECT lease_holder, lease_epoch, head_seq, head_hash
                   FROM tenant_writer_leases
                  WHERE tenant_id = $1",
                &[&tenant_id],
            )?;
            let Some(row) = row else {
                return Ok(None);
            };
            Ok(Some(TenantSnapshot {
                lease: WriterLease {
                    tenant_id: tenant_id.to_string(),
                    lease_holder: row.get(0),
                    lease_epoch: row.get(1),
                    head_seq: row.get(2),
                    head_hash: bytes_to_digest(row.get(3))?,
                },
                records: read_log_rows(tx, tenant_id)?,
                policy_bundles: read_bundle_rows(tx, tenant_id)?,
            }))
        })
    }
}
