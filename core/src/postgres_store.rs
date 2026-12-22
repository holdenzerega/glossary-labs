//! Real PostgreSQL 17 implementation of [`TenantLogStore`] executing `SERIALIZABLE`
//! transactions under `SET LOCAL ROLE glossary_app` (`NOSUPERUSER NOBYPASSRLS`) and
//! `app.current_tenant_id` Row-Level Security (`core/migrations/0001_tenant_log.sql`).

use std::sync::{Arc, Mutex};

use postgres::{Client, IsolationLevel, NoTls};

use crate::policy::CedarPolicyBundleRecord;
use crate::receipt::SignedCheckpoint;
use crate::storage::{
    POSTGRES_TENANT_LOG_MIGRATION_SQL, PersistedLogRecord, SQLSTATE_HEAD_CONFLICT,
    SQLSTATE_WRITER_DEPOSED, StorageError, TenantLogStore, TenantSession, WriterLease,
};
use crate::types::{Digest, LogBody, LogEntry, Tier};

/// PostgreSQL-backed [`TenantLogStore`] enforcing `SERIALIZABLE` isolation, `glossary_app`
/// non-superuser role demotion, and partition-level Row-Level Security on every call.
#[derive(Clone)]
pub struct PostgresTenantLogStore {
    client: Arc<Mutex<Client>>,
}

impl PostgresTenantLogStore {
    /// Connect to a PostgreSQL 17 database URL (e.g. `postgres://postgres:postgres@127.0.0.1:5432/glossary_test`).
    pub fn connect(database_url: &str) -> Result<Self, StorageError> {
        let client = Client::connect(database_url, NoTls)
            .map_err(|e| StorageError::Backend(e.to_string()))?;
        Ok(Self {
            client: Arc::new(Mutex::new(client)),
        })
    }

    /// Apply the idempotent `0001_tenant_log.sql` DDL migration as the database owner.
    pub fn apply_migration(&self) -> Result<(), StorageError> {
        let mut client = self.client.lock().unwrap();
        client
            .batch_execute(POSTGRES_TENANT_LOG_MIGRATION_SQL)
            .map_err(|e| StorageError::Backend(e.to_string()))
    }

    /// Configure a `SERIALIZABLE` transaction scoped to `glossary_app` (`NOBYPASSRLS`) and `session.current_tenant_id`.
    fn begin_rls_serializable<'a>(
        client: &'a mut Client,
        session: &TenantSession,
    ) -> Result<postgres::Transaction<'a>, StorageError> {
        let mut tx = client
            .build_transaction()
            .isolation_level(IsolationLevel::Serializable)
            .start()
            .map_err(|e| StorageError::Backend(e.to_string()))?;
        tx.batch_execute("SET LOCAL ROLE glossary_app;")
            .map_err(|e| StorageError::Backend(e.to_string()))?;
        tx.query_one(
            "SELECT set_config('app.current_tenant_id', $1, true)",
            &[&session.current_tenant_id],
        )
        .map_err(|e| StorageError::Backend(e.to_string()))?;
        Ok(tx)
    }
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
                    actual_head_seq: expected_seq.saturating_sub(1),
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
    StorageError::Backend(err.to_string())
}

impl TenantLogStore for PostgresTenantLogStore {
    fn acquire_writer_lease(
        &self,
        session: &TenantSession,
        tenant_id: &str,
        writer_id: &str,
    ) -> Result<WriterLease, StorageError> {
        let mut client = self.client.lock().unwrap();
        let mut tx = Self::begin_rls_serializable(&mut client, session)?;
        let row = tx
            .query_one(
                "SELECT out_lease_epoch, out_head_seq, out_head_hash FROM acquire_tenant_writer_lease($1, $2)",
                &[&tenant_id, &writer_id],
            )
            .map_err(|e| {
                map_pg_err(
                    e,
                    &session.current_tenant_id,
                    tenant_id,
                    writer_id,
                    0,
                    0,
                    "acquire_writer_lease",
                )
            })?;
        let lease_epoch: i64 = row.get(0);
        let head_seq: i64 = row.get(1);
        let head_hash_bytes: Vec<u8> = row.get(2);
        let head_hash = bytes_to_digest(&head_hash_bytes)?;
        tx.commit()
            .map_err(|e| StorageError::Backend(e.to_string()))?;

        Ok(WriterLease {
            tenant_id: tenant_id.to_string(),
            lease_holder: writer_id.to_string(),
            lease_epoch,
            head_seq,
            head_hash,
        })
    }

    fn append_fenced(
        &self,
        session: &TenantSession,
        record: PersistedLogRecord,
        promoted_certified_vid: Option<i64>,
        purge_term_ciphertext: Option<&str>,
        purge_source_uncertified_ciphertext: Option<&str>,
    ) -> Result<(), StorageError> {
        let action_name = record.entry.body.op.action_name();
        let body_json: serde_json::Value = serde_json::to_value(&record.entry.body)
            .map_err(|e| StorageError::Backend(e.to_string()))?;
        let prev_bytes: &[u8] = record.entry.prev_hash.as_bytes();
        let entry_bytes: &[u8] = record.entry.entry_hash.as_bytes();
        let tier_str = record.tier.map(tier_to_str);

        let mut client = self.client.lock().unwrap();
        let mut tx = Self::begin_rls_serializable(&mut client, session)?;
        tx.execute(
            "SELECT append_fenced_tenant_log($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16)",
            &[
                &record.tenant_id,
                &record.entry.body.writer_id,
                &record.entry.body.lease_epoch,
                &record.entry.body.seq,
                &record.entry.body.actor_id,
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
            ],
        )
        .map_err(|e| {
            map_pg_err(
                e,
                &session.current_tenant_id,
                &record.tenant_id,
                &record.entry.body.writer_id,
                record.entry.body.lease_epoch,
                record.entry.body.seq,
                action_name,
            )
        })?;
        tx.commit()
            .map_err(|e| StorageError::Backend(e.to_string()))?;
        Ok(())
    }

    fn read_log(
        &self,
        session: &TenantSession,
        tenant_id: &str,
    ) -> Result<Vec<PersistedLogRecord>, StorageError> {
        if session.current_tenant_id.trim().is_empty() || session.current_tenant_id != tenant_id {
            return Err(StorageError::RlsTenantViolation {
                session_tenant: session.current_tenant_id.clone(),
                target_tenant: tenant_id.to_string(),
            });
        }
        let mut client = self.client.lock().unwrap();
        let mut tx = Self::begin_rls_serializable(&mut client, session)?;
        let rows = tx
            .query(
                "SELECT tenant_id, prev_hash, entry_hash, body_json, ver_id, term_id, source_id, tier, encrypted_payload
                   FROM tenant_log
                  WHERE tenant_id = $1
                  ORDER BY seq ASC",
                &[&tenant_id],
            )
            .map_err(|e| StorageError::Backend(e.to_string()))?;
        tx.commit()
            .map_err(|e| StorageError::Backend(e.to_string()))?;

        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            let row_tenant: String = row.get(0);
            let prev_bytes: Vec<u8> = row.get(1);
            let entry_bytes: Vec<u8> = row.get(2);
            let body_json: serde_json::Value = row.get(3);
            let ver_id: Option<i64> = row.get(4);
            let term_id: Option<String> = row.get(5);
            let source_id: Option<String> = row.get(6);
            let tier_opt: Option<String> = row.get(7);
            let encrypted_payload: Option<Vec<u8>> = row.get(8);

            let body: LogBody = serde_json::from_value(body_json)
                .map_err(|e| StorageError::Backend(e.to_string()))?;
            let tier = match tier_opt {
                Some(s) => Some(str_to_tier(&s)?),
                None => None,
            };

            out.push(PersistedLogRecord {
                tenant_id: row_tenant,
                entry: LogEntry {
                    body,
                    prev_hash: bytes_to_digest(&prev_bytes)?,
                    entry_hash: bytes_to_digest(&entry_bytes)?,
                },
                ver_id,
                term_id,
                source_id,
                tier,
                encrypted_payload,
            });
        }
        Ok(out)
    }

    fn put_policy_bundle(
        &self,
        session: &TenantSession,
        tenant_id: &str,
        writer_id: &str,
        lease_epoch: i64,
        bundle: CedarPolicyBundleRecord,
    ) -> Result<(), StorageError> {
        let hash_bytes: &[u8] = bundle.source_sha256.as_bytes();
        let mut client = self.client.lock().unwrap();
        let mut tx = Self::begin_rls_serializable(&mut client, session)?;
        tx.execute(
            "SELECT put_fenced_tenant_policy_bundle($1, $2, $3, $4, $5, $6)",
            &[
                &tenant_id,
                &writer_id,
                &lease_epoch,
                &bundle.effective_from_seq,
                &bundle.policy_source,
                &hash_bytes,
            ],
        )
        .map_err(|e| {
            map_pg_err(
                e,
                &session.current_tenant_id,
                tenant_id,
                writer_id,
                lease_epoch,
                bundle.effective_from_seq,
                "put_policy_bundle",
            )
        })?;
        tx.commit()
            .map_err(|e| StorageError::Backend(e.to_string()))?;
        Ok(())
    }

    fn read_policy_bundles(
        &self,
        session: &TenantSession,
        tenant_id: &str,
    ) -> Result<Vec<CedarPolicyBundleRecord>, StorageError> {
        if session.current_tenant_id.trim().is_empty() || session.current_tenant_id != tenant_id {
            return Err(StorageError::RlsTenantViolation {
                session_tenant: session.current_tenant_id.clone(),
                target_tenant: tenant_id.to_string(),
            });
        }
        let mut client = self.client.lock().unwrap();
        let mut tx = Self::begin_rls_serializable(&mut client, session)?;
        let rows = tx
            .query(
                "SELECT effective_from_seq, policy_source, source_sha256
                   FROM tenant_policy_bundles
                  WHERE tenant_id = $1
                  ORDER BY effective_from_seq ASC",
                &[&tenant_id],
            )
            .map_err(|e| StorageError::Backend(e.to_string()))?;
        tx.commit()
            .map_err(|e| StorageError::Backend(e.to_string()))?;

        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            let effective_from_seq: i64 = row.get(0);
            let policy_source: String = row.get(1);
            let sha_bytes: Vec<u8> = row.get(2);
            out.push(CedarPolicyBundleRecord {
                effective_from_seq,
                policy_source,
                source_sha256: bytes_to_digest(&sha_bytes)?,
            });
        }
        Ok(out)
    }

    fn put_checkpoint(
        &self,
        session: &TenantSession,
        checkpoint: SignedCheckpoint,
    ) -> Result<(), StorageError> {
        let head_bytes: &[u8] = checkpoint.log_head_hash.as_bytes();
        let root_bytes: &[u8] = checkpoint.state_merkle_root.as_bytes();
        let mut client = self.client.lock().unwrap();
        let mut tx = Self::begin_rls_serializable(&mut client, session)?;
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
        )
        .map_err(|e| {
            map_pg_err(
                e,
                &session.current_tenant_id,
                &checkpoint.tenant_id,
                "",
                0,
                checkpoint.checkpoint_seq,
                "put_checkpoint",
            )
        })?;
        tx.commit()
            .map_err(|e| StorageError::Backend(e.to_string()))?;
        Ok(())
    }

    fn get_checkpoint(
        &self,
        session: &TenantSession,
        tenant_id: &str,
        checkpoint_seq: i64,
    ) -> Result<Option<SignedCheckpoint>, StorageError> {
        if session.current_tenant_id.trim().is_empty() || session.current_tenant_id != tenant_id {
            return Err(StorageError::RlsTenantViolation {
                session_tenant: session.current_tenant_id.clone(),
                target_tenant: tenant_id.to_string(),
            });
        }
        let mut client = self.client.lock().unwrap();
        let mut tx = Self::begin_rls_serializable(&mut client, session)?;
        let row_opt = tx
            .query_opt(
                "SELECT tenant_id, checkpoint_seq, log_head_hash, state_merkle_root, signature_hex
                   FROM tenant_checkpoints
                  WHERE tenant_id = $1 AND checkpoint_seq = $2",
                &[&tenant_id, &checkpoint_seq],
            )
            .map_err(|e| StorageError::Backend(e.to_string()))?;
        tx.commit()
            .map_err(|e| StorageError::Backend(e.to_string()))?;

        match row_opt {
            None => Ok(None),
            Some(row) => Ok(Some(SignedCheckpoint {
                tenant_id: row.get(0),
                checkpoint_seq: row.get(1),
                log_head_hash: bytes_to_digest(&row.get::<_, Vec<u8>>(2))?,
                state_merkle_root: bytes_to_digest(&row.get::<_, Vec<u8>>(3))?,
                signature_hex: row.get(4),
            })),
        }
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
        if session.current_tenant_id.trim().is_empty() || session.current_tenant_id != tenant_id {
            return Err(StorageError::RlsTenantViolation {
                session_tenant: session.current_tenant_id.clone(),
                target_tenant: tenant_id.to_string(),
            });
        }

        let mut client = self.client.lock().unwrap();
        let mut tx = Self::begin_rls_serializable(&mut client, session)?;

        let lease_row = tx
            .query_one(
                "SELECT out_lease_epoch, out_head_seq, out_head_hash FROM acquire_tenant_writer_lease($1, $2)",
                &[&tenant_id, &writer_id],
            )
            .map_err(|e| {
                map_pg_err(
                    e,
                    &session.current_tenant_id,
                    tenant_id,
                    writer_id,
                    0,
                    0,
                    "acquire_lease_and_read_snapshot",
                )
            })?;
        let lease = WriterLease {
            tenant_id: tenant_id.to_string(),
            lease_holder: writer_id.to_string(),
            lease_epoch: lease_row.get(0),
            head_seq: lease_row.get(1),
            head_hash: bytes_to_digest(&lease_row.get::<_, Vec<u8>>(2))?,
        };

        let log_rows = tx
            .query(
                "SELECT tenant_id, prev_hash, entry_hash, body_json, ver_id, term_id, source_id, tier, encrypted_payload
                   FROM tenant_log
                  WHERE tenant_id = $1
                  ORDER BY seq ASC",
                &[&tenant_id],
            )
            .map_err(|e| StorageError::Backend(e.to_string()))?;

        let bundle_rows = tx
            .query(
                "SELECT effective_from_seq, policy_source, source_sha256
                   FROM tenant_policy_bundles
                  WHERE tenant_id = $1
                  ORDER BY effective_from_seq ASC",
                &[&tenant_id],
            )
            .map_err(|e| StorageError::Backend(e.to_string()))?;

        tx.commit()
            .map_err(|e| StorageError::Backend(e.to_string()))?;

        let mut records = Vec::with_capacity(log_rows.len());
        for row in log_rows {
            let row_tenant: String = row.get(0);
            let prev_bytes: Vec<u8> = row.get(1);
            let entry_bytes: Vec<u8> = row.get(2);
            let body_json: serde_json::Value = row.get(3);
            let ver_id: Option<i64> = row.get(4);
            let term_id: Option<String> = row.get(5);
            let source_id: Option<String> = row.get(6);
            let tier_opt: Option<String> = row.get(7);
            let encrypted_payload: Option<Vec<u8>> = row.get(8);

            let body: LogBody = serde_json::from_value(body_json)
                .map_err(|e| StorageError::Backend(e.to_string()))?;
            let tier = match tier_opt {
                Some(s) => Some(str_to_tier(&s)?),
                None => None,
            };

            records.push(PersistedLogRecord {
                tenant_id: row_tenant,
                entry: LogEntry {
                    body,
                    prev_hash: bytes_to_digest(&prev_bytes)?,
                    entry_hash: bytes_to_digest(&entry_bytes)?,
                },
                ver_id,
                term_id,
                source_id,
                tier,
                encrypted_payload,
            });
        }

        let mut bundles = Vec::with_capacity(bundle_rows.len());
        for row in bundle_rows {
            bundles.push(CedarPolicyBundleRecord {
                effective_from_seq: row.get(0),
                policy_source: row.get(1),
                source_sha256: bytes_to_digest(&row.get::<_, Vec<u8>>(2))?,
            });
        }

        Ok((lease, records, bundles))
    }
}
