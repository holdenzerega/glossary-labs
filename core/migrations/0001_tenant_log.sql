-- Postgres 17 per-tenant hash-chained governance log, advisory-lock writer fencing,
-- historical Cedar policy schedule, signed Merkle checkpoints, and partition-enforced
-- Row-Level Security (docs/spec.md § Trusted core & § Tenancy).

BEGIN;

-- 0. Non-superuser, NOBYPASSRLS application role used by all runtime transactions.
--    (PostgreSQL superusers always bypass FORCE ROW LEVEL SECURITY, so connections
--    must execute as or `SET LOCAL ROLE glossary_app`.)
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'glossary_app') THEN
        CREATE ROLE glossary_app NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
    END IF;
END
$$;

-- 1. Monotonic fencing-token lease table (one active writer per tenant).
CREATE TABLE IF NOT EXISTS tenant_writer_leases (
    tenant_id       TEXT        PRIMARY KEY CHECK (btrim(tenant_id) <> ''),
    lease_holder    TEXT        NOT NULL,
    lease_epoch     BIGINT      NOT NULL CHECK (lease_epoch >= 1),
    head_seq        BIGINT      NOT NULL DEFAULT 0 CHECK (head_seq >= 0),
    head_hash       BYTEA       NOT NULL CHECK (octet_length(head_hash) = 32),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 2. Append-only hash-chained log partitioned by tenant_id.
--    `body_json` carries ONLY opaque ids and salted commitments (never plaintext definitions),
--    so destroying a key or setting `encrypted_payload = NULL` on erasure never breaks replay.
--    Every non-null `encrypted_payload` MUST carry a non-null `term_id` so no unattributed
--    ciphertext can ever escape scoped term erasure.
CREATE TABLE IF NOT EXISTS tenant_log (
    tenant_id           TEXT        NOT NULL CHECK (btrim(tenant_id) <> ''),
    seq                 BIGINT      NOT NULL CHECK (seq >= 1),
    lease_epoch         BIGINT      NOT NULL CHECK (lease_epoch >= 1),
    writer_id           TEXT        NOT NULL,
    actor_id            TEXT        NOT NULL,
    prev_hash           BYTEA       NOT NULL CHECK (octet_length(prev_hash) = 32),
    entry_hash          BYTEA       NOT NULL CHECK (octet_length(entry_hash) = 32),
    body_json           JSONB       NOT NULL,
    ver_id              BIGINT,
    term_id             TEXT,
    source_id           TEXT,
    tier                TEXT,
    encrypted_payload   BYTEA,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, seq),
    CONSTRAINT chk_encrypted_payload_bound_to_term
        CHECK (encrypted_payload IS NULL OR (term_id IS NOT NULL AND btrim(term_id) <> ''))
) PARTITION BY HASH (tenant_id);

CREATE TABLE IF NOT EXISTS tenant_log_p0 PARTITION OF tenant_log FOR VALUES WITH (MODULUS 4, REMAINDER 0);
CREATE TABLE IF NOT EXISTS tenant_log_p1 PARTITION OF tenant_log FOR VALUES WITH (MODULUS 4, REMAINDER 1);
CREATE TABLE IF NOT EXISTS tenant_log_p2 PARTITION OF tenant_log FOR VALUES WITH (MODULUS 4, REMAINDER 2);
CREATE TABLE IF NOT EXISTS tenant_log_p3 PARTITION OF tenant_log FOR VALUES WITH (MODULUS 4, REMAINDER 3);

CREATE INDEX IF NOT EXISTS idx_tenant_log_term ON tenant_log (tenant_id, term_id) WHERE term_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_tenant_log_source ON tenant_log (tenant_id, source_id) WHERE source_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_tenant_log_ver ON tenant_log (tenant_id, ver_id) WHERE ver_id IS NOT NULL;

-- 3. Historical Cedar policy bundles keyed by effective log sequence (`effective_from_seq`),
--    so deterministic replay evaluates each historical log entry under the exact Cedar policy
--    that was in force when that entry was appended.
CREATE TABLE IF NOT EXISTS tenant_policy_bundles (
    tenant_id           TEXT        NOT NULL CHECK (btrim(tenant_id) <> ''),
    effective_from_seq  BIGINT      NOT NULL CHECK (effective_from_seq >= 1),
    policy_source       TEXT        NOT NULL,
    source_sha256       BYTEA       NOT NULL CHECK (octet_length(source_sha256) = 32),
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, effective_from_seq)
);

-- 4. Signed Merkle checkpoint roots for offline receipt verification.
CREATE TABLE IF NOT EXISTS tenant_checkpoints (
    tenant_id           TEXT        NOT NULL CHECK (btrim(tenant_id) <> ''),
    checkpoint_seq      BIGINT      NOT NULL CHECK (checkpoint_seq >= 0),
    log_head_hash       BYTEA       NOT NULL CHECK (octet_length(log_head_hash) = 32),
    state_merkle_root   BYTEA       NOT NULL CHECK (octet_length(state_merkle_root) = 32),
    signature_hex       TEXT        NOT NULL,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, checkpoint_seq)
);

-- 5. Row-Level Security (RLS) enforced on ALL parent tables AND every child partition!
--    PostgreSQL does NOT cascade ENABLE/FORCE ROW LEVEL SECURITY or CREATE POLICY to partitions,
--    so each partition must enforce its own policy against direct partition queries.
ALTER TABLE tenant_writer_leases ENABLE ROW LEVEL SECURITY;
ALTER TABLE tenant_writer_leases FORCE ROW LEVEL SECURITY;

ALTER TABLE tenant_log ENABLE ROW LEVEL SECURITY;
ALTER TABLE tenant_log FORCE ROW LEVEL SECURITY;
ALTER TABLE tenant_log_p0 ENABLE ROW LEVEL SECURITY;
ALTER TABLE tenant_log_p0 FORCE ROW LEVEL SECURITY;
ALTER TABLE tenant_log_p1 ENABLE ROW LEVEL SECURITY;
ALTER TABLE tenant_log_p1 FORCE ROW LEVEL SECURITY;
ALTER TABLE tenant_log_p2 ENABLE ROW LEVEL SECURITY;
ALTER TABLE tenant_log_p2 FORCE ROW LEVEL SECURITY;
ALTER TABLE tenant_log_p3 ENABLE ROW LEVEL SECURITY;
ALTER TABLE tenant_log_p3 FORCE ROW LEVEL SECURITY;

ALTER TABLE tenant_policy_bundles ENABLE ROW LEVEL SECURITY;
ALTER TABLE tenant_policy_bundles FORCE ROW LEVEL SECURITY;

ALTER TABLE tenant_checkpoints ENABLE ROW LEVEL SECURITY;
ALTER TABLE tenant_checkpoints FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS tenant_isolation_leases ON tenant_writer_leases;
CREATE POLICY tenant_isolation_leases ON tenant_writer_leases
    USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), ''))
    WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), ''));

DROP POLICY IF EXISTS tenant_isolation_log ON tenant_log;
CREATE POLICY tenant_isolation_log ON tenant_log
    USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), ''))
    WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), ''));

DROP POLICY IF EXISTS tenant_isolation_log_p0 ON tenant_log_p0;
CREATE POLICY tenant_isolation_log_p0 ON tenant_log_p0
    USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), ''))
    WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), ''));

DROP POLICY IF EXISTS tenant_isolation_log_p1 ON tenant_log_p1;
CREATE POLICY tenant_isolation_log_p1 ON tenant_log_p1
    USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), ''))
    WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), ''));

DROP POLICY IF EXISTS tenant_isolation_log_p2 ON tenant_log_p2;
CREATE POLICY tenant_isolation_log_p2 ON tenant_log_p2
    USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), ''))
    WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), ''));

DROP POLICY IF EXISTS tenant_isolation_log_p3 ON tenant_log_p3;
CREATE POLICY tenant_isolation_log_p3 ON tenant_log_p3
    USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), ''))
    WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), ''));

DROP POLICY IF EXISTS tenant_isolation_policy_bundles ON tenant_policy_bundles;
CREATE POLICY tenant_isolation_policy_bundles ON tenant_policy_bundles
    USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), ''))
    WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), ''));

DROP POLICY IF EXISTS tenant_isolation_checkpoints ON tenant_checkpoints;
CREATE POLICY tenant_isolation_checkpoints ON tenant_checkpoints
    USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), ''))
    WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), ''));

-- 6. Advisory-lock + fencing-token lease acquisition helper (SECURITY INVOKER, SERIALIZABLE tx).
--    Returns (lease_epoch, head_seq, head_hash) after atomically fencing out any prior writer.
DROP FUNCTION IF EXISTS acquire_tenant_writer_lease(TEXT, TEXT);
CREATE OR REPLACE FUNCTION acquire_tenant_writer_lease(
    p_tenant_id TEXT,
    p_writer_id TEXT
) RETURNS TABLE (
    out_lease_epoch BIGINT,
    out_head_seq    BIGINT,
    out_head_hash   BYTEA
)
LANGUAGE plpgsql
SECURITY INVOKER
AS $$
BEGIN
    PERFORM pg_advisory_xact_lock(hashtextextended(p_tenant_id, 0));

    RETURN QUERY
    INSERT INTO tenant_writer_leases (tenant_id, lease_holder, lease_epoch, head_seq, head_hash)
    VALUES (p_tenant_id, p_writer_id, 1, 0, decode(repeat('00', 32), 'hex'))
    ON CONFLICT (tenant_id) DO UPDATE
        SET lease_holder = EXCLUDED.lease_holder,
            lease_epoch  = tenant_writer_leases.lease_epoch + 1,
            updated_at   = now()
    RETURNING tenant_writer_leases.lease_epoch,
              tenant_writer_leases.head_seq,
              tenant_writer_leases.head_hash;
END;
$$;

-- 7. Atomic fenced log append + version tier promotion + scoped ciphertext erasure helper.
--    Distinguishes permanent lease loss (`SQLSTATE 'GF001'`) from active-lease head mismatch
--    (`SQLSTATE 'GF002'`) so deposed writers step down immediately instead of retrying.
DROP FUNCTION IF EXISTS append_fenced_tenant_log(TEXT, TEXT, BIGINT, BIGINT, TEXT, BYTEA, BYTEA, JSONB, BIGINT, TEXT, TEXT, TEXT, BYTEA);
DROP FUNCTION IF EXISTS append_fenced_tenant_log(TEXT, TEXT, BIGINT, BIGINT, TEXT, BYTEA, BYTEA, JSONB, BIGINT, TEXT, TEXT, TEXT, BYTEA, BIGINT, TEXT, TEXT);
CREATE OR REPLACE FUNCTION append_fenced_tenant_log(
    p_tenant_id              TEXT,
    p_writer_id              TEXT,
    p_lease_epoch            BIGINT,
    p_seq                    BIGINT,
    p_actor_id               TEXT,
    p_prev_hash              BYTEA,
    p_entry_hash             BYTEA,
    p_body_json              JSONB,
    p_ver_id                 BIGINT DEFAULT NULL,
    p_term_id                TEXT DEFAULT NULL,
    p_source_id              TEXT DEFAULT NULL,
    p_tier                   TEXT DEFAULT NULL,
    p_encrypted_payload      BYTEA DEFAULT NULL,
    p_promoted_certified_vid BIGINT DEFAULT NULL,
    p_purge_term_id          TEXT DEFAULT NULL,
    p_purge_source_id        TEXT DEFAULT NULL
) RETURNS VOID
LANGUAGE plpgsql
SECURITY INVOKER
AS $$
DECLARE
    v_lease tenant_writer_leases%ROWTYPE;
BEGIN
    PERFORM pg_advisory_xact_lock(hashtextextended(p_tenant_id, 0));

    SELECT * INTO v_lease
      FROM tenant_writer_leases
     WHERE tenant_id = p_tenant_id
       FOR UPDATE;

    IF NOT FOUND
       OR v_lease.lease_holder <> p_writer_id
       OR v_lease.lease_epoch <> p_lease_epoch
    THEN
        RAISE EXCEPTION 'writer_deposed: writer=% epoch=% current_holder=% current_epoch=%',
            p_writer_id, p_lease_epoch, COALESCE(v_lease.lease_holder, '<none>'), COALESCE(v_lease.lease_epoch, 0)
            USING ERRCODE = 'GF001';
    END IF;

    IF v_lease.head_seq + 1 <> p_seq
       OR v_lease.head_hash <> p_prev_hash
    THEN
        RAISE EXCEPTION 'head_conflict: expected_seq=% actual_head_seq=%',
            p_seq, v_lease.head_seq
            USING ERRCODE = 'GF002';
    END IF;

    INSERT INTO tenant_log (
        tenant_id, seq, lease_epoch, writer_id, actor_id,
        prev_hash, entry_hash, body_json, ver_id, term_id, source_id, tier, encrypted_payload
    ) VALUES (
        p_tenant_id, p_seq, p_lease_epoch, p_writer_id, p_actor_id,
        p_prev_hash, p_entry_hash, p_body_json, p_ver_id, p_term_id, p_source_id, p_tier, p_encrypted_payload
    );

    IF p_promoted_certified_vid IS NOT NULL THEN
        UPDATE tenant_log
           SET tier = 'Certified'
         WHERE tenant_id = p_tenant_id
           AND ver_id = p_promoted_certified_vid;
    END IF;

    IF p_purge_term_id IS NOT NULL THEN
        UPDATE tenant_log
           SET encrypted_payload = NULL
         WHERE tenant_id = p_tenant_id
           AND term_id = p_purge_term_id
           AND encrypted_payload IS NOT NULL;
    END IF;

    IF p_purge_source_id IS NOT NULL THEN
        UPDATE tenant_log
           SET encrypted_payload = NULL
         WHERE tenant_id = p_tenant_id
           AND source_id = p_purge_source_id
           AND COALESCE(tier, '') <> 'Certified'
           AND encrypted_payload IS NOT NULL;
    END IF;

    UPDATE tenant_writer_leases
       SET head_seq   = p_seq,
           head_hash  = p_entry_hash,
           updated_at = now()
     WHERE tenant_id = p_tenant_id;
END;
$$;

-- 8. Fenced historical Cedar policy bundle registration (active from `head_seq + 1` onward).
DROP FUNCTION IF EXISTS put_fenced_tenant_policy_bundle(TEXT, TEXT, BIGINT, BIGINT, TEXT, BYTEA);
CREATE OR REPLACE FUNCTION put_fenced_tenant_policy_bundle(
    p_tenant_id          TEXT,
    p_writer_id          TEXT,
    p_lease_epoch        BIGINT,
    p_effective_from_seq BIGINT,
    p_policy_source      TEXT,
    p_source_sha256      BYTEA
) RETURNS VOID
LANGUAGE plpgsql
SECURITY INVOKER
AS $$
DECLARE
    v_lease tenant_writer_leases%ROWTYPE;
BEGIN
    PERFORM pg_advisory_xact_lock(hashtextextended(p_tenant_id, 0));

    SELECT * INTO v_lease
      FROM tenant_writer_leases
     WHERE tenant_id = p_tenant_id
       FOR UPDATE;

    IF NOT FOUND
       OR v_lease.lease_holder <> p_writer_id
       OR v_lease.lease_epoch <> p_lease_epoch
    THEN
        RAISE EXCEPTION 'writer_deposed: writer=% epoch=%', p_writer_id, p_lease_epoch
            USING ERRCODE = 'GF001';
    END IF;

    IF p_effective_from_seq <> v_lease.head_seq + 1 THEN
        RAISE EXCEPTION 'head_conflict: expected_effective_seq=% actual_next_seq=%',
            p_effective_from_seq, v_lease.head_seq + 1
            USING ERRCODE = 'GF002';
    END IF;

    INSERT INTO tenant_policy_bundles (tenant_id, effective_from_seq, policy_source, source_sha256)
    VALUES (p_tenant_id, p_effective_from_seq, p_policy_source, p_source_sha256)
    ON CONFLICT (tenant_id, effective_from_seq) DO UPDATE
        SET policy_source = EXCLUDED.policy_source,
            source_sha256 = EXCLUDED.source_sha256,
            created_at    = now();
END;
$$;

-- 9. Privileges for `glossary_app` (never DELETE or TRUNCATE on append-only governance tables).
REVOKE ALL ON tenant_writer_leases, tenant_log, tenant_log_p0, tenant_log_p1, tenant_log_p2, tenant_log_p3, tenant_policy_bundles, tenant_checkpoints FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE ON tenant_writer_leases, tenant_log, tenant_log_p0, tenant_log_p1, tenant_log_p2, tenant_log_p3, tenant_policy_bundles, tenant_checkpoints TO glossary_app;
GRANT EXECUTE ON FUNCTION acquire_tenant_writer_lease(TEXT, TEXT) TO glossary_app;
GRANT EXECUTE ON FUNCTION append_fenced_tenant_log(TEXT, TEXT, BIGINT, BIGINT, TEXT, BYTEA, BYTEA, JSONB, BIGINT, TEXT, TEXT, TEXT, BYTEA, BIGINT, TEXT, TEXT) TO glossary_app;
GRANT EXECUTE ON FUNCTION put_fenced_tenant_policy_bundle(TEXT, TEXT, BIGINT, BIGINT, TEXT, BYTEA) TO glossary_app;

COMMIT;
