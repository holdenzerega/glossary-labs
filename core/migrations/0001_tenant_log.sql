-- Postgres 17 per-tenant hash-chained governance log, advisory-lock writer fencing,
-- signed Merkle checkpoints, and Row-Level Security (docs/spec.md § Trusted core & § Tenancy).

BEGIN;

-- 1. Monotonic fencing-token lease table (one active writer per tenant).
CREATE TABLE IF NOT EXISTS tenant_writer_leases (
    tenant_id       TEXT        PRIMARY KEY,
    lease_holder    TEXT        NOT NULL,
    lease_epoch     BIGINT      NOT NULL CHECK (lease_epoch >= 1),
    head_seq        BIGINT      NOT NULL DEFAULT 0 CHECK (head_seq >= 0),
    head_hash       BYTEA       NOT NULL CHECK (octet_length(head_hash) = 32),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 2. Append-only hash-chained log partitioned by tenant_id.
--    `body_json` carries ONLY opaque ids and salted commitments (never plaintext definitions),
--    so destroying a key or setting `encrypted_payload = NULL` on erasure never breaks replay.
CREATE TABLE IF NOT EXISTS tenant_log (
    tenant_id           TEXT        NOT NULL,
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
    PRIMARY KEY (tenant_id, seq)
) PARTITION BY HASH (tenant_id);

CREATE TABLE IF NOT EXISTS tenant_log_p0 PARTITION OF tenant_log FOR VALUES WITH (MODULUS 4, REMAINDER 0);
CREATE TABLE IF NOT EXISTS tenant_log_p1 PARTITION OF tenant_log FOR VALUES WITH (MODULUS 4, REMAINDER 1);
CREATE TABLE IF NOT EXISTS tenant_log_p2 PARTITION OF tenant_log FOR VALUES WITH (MODULUS 4, REMAINDER 2);
CREATE TABLE IF NOT EXISTS tenant_log_p3 PARTITION OF tenant_log FOR VALUES WITH (MODULUS 4, REMAINDER 3);

CREATE INDEX IF NOT EXISTS idx_tenant_log_term ON tenant_log (tenant_id, term_id) WHERE term_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_tenant_log_source ON tenant_log (tenant_id, source_id) WHERE source_id IS NOT NULL;

-- 3. Signed Merkle checkpoint roots for offline receipt verification.
CREATE TABLE IF NOT EXISTS tenant_checkpoints (
    tenant_id           TEXT        NOT NULL,
    checkpoint_seq      BIGINT      NOT NULL CHECK (checkpoint_seq >= 0),
    log_head_hash       BYTEA       NOT NULL CHECK (octet_length(log_head_hash) = 32),
    state_merkle_root   BYTEA       NOT NULL CHECK (octet_length(state_merkle_root) = 32),
    signature_hex       TEXT        NOT NULL,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, checkpoint_seq)
);

-- 4. Row-Level Security (RLS) enforced across all tenant tables, including table owners.
ALTER TABLE tenant_writer_leases ENABLE ROW LEVEL SECURITY;
ALTER TABLE tenant_writer_leases FORCE ROW LEVEL SECURITY;
ALTER TABLE tenant_log ENABLE ROW LEVEL SECURITY;
ALTER TABLE tenant_log FORCE ROW LEVEL SECURITY;
ALTER TABLE tenant_checkpoints ENABLE ROW LEVEL SECURITY;
ALTER TABLE tenant_checkpoints FORCE ROW LEVEL SECURITY;

CREATE POLICY tenant_isolation_leases ON tenant_writer_leases
    USING (tenant_id = current_setting('app.current_tenant_id', false))
    WITH CHECK (tenant_id = current_setting('app.current_tenant_id', false));

CREATE POLICY tenant_isolation_log ON tenant_log
    USING (tenant_id = current_setting('app.current_tenant_id', false))
    WITH CHECK (tenant_id = current_setting('app.current_tenant_id', false));

CREATE POLICY tenant_isolation_checkpoints ON tenant_checkpoints
    USING (tenant_id = current_setting('app.current_tenant_id', false))
    WITH CHECK (tenant_id = current_setting('app.current_tenant_id', false));

-- 5. Advisory-lock + fencing-token lease acquisition helper (run inside SERIALIZABLE tx).
CREATE OR REPLACE FUNCTION acquire_tenant_writer_lease(
    p_tenant_id TEXT,
    p_writer_id TEXT
) RETURNS BIGINT
LANGUAGE plpgsql
AS $$
DECLARE
    v_epoch BIGINT;
BEGIN
    PERFORM pg_advisory_xact_lock(hashtextextended(p_tenant_id, 0));

    INSERT INTO tenant_writer_leases (tenant_id, lease_holder, lease_epoch, head_seq, head_hash)
    VALUES (p_tenant_id, p_writer_id, 1, 0, decode(repeat('00', 32), 'hex'))
    ON CONFLICT (tenant_id) DO UPDATE
        SET lease_holder = EXCLUDED.lease_holder,
            lease_epoch  = tenant_writer_leases.lease_epoch + 1,
            updated_at   = now()
    RETURNING lease_epoch INTO v_epoch;

    RETURN v_epoch;
END;
$$;

-- 6. Atomic fenced log append helper (run inside SERIALIZABLE tx).
CREATE OR REPLACE FUNCTION append_fenced_tenant_log(
    p_tenant_id         TEXT,
    p_writer_id         TEXT,
    p_lease_epoch       BIGINT,
    p_seq               BIGINT,
    p_actor_id          TEXT,
    p_prev_hash         BYTEA,
    p_entry_hash        BYTEA,
    p_body_json         JSONB,
    p_ver_id            BIGINT DEFAULT NULL,
    p_term_id           TEXT DEFAULT NULL,
    p_source_id         TEXT DEFAULT NULL,
    p_tier              TEXT DEFAULT NULL,
    p_encrypted_payload BYTEA DEFAULT NULL
) RETURNS VOID
LANGUAGE plpgsql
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
       OR v_lease.head_seq + 1 <> p_seq
       OR v_lease.head_hash <> p_prev_hash
    THEN
        RAISE EXCEPTION 'fenced_out: writer=% epoch=% seq=%', p_writer_id, p_lease_epoch, p_seq
            USING ERRCODE = '40001';
    END IF;

    INSERT INTO tenant_log (
        tenant_id, seq, lease_epoch, writer_id, actor_id,
        prev_hash, entry_hash, body_json, ver_id, term_id, source_id, tier, encrypted_payload
    ) VALUES (
        p_tenant_id, p_seq, p_lease_epoch, p_writer_id, p_actor_id,
        p_prev_hash, p_entry_hash, p_body_json, p_ver_id, p_term_id, p_source_id, p_tier, p_encrypted_payload
    );

    UPDATE tenant_writer_leases
       SET head_seq   = p_seq,
           head_hash  = p_entry_hash,
           updated_at = now()
     WHERE tenant_id = p_tenant_id;
END;
$$;

COMMIT;
