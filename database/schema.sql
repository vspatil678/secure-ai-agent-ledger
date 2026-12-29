CREATE TABLE IF NOT EXISTS audit_receipts (
    workflow_id TEXT NOT NULL,
    sequence_no INTEGER NOT NULL CHECK (sequence_no >= 1),
    record JSONB NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (workflow_id, sequence_no),
    CHECK (record->>'workflow_id' = workflow_id),
    CHECK ((record->>'sequence_no')::int = sequence_no)
);

CREATE TABLE IF NOT EXISTS audit_batches (
    workflow_id TEXT NOT NULL,
    batch_no INTEGER NOT NULL CHECK (batch_no >= 1),
    record JSONB NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (workflow_id, batch_no),
    CHECK (record->>'workflow_id' = workflow_id),
    CHECK ((record->>'batch_no')::int = batch_no)
);

CREATE TABLE IF NOT EXISTS used_requests (
    delegation_id TEXT NOT NULL,
    request_id TEXT NOT NULL,
    first_seen_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (delegation_id, request_id)
);

CREATE TABLE IF NOT EXISTS revoked_delegations (
    delegation_id TEXT PRIMARY KEY,
    revoked_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE OR REPLACE FUNCTION forbid_modification() RETURNS trigger AS $$
BEGIN
    RAISE EXCEPTION 'append-only table: modification is not permitted';
END;
$$ LANGUAGE plpgsql;

CREATE TABLE IF NOT EXISTS users (
    username TEXT PRIMARY KEY CHECK (username ~ '^[a-z0-9][a-z0-9._-]{2,63}$'),
    role TEXT NOT NULL CHECK (role IN ('viewer', 'operator', 'admin')),
    password_hash TEXT NOT NULL,
    disabled BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS agent_memories (
    memory_id TEXT PRIMARY KEY,
    owner TEXT NOT NULL REFERENCES users(username),
    record JSONB NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CHECK (record->>'memory_id' = memory_id),
    CHECK (record->>'owner' = owner)
);
CREATE INDEX IF NOT EXISTS agent_memories_owner_created ON agent_memories (owner, created_at DESC);

DO $$
DECLARE t text;
BEGIN
    FOREACH t IN ARRAY ARRAY['audit_receipts', 'audit_batches', 'used_requests', 'revoked_delegations', 'agent_memories']
    LOOP
        EXECUTE format('DROP TRIGGER IF EXISTS %I ON %I', t || '_no_modify', t);
        EXECUTE format('CREATE TRIGGER %I BEFORE UPDATE OR DELETE ON %I FOR EACH ROW EXECUTE FUNCTION forbid_modification()', t || '_no_modify', t);
        EXECUTE format('DROP TRIGGER IF EXISTS %I ON %I', t || '_no_truncate', t);
        EXECUTE format('CREATE TRIGGER %I BEFORE TRUNCATE ON %I FOR EACH STATEMENT EXECUTE FUNCTION forbid_modification()', t || '_no_truncate', t);
    END LOOP;
END $$;