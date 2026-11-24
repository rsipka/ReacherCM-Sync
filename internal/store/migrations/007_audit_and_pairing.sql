CREATE TABLE organization_audit (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    organization_id uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    occurred_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    action text NOT NULL,
    actor text NOT NULL,
    subject text NOT NULL DEFAULT '',
    vault_id uuid,
    role text NOT NULL DEFAULT ''
);

CREATE INDEX organization_audit_recent ON organization_audit (organization_id, id DESC);

CREATE TABLE device_pairings (
    id text PRIMARY KEY,
    account_id bigint NOT NULL UNIQUE REFERENCES accounts(id) ON DELETE CASCADE,
    secret_digest bytea NOT NULL UNIQUE,
    proof_digest bytea,
    verification_code text,
    label text,
    platform text,
    approved boolean NOT NULL DEFAULT false,
    expires_at timestamptz NOT NULL
);

CREATE INDEX device_pairings_expiry ON device_pairings (expires_at);
