ALTER TABLE accounts ADD COLUMN passkey_handle uuid NOT NULL DEFAULT gen_random_uuid() UNIQUE;

CREATE TABLE passkeys (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    credential_id bytea NOT NULL UNIQUE,
    account_id bigint NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    rp_id text NOT NULL,
    label text NOT NULL,
    credential jsonb NOT NULL,
    revision bigint NOT NULL DEFAULT 0,
    created_at timestamptz NOT NULL DEFAULT now(),
    last_used_at timestamptz
);
CREATE INDEX passkeys_account ON passkeys (account_id, rp_id);

CREATE TABLE passkey_flows (
    flow_digest bytea PRIMARY KEY,
    browser_digest bytea NOT NULL,
    session_digest bytea NOT NULL,
    purpose text NOT NULL CHECK (purpose IN ('register', 'sign-in')),
    state jsonb NOT NULL,
    expires_at timestamptz NOT NULL
);
CREATE INDEX passkey_flows_expiry ON passkey_flows (expires_at);
