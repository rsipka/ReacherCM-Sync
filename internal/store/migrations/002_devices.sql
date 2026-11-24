CREATE TABLE devices (
    id text PRIMARY KEY,
    account_id bigint NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    label text NOT NULL,
    platform text NOT NULL,
    enrolled_at timestamptz NOT NULL DEFAULT now(),
    last_contact_at timestamptz,
    revoked_at timestamptz
);

CREATE INDEX devices_active_account ON devices(account_id) WHERE revoked_at IS NULL;

CREATE TABLE device_tokens (
    token_digest bytea PRIMARY KEY,
    device_id text NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    purpose text NOT NULL CHECK (purpose IN ('access', 'refresh')),
    expires_at timestamptz NOT NULL,
    used_at timestamptz
);

CREATE INDEX device_tokens_expiry ON device_tokens(expires_at);

CREATE TABLE device_authorizations (
    id text PRIMARY KEY,
    browser_digest bytea NOT NULL,
    redirect_uri text NOT NULL,
    client_state text NOT NULL,
    challenge text NOT NULL,
    label text NOT NULL,
    platform text NOT NULL,
    expires_at timestamptz NOT NULL,
    account_id bigint REFERENCES accounts(id) ON DELETE CASCADE,
    code_digest bytea UNIQUE,
    CHECK ((account_id IS NULL) = (code_digest IS NULL))
);

CREATE INDEX device_authorizations_expiry ON device_authorizations(expires_at);
