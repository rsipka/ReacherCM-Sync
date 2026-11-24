CREATE TABLE accounts (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    username text NOT NULL UNIQUE,
    password_hash text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE browser_sessions (
    token_digest bytea PRIMARY KEY,
    account_id bigint NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    expires_at timestamptz NOT NULL
);

CREATE INDEX browser_sessions_account_id ON browser_sessions(account_id);

CREATE TABLE account_grants (
    token_digest bytea PRIMARY KEY,
    purpose text NOT NULL CHECK (purpose IN ('setup', 'invite', 'reset')),
    account_id bigint REFERENCES accounts(id) ON DELETE CASCADE,
    expires_at timestamptz NOT NULL,
    CHECK ((purpose = 'reset') = (account_id IS NOT NULL))
);
