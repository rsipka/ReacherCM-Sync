CREATE TABLE oidc_identities (
    issuer text NOT NULL,
    subject text NOT NULL,
    account_id bigint NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    PRIMARY KEY (issuer, subject),
    UNIQUE (issuer, account_id)
);

CREATE TABLE oidc_flows (
    state_digest bytea PRIMARY KEY,
    browser_digest bytea NOT NULL,
    issuer text NOT NULL,
    client_id text NOT NULL,
    nonce text NOT NULL,
    code_verifier text NOT NULL,
    approval_request text NOT NULL,
    link_account_id bigint REFERENCES accounts(id) ON DELETE CASCADE,
    link_session_digest bytea,
    expires_at timestamptz NOT NULL,
    CHECK ((link_account_id IS NULL) = (link_session_digest IS NULL))
);

CREATE INDEX oidc_flows_expiration ON oidc_flows(expires_at);
