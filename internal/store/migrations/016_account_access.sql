ALTER TABLE accounts ADD COLUMN suspended_at timestamptz;

CREATE TABLE account_access_audit (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    account_id bigint NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    actor text NOT NULL,
    action text NOT NULL CHECK (action IN ('suspend', 'reactivate', 'revoke')),
    occurred_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

CREATE INDEX account_access_audit_recent ON account_access_audit(account_id, id DESC);
