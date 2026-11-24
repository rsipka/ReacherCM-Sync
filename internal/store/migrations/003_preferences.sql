CREATE TABLE account_preferences (
    account_id bigint PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE,
    revision bigint NOT NULL DEFAULT 0 CHECK (revision >= 0),
    preferences jsonb NOT NULL DEFAULT '{}'
);
