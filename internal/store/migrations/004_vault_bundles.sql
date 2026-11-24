CREATE TABLE personal_vault_bundles (
    account_id bigint PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE,
    vault_id uuid NOT NULL,
    etag text NOT NULL,
    bundle bytea NOT NULL
);
