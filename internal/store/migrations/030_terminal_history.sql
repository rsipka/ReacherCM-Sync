ALTER TABLE personal_vault_bundles
    ADD CONSTRAINT personal_vault_bundle_account_vault UNIQUE (account_id, vault_id);

CREATE TABLE terminal_history_streams (
    account_id bigint PRIMARY KEY,
    vault_id uuid NOT NULL,
    revision bigint NOT NULL DEFAULT 0,
    storage_bytes bigint NOT NULL DEFAULT 0 CHECK (storage_bytes >= 0),
    FOREIGN KEY (account_id, vault_id)
        REFERENCES personal_vault_bundles(account_id, vault_id) ON DELETE CASCADE
);

CREATE TABLE terminal_history_records (
    account_id bigint NOT NULL REFERENCES terminal_history_streams(account_id) ON DELETE CASCADE,
    id text NOT NULL,
    run_id text,
    deleted boolean NOT NULL,
    ciphertext bytea NOT NULL,
    revision bigint NOT NULL,
    PRIMARY KEY (account_id, id),
    UNIQUE (account_id, revision),
    CHECK ((run_id IS NULL) = deleted)
);

CREATE INDEX terminal_history_run_children
    ON terminal_history_records(account_id, run_id) WHERE run_id IS NOT NULL;
