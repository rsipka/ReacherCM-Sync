ALTER TABLE personal_vault_bundles ADD COLUMN was_restored boolean NOT NULL DEFAULT false;

CREATE TABLE personal_vault_snapshots (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    account_id bigint NOT NULL REFERENCES personal_vault_bundles(account_id) ON DELETE CASCADE,
    vault_id uuid NOT NULL,
    etag text NOT NULL,
    bundle bytea NOT NULL,
    uploaded_at timestamptz,
    saved_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    before_restore boolean NOT NULL
);
CREATE INDEX personal_vault_snapshots_history
    ON personal_vault_snapshots(account_id, vault_id, id DESC);

CREATE TABLE personal_vault_restores (
    account_id bigint PRIMARY KEY REFERENCES personal_vault_bundles(account_id) ON DELETE CASCADE,
    snapshot_id bigint NOT NULL REFERENCES personal_vault_snapshots(id) ON DELETE CASCADE,
    request_id text NOT NULL,
    expected_etag text NOT NULL
);
