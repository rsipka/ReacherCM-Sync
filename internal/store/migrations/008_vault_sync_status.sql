ALTER TABLE personal_vault_bundles
    ADD COLUMN display_name text NOT NULL DEFAULT '',
    ADD COLUMN uploaded_at timestamptz;

ALTER TABLE organization_vaults
    ADD COLUMN display_name text NOT NULL DEFAULT '',
    ADD COLUMN uploaded_at timestamptz;
