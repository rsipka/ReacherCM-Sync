ALTER TABLE accounts ADD COLUMN server_admin boolean NOT NULL DEFAULT false;
ALTER TABLE personal_vault_bundles ADD COLUMN portal_label text NOT NULL DEFAULT '';
ALTER TABLE organization_vaults ADD COLUMN portal_label text NOT NULL DEFAULT '';
