ALTER TABLE organization_vaults
    ADD COLUMN key_epoch bigint NOT NULL DEFAULT 0,
    ADD COLUMN acl_version bigint NOT NULL DEFAULT 0,
    ADD COLUMN rotation_required boolean NOT NULL DEFAULT false;

ALTER TABLE organization_vault_grants
    ADD COLUMN recipient_proof text NOT NULL DEFAULT '';

CREATE INDEX organization_vault_grants_account ON organization_vault_grants (organization_id, account_id);
