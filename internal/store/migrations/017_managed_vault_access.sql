ALTER TABLE organization_vault_grants ADD COLUMN grant_id uuid NOT NULL DEFAULT gen_random_uuid();

CREATE TABLE managed_vault_removals (
    account_id bigint NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    organization_id uuid NOT NULL,
    vault_id uuid NOT NULL,
    grant_id uuid NOT NULL,
    PRIMARY KEY (account_id, organization_id, vault_id),
    FOREIGN KEY (organization_id, vault_id) REFERENCES organization_vaults(organization_id, vault_id) ON DELETE CASCADE
);
