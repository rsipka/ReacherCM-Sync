CREATE INDEX organizations_normalized_name ON organizations (lower(btrim(name)));

CREATE INDEX organization_synced_vaults_by_owner ON organization_vaults(owner_account_id) WHERE bundle IS NOT NULL;
CREATE INDEX organization_vault_grants_by_account ON organization_vault_grants(account_id);

CREATE TABLE organization_deletions (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    organization_id uuid NOT NULL,
    organization_name text NOT NULL,
    actor text NOT NULL,
    member_count integer NOT NULL,
    vault_count integer NOT NULL,
    deleted_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
