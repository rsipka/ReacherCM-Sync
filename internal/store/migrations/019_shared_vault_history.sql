ALTER TABLE organization_vaults ADD COLUMN was_restored boolean NOT NULL DEFAULT false;

CREATE TABLE shared_vault_snapshots (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    organization_id uuid NOT NULL,
    vault_id uuid NOT NULL,
    etag text NOT NULL,
    bundle bytea NOT NULL,
    uploaded_at timestamptz,
    saved_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    key_epoch bigint NOT NULL,
    before_restore boolean NOT NULL,
    FOREIGN KEY (organization_id, vault_id) REFERENCES organization_vaults(organization_id,vault_id) ON DELETE CASCADE
);
CREATE INDEX shared_vault_snapshots_history ON shared_vault_snapshots(organization_id, vault_id, id DESC);

CREATE TABLE shared_vault_restores (
    organization_id uuid NOT NULL,
    vault_id uuid NOT NULL,
    snapshot_id bigint NOT NULL REFERENCES shared_vault_snapshots(id) ON DELETE CASCADE,
    request_id text NOT NULL,
    expected_etag text NOT NULL,
    key_epoch bigint NOT NULL,
    acl_version bigint NOT NULL,
    PRIMARY KEY (organization_id,vault_id),
    FOREIGN KEY (organization_id, vault_id) REFERENCES organization_vaults(organization_id,vault_id) ON DELETE CASCADE
);

-- Access changes invalidate a pending restore without blocking revocation.
CREATE FUNCTION clear_shared_vault_restore() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    DELETE FROM shared_vault_restores WHERE organization_id=NEW.organization_id AND vault_id=NEW.vault_id;
    RETURN NEW;
END;
$$;

CREATE TRIGGER shared_vault_restore_invalidated
AFTER UPDATE OF acl_version, key_epoch, rotation_required, owner_account_id ON organization_vaults
FOR EACH ROW WHEN (
    OLD.acl_version IS DISTINCT FROM NEW.acl_version OR
    OLD.key_epoch IS DISTINCT FROM NEW.key_epoch OR
    OLD.rotation_required IS DISTINCT FROM NEW.rotation_required OR
    OLD.owner_account_id IS DISTINCT FROM NEW.owner_account_id
) EXECUTE FUNCTION clear_shared_vault_restore();
