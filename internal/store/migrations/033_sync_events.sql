-- PostgreSQL delivers these hints only after commit and folds identical hints
-- in the same transaction. The payload is internal to the Sync server.
CREATE FUNCTION notify_account_sync() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    PERFORM pg_notify('reachercm_sync_' || md5(TG_TABLE_SCHEMA), COALESCE(NEW.account_id, OLD.account_id)::text || ':' || TG_ARGV[0]);
    RETURN NULL;
END;
$$;

CREATE TRIGGER sync_preferences_insert AFTER INSERT ON account_preferences
FOR EACH ROW WHEN (NEW.revision <> 0) EXECUTE FUNCTION notify_account_sync('preferences');
CREATE TRIGGER sync_preferences_delete AFTER DELETE ON account_preferences
FOR EACH ROW EXECUTE FUNCTION notify_account_sync('preferences');
CREATE TRIGGER sync_preferences_update AFTER UPDATE OF revision ON account_preferences
FOR EACH ROW WHEN (OLD.revision IS DISTINCT FROM NEW.revision)
EXECUTE FUNCTION notify_account_sync('preferences');

CREATE TRIGGER sync_personal_insert_delete AFTER INSERT OR DELETE ON personal_vault_bundles
FOR EACH ROW EXECUTE FUNCTION notify_account_sync('personal_vaults');
CREATE TRIGGER sync_personal_update AFTER UPDATE OF etag ON personal_vault_bundles
FOR EACH ROW WHEN (OLD.etag IS DISTINCT FROM NEW.etag)
EXECUTE FUNCTION notify_account_sync('personal_vaults');

CREATE TRIGGER sync_history_update AFTER UPDATE OF revision ON terminal_history_streams
FOR EACH ROW WHEN (OLD.revision IS DISTINCT FROM NEW.revision)
EXECUTE FUNCTION notify_account_sync('terminal_history');
CREATE TRIGGER sync_history_delete AFTER DELETE ON terminal_history_streams
FOR EACH ROW EXECUTE FUNCTION notify_account_sync('terminal_history');

CREATE TRIGGER sync_device_revocation AFTER UPDATE OF revoked_at ON devices
FOR EACH ROW WHEN (OLD.revoked_at IS DISTINCT FROM NEW.revoked_at)
EXECUTE FUNCTION notify_account_sync('reauth');

CREATE FUNCTION notify_shared_vault_sync() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP <> 'INSERT' THEN
        PERFORM pg_notify('reachercm_sync_' || md5(TG_TABLE_SCHEMA), OLD.owner_account_id::text || ':organization_vaults');
    END IF;
    IF TG_OP <> 'DELETE' THEN
        PERFORM pg_notify('reachercm_sync_' || md5(TG_TABLE_SCHEMA), NEW.owner_account_id::text || ':organization_vaults');
        PERFORM pg_notify('reachercm_sync_' || md5(TG_TABLE_SCHEMA), account_id::text || ':organization_vaults')
            FROM organization_vault_grants
            WHERE organization_id = NEW.organization_id AND vault_id = NEW.vault_id;
    END IF;
    RETURN NULL;
END;
$$;

CREATE TRIGGER sync_shared_insert_delete AFTER INSERT OR DELETE ON organization_vaults
FOR EACH ROW EXECUTE FUNCTION notify_shared_vault_sync();
-- Content-only writes can wake just their own vault. Access and metadata
-- updates use the broader refresh, including the previous owner.
CREATE FUNCTION notify_shared_bundle_sync() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
    suffix text := ':organization_vault:' || NEW.organization_id::text || '/' || NEW.vault_id::text;
BEGIN
    PERFORM pg_notify('reachercm_sync_' || md5(TG_TABLE_SCHEMA), NEW.owner_account_id::text || suffix);
    PERFORM pg_notify('reachercm_sync_' || md5(TG_TABLE_SCHEMA), account_id::text || suffix)
        FROM organization_vault_grants
        WHERE organization_id = NEW.organization_id AND vault_id = NEW.vault_id;
    RETURN NULL;
END;
$$;

CREATE TRIGGER sync_shared_bundle_update AFTER UPDATE OF etag ON organization_vaults
FOR EACH ROW WHEN (OLD.etag IS DISTINCT FROM NEW.etag)
EXECUTE FUNCTION notify_shared_bundle_sync();

CREATE TRIGGER sync_shared_access_update
AFTER UPDATE OF acl_version, key_epoch, rotation_required, owner_account_id, display_name ON organization_vaults
FOR EACH ROW WHEN (
    OLD.acl_version IS DISTINCT FROM NEW.acl_version OR
    OLD.key_epoch IS DISTINCT FROM NEW.key_epoch OR
    OLD.rotation_required IS DISTINCT FROM NEW.rotation_required OR
    OLD.owner_account_id IS DISTINCT FROM NEW.owner_account_id OR
    OLD.display_name IS DISTINCT FROM NEW.display_name
) EXECUTE FUNCTION notify_shared_vault_sync();

-- A former grantee needs one final access refresh, even though future
-- revisions of the vault must never be broadcast to that account.
CREATE TRIGGER sync_shared_grants AFTER INSERT OR UPDATE OR DELETE ON organization_vault_grants
FOR EACH ROW EXECUTE FUNCTION notify_account_sync('organization_vaults');
CREATE TRIGGER sync_organization_members AFTER INSERT OR UPDATE OR DELETE ON organization_members
FOR EACH ROW EXECUTE FUNCTION notify_account_sync('organization_vaults');

CREATE FUNCTION notify_organization_rename() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    PERFORM pg_notify('reachercm_sync_' || md5(TG_TABLE_SCHEMA), account_id::text || ':organization_vaults')
        FROM organization_members WHERE organization_id = NEW.id;
    RETURN NULL;
END;
$$;

CREATE TRIGGER sync_organization_rename AFTER UPDATE OF name ON organizations
FOR EACH ROW WHEN (OLD.name IS DISTINCT FROM NEW.name)
EXECUTE FUNCTION notify_organization_rename();
