-- Wake the account's other devices when one asks for vault access, so a
-- device that can approve shows the request without waiting for its poll.
CREATE FUNCTION notify_vault_device_link() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    PERFORM pg_notify('reachercm_sync_' || md5(TG_TABLE_SCHEMA), d.account_id::text || ':device_links')
        FROM devices d WHERE d.id = NEW.recipient;
    RETURN NULL;
END;
$$;

CREATE TRIGGER sync_vault_device_link_insert AFTER INSERT ON vault_device_links
FOR EACH ROW EXECUTE FUNCTION notify_vault_device_link();
