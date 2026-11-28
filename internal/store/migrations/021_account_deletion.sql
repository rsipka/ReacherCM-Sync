CREATE TABLE account_deletions (
    username text PRIMARY KEY,
    actor text NOT NULL,
    suspended_at timestamptz NOT NULL,
    deleted_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

-- Reserve deleted account names, including for organization invite signups.
CREATE FUNCTION reject_deleted_username() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF EXISTS (SELECT 1 FROM account_deletions WHERE username = NEW.username) THEN
        RAISE unique_violation USING MESSAGE = 'username is reserved';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER reject_deleted_username
AFTER INSERT OR UPDATE OF username ON accounts
FOR EACH ROW EXECUTE FUNCTION reject_deleted_username();
