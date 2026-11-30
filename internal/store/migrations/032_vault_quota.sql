ALTER TABLE accounts ADD COLUMN vault_quota_bytes bigint NOT NULL DEFAULT 1073741824 CHECK (vault_quota_bytes >= 0);
