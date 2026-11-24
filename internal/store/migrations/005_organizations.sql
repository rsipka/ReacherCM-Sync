CREATE TABLE organizations (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    name text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE organization_members (
    organization_id uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    account_id bigint NOT NULL REFERENCES accounts(id) ON DELETE RESTRICT,
    role text NOT NULL CHECK (role IN ('owner', 'admin', 'member')),
    PRIMARY KEY (organization_id, account_id)
);

CREATE UNIQUE INDEX organization_owner ON organization_members(organization_id) WHERE role = 'owner';
CREATE INDEX organization_members_account ON organization_members(account_id);

CREATE TABLE organization_invites (
    token_digest bytea PRIMARY KEY,
    organization_id uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    username text NOT NULL,
    expires_at timestamptz NOT NULL,
    UNIQUE (organization_id, username)
);

CREATE TABLE organization_vaults (
    organization_id uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    vault_id uuid NOT NULL,
    owner_account_id bigint NOT NULL,
    owner_wrapped_key text,
    etag text,
    bundle bytea,
    PRIMARY KEY (organization_id, vault_id),
    FOREIGN KEY (organization_id, owner_account_id)
        REFERENCES organization_members(organization_id, account_id) ON DELETE RESTRICT,
    CHECK ((etag IS NULL) = (bundle IS NULL))
);

CREATE TABLE organization_vault_grants (
    organization_id uuid NOT NULL,
    vault_id uuid NOT NULL,
    account_id bigint NOT NULL,
    role text NOT NULL CHECK (role IN ('editor', 'viewer')),
    wrapped_key text NOT NULL,
    PRIMARY KEY (organization_id, vault_id, account_id),
    FOREIGN KEY (organization_id, vault_id)
        REFERENCES organization_vaults(organization_id, vault_id) ON DELETE CASCADE,
    FOREIGN KEY (organization_id, account_id)
        REFERENCES organization_members(organization_id, account_id) ON DELETE CASCADE
);
