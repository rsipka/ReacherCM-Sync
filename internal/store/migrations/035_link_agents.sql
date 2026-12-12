-- Reacher Link agents carry connections into an organization's networks.
CREATE TABLE link_agents (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    name text NOT NULL,
    mode text NOT NULL CHECK (mode IN ('host', 'gateway')),
    access text NOT NULL DEFAULT 'members' CHECK (access IN ('members', 'admins', 'listed')),
    allow_list text NOT NULL DEFAULT '',
    agent_networks text NOT NULL DEFAULT '',
    public_key bytea CHECK (public_key IS NULL OR length(public_key) = 32),
    token_digest bytea UNIQUE,
    enroll_digest bytea UNIQUE,
    enroll_expires_at timestamptz,
    hostname text NOT NULL DEFAULT '',
    version text NOT NULL DEFAULT '',
    platform text NOT NULL DEFAULT '',
    last_address text NOT NULL DEFAULT '',
    enrolled_at timestamptz,
    last_seen_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (organization_id, name),
    CHECK ((token_digest IS NULL) = (public_key IS NULL))
);

CREATE INDEX link_agents_organization ON link_agents (organization_id);

CREATE TABLE link_agent_members (
    agent_id uuid NOT NULL REFERENCES link_agents(id) ON DELETE CASCADE,
    organization_id uuid NOT NULL,
    account_id bigint NOT NULL,
    PRIMARY KEY (agent_id, account_id),
    FOREIGN KEY (organization_id, account_id)
        REFERENCES organization_members(organization_id, account_id) ON DELETE CASCADE
);
