CREATE TABLE vault_device_receipts (
    device_id text NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    organization_id uuid REFERENCES organizations(id) ON DELETE CASCADE,
    vault_id uuid NOT NULL,
    revision text NOT NULL,
    reported_at timestamptz NOT NULL,
    UNIQUE NULLS NOT DISTINCT (device_id, organization_id, vault_id)
);
