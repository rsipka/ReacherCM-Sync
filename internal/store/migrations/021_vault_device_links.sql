ALTER TABLE device_authorizations ADD COLUMN mobile_denied boolean NOT NULL DEFAULT false;

CREATE TABLE vault_device_links (
    id text PRIMARY KEY,
    recipient text NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    approver text REFERENCES devices(id) ON DELETE CASCADE,
    commitment text NOT NULL,
    sender_key text,
    recipient_key text,
    ciphertext text,
    expires_at timestamptz NOT NULL,
    UNIQUE (recipient),
    CHECK (recipient <> approver)
);

CREATE INDEX vault_device_links_expiry ON vault_device_links (expires_at);
