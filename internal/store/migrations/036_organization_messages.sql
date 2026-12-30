-- Messages from an organization's owner or admins to its members' apps.
-- Without until_day a message stays until it is removed. A persistent
-- message appears at every app start, others once per account.
CREATE TABLE organization_messages (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    title text NOT NULL,
    body text NOT NULL DEFAULT '',
    persistent boolean NOT NULL DEFAULT false,
    until_day date,
    author text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX organization_messages_recent ON organization_messages (organization_id, created_at DESC);

CREATE TABLE organization_message_receipts (
    message_id uuid NOT NULL REFERENCES organization_messages(id) ON DELETE CASCADE,
    account_id bigint NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    PRIMARY KEY (message_id, account_id)
);

CREATE INDEX organization_message_receipts_account ON organization_message_receipts (account_id);
