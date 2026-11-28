ALTER TABLE accounts
    ADD COLUMN mfa_method text NOT NULL DEFAULT '' CHECK (mfa_method IN ('', 'totp', 'email')),
    ADD COLUMN mfa_secret bytea,
    ADD COLUMN mfa_last_step bigint NOT NULL DEFAULT -1,
    ADD COLUMN mfa_attempts integer NOT NULL DEFAULT 0,
    ADD COLUMN mfa_attempt_window timestamptz,
    ADD COLUMN mfa_email_sent timestamptz,
    ADD CHECK ((mfa_method = 'totp') = (mfa_secret IS NOT NULL)),
    ADD CHECK (mfa_method <> 'email' OR email IS NOT NULL);

ALTER TABLE browser_sessions
    ADD COLUMN primary_at timestamptz,
    ADD COLUMN mfa_verified text NOT NULL DEFAULT '' CHECK (mfa_verified IN ('', 'totp', 'email')),
    ADD COLUMN mfa_challenge text NOT NULL DEFAULT '' CHECK (mfa_challenge IN ('', 'totp', 'email')),
    ADD COLUMN mfa_challenge_secret bytea,
    ADD COLUMN mfa_challenge_email text,
    ADD COLUMN mfa_challenge_expires timestamptz;

CREATE TABLE mfa_recovery_codes (
    account_id bigint NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    code_digest bytea NOT NULL,
    PRIMARY KEY (account_id, code_digest)
);
