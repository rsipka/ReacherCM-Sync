ALTER TABLE accounts
    ADD COLUMN pending_email text,
    ADD COLUMN email_verification_digest bytea,
    ADD COLUMN email_verification_expires_at timestamptz,
    ADD COLUMN email_verification_sent_at timestamptz;

-- Enrollment in email two-factor authentication already required a code
-- sent to this same address, and the address could not be changed afterward.
UPDATE accounts SET pending_email = email, email = NULL
WHERE email IS NOT NULL AND mfa_method <> 'email';
