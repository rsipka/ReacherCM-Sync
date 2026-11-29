ALTER TABLE account_grants
    ADD COLUMN email_delivery boolean NOT NULL DEFAULT false
        CHECK (NOT email_delivery OR purpose = 'reset');

CREATE UNIQUE INDEX accounts_email_verification_lookup
    ON accounts (email_verification_digest)
    WHERE email_verification_digest IS NOT NULL;
