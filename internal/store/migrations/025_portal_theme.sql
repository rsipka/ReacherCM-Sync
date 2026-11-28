ALTER TABLE accounts ADD COLUMN portal_theme text NOT NULL DEFAULT 'system'
    CHECK (portal_theme IN ('system', 'dark', 'light'));
