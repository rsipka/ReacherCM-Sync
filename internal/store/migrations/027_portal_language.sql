ALTER TABLE accounts ADD COLUMN portal_language text NOT NULL DEFAULT 'auto'
    CHECK (portal_language IN ('auto', 'en', 'cs', 'de', 'es', 'fr', 'el', 'it', 'bg', 'ru', 'zh'));
