ALTER TABLE terminal_history_records ADD COLUMN anchor text NOT NULL
    DEFAULT replace(gen_random_uuid()::text, '-', '');
ALTER TABLE terminal_history_records ALTER COLUMN anchor DROP DEFAULT;
