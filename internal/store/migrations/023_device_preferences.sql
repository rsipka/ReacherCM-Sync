ALTER TABLE devices
    ADD COLUMN preference_report jsonb,
    ADD COLUMN preference_reported_at timestamptz;
