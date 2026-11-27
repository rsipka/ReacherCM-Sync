CREATE TABLE backup_schedule (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    enabled boolean NOT NULL DEFAULT false,
    minute_utc integer NOT NULL DEFAULT 120 CHECK (minute_utc BETWEEN 0 AND 1439),
    keep_count integer NOT NULL DEFAULT 7 CHECK (keep_count BETWEEN 1 AND 90),
    revision bigint NOT NULL DEFAULT 0,
    next_run timestamptz,
    requested boolean NOT NULL DEFAULT false,
    worker_seen timestamptz,
    CHECK (enabled = (next_run IS NOT NULL))
);
INSERT INTO backup_schedule DEFAULT VALUES;

CREATE TABLE backup_runs (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    trigger text NOT NULL CHECK (trigger IN ('manual', 'scheduled')),
    status text NOT NULL DEFAULT 'running' CHECK (status IN ('running', 'succeeded', 'failed')),
    started_at timestamptz NOT NULL DEFAULT now(),
    finished_at timestamptz,
    filename text,
    size_bytes bigint,
    retained boolean NOT NULL DEFAULT false,
    detail text
);
CREATE UNIQUE INDEX backup_single_active ON backup_runs (status) WHERE status = 'running';
