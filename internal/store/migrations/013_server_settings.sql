CREATE TABLE server_settings (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    revision bigint NOT NULL DEFAULT 0,
    config bytea NOT NULL DEFAULT ''::bytea
);
INSERT INTO server_settings DEFAULT VALUES;
