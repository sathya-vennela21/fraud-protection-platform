-- Day 1 PostgreSQL foundation: UEM v1.0, no detection/correlation yet.
-- Run in a fresh local/dev database as a migration owner.
BEGIN;

CREATE SCHEMA fraud;
REVOKE ALL ON SCHEMA fraud FROM PUBLIC;

-- Trusted server sets the owner scope transaction-locally after authentication.
-- Never grant direct client access based on this setting; clients with SQL access
-- could set it themselves. Supabase direct-client policies need auth.uid() later.
CREATE FUNCTION fraud.current_owner() RETURNS uuid
LANGUAGE sql STABLE
SET search_path = pg_catalog
AS $$ SELECT NULLIF(current_setting('app.owner_id', true), '')::uuid $$;
REVOKE ALL ON FUNCTION fraud.current_owner() FROM PUBLIC;

CREATE TABLE fraud.events (
    owner_id uuid NOT NULL,
    event_id uuid NOT NULL,
    schema_version text NOT NULL DEFAULT '1.0' CHECK (schema_version = '1.0'),
    event_type text NOT NULL CHECK (event_type IN ('web','sms','call','email','transaction','notification')),
    source jsonb NOT NULL CHECK (
        jsonb_typeof(source) = 'object' AND source ? 'channel'
        AND source->>'channel' IS NOT NULL AND source->>'channel' = event_type
    ),
    occurred_at timestamptz NOT NULL,
    occurrence_offset text NOT NULL CHECK (occurrence_offset ~ '^[+-]([01][0-9]|2[0-3])[0-5][0-9]$'),
    captured_at timestamptz,
    ingested_at timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP,
    context jsonb NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(context) = 'object'),
    collection_method text NOT NULL CHECK (collection_method IN ('manual_report','synthetic_fixture')),
    verification_status text NOT NULL DEFAULT 'unverified' CHECK (verification_status = 'unverified'),
    consent_to_store boolean NOT NULL CHECK (consent_to_store IS TRUE),
    risk_score double precision CHECK (risk_score IS NULL),
    incident_id uuid CHECK (incident_id IS NULL),
    PRIMARY KEY (owner_id, event_id)
);
CREATE INDEX ix_events_owner_occurred ON fraud.events (owner_id, occurred_at DESC, event_id);
CREATE INDEX ix_events_owner_channel_occurred ON fraud.events (owner_id, event_type, occurred_at DESC);
CREATE INDEX ix_events_owner_ingested ON fraud.events (owner_id, ingested_at DESC);

CREATE TABLE fraud.network_observations (
    owner_id uuid NOT NULL,
    event_id uuid NOT NULL,
    ordinal integer NOT NULL CHECK (ordinal >= 0 AND ordinal < 30),
    role text NOT NULL CHECK (role IN ('website_host','mail_relay','reported_source','reported_destination')),
    ip inet NOT NULL CHECK (masklen(ip) = CASE family(ip) WHEN 4 THEN 32 WHEN 6 THEN 128 END),
    port integer CHECK (port BETWEEN 1 AND 65535),
    protocol text NOT NULL DEFAULT 'unknown' CHECK (protocol IN ('tcp','udp','http','https','smtp','unknown')),
    observed_at timestamptz,
    origin text NOT NULL CHECK (origin IN ('user_report','supplied_header','supplied_dns_record','synthetic_fixture')),
    PRIMARY KEY (owner_id, event_id, ordinal),
    FOREIGN KEY (owner_id, event_id) REFERENCES fraud.events (owner_id, event_id) ON DELETE CASCADE
);
CREATE INDEX ix_network_owner_ip_role ON fraud.network_observations (owner_id, ip, role);

CREATE TABLE fraud.indicators (
    owner_id uuid NOT NULL,
    event_id uuid NOT NULL,
    ordinal integer NOT NULL CHECK (ordinal >= 0),
    kind text NOT NULL CHECK (kind IN ('url_origin','domain','phone','sender_id','email','ip','organisation','merchant','app_package')),
    value text NOT NULL CHECK (char_length(value) BETWEEN 1 AND 2048),
    field_path text NOT NULL CHECK (char_length(field_path) BETWEEN 1 AND 200),
    provenance text NOT NULL CHECK (provenance IN ('reported','derived_from_report')),
    role text,
    PRIMARY KEY (owner_id, event_id, ordinal),
    FOREIGN KEY (owner_id, event_id) REFERENCES fraud.events (owner_id, event_id) ON DELETE CASCADE
);
CREATE INDEX ix_indicators_owner_entity ON fraud.indicators (owner_id, kind, value);

-- Owner isolation is fail-closed for a non-superuser, non-BYPASSRLS service role.
-- The application still needs verified authentication and per-transaction scope.
ALTER TABLE fraud.events ENABLE ROW LEVEL SECURITY;
ALTER TABLE fraud.events FORCE ROW LEVEL SECURITY;
CREATE POLICY events_owner ON fraud.events USING (owner_id = fraud.current_owner()) WITH CHECK (owner_id = fraud.current_owner());
ALTER TABLE fraud.network_observations ENABLE ROW LEVEL SECURITY;
ALTER TABLE fraud.network_observations FORCE ROW LEVEL SECURITY;
CREATE POLICY network_owner ON fraud.network_observations USING (owner_id = fraud.current_owner()) WITH CHECK (owner_id = fraud.current_owner());
ALTER TABLE fraud.indicators ENABLE ROW LEVEL SECURITY;
ALTER TABLE fraud.indicators FORCE ROW LEVEL SECURITY;
CREATE POLICY indicators_owner ON fraud.indicators USING (owner_id = fraud.current_owner()) WITH CHECK (owner_id = fraud.current_owner());

-- No application role or client grants by default.
REVOKE ALL ON ALL TABLES IN SCHEMA fraud FROM PUBLIC;
COMMIT;
