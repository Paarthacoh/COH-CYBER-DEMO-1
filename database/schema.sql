CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE TABLE IF NOT EXISTS workspaces (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name TEXT NOT NULL,
    slug TEXT NOT NULL UNIQUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

INSERT INTO workspaces (name, slug) VALUES ('Sentinel Intel', 'default')
ON CONFLICT (slug) DO NOTHING;

CREATE TABLE IF NOT EXISTS users (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    email TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS workspace_memberships (
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    workspace_id UUID NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
    role TEXT NOT NULL CHECK (role IN ('owner', 'admin', 'analyst', 'viewer')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (user_id, workspace_id)
);

CREATE TABLE IF NOT EXISTS auth_sessions (
    token_hash TEXT PRIMARY KEY,
    user_id UUID NOT NULL,
    workspace_id UUID NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    FOREIGN KEY (user_id, workspace_id) REFERENCES workspace_memberships(user_id, workspace_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS auth_sessions_expiry_idx ON auth_sessions (expires_at);

CREATE TABLE IF NOT EXISTS indicators (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    workspace_id UUID NOT NULL REFERENCES workspaces(id),
    value TEXT NOT NULL,
    kind TEXT NOT NULL CHECK (kind IN ('domain', 'ipv4', 'ipv6', 'url', 'sha256', 'sha1', 'md5')),
    source TEXT NOT NULL DEFAULT 'analyst',
    confidence SMALLINT NOT NULL DEFAULT 50 CHECK (confidence BETWEEN 0 AND 100),
    first_seen TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen TIMESTAMPTZ NOT NULL DEFAULT now(),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
    CONSTRAINT indicators_workspace_value_kind_key UNIQUE (workspace_id, value, kind)
);

ALTER TABLE indicators ADD COLUMN IF NOT EXISTS workspace_id UUID REFERENCES workspaces(id);
UPDATE indicators SET workspace_id = (SELECT id FROM workspaces WHERE slug = 'default') WHERE workspace_id IS NULL;
ALTER TABLE indicators ALTER COLUMN workspace_id SET NOT NULL;
ALTER TABLE indicators DROP CONSTRAINT IF EXISTS indicators_value_kind_key;
DO $$ BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'indicators_workspace_value_kind_key') THEN
        ALTER TABLE indicators ADD CONSTRAINT indicators_workspace_value_kind_key UNIQUE (workspace_id, value, kind);
    END IF;
END $$;

CREATE INDEX IF NOT EXISTS indicators_kind_created_idx ON indicators (kind, created_at DESC);
CREATE INDEX IF NOT EXISTS indicators_metadata_idx ON indicators USING GIN (metadata);

CREATE TABLE IF NOT EXISTS assets (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    workspace_id UUID NOT NULL REFERENCES workspaces(id),
    name TEXT NOT NULL,
    vendor TEXT NOT NULL,
    product TEXT NOT NULL,
    version TEXT NOT NULL DEFAULT '',
    website_url TEXT NOT NULL DEFAULT '',
    environment TEXT NOT NULL DEFAULT 'other' CHECK (environment IN ('production', 'staging', 'development', 'other')),
    notes TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

ALTER TABLE assets ADD COLUMN IF NOT EXISTS website_url TEXT NOT NULL DEFAULT '';
ALTER TABLE assets ADD COLUMN IF NOT EXISTS workspace_id UUID REFERENCES workspaces(id);
UPDATE assets SET workspace_id = (SELECT id FROM workspaces WHERE slug = 'default') WHERE workspace_id IS NULL;
ALTER TABLE assets ALTER COLUMN workspace_id SET NOT NULL;

CREATE INDEX IF NOT EXISTS assets_vendor_product_idx ON assets (lower(vendor), lower(product));

CREATE TABLE IF NOT EXISTS findings (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    title TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    severity TEXT NOT NULL CHECK (severity IN ('critical', 'high', 'medium', 'low', 'info')),
    source TEXT NOT NULL,
    external_id TEXT,
    observed_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    reference_urls JSONB NOT NULL DEFAULT '[]'::jsonb,
    metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (source, external_id)
);

CREATE INDEX IF NOT EXISTS findings_observed_idx ON findings (observed_at DESC);
CREATE INDEX IF NOT EXISTS findings_severity_idx ON findings (severity, observed_at DESC);

CREATE TABLE IF NOT EXISTS investigations (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    workspace_id UUID NOT NULL REFERENCES workspaces(id),
    asset_id UUID NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
    finding_id UUID NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    status TEXT NOT NULL DEFAULT 'new' CHECK (status IN ('new', 'investigating', 'applicable', 'not_affected', 'mitigated', 'closed')),
    notes TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (asset_id, finding_id)
);

ALTER TABLE investigations ADD COLUMN IF NOT EXISTS workspace_id UUID REFERENCES workspaces(id);
UPDATE investigations AS i SET workspace_id = a.workspace_id FROM assets AS a
WHERE i.asset_id = a.id AND i.workspace_id IS NULL;
ALTER TABLE investigations ALTER COLUMN workspace_id SET NOT NULL;

CREATE INDEX IF NOT EXISTS investigations_status_updated_idx ON investigations (status, updated_at DESC);

CREATE TABLE IF NOT EXISTS url_investigations (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    workspace_id UUID NOT NULL REFERENCES workspaces(id),
    indicator_id UUID NOT NULL UNIQUE REFERENCES indicators(id) ON DELETE CASCADE,
    asset_id UUID REFERENCES assets(id) ON DELETE SET NULL,
    status TEXT NOT NULL DEFAULT 'new' CHECK (status IN ('new', 'investigating', 'suspicious', 'no_issue_found', 'mitigated', 'closed')),
    notes TEXT NOT NULL DEFAULT '',
    evidence JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

ALTER TABLE url_investigations ADD COLUMN IF NOT EXISTS workspace_id UUID REFERENCES workspaces(id);
UPDATE url_investigations AS ui SET workspace_id = ind.workspace_id FROM indicators AS ind
WHERE ui.indicator_id = ind.id AND ui.workspace_id IS NULL;
ALTER TABLE url_investigations ALTER COLUMN workspace_id SET NOT NULL;

CREATE INDEX IF NOT EXISTS url_investigations_status_updated_idx ON url_investigations (status, updated_at DESC);

CREATE TABLE IF NOT EXISTS url_investigation_evidence (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    investigation_id UUID NOT NULL REFERENCES url_investigations(id) ON DELETE CASCADE,
    evidence JSONB NOT NULL,
    assessed_at TIMESTAMPTZ NOT NULL,
    recorded_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (investigation_id, assessed_at)
);

CREATE INDEX IF NOT EXISTS url_investigation_evidence_case_time_idx
    ON url_investigation_evidence (investigation_id, assessed_at DESC);

INSERT INTO url_investigation_evidence (investigation_id, evidence, assessed_at, recorded_at)
SELECT id, evidence,
       COALESCE(NULLIF(evidence->>'checkedAt', '')::timestamptz, created_at), created_at
FROM url_investigations
ON CONFLICT (investigation_id, assessed_at) DO NOTHING;

CREATE TABLE IF NOT EXISTS audit_events (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    workspace_id UUID REFERENCES workspaces(id),
    actor TEXT NOT NULL DEFAULT 'system',
    action TEXT NOT NULL,
    target TEXT,
    outcome TEXT NOT NULL DEFAULT 'success',
    details JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

ALTER TABLE audit_events ADD COLUMN IF NOT EXISTS workspace_id UUID REFERENCES workspaces(id);

CREATE INDEX IF NOT EXISTS audit_events_created_idx ON audit_events (created_at DESC);
CREATE INDEX IF NOT EXISTS audit_events_target_created_idx ON audit_events (target, created_at DESC);
