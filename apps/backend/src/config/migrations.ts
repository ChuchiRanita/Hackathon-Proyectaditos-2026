import type Database from "better-sqlite3";

const initialSchema = `
  CREATE TABLE IF NOT EXISTS sites (
    id TEXT PRIMARY KEY NOT NULL,
    name TEXT NOT NULL CHECK (length(trim(name)) > 0),
    url TEXT NOT NULL UNIQUE,
    domain TEXT NOT NULL UNIQUE,
    environment TEXT NOT NULL CHECK (environment IN ('production', 'testing', 'development')),
    description TEXT,
    status TEXT NOT NULL CHECK (status IN ('pending_verification', 'active', 'paused', 'configuration_error')),
    verification_status TEXT NOT NULL CHECK (verification_status IN ('pending', 'verified', 'error')),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    last_scan_at TEXT
  );
  CREATE INDEX IF NOT EXISTS idx_sites_created_at ON sites (created_at DESC);
`;

const updatedSitesSchema = `
  CREATE TABLE sites_new (
    id TEXT PRIMARY KEY NOT NULL,
    name TEXT NOT NULL CHECK (length(trim(name)) > 0),
    url TEXT NOT NULL UNIQUE,
    domain TEXT NOT NULL UNIQUE,
    environment TEXT NOT NULL CHECK (environment IN ('production', 'testing', 'development')),
    description TEXT,
    status TEXT NOT NULL CHECK (status IN ('pending_verification', 'active', 'paused', 'configuration_error', 'demo_only')),
    verification_status TEXT NOT NULL CHECK (verification_status IN ('pending', 'verified', 'error')),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    last_scan_at TEXT,
    verified_at TEXT,
    verification_method TEXT CHECK (verification_method IS NULL OR verification_method = 'dns_txt'),
    verified_hostname TEXT
  );
`;

function migrateSitesSchema(database: Database.Database): void {
  const columns = new Set(
    (database.prepare("PRAGMA table_info(sites)").all() as Array<{ name: string }>)
      .map((column) => column.name)
  );

  if (!columns.has("verified_at")) {
    database.exec("ALTER TABLE sites ADD COLUMN verified_at TEXT");
  }
  if (!columns.has("verification_method")) {
    database.exec(
      "ALTER TABLE sites ADD COLUMN verification_method TEXT CHECK (verification_method IS NULL OR verification_method = 'dns_txt')"
    );
  }
  if (!columns.has("verified_hostname")) {
    database.exec("ALTER TABLE sites ADD COLUMN verified_hostname TEXT");
  }

  const schema = database
    .prepare("SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'sites'")
    .get() as { sql: string } | undefined;

  if (!schema?.sql.includes("'demo_only'")) {
    database.exec(updatedSitesSchema);
    database.exec(`
      INSERT INTO sites_new (
        id, name, url, domain, environment, description, status,
        verification_status, created_at, updated_at, last_scan_at,
        verified_at, verification_method, verified_hostname
      )
      SELECT
        id, name, url, domain, environment, description, status,
        verification_status, created_at, updated_at, last_scan_at,
        verified_at, verification_method, verified_hostname
      FROM sites;
      DROP TABLE sites;
      ALTER TABLE sites_new RENAME TO sites;
    `);
  }

  database.exec(`
    CREATE INDEX IF NOT EXISTS idx_sites_created_at ON sites (created_at DESC);
    CREATE TABLE IF NOT EXISTS site_verification_challenges (
      id TEXT PRIMARY KEY NOT NULL,
      site_id TEXT NOT NULL UNIQUE REFERENCES sites(id) ON DELETE CASCADE,
      token_hash TEXT NOT NULL CHECK (length(token_hash) = 64),
      hostname TEXT NOT NULL,
      created_at TEXT NOT NULL,
      expires_at TEXT NOT NULL,
      attempts INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0)
    );
    CREATE INDEX IF NOT EXISTS idx_site_verification_challenges_expires_at
      ON site_verification_challenges (expires_at);
  `);
}

function resetUnprovenVerification(database: Database.Database): void {
  database.exec(`
    UPDATE sites
    SET status = CASE
          WHEN status IN ('active', 'configuration_error') THEN 'pending_verification'
          ELSE status
        END,
        verification_status = 'pending',
        verified_at = NULL,
        verification_method = NULL,
        verified_hostname = NULL
    WHERE (
      status = 'active' AND NOT (
        verification_status = 'verified' AND
        verification_method = 'dns_txt' AND
        verified_at IS NOT NULL AND
        verified_hostname = domain
      )
    ) OR (
      verification_status = 'verified' AND (
        verified_at IS NULL OR
        verification_method IS NULL OR
        verification_method != 'dns_txt' OR
        verified_hostname IS NULL OR
        verified_hostname != domain
      )
    );
  `);
}

function addTelemetrySchema(database: Database.Database): void {
  database.exec(`
    CREATE TABLE site_integrations (
      id TEXT PRIMARY KEY NOT NULL,
      site_id TEXT NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
      integration_type TEXT NOT NULL CHECK (integration_type IN ('node_express', 'node_http')),
      credential_hash TEXT NOT NULL CHECK (length(credential_hash) = 64),
      credential_prefix TEXT NOT NULL,
      status TEXT NOT NULL CHECK (status IN ('pending_installation', 'connected', 'inactive', 'revoked', 'error')),
      agent_version TEXT,
      created_at TEXT NOT NULL,
      last_seen_at TEXT,
      revoked_at TEXT,
      UNIQUE(id, site_id)
    );
    CREATE UNIQUE INDEX idx_site_integrations_active_type
      ON site_integrations(site_id, integration_type)
      WHERE status != 'revoked';
    CREATE INDEX idx_site_integrations_site_id
      ON site_integrations(site_id, created_at DESC);
    CREATE INDEX idx_site_integrations_credential_prefix
      ON site_integrations(credential_prefix);

    CREATE TABLE telemetry_events (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      site_id TEXT NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
      integration_id TEXT NOT NULL,
      event_id TEXT NOT NULL,
      event_type TEXT NOT NULL,
      timestamp TEXT NOT NULL,
      http_method TEXT NOT NULL,
      route TEXT NOT NULL,
      status_code INTEGER NOT NULL,
      duration_ms REAL NOT NULL,
      response_size INTEGER NOT NULL,
      source_ip_hash TEXT,
      source_ip_masked TEXT,
      user_agent TEXT,
      received_at TEXT NOT NULL,
      UNIQUE(integration_id, event_id),
      FOREIGN KEY (integration_id, site_id)
        REFERENCES site_integrations(id, site_id) ON DELETE CASCADE
    );
    CREATE INDEX idx_telemetry_events_site_received
      ON telemetry_events(site_id, received_at DESC);
    CREATE INDEX idx_telemetry_events_site_status
      ON telemetry_events(site_id, status_code, received_at DESC);
    CREATE INDEX idx_telemetry_events_site_method
      ON telemetry_events(site_id, http_method, received_at DESC);
    CREATE INDEX idx_telemetry_events_site_duration
      ON telemetry_events(site_id, duration_ms, received_at DESC);
    CREATE INDEX idx_telemetry_events_integration_event
      ON telemetry_events(integration_id, event_id);
  `);
}

function addTelemetrySourceIpKind(database: Database.Database): void {
  const columns = new Set(
    (database.prepare("PRAGMA table_info(telemetry_events)").all() as Array<{ name: string }>)
      .map((column) => column.name)
  );
  if (!columns.has("source_ip_kind")) {
    database.exec(`
      ALTER TABLE telemetry_events
      ADD COLUMN source_ip_kind TEXT NOT NULL DEFAULT 'unknown'
      CHECK (source_ip_kind IN ('client_verified', 'proxy_observed', 'unknown'))
    `);
  }
}

function addTelemetrySource(database: Database.Database): void {
  const columns = new Set(
    (database.prepare("PRAGMA table_info(telemetry_events)").all() as Array<{ name: string }>)
      .map((column) => column.name)
  );
  if (!columns.has("source")) {
    database.exec(`
      ALTER TABLE telemetry_events
      ADD COLUMN source TEXT NOT NULL DEFAULT 'application_agent'
      CHECK (source IN ('application_agent', 'reverse_proxy', 'container_log'))
    `);
  }
}

function addMonitoringAndSecuritySchema(database: Database.Database): void {
  database.exec(`
    CREATE TABLE site_monitor_state (
      site_id TEXT PRIMARY KEY NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
      last_checked_at TEXT,
      last_manual_check_at TEXT,
      next_check_at TEXT,
      auto_suspended_until TEXT,
      updated_at TEXT NOT NULL
    );
    CREATE INDEX idx_site_monitor_state_next_check
      ON site_monitor_state(next_check_at, auto_suspended_until);

    CREATE TABLE site_monitor_checks (
      id TEXT PRIMARY KEY NOT NULL,
      site_id TEXT NOT NULL,
      checked_at TEXT NOT NULL,
      trigger TEXT NOT NULL CHECK (trigger IN ('scheduled', 'manual')),
      available INTEGER NOT NULL CHECK (available IN (0, 1)),
      http_status INTEGER,
      response_time_ms REAL,
      https_valid INTEGER CHECK (https_valid IS NULL OR https_valid IN (0, 1)),
      certificate_expires_at TEXT,
      missing_headers_json TEXT NOT NULL,
      dns_json TEXT NOT NULL,
      redirect_chain_json TEXT NOT NULL,
      error_code TEXT,
      summary_json TEXT NOT NULL
    );
    CREATE INDEX idx_site_monitor_checks_site_time
      ON site_monitor_checks(site_id, checked_at DESC);
    CREATE INDEX idx_site_monitor_checks_availability
      ON site_monitor_checks(site_id, available, checked_at DESC);

    CREATE TABLE security_incidents (
      id TEXT PRIMARY KEY NOT NULL,
      site_id TEXT NOT NULL,
      site_name TEXT NOT NULL,
      title TEXT NOT NULL,
      description TEXT NOT NULL,
      impact_potential TEXT NOT NULL,
      attack_type TEXT NOT NULL,
      rule_id TEXT NOT NULL,
      fingerprint TEXT NOT NULL,
      severity TEXT NOT NULL CHECK (severity IN ('informational', 'low', 'medium', 'high', 'critical')),
      confidence INTEGER NOT NULL CHECK (confidence BETWEEN 0 AND 100),
      source TEXT NOT NULL CHECK (source IN ('external_monitor', 'simulation')),
      simulated INTEGER NOT NULL CHECK (simulated IN (0, 1)),
      status TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'acknowledged', 'resolved')),
      first_seen_at TEXT NOT NULL,
      last_seen_at TEXT NOT NULL,
      event_count INTEGER NOT NULL DEFAULT 0 CHECK (event_count >= 0),
      evidence_json TEXT NOT NULL,
      recommended_mitigation TEXT NOT NULL,
      mitigation_status TEXT NOT NULL DEFAULT 'recommended',
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL,
      CHECK (
        (source = 'external_monitor' AND simulated = 0) OR
        (source = 'simulation' AND simulated = 1)
      )
    );
    CREATE INDEX idx_security_incidents_site_time
      ON security_incidents(site_id, first_seen_at DESC);
    CREATE INDEX idx_security_incidents_severity
      ON security_incidents(severity, first_seen_at DESC);
    CREATE INDEX idx_security_incidents_simulated
      ON security_incidents(simulated, first_seen_at DESC);
    CREATE INDEX idx_security_incidents_status
      ON security_incidents(status, updated_at DESC);
    CREATE UNIQUE INDEX idx_security_incidents_active_fingerprint
      ON security_incidents(site_id, fingerprint, source)
      WHERE status != 'resolved';

    CREATE TABLE security_events (
      id TEXT PRIMARY KEY NOT NULL,
      site_id TEXT NOT NULL,
      event_type TEXT NOT NULL,
      timestamp TEXT NOT NULL,
      source TEXT NOT NULL CHECK (source IN ('external_monitor', 'simulation')),
      simulated INTEGER NOT NULL CHECK (simulated IN (0, 1)),
      severity TEXT NOT NULL CHECK (severity IN ('informational', 'low', 'medium', 'high', 'critical')),
      evidence_json TEXT NOT NULL,
      event_group_id TEXT REFERENCES security_incidents(id) ON DELETE SET NULL,
      created_at TEXT NOT NULL,
      CHECK (
        (source = 'external_monitor' AND simulated = 0) OR
        (source = 'simulation' AND simulated = 1)
      )
    );
    CREATE INDEX idx_security_events_site_timestamp
      ON security_events(site_id, timestamp DESC);
    CREATE INDEX idx_security_events_type
      ON security_events(event_type, timestamp DESC);
    CREATE INDEX idx_security_events_severity
      ON security_events(severity, timestamp DESC);
    CREATE INDEX idx_security_events_simulated
      ON security_events(simulated, timestamp DESC);
    CREATE INDEX idx_security_events_incident
      ON security_events(event_group_id, timestamp);
    CREATE INDEX idx_security_events_detection_window
      ON security_events(site_id, source, simulated, timestamp);
  `);
}

export function runMigrations(database: Database.Database): void {
  database.exec(`
    CREATE TABLE IF NOT EXISTS schema_migrations (
      version INTEGER PRIMARY KEY NOT NULL,
      applied_at TEXT NOT NULL
    );
  `);

  const migrations = [
    { version: 1, up: (db: Database.Database) => db.exec(initialSchema) },
    { version: 2, up: migrateSitesSchema },
    { version: 3, up: resetUnprovenVerification },
    { version: 4, up: addTelemetrySchema },
    { version: 5, up: addTelemetrySourceIpKind },
    { version: 6, up: addTelemetrySource },
    { version: 7, up: addMonitoringAndSecuritySchema }
  ];

  for (const migration of migrations) {
    const applied = database
      .prepare("SELECT 1 FROM schema_migrations WHERE version = ?")
      .get(migration.version);

    if (applied) continue;

    database.transaction(() => {
      migration.up(database);
      database
        .prepare("INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)")
        .run(migration.version, new Date().toISOString());
    }).immediate();
  }
}
