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
    { version: 3, up: resetUnprovenVerification }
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
