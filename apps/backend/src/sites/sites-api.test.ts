import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { once } from "node:events";
import { createServer } from "node:http";
import { after, before, test } from "node:test";
import Database from "better-sqlite3";
import type { Server } from "node:http";
import { exportJWK, generateKeyPair, SignJWT } from "jose";
import type { Site, SiteStats } from "./site-types";

let server: Server;
let authServer: Server;
let baseUrl: string;
let adminToken: string;
let citizenToken: string;
let testPrivateKey: Awaited<ReturnType<typeof generateKeyPair>>["privateKey"];
let closeDatabase: () => void;
let testDatabase: typeof import("../config/database")["database"];
let createVerificationService: typeof import("./verification-service")["createVerificationService"];
let createDemoService: typeof import("./demo-service")["createDemoService"];
let readDemoConfig: typeof import("./demo-service")["readDemoConfig"];
let runMigrations: typeof import("../config/migrations")["runMigrations"];

before(async () => {
  process.env.SQLITE_DATABASE_PATH = ":memory:";
  process.env.FIREBASE_PROJECT_ID = "qro-sentinel-test";
  process.env.ADMIN_EMAILS = "admin@queretaro.gob.mx";
  process.env.ADMIN_DOMAINS = "queretaro.gob.mx";

  const keyPair = await generateKeyPair("RS256");
  testPrivateKey = keyPair.privateKey;
  const publicJwk = await exportJWK(keyPair.publicKey);
  publicJwk.kid = "test-firebase-key";
  publicJwk.use = "sig";
  publicJwk.alg = "RS256";

  authServer = createServer((_request, response) => {
    response.setHeader("Content-Type", "application/json");
    response.end(JSON.stringify({ keys: [publicJwk] }));
  });
  authServer.listen(0, "127.0.0.1");
  await once(authServer, "listening");
  const authAddress = authServer.address();
  assert(authAddress && typeof authAddress !== "string");
  process.env.FIREBASE_AUTH_JWKS_URL =
    `http://127.0.0.1:${authAddress.port}/.well-known/jwks.json`;

  const [{ app }, databaseModule, verificationModule, demoModule, migrationModule] = await Promise.all([
    import("../app.js"),
    import("../config/database.js"),
    import("./verification-service.js"),
    import("./demo-service.js"),
    import("../config/migrations.js")
  ]);
  testDatabase = databaseModule.database;
  createVerificationService = verificationModule.createVerificationService;
  createDemoService = demoModule.createDemoService;
  readDemoConfig = demoModule.readDemoConfig;
  runMigrations = migrationModule.runMigrations;
  closeDatabase = () => testDatabase.close();
  server = app.listen(0);
  await once(server, "listening");

  const address = server.address();
  assert(address && typeof address !== "string");
  baseUrl = `http://127.0.0.1:${address.port}`;

  adminToken = await createIdToken("admin@queretaro.gob.mx");
  citizenToken = await createIdToken("ciudadano@example.com");
});

after(async () => {
  await new Promise<void>((resolve, reject) => {
    server.close((error) => (error ? reject(error) : resolve()));
  });
  await new Promise<void>((resolve, reject) => {
    authServer.close((error) => (error ? reject(error) : resolve()));
  });
  closeDatabase();
});

async function createIdToken(
  email: string,
  emailVerified = true
): Promise<string> {
  return new SignJWT({ email, email_verified: emailVerified })
    .setProtectedHeader({ alg: "RS256", kid: "test-firebase-key" })
    .setIssuer("https://securetoken.google.com/qro-sentinel-test")
    .setAudience("qro-sentinel-test")
    .setSubject(email)
    .setIssuedAt()
    .setExpirationTime("5m")
    .sign(testPrivateKey);
}

async function siteFetch(
  path: string,
  init?: RequestInit,
  token: string | null = adminToken
): Promise<Response> {
  const headers = new Headers(init?.headers);
  if (token) headers.set("Authorization", `Bearer ${token}`);
  return fetch(`${baseUrl}${path}`, { ...init, headers });
}

async function postSite(input: Record<string, unknown>): Promise<Response> {
  return siteFetch("/api/sites", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(input)
  });
}

let fixtureSequence = 0;

test("solo permite rutas de sitios a administradores con correo verificado", async () => {
  const unauthenticated = await siteFetch("/api/sites", undefined, null);
  assert.equal(unauthenticated.status, 401);

  const citizen = await siteFetch("/api/sites", undefined, citizenToken);
  assert.equal(citizen.status, 403);

  const unverifiedAdmin = await siteFetch(
    "/api/sites",
    undefined,
    await createIdToken("admin@queretaro.gob.mx", false)
  );
  assert.equal(unverifiedAdmin.status, 403);
});

async function createFixtureSite(
  url?: string,
  environment: "production" | "testing" | "development" = "production"
): Promise<Site> {
  fixtureSequence += 1;
  const response = await postSite({
    name: `Verification fixture ${fixtureSequence}`,
    url: url ?? `https://verification-${fixtureSequence}.example.com`,
    environment,
    description: "Test fixture"
  });
  assert.equal(response.status, 201);
  return (await response.json()) as Site;
}

async function removeFixtureSite(site: Site): Promise<void> {
  testDatabase.prepare("DELETE FROM sites WHERE id = ?").run(site.id);
}

test("CRUD de sitios, búsqueda, estados y resumen", async () => {
  const createdResponse = await postSite({
    name: "Portal Institucional",
    url: "https://WWW.Example.gob.mx",
    environment: "production",
    description: "Sitio principal"
  });
  assert.equal(createdResponse.status, 201);

  const created = (await createdResponse.json()) as Site;
  assert.equal(created.domain, "www.example.gob.mx");
  assert.equal(created.url, "https://www.example.gob.mx/");
  assert.equal(created.status, "pending_verification");
  assert.equal(created.verification_status, "pending");
  assert.equal(created.last_scan_at, null);

  const duplicateResponse = await postSite({
    name: "Duplicado",
    url: "https://www.example.gob.mx/",
    environment: "production"
  });
  assert.equal(duplicateResponse.status, 409);

  const readResponse = await siteFetch(`/api/sites/${created.id}`);
  assert.equal(readResponse.status, 200);
  assert.equal(((await readResponse.json()) as Site).name, "Portal Institucional");

  const searchResponse = await siteFetch("/api/sites?search=example&status=pending_verification");
  assert.equal(((await searchResponse.json()) as Site[]).length, 1);
  const statsResponse = await siteFetch("/api/sites/stats");
  assert.deepEqual((await statsResponse.json()) as SiteStats, {
    total: 1,
    active: 0,
    pendingVerification: 1
  });

  const updateResponse = await siteFetch(`/api/sites/${created.id}`, {
    method: "PUT",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      name: "Portal Actualizado",
      url: "https://portal.example.gob.mx",
      environment: "testing",
      description: "Entorno de pruebas"
    })
  });
  assert.equal(updateResponse.status, 200);
  const updated = (await updateResponse.json()) as Site;
  assert.equal(updated.name, "Portal Actualizado");
  assert.equal(updated.domain, "portal.example.gob.mx");
  assert.equal(updated.environment, "testing");
  assert.equal(updated.description, "Entorno de pruebas");

  const pauseResponse = await siteFetch(`/api/sites/${created.id}/status`, {
    method: "PATCH",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ status: "paused" })
  });
  assert.equal(((await pauseResponse.json()) as Site).status, "paused");

  const resumeResponse = await siteFetch(`/api/sites/${created.id}/status`, {
    method: "PATCH",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ status: "active" })
  });
  assert.equal(
    ((await resumeResponse.json()) as Site).status,
    "pending_verification"
  );

  const deleteResponse = await siteFetch(`/api/sites/${created.id}`, {
    method: "DELETE"
  });
  assert.equal(deleteResponse.status, 204);
  assert.equal(
    (await siteFetch(`/api/sites/${created.id}`)).status,
    404
  );
  assert.deepEqual((await (await siteFetch("/api/sites/stats")).json()) as SiteStats, {
    total: 0,
    active: 0,
    pendingVerification: 0
  });
});

test("valida HTTPS, HTTP local, credenciales y entorno", async () => {
  const externalHttpResponse = await postSite({
    name: "Sitio HTTP externo",
    url: "http://example.org",
    environment: "development"
  });
  assert.equal(externalHttpResponse.status, 400);

  const credentialsResponse = await postSite({
    name: "URL con credenciales",
    url: "https://usuario:secreto@example.org",
    environment: "production"
  });
  assert.equal(credentialsResponse.status, 400);

  const invalidEnvironmentResponse = await postSite({
    name: "Entorno inválido",
    url: "https://example.org",
    environment: "staging"
  });
  assert.equal(invalidEnvironmentResponse.status, 400);

  const localResponse = await postSite({
    name: "Aplicación local",
    url: "http://127.0.0.1:4173",
    environment: "development"
  });
  assert.equal(localResponse.status, 201);
  const localSite = (await localResponse.json()) as Site;
  assert.equal(localSite.domain, "127.0.0.1");

  const deleteResponse = await siteFetch(`/api/sites/${localSite.id}`, {
    method: "DELETE"
  });
  assert.equal(deleteResponse.status, 204);
});

test("crea tokens de 32 bytes y persiste únicamente su hash", async () => {
  const site = await createFixtureSite();
  const verification = createVerificationService();
  const challenge = verification.createChallenge(site.id);
  const stored = testDatabase
    .prepare("SELECT token_hash FROM site_verification_challenges WHERE site_id = ?")
    .get(site.id) as { token_hash: string };
  const token = challenge.value.slice("qro-sentinel-verification=".length);

  assert.equal(Buffer.from(token, "base64url").length, 32);
  assert.equal(
    challenge.hostname,
    `_qro-sentinel-verification.${site.domain}`
  );
  assert.equal(
    challenge.value,
    `qro-sentinel-verification=${token}`
  );
  assert.equal(
    stored.token_hash,
    createHash("sha256").update(token).digest("hex")
  );
  assert.equal(stored.token_hash.includes(token), false);
  assert.equal(
    verification.getState(site.id).status,
    "waiting_dns"
  );
  await removeFixtureSite(site);
});

test("verifica un token TXT correcto dividido en fragmentos", async () => {
  const site = await createFixtureSite();
  let queriedHostname = "";
  let recordValue = "";
  const verification = createVerificationService(async (hostname) => {
    queriedHostname = hostname;
    return [[recordValue.slice(0, 14), recordValue.slice(14)]];
  });
  const challenge = verification.createChallenge(site.id);
  recordValue = challenge.value;

  const result = await verification.verify(site.id);
  const updatedSite = testDatabase
    .prepare("SELECT * FROM sites WHERE id = ?")
    .get(site.id) as Site;

  assert.equal(queriedHostname, challenge.hostname);
  assert.equal(result.status, "verified");
  assert.equal(updatedSite.verification_status, "verified");
  assert.equal(updatedSite.verification_method, "dns_txt");
  assert.equal(updatedSite.verified_hostname, site.domain);
  assert.ok(updatedSite.verified_at);
  assert.equal(updatedSite.status, "active");
  assert.equal(
    testDatabase
      .prepare("SELECT 1 FROM site_verification_challenges WHERE site_id = ?")
      .get(site.id),
    undefined
  );
  await removeFixtureSite(site);
});

test("rechaza un TXT con token incorrecto y conserva el límite de intentos", async () => {
  const site = await createFixtureSite();
  const verification = createVerificationService(async () => [
    [`qro-sentinel-verification=${"A".repeat(43)}`]
  ]);
  verification.createChallenge(site.id);

  const result = await verification.verify(site.id);
  assert.equal(result.status, "error");
  assert.match(result.message, /no coincide/i);
  assert.equal(verification.getState(site.id).status, "error");
  assert.equal(
    (testDatabase
      .prepare("SELECT attempts FROM site_verification_challenges WHERE site_id = ?")
      .get(site.id) as { attempts: number }).attempts,
    1
  );
  await removeFixtureSite(site);
});

test("no consulta DNS cuando el desafío ya expiró", async () => {
  const site = await createFixtureSite();
  let dnsCalls = 0;
  const verification = createVerificationService(async () => {
    dnsCalls += 1;
    return [];
  });
  const firstChallenge = verification.createChallenge(site.id);
  testDatabase
    .prepare("UPDATE site_verification_challenges SET expires_at = ? WHERE site_id = ?")
    .run(new Date(Date.now() - 1000).toISOString(), site.id);

  const result = await verification.verify(site.id);
  assert.equal(result.status, "expired");
  assert.equal(dnsCalls, 0);
  assert.equal(verification.getState(site.id).status, "expired");
  const replacement = verification.createChallenge(site.id);
  assert.notEqual(replacement.value, firstChallenge.value);
  assert.equal(verification.getState(site.id).status, "waiting_dns");
  await removeFixtureSite(site);
});

test("informa que el registro TXT todavía no se encuentra", async () => {
  const site = await createFixtureSite();
  const verification = createVerificationService(async () => {
    throw Object.assign(new Error("no DNS record"), { code: "ENODATA" });
  });
  verification.createChallenge(site.id);

  const result = await verification.verify(site.id);
  assert.equal(result.status, "pending");
  assert.match(result.message, /propagación DNS/i);
  await removeFixtureSite(site);
});

test("responde con error genérico ante fallos internos del resolver", async () => {
  const site = await createFixtureSite();
  const verification = createVerificationService(async () => {
    throw Object.assign(new Error("resolver internal detail"), {
      code: "ETIMEOUT"
    });
  });
  verification.createChallenge(site.id);

  await assert.rejects(
    verification.verify(site.id),
    (error: unknown) =>
      typeof error === "object" &&
      error !== null &&
      "statusCode" in error &&
      error.statusCode === 503 &&
      "message" in error &&
      error.message === "No se pudo consultar DNS. Inténtalo de nuevo más tarde."
  );
  await removeFixtureSite(site);
});

test("rechaza IP locales para verificación DNS pública", async () => {
  const site = await createFixtureSite(
    "https://127.0.0.1",
    "development"
  );
  const verification = createVerificationService();

  assert.throws(
    () => verification.createChallenge(site.id),
    (error: unknown) =>
      typeof error === "object" &&
      error !== null &&
      "statusCode" in error &&
      error.statusCode === 400
  );
  await removeFixtureSite(site);
});

test("no acepta un token generado para otro sitio", async () => {
  const firstSite = await createFixtureSite();
  const secondSite = await createFixtureSite();
  let firstSiteValue = "";
  const verification = createVerificationService(async () => [[firstSiteValue]]);
  firstSiteValue = verification.createChallenge(firstSite.id).value;
  verification.createChallenge(secondSite.id);

  const result = await verification.verify(secondSite.id);
  assert.equal(result.status, "error");
  assert.equal(
    (testDatabase
      .prepare("SELECT verification_status FROM sites WHERE id = ?")
      .get(secondSite.id) as { verification_status: string }).verification_status,
    "error"
  );
  await removeFixtureSite(firstSite);
  await removeFixtureSite(secondSite);
});

test("un cambio de URL invalida la verificación DNS existente", async () => {
  const site = await createFixtureSite();
  let verificationValue = "";
  const verification = createVerificationService(async () => [[verificationValue]]);
  const challenge = verification.createChallenge(site.id);
  verificationValue = challenge.value;
  const verified = await verification.verify(site.id);
  assert.equal(verified.status, "verified");

  const metadataUpdateResponse = await siteFetch(
    `/api/sites/${encodeURIComponent(site.id)}`,
    {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        name: `${site.name} actualizado`,
        url: site.url,
        environment: site.environment,
        description: site.description
      })
    }
  );
  assert.equal(metadataUpdateResponse.status, 200);
  assert.equal(
    ((await metadataUpdateResponse.json()) as Site).verification_status,
    "verified"
  );

  const updateResponse = await siteFetch(
    `/api/sites/${encodeURIComponent(site.id)}`,
    {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        name: site.name,
        url: `https://changed-${fixtureSequence}.example.net`,
        environment: site.environment,
        description: site.description
      })
    }
  );
  assert.equal(updateResponse.status, 200);
  const updated = (await updateResponse.json()) as Site;

  assert.equal(updated.verification_status, "pending");
  assert.equal(updated.status, "pending_verification");
  assert.equal(updated.verified_at, null);
  assert.equal(updated.verification_method, null);
  assert.equal(updated.verified_hostname, null);
  assert.equal(verification.getState(site.id).status, "pending");
  await removeFixtureSite(updated);
});

test("bloquea verificaciones después de cinco intentos", async () => {
  const site = await createFixtureSite();
  const verification = createVerificationService(async () => [
    [`qro-sentinel-verification=${"B".repeat(43)}`]
  ]);
  verification.createChallenge(site.id);

  for (let attempt = 0; attempt < 5; attempt += 1) {
    await verification.verify(site.id);
  }

  assert.equal(verification.getState(site.id).status, "error");
  await assert.rejects(
    verification.verify(site.id),
    (error: unknown) =>
      typeof error === "object" &&
      error !== null &&
      "statusCode" in error &&
      error.statusCode === 429
  );
  await removeFixtureSite(site);
});

test("el modo demo habilita solo destinos locales exactos", async () => {
  const config = readDemoConfig({
    SENTINEL_DEMO_MODE: "true",
    SENTINEL_DEMO_TARGETS:
      "http://localhost:5173,http://127.0.0.1:5173"
  });
  const demo = createDemoService(config);
  const site = await createFixtureSite(
    "http://localhost:5173",
    "development"
  );
  const unauthorizedLocalSite = await createFixtureSite(
    "http://127.0.0.1:5174",
    "development"
  );

  assert.deepEqual(demo.getState(site.id), {
    mode_enabled: true,
    eligible: true,
    demo_only: false
  });
  const enabled = demo.enable(site.id);
  assert.equal(enabled.status, "demo_only");
  assert.equal(enabled.verification_status, "pending");
  assert.equal(demo.getState(site.id).demo_only, true);
  assert.equal(demo.getState(unauthorizedLocalSite.id).eligible, false);
  assert.throws(
    () => demo.enable(unauthorizedLocalSite.id),
    (error: unknown) =>
      typeof error === "object" &&
      error !== null &&
      "statusCode" in error &&
      error.statusCode === 403
  );
  assert.equal(demo.disable(site.id).status, "pending_verification");
  await removeFixtureSite(site);
  await removeFixtureSite(unauthorizedLocalSite);
});

test("el modo demo deshabilitado no permite habilitar sitios", async () => {
  const demo = createDemoService(
    readDemoConfig({
      SENTINEL_DEMO_MODE: "false",
      SENTINEL_DEMO_TARGETS: "http://localhost:5173"
    })
  );
  const site = await createFixtureSite(
    "http://localhost:5173",
    "development"
  );

  assert.deepEqual(demo.getState(site.id), {
    mode_enabled: false,
    eligible: false,
    demo_only: false
  });
  assert.throws(
    () => demo.enable(site.id),
    (error: unknown) =>
      typeof error === "object" &&
      error !== null &&
      "statusCode" in error &&
      error.statusCode === 403
  );
  await removeFixtureSite(site);
});

test("rechaza habilitar el modo demo en producción", () => {
  assert.throws(
    () =>
      readDemoConfig({
        NODE_ENV: "production",
        SENTINEL_DEMO_MODE: "true",
        SENTINEL_DEMO_TARGETS: "http://localhost:5173"
      }),
    /habilitarse en producción/i
  );
});

test("limita la generación de desafíos por cliente", async () => {
  const site = await createFixtureSite();

  for (let attempt = 0; attempt < 5; attempt += 1) {
    const response = await siteFetch(
      `/api/sites/${encodeURIComponent(site.id)}/verification/challenge`,
      attempt === 0
        ? {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ hostname: "attacker.invalid" })
          }
        : { method: "POST" }
    );
    assert.equal(response.status, 201);
    if (attempt === 0) {
      const challenge = (await response.json()) as { hostname: string };
      assert.equal(
        challenge.hostname,
        `_qro-sentinel-verification.${site.domain}`
      );
    }
  }

  const limitedResponse = await siteFetch(
    `/api/sites/${encodeURIComponent(site.id)}/verification/challenge`,
    { method: "POST" }
  );
  assert.equal(limitedResponse.status, 429);
  await removeFixtureSite(site);
});

test("migra el esquema anterior sin perder sus registros", () => {
  const legacyDatabase = new Database(":memory:");
  legacyDatabase.exec(`
    CREATE TABLE sites (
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
    INSERT INTO sites VALUES (
      'legacy-site', 'Sitio existente', 'https://legacy.example.com/',
      'legacy.example.com', 'production', NULL, 'pending_verification',
      'pending', '2026-01-01T00:00:00.000Z', '2026-01-01T00:00:00.000Z', NULL
    );
    INSERT INTO sites VALUES (
      'legacy-verified-site', 'Verificación antigua',
      'https://legacy-verified.example.com/',
      'legacy-verified.example.com', 'production', NULL, 'active',
      'verified', '2026-01-02T00:00:00.000Z', '2026-01-02T00:00:00.000Z', NULL
    );
    INSERT INTO sites VALUES (
      'legacy-active-site', 'Activo sin verificación',
      'https://legacy-active.example.com/',
      'legacy-active.example.com', 'production', NULL, 'active',
      'pending', '2026-01-03T00:00:00.000Z', '2026-01-03T00:00:00.000Z', NULL
    );
  `);

  runMigrations(legacyDatabase);
  const migratedSite = legacyDatabase
    .prepare("SELECT * FROM sites WHERE id = 'legacy-site'")
    .get() as Site;
  const legacyVerifiedSite = legacyDatabase
    .prepare("SELECT * FROM sites WHERE id = 'legacy-verified-site'")
    .get() as Site;
  const legacyActiveSite = legacyDatabase
    .prepare("SELECT * FROM sites WHERE id = 'legacy-active-site'")
    .get() as Site;
  const migrationCount = legacyDatabase
    .prepare("SELECT COUNT(*) AS count FROM schema_migrations")
    .get() as { count: number };

  assert.equal(migratedSite.name, "Sitio existente");
  assert.equal(migratedSite.verification_status, "pending");
  assert.equal(migratedSite.verified_at, null);
  assert.equal(migratedSite.status, "pending_verification");
  assert.equal(legacyVerifiedSite.verification_status, "pending");
  assert.equal(legacyVerifiedSite.status, "pending_verification");
  assert.equal(legacyVerifiedSite.verification_method, null);
  assert.equal(legacyActiveSite.status, "pending_verification");
  assert.equal(legacyActiveSite.verification_status, "pending");
  assert.equal(migrationCount.count, 7);
  const sourceIpKind = (legacyDatabase
    .prepare("PRAGMA table_info(telemetry_events)")
    .all() as Array<{ name: string }>).find((column) => column.name === "source_ip_kind");
  assert.ok(sourceIpKind);
  const telemetrySource = (legacyDatabase
    .prepare("PRAGMA table_info(telemetry_events)")
    .all() as Array<{ name: string }>).find((column) => column.name === "source");
  assert.ok(telemetrySource);
  assert.ok(
    legacyDatabase
      .prepare("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'telemetry_events'")
      .get()
  );
  assert.ok(
    legacyDatabase
      .prepare("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'security_events'")
      .get()
  );
  assert.ok(
    legacyDatabase
      .prepare("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'security_incidents'")
      .get()
  );
  legacyDatabase.close();

  const versionSixDatabase = new Database(":memory:");
  versionSixDatabase.pragma("foreign_keys = ON");
  versionSixDatabase.exec(`
    CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL);
    INSERT INTO schema_migrations(version, applied_at)
    VALUES (1, 'old'), (2, 'old'), (3, 'old'), (4, 'old'), (5, 'old'), (6, 'old');
    CREATE TABLE sites (
      id TEXT PRIMARY KEY, name TEXT NOT NULL, url TEXT NOT NULL, domain TEXT NOT NULL,
      environment TEXT NOT NULL, description TEXT, status TEXT NOT NULL,
      verification_status TEXT NOT NULL, created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL, last_scan_at TEXT, verified_at TEXT,
      verification_method TEXT, verified_hostname TEXT
    );
    CREATE TABLE site_integrations (
      id TEXT PRIMARY KEY, site_id TEXT NOT NULL, integration_type TEXT NOT NULL,
      credential_hash TEXT NOT NULL, credential_prefix TEXT NOT NULL,
      status TEXT NOT NULL, agent_version TEXT, created_at TEXT NOT NULL,
      last_seen_at TEXT, revoked_at TEXT
    );
    CREATE TABLE telemetry_events (
      id INTEGER PRIMARY KEY, site_id TEXT NOT NULL, integration_id TEXT NOT NULL,
      event_id TEXT NOT NULL, event_type TEXT NOT NULL, timestamp TEXT NOT NULL,
      http_method TEXT NOT NULL, route TEXT NOT NULL, status_code INTEGER NOT NULL,
      duration_ms REAL NOT NULL, response_size INTEGER NOT NULL,
      source_ip_hash TEXT, source_ip_masked TEXT, user_agent TEXT,
      received_at TEXT NOT NULL, source_ip_kind TEXT NOT NULL DEFAULT 'unknown',
      source TEXT NOT NULL DEFAULT 'application_agent'
    );
    INSERT INTO sites (
      id, name, url, domain, environment, description, status,
      verification_status, created_at, updated_at, verified_at,
      verification_method, verified_hostname
    ) VALUES (
      'preserved-site', 'Preservado', 'https://preserved.example.test/',
      'preserved.example.test', 'production', NULL, 'active', 'verified',
      '2026-01-01', '2026-01-01', '2026-01-01', 'dns_txt', 'preserved.example.test'
    );
    INSERT INTO site_integrations VALUES (
      'preserved-integration', 'preserved-site', 'node_express',
      'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
      'qro_test', 'connected', '1.0.0', '2026-01-01', '2026-01-02', NULL
    );
    INSERT INTO telemetry_events (
      site_id, integration_id, event_id, event_type, timestamp,
      http_method, route, status_code, duration_ms, response_size, received_at
    ) VALUES (
      'preserved-site', 'preserved-integration', 'preserved-event', 'http.request',
      '2026-01-02', 'GET', '/', 200, 1, 0, '2026-01-02'
    );
  `);
  runMigrations(versionSixDatabase);
  assert.equal((versionSixDatabase.prepare("SELECT COUNT(*) AS count FROM site_integrations").get() as { count: number }).count, 1);
  assert.equal((versionSixDatabase.prepare("SELECT COUNT(*) AS count FROM telemetry_events").get() as { count: number }).count, 1);
  assert.ok(versionSixDatabase
    .prepare("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'security_events'")
    .get());
  versionSixDatabase.close();
});
