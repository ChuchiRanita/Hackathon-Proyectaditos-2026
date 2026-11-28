import assert from "node:assert/strict";
import { once } from "node:events";
import { createServer } from "node:http";
import { after, before, test } from "node:test";
import type { Server } from "node:http";
import { exportJWK, generateKeyPair, SignJWT } from "jose";

let server: Server;
let authServer: Server;
let baseUrl: string;
let adminToken: string;
let testPrivateKey: Awaited<ReturnType<typeof generateKeyPair>>["privateKey"];
let database: typeof import("../config/database")["database"];
let closeDatabase: () => void;
let originalNodeEnv: string | undefined;
let originalLabMode: string | undefined;
let originalProjectId: string | undefined;
let originalAdminEmails: string | undefined;
let originalAdminDomains: string | undefined;
let originalJwksUrl: string | undefined;

before(async () => {
  process.env.SQLITE_DATABASE_PATH = ":memory:";
  originalNodeEnv = process.env.NODE_ENV;
  originalLabMode = process.env.SENTINEL_LAB_MODE;
  originalProjectId = process.env.FIREBASE_PROJECT_ID;
  originalAdminEmails = process.env.ADMIN_EMAILS;
  originalAdminDomains = process.env.ADMIN_DOMAINS;
  originalJwksUrl = process.env.FIREBASE_AUTH_JWKS_URL;
  process.env.NODE_ENV = "development";
  process.env.SENTINEL_LAB_MODE = "true";
  process.env.FIREBASE_PROJECT_ID = "qro-sentinel-lab-test";
  process.env.ADMIN_EMAILS = "admin@queretaro.gob.mx";

  const keyPair = await generateKeyPair("RS256");
  testPrivateKey = keyPair.privateKey;
  const publicJwk = await exportJWK(keyPair.publicKey);
  publicJwk.kid = "test-lab-firebase-key";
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

  const [{ app }, databaseModule] = await Promise.all([
    import("../app"),
    import("../config/database")
  ]);
  database = databaseModule.database;
  closeDatabase = () => database.close();
  server = app.listen(0, "127.0.0.1");
  await once(server, "listening");
  const address = server.address();
  assert(address && typeof address !== "string");
  baseUrl = `http://127.0.0.1:${address.port}`;
  adminToken = await createIdToken("admin@queretaro.gob.mx");

  const now = new Date().toISOString();
  database.prepare(`
    INSERT INTO sites (
      id, name, url, domain, environment, description, status,
      verification_status, created_at, updated_at, verified_at,
      verification_method, verified_hostname
    ) VALUES (?, ?, ?, ?, 'testing', ?, 'active', 'verified', ?, ?, ?, 'dns_txt', ?)
  `).run(
    "lab-site",
    "Sitio de laboratorio",
    "https://lab.example.test/",
    "lab.example.test",
    "Pruebas locales",
    now,
    now,
    now,
    "lab.example.test"
  );
});

after(async () => {
  await new Promise<void>((resolve, reject) => {
    server.close((error) => error ? reject(error) : resolve());
  });
  await new Promise<void>((resolve, reject) => {
    authServer.close((error) => error ? reject(error) : resolve());
  });
  closeDatabase();
  if (originalNodeEnv === undefined) delete process.env.NODE_ENV;
  else process.env.NODE_ENV = originalNodeEnv;
  if (originalLabMode === undefined) delete process.env.SENTINEL_LAB_MODE;
  else process.env.SENTINEL_LAB_MODE = originalLabMode;
  if (originalProjectId === undefined) delete process.env.FIREBASE_PROJECT_ID;
  else process.env.FIREBASE_PROJECT_ID = originalProjectId;
  if (originalAdminEmails === undefined) delete process.env.ADMIN_EMAILS;
  else process.env.ADMIN_EMAILS = originalAdminEmails;
  if (originalAdminDomains === undefined) delete process.env.ADMIN_DOMAINS;
  else process.env.ADMIN_DOMAINS = originalAdminDomains;
  if (originalJwksUrl === undefined) delete process.env.FIREBASE_AUTH_JWKS_URL;
  else process.env.FIREBASE_AUTH_JWKS_URL = originalJwksUrl;
});

async function createIdToken(email: string): Promise<string> {
  return new SignJWT({ email, email_verified: true })
    .setProtectedHeader({ alg: "RS256", kid: "test-lab-firebase-key" })
    .setIssuer("https://securetoken.google.com/qro-sentinel-lab-test")
    .setAudience("qro-sentinel-lab-test")
    .setSubject(email)
    .setIssuedAt()
    .setExpirationTime("5m")
    .sign(testPrivateKey);
}

async function labFetch(
  path: string,
  init?: RequestInit,
  token: string | null = adminToken
): Promise<Response> {
  const headers = new Headers(init?.headers);
  if (token) headers.set("Authorization", `Bearer ${token}`);
  return fetch(`${baseUrl}${path}`, { ...init, headers });
}

async function runScenario(id: string) {
  const response = await labFetch(`/api/lab/scenarios/${id}/run`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ site_id: "lab-site" })
  });
  assert.equal(response.status, 201);
  return response.json() as Promise<{
    generated_count: number;
    events: Array<{ source: string; simulated: boolean; site_id: string }>;
    incidents: Array<{
      id: string;
      title: string;
      severity: string;
      simulated: boolean;
      event_count: number;
      evidence: Record<string, unknown>;
    }>;
  }>;
}

test("Security Lab solo se habilita localmente y genera los cinco escenarios por el motor compartido", async () => {
  const unauthenticated = await labFetch("/api/lab/status", undefined, null);
  assert.equal(unauthenticated.status, 401);
  const citizenToken = await createIdToken("ciudadano@example.com");
  assert.equal((await labFetch("/api/lab/status", undefined, citizenToken)).status, 403);

  const statusResponse = await labFetch("/api/lab/status");
  assert.equal(statusResponse.status, 200);

  const brute = await runScenario("brute-force");
  assert.equal(brute.generated_count, 30);
  assert.equal(brute.incidents[0].title, "Posible ataque de fuerza bruta");
  assert.equal(brute.incidents[0].event_count, 30);
  assert.equal(brute.incidents[0].simulated, true);
  const listedEvents = await (await labFetch("/api/lab/events")).json() as {
    events: Array<{ simulated: boolean }>;
    total_count: number;
  };
  assert.equal(listedEvents.total_count, 30);
  assert.ok(listedEvents.events.every((event) => event.simulated));

  const flood = await runScenario("http-flood");
  assert.equal(flood.generated_count, 5_500);
  assert.equal(flood.incidents[0].title, "Incremento anormal de solicitudes HTTP");
  assert.equal(flood.incidents[0].severity, "critical");
  assert.equal(flood.incidents[0].event_count, 5_000);
  assert.ok(flood.events.every((event) => event.source === "simulation" && event.simulated && event.site_id === "lab-site"));

  const reconnaissance = await runScenario("route-reconnaissance");
  assert.equal(reconnaissance.incidents[0].title, "Actividad compatible con reconocimiento web");
  assert.equal(reconnaissance.incidents[0].severity, "medium");

  const apiAbuse = await runScenario("api-abuse");
  assert.equal(apiAbuse.generated_count, 100);
  assert.equal(apiAbuse.incidents[0].title, "Posible abuso de endpoint API");
  assert.equal(apiAbuse.incidents[0].event_count, 100);

  const caseTheft = await runScenario("case-theft");
  assert.equal(caseTheft.generated_count, 5);
  assert.equal(caseTheft.incidents[0].title, "Posible acceso y extracción no autorizada de expediente");
  assert.equal(caseTheft.incidents[0].severity, "critical");
  assert.equal(caseTheft.incidents[0].evidence.case_id, "TRM-DEMO-2026-000184");

  const incidentResponse = await fetch(`${baseUrl}/api/incidents/${caseTheft.incidents[0].id}`);
  assert.equal(incidentResponse.status, 200);
  const incident = await incidentResponse.json() as { events: Array<{ simulated: boolean }> };
  assert.equal(incident.events.length, 5);
  assert.ok(incident.events.every((event) => event.simulated));

  process.env.SENTINEL_LAB_MODE = "false";
  assert.equal((await labFetch("/api/lab/scenarios")).status, 403);
  process.env.SENTINEL_LAB_MODE = "true";
  process.env.NODE_ENV = "production";
  assert.equal((await labFetch("/api/lab/status")).status, 403);
  process.env.NODE_ENV = "development";
});

test("limpiar simulaciones conserva los eventos reales", async () => {
  const { processSecurityEvents } = await import("./security-events-service");
  processSecurityEvents(database, { id: "lab-site", name: "Sitio de laboratorio" }, [{
    event_type: "monitor.check_completed",
    timestamp: new Date().toISOString(),
    source: "external_monitor",
    simulated: false,
    severity: "informational",
    evidence: { domain: "lab.example.test" }
  }]);

  const response = await labFetch("/api/lab/simulations", { method: "DELETE" });
  assert.equal(response.status, 200);
  const body = await response.json() as { deleted_events: number };
  assert.ok(body.deleted_events >= 5_500);
  assert.equal(database.prepare("SELECT COUNT(*) AS count FROM security_events WHERE source = 'simulation'").get()?.count, 0);
  assert.equal(database.prepare("SELECT COUNT(*) AS count FROM security_events WHERE source = 'external_monitor' AND simulated = 0").get()?.count, 1);
  assert.equal(database.prepare("SELECT COUNT(*) AS count FROM security_incidents WHERE simulated = 1").get()?.count, 0);
});
