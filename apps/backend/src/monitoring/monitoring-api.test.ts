import assert from "node:assert/strict";
import { once } from "node:events";
import { after, before, test } from "node:test";
import { createServer, type Server } from "node:http";
import type { Site } from "../sites/site-types";
import { ApiError } from "../errors/api-error";

let apiServer: Server;
let apiUrl: string;
let database: typeof import("../config/database")["database"];
let closeDatabase: () => void;
let originalDatabasePath: string | undefined;
let originalNodeEnv: string | undefined;
let sequence = 0;

before(async () => {
  originalDatabasePath = process.env.SQLITE_DATABASE_PATH;
  originalNodeEnv = process.env.NODE_ENV;
  process.env.SQLITE_DATABASE_PATH = ":memory:";
  process.env.NODE_ENV = "test";
  const [{ app }, databaseModule] = await Promise.all([
    import("../app"),
    import("../config/database")
  ]);
  database = databaseModule.database;
  closeDatabase = () => database.close();
  apiServer = app.listen(0, "127.0.0.1");
  await once(apiServer, "listening");
  const address = apiServer.address();
  assert(address && typeof address !== "string");
  apiUrl = `http://127.0.0.1:${address.port}`;
});

after(async () => {
  await new Promise<void>((resolve, reject) => {
    apiServer.close((error) => error ? reject(error) : resolve());
  });
  closeDatabase();
  if (originalDatabasePath === undefined) delete process.env.SQLITE_DATABASE_PATH;
  else process.env.SQLITE_DATABASE_PATH = originalDatabasePath;
  if (originalNodeEnv === undefined) delete process.env.NODE_ENV;
  else process.env.NODE_ENV = originalNodeEnv;
});

function insertSite(input: {
  id: string;
  name: string;
  url: string;
  domain: string;
  status?: string;
  verified?: boolean;
}): Site {
  const now = new Date().toISOString();
  const verified = input.verified ?? true;
  database.prepare(`
    INSERT INTO sites (
      id, name, url, domain, environment, description, status,
      verification_status, created_at, updated_at, verified_at,
      verification_method, verified_hostname
    ) VALUES (?, ?, ?, ?, 'testing', NULL, ?, ?, ?, ?, ?, ?, ?)
  `).run(
    input.id,
    input.name,
    input.url,
    input.domain,
    input.status ?? "active",
    verified ? "verified" : "pending",
    now,
    now,
    verified ? now : null,
    verified ? "dns_txt" : null,
    verified ? input.domain : null
  );
  return database.prepare("SELECT * FROM sites WHERE id = ?").get(input.id) as Site;
}

test("el API lista únicamente sitios activos verificados y no acepta URLs arbitrarias", async () => {
  insertSite({
    id: "verified-private-fixture",
    name: "Fixture verificado",
    url: "http://127.0.0.1/",
    domain: "127.0.0.1"
  });
  insertSite({
    id: "unverified-fixture",
    name: "Fixture pendiente",
    url: "https://pending.example.test/",
    domain: "pending.example.test",
    verified: false
  });

  const sitesResponse = await fetch(`${apiUrl}/api/monitoring/sites`);
  assert.equal(sitesResponse.status, 200);
  const sites = await sitesResponse.json() as Array<{ id: string }>;
  assert.deepEqual(sites.map((site) => site.id), ["verified-private-fixture"]);

  const injectedUrlResponse = await fetch(`${apiUrl}/api/monitoring/sites/verified-private-fixture/check`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ url: "http://127.0.0.1:3000/admin" })
  });
  assert.equal(injectedUrlResponse.status, 400);

  const pendingResponse = await fetch(`${apiUrl}/api/monitoring/sites/unverified-fixture/check`, {
    method: "POST"
  });
  assert.equal(pendingResponse.status, 409);

  const privateTargetResponse = await fetch(`${apiUrl}/api/monitoring/sites/verified-private-fixture/check`, {
    method: "POST"
  });
  assert.equal(privateTargetResponse.status, 200);
  const check = await privateTargetResponse.json() as { error_code: string; dns_addresses: string[] };
  assert.equal(check.error_code, "private_address_blocked");
  assert.deepEqual(check.dns_addresses, []);
});

test("limita cada sitio a una comprobación simultánea y suspende checks automáticos tras HTTP 429", async () => {
  let requestCount = 0;
  let releaseRequest: (() => void) | null = null;
  const requestStarted = new Promise<void>((resolve) => {
    releaseRequest = resolve;
  });
  const targetServer = createServer((_request, response) => {
    requestCount += 1;
    releaseRequest?.();
    response.writeHead(429, { "Retry-After": "3600" }).end();
  });
  targetServer.listen(0, "127.0.0.1");
  await once(targetServer, "listening");
  const address = targetServer.address();
  assert(address && typeof address !== "string");
  const site = insertSite({
    id: `monitor-target-${sequence += 1}`,
    name: "Target local controlado",
    url: `http://monitor.test:${address.port}/`,
    domain: "monitor.test"
  });

  const { createMonitoringService } = await import("./monitoring-service");
  const service = createMonitoringService(database, {
    resolver: async () => [{ address: "127.0.0.1", family: 4 }],
    allowPrivateAddressesForTests: true,
    allowNonStandardPortsForTests: true
  });
  try {
    const firstCheck = service.checkSite(site.id, "manual");
    await requestStarted;
    await assert.rejects(service.checkSite(site.id, "manual"), (error: unknown) =>
      error instanceof ApiError && error.statusCode === 409
    );
    const result = await firstCheck;
    assert.equal(result.http_status, 429);
    assert.equal(requestCount, 1);
    const state = database.prepare("SELECT auto_suspended_until FROM site_monitor_state WHERE site_id = ?")
      .get(site.id) as { auto_suspended_until: string };
    assert.ok(Date.parse(state.auto_suspended_until) > Date.now());
    await assert.rejects(service.checkSite(site.id, "scheduled"), (error: unknown) =>
      error instanceof ApiError && error.statusCode === 429
    );
    assert.equal(requestCount, 1);
  } finally {
    targetServer.closeAllConnections();
    await new Promise<void>((resolve, reject) => {
      targetServer.close((error) => error ? reject(error) : resolve());
    });
  }
});

test("registra expiración TLS próxima y mantiene el certificado válido como evidencia", async () => {
  const site = insertSite({
    id: "certificate-fixture",
    name: "Certificado fixture",
    url: "https://certificate.example.test/",
    domain: "certificate.example.test"
  });
  const { createMonitorEvents } = await import("./monitoring-service");
  const { processSecurityEvents } = await import("../security/security-events-service");
  const checkedAt = new Date().toISOString();
  const expiresAt = new Date(Date.now() + 2 * 86_400_000).toISOString();
  const events = createMonitorEvents(site, {
    available: true,
    http_status: 200,
    response_time_ms: 20,
    https_valid: true,
    certificate_expires_at: expiresAt,
    days_until_certificate_expiry: 2,
    missing_headers: [],
    dns_addresses: ["8.8.8.8"],
    redirect_chain: [],
    error_code: null,
    response_body_truncated: false
  }, checkedAt);
  const result = processSecurityEvents(database, site, events);
  assert.equal(result.incidents[0].rule_id, "monitor.tls_expiring");
  assert.equal(result.incidents[0].severity, "high");
  assert.equal(result.incidents[0].evidence.certificate_expires_at, expiresAt);
  assert.equal(result.events.some((event) => event.event_type === "monitor.tls_invalid"), false);
});
