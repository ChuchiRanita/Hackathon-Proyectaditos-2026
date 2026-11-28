import assert from "node:assert/strict";
import { once } from "node:events";
import { after, before, test } from "node:test";
import { createServer } from "node:http";
import type { Server } from "node:http";
import type Database from "better-sqlite3";
import type { Site } from "../sites/site-types";

let server: Server;
let baseUrl: string;
let database: Database.Database;

before(async () => {
  process.env.SQLITE_DATABASE_PATH = ":memory:";
  const [{ app }, databaseModule] = await Promise.all([
    import("../app"),
    import("../config/database")
  ]);
  database = databaseModule.database;
  server = app.listen(0);
  await once(server, "listening");
  const address = server.address();
  assert(address && typeof address !== "string");
  baseUrl = `http://127.0.0.1:${address.port}`;
});

after(async () => {
  await new Promise<void>((resolve, reject) => {
    server.close((error) => error ? reject(error) : resolve());
  });
  database.close();
});

async function createVerifiedSite(name: string): Promise<Site> {
  const response = await fetch(`${baseUrl}/api/sites`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      name,
      url: `https://${name.toLowerCase().replace(/\s/g, "-")}.example.gov`,
      environment: "production"
    })
  });
  assert.equal(response.status, 201);
  const site = await response.json() as Site;
  database.prepare(`
    UPDATE sites
    SET status = 'active', verification_status = 'verified',
        verification_method = 'dns_txt', verified_at = ?,
        verified_hostname = domain
    WHERE id = ?
  `).run(new Date().toISOString(), site.id);
  return site;
}

async function createUnverifiedSite(name: string): Promise<Site> {
  const response = await fetch(`${baseUrl}/api/sites`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      name,
      url: `https://${name.toLowerCase().replace(/\s/g, "-")}.example.gov`,
      environment: "production"
    })
  });
  assert.equal(response.status, 201);
  return response.json() as Promise<Site>;
}

async function createIntegration(siteId: string): Promise<{ id: string; token: string }> {
  const response = await fetch(`${baseUrl}/api/sites/${siteId}/integrations`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ integration_type: "node_http" })
  });
  assert.equal(response.status, 201);
  assert.equal(response.headers.get("cache-control"), "no-store");
  const result = await response.json() as {
    integration: { id: string };
    token: string;
  };
  assert.equal(Buffer.from(result.token, "base64url").length, 32);
  const stored = database.prepare(
    "SELECT credential_hash FROM site_integrations WHERE id = ?"
  ).get(result.integration.id) as { credential_hash: string };
  assert.equal(stored.credential_hash.length, 64);
  assert.equal(stored.credential_hash.includes(result.token), false);
  return { id: result.integration.id, token: result.token };
}

function event(
  integrationId: string,
  eventId = "event_00000001",
  additions: Record<string, unknown> = {}
): Record<string, unknown> {
  return {
    event_id: eventId,
    event_type: "http_request",
    timestamp: new Date().toISOString(),
    http_method: "GET",
    route: "/api/items/:param",
    status_code: 200,
    duration_ms: 12.5,
    response_size: 128,
    source_ip_hash: "a".repeat(64),
    source_ip_masked: "203.0.113.0/24",
    user_agent: "QRO Sentinel test",
    integration_id: integrationId,
    agent_version: "1.0.0",
    ...additions
  };
}

async function postTelemetry(token: string, events: unknown[]): Promise<Response> {
  return fetch(`${baseUrl}/api/telemetry/v1/ingest`, {
    method: "POST",
    headers: {
      authorization: `Bearer ${token}`,
      "content-type": "application/json"
    },
    body: JSON.stringify({ events })
  });
}

test("crea credenciales monouso, valida telemetría y aísla sitios", async () => {
  const unverified = await createUnverifiedSite("Telemetry Unverified");
  assert.equal((await fetch(`${baseUrl}/api/sites/${unverified.id}/integrations`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ integration_type: "node_http" })
  })).status, 409);

  const firstSite = await createVerifiedSite("Telemetry One");
  const secondSite = await createVerifiedSite("Telemetry Two");
  const first = await createIntegration(firstSite.id);
  const second = await createIntegration(secondSite.id);
  const pending = await fetch(`${baseUrl}/api/sites/${firstSite.id}/integrations`);
  assert.equal(((await pending.json()) as Array<{ status: string }>)[0].status, "pending_installation");

  const invalid = await postTelemetry("invalid-token", [event(first.id)]);
  assert.equal(invalid.status, 401);

  const validEvent = event(first.id);
  validEvent.site_id = secondSite.id;
  const accepted = await postTelemetry(first.token, [validEvent]);
  assert.equal(accepted.status, 200);
  assert.deepEqual(await accepted.json(), { accepted: 1, duplicates: 0 });

  const owner = database.prepare(
    "SELECT site_id, integration_id, source_ip_kind, source FROM telemetry_events WHERE event_id = ?"
  ).get("event_00000001") as {
    site_id: string;
    integration_id: string;
    source_ip_kind: string;
    source: string;
  };
  assert.equal(owner.site_id, firstSite.id);
  assert.equal(owner.integration_id, first.id);
  assert.equal(owner.source_ip_kind, "unknown");
  assert.equal(owner.source, "application_agent");
  const connected = await fetch(`${baseUrl}/api/sites/${firstSite.id}/integrations`);
  const connectedItem = ((await connected.json()) as Array<{ status: string; agent_version: string | null; last_seen_at: string | null }>)[0];
  assert.equal(connectedItem.status, "connected");
  assert.equal(connectedItem.agent_version, "1.0.0");
  assert.ok(connectedItem.last_seen_at);
  database.prepare("UPDATE site_integrations SET last_seen_at = ? WHERE id = ?")
    .run("2020-01-01T00:00:00.000Z", first.id);
  const inactive = await fetch(`${baseUrl}/api/sites/${firstSite.id}/integrations`);
  assert.equal(((await inactive.json()) as Array<{ status: string }>)[0].status, "inactive");
  const reconnect = await postTelemetry(first.token, [event(first.id, "event_00000002", {
    source_ip_kind: "proxy_observed"
  })]);
  assert.equal(reconnect.status, 200);
  assert.equal(
    (database.prepare("SELECT source_ip_kind FROM telemetry_events WHERE event_id = ?")
      .get("event_00000002") as { source_ip_kind: string }).source_ip_kind,
    "proxy_observed"
  );
  const reconnected = await fetch(`${baseUrl}/api/sites/${firstSite.id}/integrations`);
  assert.equal(((await reconnected.json()) as Array<{ status: string }>)[0].status, "connected");
  assert.equal(
    (await postTelemetry(second.token, [event(first.id, "cross_site_01")])).status,
    400
  );

  const duplicate = await postTelemetry(first.token, [event(first.id)]);
  assert.deepEqual(await duplicate.json(), { accepted: 0, duplicates: 1 });
  assert.equal(
    (database.prepare("SELECT COUNT(*) AS count FROM telemetry_events WHERE site_id = ?").get(secondSite.id) as { count: number }).count,
    0
  );

  const integrationsResponse = await fetch(`${baseUrl}/api/sites/${firstSite.id}/integrations`);
  const integrations = await integrationsResponse.json() as Array<Record<string, unknown>>;
  assert.equal(integrations.length, 1);
  assert.equal("token" in integrations[0], false);
  assert.equal("credential_hash" in integrations[0], false);

  const monitor = await fetch(`${baseUrl}/api/monitoring/${firstSite.id}/summary`);
  assert.equal(monitor.status, 200);
  const summary = await monitor.json() as { requests: number; latest: unknown[] };
  assert.equal(summary.requests, 2);
  assert.equal(summary.latest.length, 2);
  assert.equal(
    (await fetch(`${baseUrl}/api/monitoring/${secondSite.id}/summary`)).status,
    200
  );
  assert.notEqual(first.token, second.token);
});

test("rechaza esquemas inválidos, fechas futuras, lotes grandes y solicitudes excesivas", async () => {
  const site = await createVerifiedSite("Telemetry Limits");
  const integration = await createIntegration(site.id);

  assert.equal((await postTelemetry(integration.token, Array(51).fill(event(integration.id)))).status, 400);
  const erroredIntegration = await fetch(`${baseUrl}/api/sites/${site.id}/integrations`);
  assert.equal(((await erroredIntegration.json()) as Array<{ status: string }>)[0].status, "error");
  assert.equal((await postTelemetry(integration.token, [event(integration.id, "bad_event", { status_code: "200" })])).status, 400);
  assert.equal((await postTelemetry(integration.token, [event(integration.id, "bad_kind_01", {
    source_ip_kind: "spoofed"
  })])).status, 400);
  assert.equal((await postTelemetry(integration.token, [event(integration.id, "future_001", {
    timestamp: new Date(Date.now() + 10 * 60_000).toISOString()
  })])).status, 400);

  const oversized = await fetch(`${baseUrl}/api/telemetry/v1/ingest`, {
    method: "POST",
    headers: {
      authorization: `Bearer ${integration.token}`,
      "content-type": "application/json"
    },
    body: JSON.stringify({ events: [event(integration.id, "big_event_001", {
      user_agent: "x".repeat(270_000)
    })] })
  });
  assert.equal(oversized.status, 413);

  let limited = false;
  for (let index = 0; index < 61; index += 1) {
    const response = await postTelemetry(integration.token, [event(integration.id, `rate_${String(index).padStart(8, "0")}`)]);
    if (response.status === 429) {
      limited = true;
      break;
    }
  }
  assert.equal(limited, true);
});

test("rotar y revocar credenciales invalida tokens anteriores", async () => {
  const site = await createVerifiedSite("Telemetry Revoke");
  const original = await createIntegration(site.id);
  const regeneratedResponse = await fetch(
    `${baseUrl}/api/sites/${site.id}/integrations/${original.id}/regenerate`,
    { method: "POST" }
  );
  assert.equal(regeneratedResponse.status, 200);
  const regenerated = await regeneratedResponse.json() as { token: string };
  assert.notEqual(regenerated.token, original.token);
  assert.equal((await postTelemetry(original.token, [event(original.id)])).status, 401);
  assert.equal((await postTelemetry(regenerated.token, [event(original.id)])).status, 200);

  const revokedResponse = await fetch(
    `${baseUrl}/api/sites/${site.id}/integrations/${original.id}/revoke`,
    { method: "POST" }
  );
  assert.equal(revokedResponse.status, 200);
  assert.equal((await postTelemetry(regenerated.token, [event(original.id, "revoked_001")])).status, 401);
});

test("descarga el kit de agente con el archivo de entorno de ejemplo", async () => {
  const response = await fetch(`${baseUrl}/api/integration-kits/node-agent`);
  assert.equal(response.status, 200);
  assert.match(response.headers.get("content-type") ?? "", /zip/);
  const archive = Buffer.from(await response.arrayBuffer());
  assert.equal(archive.subarray(0, 2).toString("ascii"), "PK");
  assert.ok(archive.includes(Buffer.from(".env.example")));
});

test("calcula p95 solo al alcanzar veinte observaciones", async () => {
  const site = await createVerifiedSite("Telemetry Percentile");
  const integration = await createIntegration(site.id);
  const firstBatch = Array.from({ length: 19 }, (_, index) =>
    event(integration.id, `p95_${String(index).padStart(7, "0")}`, { duration_ms: index + 1 })
  );
  assert.equal((await postTelemetry(integration.token, firstBatch)).status, 200);
  const beforeThreshold = await fetch(`${baseUrl}/api/monitoring/${site.id}/summary`);
  assert.equal(((await beforeThreshold.json()) as { p95_duration_ms: number | null }).p95_duration_ms, null);

  assert.equal((await postTelemetry(integration.token, [
    event(integration.id, "p95_0000019", { duration_ms: 20 })
  ])).status, 200);
  const atThreshold = await fetch(`${baseUrl}/api/monitoring/${site.id}/summary`);
  assert.equal(((await atThreshold.json()) as { p95_duration_ms: number | null }).p95_duration_ms, 19);
});

test("agente instalado transmite solicitudes normales al API local", async () => {
  const site = await createVerifiedSite("Telemetry Agent Lab");
  const integration = await createIntegration(site.id);
  const agentModule = await import("../../../../integration-kits/node-agent/index.js");
  const adapterModule = await import("../../../../integration-kits/node-agent/generic-http-adapter.js");
  const agentApi = agentModule.default ?? agentModule;
  const adapterApi = adapterModule.default ?? adapterModule;
  const agent = agentApi.createAgent({
    endpoint: `${baseUrl}/api/telemetry/v1/ingest`,
    token: integration.token,
    integrationId: integration.id,
    anonymizationKey: "test-only-independent-hmac-key-material",
    logger: () => {},
    batchSize: 1,
    flushIntervalMs: 60_000
  });
  const server = createServer(adapterApi.createHttpHandler((_request: unknown, response: {
    writeHead(statusCode: number, headers: Record<string, string>): void;
    end(body: string): void;
  }) => {
    response.writeHead(200, { "content-type": "text/plain" });
    response.end("normal response");
  }, agent)).listen(0);
  await once(server, "listening");
  const address = server.address();
  assert(address && typeof address !== "string");

  try {
    const response = await fetch(`http://127.0.0.1:${address.port}/people/private-name?token=secret`);
    assert.equal(response.status, 200);
    for (let attempt = 0; attempt < 50 && agent.metrics().sent === 0; attempt += 1) {
      await new Promise((resolve) => setTimeout(resolve, 20));
    }
    assert.equal(agent.metrics().sent, 1);
    const stored = database.prepare(`
      SELECT site_id, route, source_ip_hash, source_ip_masked, source_ip_kind
      FROM telemetry_events WHERE integration_id = ?
    `).get(integration.id) as {
      site_id: string;
      route: string;
      source_ip_hash: string;
      source_ip_masked: string;
      source_ip_kind: string;
    };
    assert.equal(stored.site_id, site.id);
    assert.equal(stored.route, "/:param/:param");
    assert.match(stored.source_ip_hash, /^[a-f0-9]{64}$/);
    assert.equal(stored.source_ip_masked, "127.0.0.0/24");
    assert.equal(stored.source_ip_kind, "client_verified");
  } finally {
    await agent.close();
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
});
