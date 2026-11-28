"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const http = require("node:http");
const os = require("node:os");
const path = require("node:path");
const { once } = require("node:events");
const { test } = require("node:test");
const express = require("express");
const { createAgent, maskIp, safeRoute } = require("../index");
const { createExpressMiddleware } = require("../express-adapter");
const { createHttpHandler } = require("../generic-http-adapter");

function createTestAgent(options = {}) {
  return createAgent({
    endpoint: "http://127.0.0.1:3001/api/telemetry/v1/ingest",
    token: "t".repeat(43),
    integrationId: "f3b2e9c2-7ac4-4a2d-9f31-2195de220001",
    anonymizationKey: "private-hmac-key-for-tests-32-byte-minimum",
    logger: () => {},
    flushIntervalMs: 60_000,
    ...options
  });
}

test("IP anonymization uses a one-way HMAC and masks the network", async () => {
  const requests = [];
  const agent = createTestAgent({
    batchSize: 50,
    fetch: async (_url, init) => {
      requests.push(JSON.parse(init.body));
      return { ok: true, status: 200 };
    }
  });
  agent.capture({
    remoteAddress: "203.0.113.42",
    forwardedFor: "198.51.100.11",
    httpMethod: "GET",
    route: "/users/alice",
    statusCode: 200
  });
  await agent.flush();
  await new Promise((resolve) => setImmediate(resolve));
  const event = requests[0].events[0];
  assert.equal(event.source_ip_masked, "203.0.113.0/24");
  assert.equal(event.source_ip_kind, "client_verified");
  assert.match(event.source_ip_hash, /^[a-f0-9]{64}$/);
  assert.equal(JSON.stringify(event).includes("203.0.113.42"), false);
  assert.equal(event.route.includes("alice"), false);
  assert.equal(maskIp("2001:db8:abcd:12::1"), "2001:0db8:abcd::/48");
  await agent.close();
});

test("CIDR proxies are explicit and spoofed forwarded-for is ignored for untrusted peers", async () => {
  let event;
  const agent = createTestAgent({
    batchSize: 50,
    trustProxyCidrs: "10.0.0.0/8",
    fetch: async (_url, init) => {
      event = JSON.parse(init.body).events[0];
      return { ok: true, status: 200 };
    }
  });
  agent.capture({
    remoteAddress: "203.0.113.4",
    forwardedFor: "198.51.100.9",
    httpMethod: "GET",
    route: "/",
    statusCode: 200
  });
  await agent.flush();
  await new Promise((resolve) => setImmediate(resolve));
  assert.equal(event.source_ip_masked, "203.0.113.0/24");
  assert.equal(event.source_ip_kind, "client_verified");
  await agent.close();
});

test("trusted proxy chains yield a verified client and missing provenance remains proxy-observed", async () => {
  const events = [];
  const agent = createTestAgent({
    batchSize: 50,
    trustProxyCidrs: "10.0.0.0/8,2001:db8:ffff::/48",
    fetch: async (_url, init) => {
      events.push(...JSON.parse(init.body).events);
      return { ok: true, status: 200 };
    }
  });
  agent.capture({
    remoteAddress: "10.1.2.3",
    forwardedFor: "198.51.100.9, 10.4.5.6",
    httpMethod: "GET",
    route: "/",
    statusCode: 200
  });
  agent.capture({
    remoteAddress: "10.1.2.3",
    httpMethod: "GET",
    route: "/",
    statusCode: 200
  });
  await agent.flush();
  await new Promise((resolve) => setImmediate(resolve));
  assert.equal(events[0].source_ip_masked, "198.51.100.0/24");
  assert.equal(events[0].source_ip_kind, "client_verified");
  assert.equal(events[1].source_ip_masked, "10.1.2.0/24");
  assert.equal(events[1].source_ip_kind, "proxy_observed");
  await agent.close();
});

test("Docker secret files are read without exposing their values", () => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), "qro-agent-secret-"));
  const tokenPath = path.join(directory, "token");
  const keyPath = path.join(directory, "ip-key");
  const token = "s".repeat(43);
  const key = "a".repeat(64);
  const keys = [
    "SENTINEL_ENDPOINT",
    "SENTINEL_INTEGRATION_ID",
    "SENTINEL_TOKEN_FILE",
    "SENTINEL_IP_HASH_SECRET_FILE",
    "SENTINEL_AGENT_ENABLED",
    "SENTINEL_INTEGRATION_TOKEN",
    "SENTINEL_IP_HMAC_KEY"
  ];
  const previous = new Map(keys.map((name) => [name, process.env[name]]));
  try {
    fs.writeFileSync(tokenPath, token);
    fs.writeFileSync(keyPath, key);
    process.env.SENTINEL_ENDPOINT = "https://sentinel.example.gov/api/telemetry/v1/ingest";
    process.env.SENTINEL_INTEGRATION_ID = "f3b2e9c2-7ac4-4a2d-9f31-2195de220006";
    process.env.SENTINEL_TOKEN_FILE = tokenPath;
    process.env.SENTINEL_IP_HASH_SECRET_FILE = keyPath;
    process.env.SENTINEL_AGENT_ENABLED = "true";
    delete process.env.SENTINEL_INTEGRATION_TOKEN;
    delete process.env.SENTINEL_IP_HMAC_KEY;
    const agent = createAgent({ logger: () => {}, flushIntervalMs: 60_000 });
    assert.equal(agent.metrics().queued, 0);
    process.env.SENTINEL_TOKEN_FILE = path.join(directory, "missing");
    assert.throws(() => createAgent({ logger: () => {} }), (error) =>
      !error.message.includes(directory) &&
      /Unable to read configured ingest token secret file/.test(error.message)
    );
    void agent.close();
  } finally {
    for (const [name, value] of previous) {
      if (value === undefined) delete process.env[name];
      else process.env[name] = value;
    }
    fs.rmSync(directory, { recursive: true, force: true });
  }
});

test("bounded queue discards overflow and reports counters", async () => {
  const agent = createTestAgent({ batchSize: 50, queueLimit: 1 });
  agent.capture({ route: "/one", httpMethod: "GET" });
  agent.capture({ route: "/two", httpMethod: "GET" });
  assert.deepEqual(agent.metrics(), { captured: 2, sent: 0, discarded: 1, failedBatches: 0, queued: 1 });
  await agent.close();
});

test("shutdown flushes the queue and stops accepting captures", async () => {
  const sent = [];
  const agent = createTestAgent({
    batchSize: 50,
    fetch: async (_url, init) => {
      sent.push(...JSON.parse(init.body).events);
      return { ok: true, status: 200 };
    }
  });
  agent.capture({ route: "/shutdown", httpMethod: "GET" });
  await agent.close({ flushTimeoutMs: 500 });
  assert.equal(sent.length, 1);
  assert.equal(agent.metrics().sent, 1);
  assert.equal(agent.capture({ route: "/late", httpMethod: "GET" }), false);
});

test("shutdown bounds a stalled send and discards queued telemetry", async () => {
  const agent = createTestAgent({
    batchSize: 50,
    timeoutMs: 30_000,
    fetch: (_url, init) => new Promise((_resolve, reject) => {
      init.signal.addEventListener("abort", () => reject(new Error("aborted")), { once: true });
    })
  });
  agent.capture({ route: "/shutdown", httpMethod: "GET" });
  const started = Date.now();
  await agent.close({ flushTimeoutMs: 25 });
  assert.ok(Date.now() - started < 500);
  assert.equal(agent.metrics().discarded, 1);
  assert.equal(agent.capture({ route: "/late", httpMethod: "GET" }), false);
});

test("the monitored HTTP response succeeds while Sentinel is unavailable", async () => {
  const agent = createTestAgent({
    batchSize: 50,
    maxRetries: 0,
    fetch: async () => { throw new Error("offline"); }
  });
  const server = http.createServer(createHttpHandler((_request, response) => {
    response.writeHead(200, { "content-type": "text/plain" });
    response.end("application is available");
  }, agent)).listen(0);
  await once(server, "listening");
  const address = server.address();
  const response = await fetch(`http://127.0.0.1:${address.port}/normal`);
  assert.equal(response.status, 200);
  assert.equal(await response.text(), "application is available");
  await agent.flush();
  assert.equal(agent.metrics().failedBatches, 1);
  await new Promise((resolve) => server.close(resolve));
  await agent.close({ flushTimeoutMs: 100 });
});

test("failed sends retry a bounded number of times without throwing", async () => {
  let calls = 0;
  const agent = createTestAgent({
    batchSize: 50,
    maxRetries: 1,
    fetch: async () => {
      calls += 1;
      throw new Error("offline");
    }
  });
  agent.capture({ route: "/home", httpMethod: "GET" });
  await agent.flush();
  assert.equal(agent.metrics().queued, 1);
  await new Promise((resolve) => setTimeout(resolve, 800));
  assert.equal(calls, 2);
  assert.equal(agent.metrics().discarded, 1);
  await agent.close();
});

test("agent refuses non-HTTPS production endpoints", () => {
  assert.throws(() => createAgent({
    endpoint: "http://sentinel.example/ingest",
    token: "t".repeat(43),
    integrationId: "f3b2e9c2-7ac4-4a2d-9f31-2195de220002",
    anonymizationKey: "private-hmac-key-for-tests-32-byte-minimum"
  }), /HTTPS/);
});

test("production refuses direct secret values while explicit disable needs no credentials", () => {
  const previous = process.env.NODE_ENV;
  process.env.NODE_ENV = "production";
  try {
    assert.throws(() => createAgent({
      endpoint: "https://sentinel.example.gov/api/telemetry/v1/ingest",
      token: "t".repeat(43),
      integrationId: "f3b2e9c2-7ac4-4a2d-9f31-2195de220007",
      anonymizationKey: "private-hmac-key-for-tests-32-byte-minimum"
    }), /Missing required QRO Sentinel agent configuration/);
    assert.equal(createAgent({ enabled: false }).capture({}), false);
  } finally {
    if (previous === undefined) delete process.env.NODE_ENV;
    else process.env.NODE_ENV = previous;
  }
});

test("agent rejects weak or reused privacy keys", () => {
  assert.throws(() => createAgent({
    endpoint: "https://sentinel.example/ingest",
    token: "t".repeat(43),
    integrationId: "f3b2e9c2-7ac4-4a2d-9f31-2195de220003",
    anonymizationKey: "too-short"
  }), /Invalid QRO Sentinel/);
  assert.throws(() => createAgent({
    endpoint: "https://sentinel.example/ingest",
    token: "t".repeat(43),
    integrationId: "f3b2e9c2-7ac4-4a2d-9f31-2195de220004",
    anonymizationKey: "t".repeat(43)
  }), /Invalid QRO Sentinel/);
});

test("agent rejects credentials embedded in endpoint URLs", () => {
  assert.throws(() => createAgent({
    endpoint: "https://sentinel.example/ingest?token=secret",
    token: "t".repeat(43),
    integrationId: "f3b2e9c2-7ac4-4a2d-9f31-2195de220005",
    anonymizationKey: "private-hmac-key-for-tests-32-byte-minimum"
  }), /query values/);
});

test("Express middleware captures finished responses using route templates", async () => {
  const events = [];
  const agent = createTestAgent({
    batchSize: 50,
    fetch: async (_url, init) => {
      events.push(...JSON.parse(init.body).events);
      return { ok: true, status: 200 };
    }
  });
  const app = express();
  app.use(createExpressMiddleware(agent));
  app.get("/api/orders/:id", (_request, response) => response.status(201).send("ok"));
  const server = app.listen(0);
  await once(server, "listening");
  const address = server.address();
  const result = await fetch(`http://127.0.0.1:${address.port}/api/orders/123?token=secret`);
  assert.equal(result.status, 201);
  await new Promise((resolve) => setImmediate(resolve));
  await agent.flush();
  await new Promise((resolve) => setImmediate(resolve));
  assert.equal(events.length, 1);
  assert.equal(events[0].route, "/api/orders/:param");
  assert.equal(JSON.stringify(events[0]).includes("secret"), false);
  await new Promise((resolve) => server.close(resolve));
  await agent.close();
});

test("native HTTP adapter excludes health routes and masks arbitrary path segments", async () => {
  const events = [];
  const agent = createTestAgent({
    batchSize: 50,
    fetch: async (_url, init) => {
      events.push(...JSON.parse(init.body).events);
      return { ok: true, status: 200 };
    }
  });
  const handler = createHttpHandler((_request, response) => {
    response.writeHead(200, { "content-type": "text/plain" });
    response.end("ok");
  }, agent);
  const server = http.createServer(handler).listen(0);
  await once(server, "listening");
  const address = server.address();
  await fetch(`http://127.0.0.1:${address.port}/health`);
  await fetch(`http://127.0.0.1:${address.port}/people/private-name?token=secret`);
  await new Promise((resolve) => setImmediate(resolve));
  await agent.flush();
  await new Promise((resolve) => setImmediate(resolve));
  assert.equal(events.length, 1);
  assert.equal(events[0].route, "/:param/:param");
  assert.equal(JSON.stringify(events[0]).includes("secret"), false);
  await new Promise((resolve) => server.close(resolve));
  await agent.close();
});

test("safe routes strip query strings and fragment identifiers", () => {
  assert.equal(safeRoute("/api/items/:id?token=secret#section", true), "/api/items/:param");
});
