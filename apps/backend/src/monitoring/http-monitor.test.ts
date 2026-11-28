import assert from "node:assert/strict";
import { once } from "node:events";
import { after, before, test } from "node:test";
import { createServer, type Server } from "node:http";
import { probeSite } from "./http-monitor";
import { isPublicIpAddress } from "./safe-network";

let server: Server;
let origin: string;
let originalNodeEnv: string | undefined;
let requestCount = 0;
const requestedHosts: string[] = [];

before(async () => {
  originalNodeEnv = process.env.NODE_ENV;
  process.env.NODE_ENV = "test";
  server = createServer((request, response) => {
    requestCount += 1;
    if (request.url === "/fallback" && request.method === "HEAD") {
      response.writeHead(405).end();
      return;
    }
    if (request.url === "/fallback") {
      response.writeHead(200, {
        "Content-Type": "text/plain",
        "Content-Length": String(40 * 1024)
      });
      response.end("x".repeat(40 * 1024));
      return;
    }
    if (request.url === "/external") {
      response.writeHead(302, { Location: "http://other.test/" }).end();
      return;
    }
    if (request.url === "/same-origin") {
      response.writeHead(302, { Location: "/head" }).end();
      return;
    }
    if (request.url === "/missing-headers") {
      response.writeHead(200).end();
      return;
    }
    if (request.url === "/slow") return;
    response.writeHead(200, {
      "Strict-Transport-Security": "max-age=31536000",
      "Content-Security-Policy": "default-src 'self'",
      "X-Content-Type-Options": "nosniff",
      "Referrer-Policy": "no-referrer",
      "Permissions-Policy": "geolocation=()"
    }).end();
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const address = server.address();
  assert(address && typeof address !== "string");
  origin = `http://monitor.test:${address.port}`;
});

after(async () => {
  server.closeAllConnections();
  await new Promise<void>((resolve, reject) => {
    server.close((error) => error ? reject(error) : resolve());
  });
  if (originalNodeEnv === undefined) delete process.env.NODE_ENV;
  else process.env.NODE_ENV = originalNodeEnv;
});

function localOptions() {
  return {
    resolver: async (hostname: string) => {
      requestedHosts.push(hostname);
      return [{ address: "127.0.0.1", family: 4 as const }];
    },
    allowPrivateAddressesForTests: true,
    allowNonStandardPortsForTests: true
  };
}

test("bloquea rangos privados, loopback, link-local, reservados y documentación", () => {
  for (const address of [
    "0.1.2.3",
    "10.1.2.3",
    "100.64.0.1",
    "127.0.0.1",
    "169.254.1.1",
    "172.20.1.1",
    "192.168.1.1",
    "198.18.0.1",
    "203.0.113.1",
    "224.0.0.1",
    "255.255.255.255",
    "::",
    "::1",
    "::ffff:127.0.0.1",
    "fc00::1",
    "fe80::1",
    "2001:db8::1",
    "2002::1"
  ]) {
    assert.equal(isPublicIpAddress(address), false, `${address} debe bloquearse`);
  }
  assert.equal(isPublicIpAddress("8.8.8.8"), true);
  assert.equal(isPublicIpAddress("2001:4860:4860::8888"), true);
});

test("usa HEAD y reporta disponibilidad y encabezados sin almacenar contenido", async () => {
  const result = await probeSite({ url: `${origin}/head`, domain: "monitor.test" }, localOptions());
  assert.equal(result.available, true);
  assert.equal(result.http_status, 200);
  assert.deepEqual(result.missing_headers, []);
  assert.equal(result.response_body_truncated, false);
});

test("identifica encabezados de seguridad ausentes", async () => {
  const result = await probeSite({ url: `${origin}/missing-headers`, domain: "monitor.test" }, localOptions());
  assert.deepEqual(result.missing_headers, [
    "Strict-Transport-Security",
    "Content-Security-Policy",
    "X-Content-Type-Options",
    "Referrer-Policy",
    "Permissions-Policy"
  ]);
});

test("usa GET solo ante HEAD no soportado y limita la respuesta a 32 KiB", async () => {
  const result = await probeSite({ url: `${origin}/fallback`, domain: "monitor.test" }, localOptions());
  assert.equal(result.http_status, 200);
  assert.equal(result.response_body_truncated, true);
  assert.equal(result.available, true);
});

test("bloquea redirecciones a otro dominio y sigue solo destinos autorizados", async () => {
  requestedHosts.length = 0;
  const external = await probeSite({ url: `${origin}/external`, domain: "monitor.test" }, localOptions());
  assert.equal(external.http_status, 302);
  assert.equal(external.error_code, "redirect_domain_blocked");
  assert.deepEqual(requestedHosts, ["monitor.test"]);

  const sameOrigin = await probeSite({ url: `${origin}/same-origin`, domain: "monitor.test" }, localOptions());
  assert.equal(sameOrigin.http_status, 200);
  assert.equal(sameOrigin.error_code, null);
});

test("rechaza una resolución privada antes de realizar la petición", async () => {
  const beforeRequest = requestCount;
  const result = await probeSite({
    url: `${origin}/head`,
    domain: "monitor.test"
  }, {
    resolver: async () => [{ address: "127.0.0.1", family: 4 }],
    allowNonStandardPortsForTests: true
  });
  assert.equal(result.error_code, "private_address_blocked");
  assert.equal(requestCount, beforeRequest);
});

test("registra un error DNS sin intentar conectar", async () => {
  const beforeRequest = requestCount;
  const result = await probeSite({ url: `${origin}/head`, domain: "monitor.test" }, {
    resolver: async () => {
      throw Object.assign(new Error("DNS unavailable"), { code: "ENOTFOUND" });
    },
    allowNonStandardPortsForTests: true
  });
  assert.equal(result.error_code, "dns_resolution_failed");
  assert.equal(requestCount, beforeRequest);
});

test("un servidor local que no responde se detiene por timeout", async () => {
  const result = await probeSite(
    { url: `${origin}/slow`, domain: "monitor.test" },
    { ...localOptions(), timeoutMs: 100 }
  );
  assert.equal(result.error_code, "timeout");
  assert.equal(result.available, false);
});
