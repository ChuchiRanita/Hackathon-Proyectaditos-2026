"use strict";

const http = require("node:http");
const { createAgent } = require("@qro-sentinel/node-agent");
const { createHttpHandler } = require("@qro-sentinel/node-agent/generic-http-adapter");

const agent = createAgent();
const handler = createHttpHandler((_request, response) => {
  response.writeHead(200, { "content-type": "application/json; charset=utf-8" });
  response.end(JSON.stringify({ status: "ok", service: "docker-target-lab" }));
}, agent);
const server = http.createServer(handler);
let shuttingDown = false;
const configuredPort = Number(process.env.PORT);
const port = Number.isInteger(configuredPort) && configuredPort >= 0 ? configuredPort : 3000;

server.listen(port, "0.0.0.0", () => {
  process.stdout.write(`${JSON.stringify({
    level: "info",
    component: "docker-target-lab",
    event: "server_listening",
    port: server.address().port,
    timestamp: new Date().toISOString()
  })}\n`);
});

async function shutdown(signal) {
  if (shuttingDown) return;
  shuttingDown = true;
  process.stdout.write(`${JSON.stringify({
    level: "info",
    component: "docker-target-lab",
    event: "shutdown_started",
    signal,
    timestamp: new Date().toISOString()
  })}\n`);

  const forceClose = setTimeout(() => server.closeAllConnections(), 4000);
  server.close(async (error) => {
    clearTimeout(forceClose);
    await agent.close({ flushTimeoutMs: 1500 });
    process.stdout.write(`${JSON.stringify({
      level: error ? "error" : "info",
      component: "docker-target-lab",
      event: "shutdown_complete",
      signal,
      telemetry: agent.metrics(),
      timestamp: new Date().toISOString()
    })}\n`);
    if (error) process.exitCode = 1;
  });
}

process.once("SIGTERM", () => void shutdown("SIGTERM"));
process.once("SIGINT", () => void shutdown("SIGINT"));
