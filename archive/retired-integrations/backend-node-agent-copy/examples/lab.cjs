"use strict";

const http = require("node:http");
const { createAgent } = require("../index");
const { createHttpHandler } = require("../generic-http-adapter");

const agent = createAgent();
const handler = createHttpHandler((request, response) => {
  response.writeHead(request.url === "/health" ? 200 : 200, { "content-type": "text/plain" });
  response.end(request.url === "/health" ? "ok" : "Laboratory response");
}, agent);
const server = http.createServer(handler).listen(3100, async () => {
  for (const route of ["/", "/catalog", "/health"]) {
    await fetch(`http://127.0.0.1:3100${route}`);
    console.log(`Generated normal request: ${route}`);
  }
  await new Promise((resolve) => setTimeout(resolve, 5500));
  console.log("Agent metrics:", agent.metrics());
  server.close(async () => {
    await agent.close();
  });
});
