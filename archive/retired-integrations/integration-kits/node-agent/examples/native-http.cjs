"use strict";

require("dotenv").config();
const http = require("node:http");
const { createAgent } = require("../index");
const { createHttpHandler } = require("../generic-http-adapter");

const agent = createAgent();
const handler = createHttpHandler((request, response) => {
  if (request.url === "/health") {
    response.writeHead(200, { "content-type": "application/json" });
    response.end(JSON.stringify({ status: "ok" }));
    return;
  }
  response.writeHead(200, { "content-type": "text/plain" });
  response.end("QRO Sentinel lab");
}, agent);
const server = http.createServer(handler).listen(Number(process.env.PORT || 3000));

for (const signal of ["SIGINT", "SIGTERM"]) {
  process.on(signal, () => server.close(async () => {
    await agent.close();
    process.exit(0);
  }));
}
