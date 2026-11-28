"use strict";

require("dotenv").config();
const express = require("express");
const { createAgent } = require("../index");
const { createExpressMiddleware } = require("../express-adapter");

const agent = createAgent();
const app = express();
app.use(createExpressMiddleware(agent, { excludePaths: ["/api/internal"] }));
app.get("/health", (_request, response) => response.json({ status: "ok" }));
app.get("/api/example/:id", (_request, response) => response.json({ status: "ok" }));

const server = app.listen(Number(process.env.PORT || 3000));
for (const signal of ["SIGINT", "SIGTERM"]) {
  process.on(signal, () => server.close(async () => {
    await agent.close();
    process.exit(0);
  }));
}
