import assert from "node:assert/strict";
import { once } from "node:events";
import type { AddressInfo } from "node:net";
import express from "express";
import { test } from "node:test";
import { errorHandler } from "../middleware/error-handler";

test("requiere una sesión autenticada para generar informes ejecutivos", async () => {
  const previousProjectId = process.env.FIREBASE_PROJECT_ID;
  process.env.FIREBASE_PROJECT_ID = "test-executive-report-project";
  const { incidentsRouter } = await import("./incidents");
  const app = express();
  app.use(express.json({ limit: "256kb" }));
  app.use("/api/incidents", incidentsRouter);
  app.use(errorHandler);

  const server = app.listen(0, "127.0.0.1");
  await once(server, "listening");
  const address = server.address() as AddressInfo;

  try {
    const response = await fetch(`http://127.0.0.1:${address.port}/api/incidents/executive-report`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({})
    });

    assert.equal(response.status, 401);
    assert.deepEqual(await response.json(), {
      error: "Se requiere una sesión autenticada."
    });
  } finally {
    server.close();
    if (previousProjectId === undefined) delete process.env.FIREBASE_PROJECT_ID;
    else process.env.FIREBASE_PROJECT_ID = previousProjectId;
  }
});
