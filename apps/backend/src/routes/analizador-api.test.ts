import assert from "node:assert/strict";
import { once } from "node:events";
import type { AddressInfo } from "node:net";
import express from "express";
import { test } from "node:test";
import { errorHandler } from "../middleware/error-handler";

test("rechaza solicitudes del analizador sin sesión autenticada", async () => {
  process.env.FIREBASE_PROJECT_ID = "test-analyzer-project";
  const { analizadorRouter } = await import("./analizador");
  const app = express();
  app.use("/api/analizar", express.json({ limit: "10mb" }));
  app.use(express.json({ limit: "256kb" }));
  app.use("/api/analizar", analizadorRouter);
  app.use(errorHandler);

  const server = app.listen(0, "127.0.0.1");
  await once(server, "listening");
  const address = server.address() as AddressInfo;

  try {
    const response = await fetch(`http://127.0.0.1:${address.port}/api/analizar`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url: "http://127.0.0.1" })
    });

    assert.equal(response.status, 401);
    assert.deepEqual(await response.json(), {
      error: "Se requiere una sesión autenticada."
    });

    const oversizedResponse = await fetch(
      `http://127.0.0.1:${address.port}/api/analizar/imagen`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ imageBase64: "A".repeat(300 * 1024) })
      }
    );
    assert.equal(oversizedResponse.status, 401);
    assert.deepEqual(await oversizedResponse.json(), {
      error: "Se requiere una sesión autenticada."
    });
  } finally {
    server.close();
  }
});
