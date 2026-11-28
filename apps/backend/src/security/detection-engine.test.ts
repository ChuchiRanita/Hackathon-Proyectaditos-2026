import assert from "node:assert/strict";
import { test } from "node:test";
import { detectSecurityIncidents, type NormalizedSecurityEvent } from "./detection-engine";

let sequence = 0;

function makeEvents(
  count: number,
  eventType: string,
  evidence: Record<string, unknown>,
  startAt: number,
  intervalMs = 1_000,
  source: "simulation" | "external_monitor" = "simulation",
  simulated = source === "simulation"
): NormalizedSecurityEvent[] {
  return Array.from({ length: count }, (_, index) => {
    sequence += 1;
    return {
      id: `test-event-${sequence}`,
      event_type: eventType,
      timestamp: new Date(startAt + index * intervalMs).toISOString(),
      source,
      simulated,
      severity: "informational",
      evidence: { ...evidence }
    };
  });
}

test("fuerza bruta exige más de diez fallos del mismo origen en 60 segundos", () => {
  const now = Date.now();
  const ten = makeEvents(10, "auth.login_failed", { source_key: "LAB-A", route: "/api/login" }, now);
  assert.equal(detectSecurityIncidents(ten).length, 0);

  const eleven = makeEvents(11, "auth.login_failed", { source_key: "LAB-A", route: "/api/login" }, now);
  const result = detectSecurityIncidents(eleven);
  assert.equal(result.length, 1);
  assert.equal(result[0].title, "Posible ataque de fuerza bruta");
  assert.equal(result[0].evidence.failed_attempts, 11);

  const realEvents = makeEvents(30, "auth.login_failed", { source_key: "REAL-A" }, now, 1_000, "external_monitor", false);
  assert.equal(detectSecurityIncidents(realEvents).length, 0);
});

test("inundación HTTP compara el volumen reciente con el comportamiento previo", () => {
  const previousThreshold = process.env.SENTINEL_HTTP_FLOOD_THRESHOLD;
  const previousMultiplier = process.env.SENTINEL_HTTP_FLOOD_MULTIPLIER;
  process.env.SENTINEL_HTTP_FLOOD_THRESHOLD = "100";
  process.env.SENTINEL_HTTP_FLOOD_MULTIPLIER = "5";
  try {
    const now = Date.now();
    const events: NormalizedSecurityEvent[] = [];
    for (let minuteOffset = 1; minuteOffset <= 3; minuteOffset += 1) {
      events.push(...makeEvents(20, "http.request", { route: "/api/tramites" }, now - (minuteOffset + 1) * 60_000));
    }
    events.push(...makeEvents(100, "http.request", { route: "/api/tramites" }, now - 50_000, 400));
    const result = detectSecurityIncidents(events);
    assert.equal(result.length, 1);
    assert.equal(result[0].rule_id, "http_request_spike");
    assert.equal(result[0].severity, "critical");
    assert.match(result[0].description, /no confirma un DDoS/);
  } finally {
    if (previousThreshold === undefined) delete process.env.SENTINEL_HTTP_FLOOD_THRESHOLD;
    else process.env.SENTINEL_HTTP_FLOOD_THRESHOLD = previousThreshold;
    if (previousMultiplier === undefined) delete process.env.SENTINEL_HTTP_FLOOD_MULTIPLIER;
    else process.env.SENTINEL_HTTP_FLOOD_MULTIPLIER = previousMultiplier;
  }
});

test("reconocimiento requiere diversidad de rutas y respuestas 403/404", () => {
  const now = Date.now();
  const fiveRoutes = ["/admin", "/login", "/backup", "/config", "/unknown"].map((route, index) =>
    makeEvents(1, "route.probe", { source_key: "LAB-RECON", route, status_code: index < 3 ? 404 : 403 }, now + index * 1000)[0]
  );
  assert.equal(detectSecurityIncidents(fiveRoutes).length, 0);

  const sevenRoutes = ["/admin", "/login", "/backup", "/config", "/users", "/api/users", "/unknown"].map((route, index) =>
    makeEvents(1, "route.probe", { source_key: "LAB-RECON", route, status_code: index < 3 ? 404 : 403 }, now + index * 1000)[0]
  );
  const result = detectSecurityIncidents(sevenRoutes);
  assert.equal(result.length, 1);
  assert.equal(result[0].title, "Actividad compatible con reconocimiento web");
  assert.equal(result[0].severity, "medium");
});

test("abuso de API requiere volumen por origen y endpoint y no clasifica errores aislados", () => {
  const now = Date.now();
  const evidence = { source_key: "LAB-API", route: "/api/tramites/buscar" };
  assert.equal(detectSecurityIncidents(makeEvents(79, "api.request", evidence, now, 500)).length, 0);
  const result = detectSecurityIncidents(makeEvents(100, "api.request", evidence, now, 500));
  assert.equal(result.length, 1);
  assert.equal(result[0].title, "Posible abuso de endpoint API");
});

test("la secuencia sintética de trámites requiere acceso, exportación y modificación", () => {
  const now = Date.now();
  const caseId = "TRM-DEMO-2026-000184";
  const incomplete = [
    ...makeEvents(1, "case.access", { case_id: caseId }, now),
    ...makeEvents(1, "case.export", { case_id: caseId }, now + 1_000)
  ];
  assert.equal(detectSecurityIncidents(incomplete).length, 0);

  const complete = [
    ...incomplete,
    ...makeEvents(1, "case.assignment_change", { case_id: caseId }, now + 2_000)
  ];
  const result = detectSecurityIncidents(complete);
  assert.equal(result.length, 1);
  assert.equal(result[0].title, "Posible acceso y extracción no autorizada de expediente");
  assert.equal(result[0].severity, "critical");
});
