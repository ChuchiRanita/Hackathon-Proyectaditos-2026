import type Database from "better-sqlite3";
import type { Site } from "../sites/site-types";
import { processSecurityEvents, type SecurityEventInput } from "./security-events-service";

export const securityLabScenarios = [
  {
    id: "brute-force",
    name: "Fuerza bruta",
    description: "30 autenticaciones fallidas sintéticas a /api/login.",
    risk: "Alto",
    detects: "Posible ataque de fuerza bruta",
    mitigation: ["Rate limiting", "Retraso progresivo", "Bloqueo temporal", "MFA"]
  },
  {
    id: "http-flood",
    name: "Inundación HTTP",
    description: "Compara 100 solicitudes/minuto habituales con 5,000 sintéticas.",
    risk: "Crítico",
    detects: "Incremento anormal de solicitudes HTTP",
    mitigation: ["Rate limiting", "WAF", "CDN", "Protección DDoS especializada"]
  },
  {
    id: "route-reconnaissance",
    name: "Reconocimiento web",
    description: "Consulta rutas administrativas e inexistentes con respuestas 403/404.",
    risk: "Medio/alto",
    detects: "Actividad compatible con reconocimiento web",
    mitigation: ["Reglas WAF", "Restringir rutas administrativas", "Limitar solicitudes repetitivas"]
  },
  {
    id: "api-abuse",
    name: "Abuso de API",
    description: "100 solicitudes sintéticas a /api/tramites/buscar.",
    risk: "Alto",
    detects: "Posible abuso de endpoint API",
    mitigation: ["Límites por usuario", "Cuotas", "Rate limiting", "Revisión de autenticación"]
  },
  {
    id: "case-theft",
    name: "Robo de trámites",
    description: "Secuencia ficticia de acceso, exportación y modificación de expediente.",
    risk: "Crítico",
    detects: "Posible acceso y extracción no autorizada de expediente",
    mitigation: ["Verificar identidad", "MFA", "Registrar exportaciones", "Autorizar operaciones sensibles"]
  }
] as const;

function event(
  event_type: string,
  timestamp: Date,
  evidence: Record<string, unknown>,
  severity: SecurityEventInput["severity"] = "informational"
): SecurityEventInput {
  return {
    event_type,
    timestamp: timestamp.toISOString(),
    source: "simulation",
    simulated: true,
    severity,
    evidence: { ...evidence, source_key: evidence.source_key ?? "LAB-SOURCE-001" }
  };
}

function createScenarioEvents(scenarioId: string, now: Date): SecurityEventInput[] {
  if (scenarioId === "brute-force") {
    return Array.from({ length: 30 }, (_, index) =>
      event("auth.login_failed", new Date(now.getTime() - 58_000 + index * 2_000), {
        route: "/api/login",
        status_code: 401,
        source_key: "LAB-SOURCE-001",
        credentials_stored: false
      }, "low")
    );
  }

  if (scenarioId === "http-flood") {
    const events: SecurityEventInput[] = [];
    const latestCurrentEvent = now.getTime() - 5_000;
    for (let minuteIndex = 1; minuteIndex <= 5; minuteIndex += 1) {
      const end = latestCurrentEvent - minuteIndex * 60_000;
      const start = end - 60_000;
      for (let index = 0; index < 100; index += 1) {
        events.push(event("http.request", new Date(start + index * 590), {
          route: "/api/tramites",
          source_key: "LAB-SOURCE-HTTP-001",
          status_code: 200,
          baseline: true
        }));
      }
    }
    const currentStart = latestCurrentEvent - 55_000;
    for (let index = 0; index < 5_000; index += 1) {
      events.push(event("http.request", new Date(currentStart + index * 11), {
        route: "/api/tramites",
        source_key: "LAB-SOURCE-HTTP-001",
        status_code: 200,
        baseline: false
      }));
    }
    return events;
  }

  if (scenarioId === "route-reconnaissance") {
    const routes = ["/admin", "/login", "/administrator", "/api/users", "/backup", "/config", "/nonexistent"];
    return routes.map((route, index) =>
      event("route.probe", new Date(now.getTime() - (routes.length - index) * 5_000), {
        route,
        source_key: "LAB-SOURCE-RECON-001",
        status_code: [403, 200, 403, 404, 404, 403, 404][index]
      }, "low")
    );
  }

  if (scenarioId === "api-abuse") {
    return Array.from({ length: 100 }, (_, index) =>
      event("api.request", new Date(now.getTime() - 50_000 + index * 500), {
        route: "/api/tramites/buscar",
        source_key: "LAB-SOURCE-API-001",
        status_code: 200,
        authenticated: false
      })
    );
  }

  if (scenarioId === "case-theft") {
    const base = now.getTime() - 20_000;
    const evidence = {
      case_id: "TRM-DEMO-2026-000184",
      demo_user: "CIUDADANO DEMO",
      source_key: "LAB-ATTACK-TRAMITE-001"
    };
    return [
      event("auth.session_anomaly", new Date(base), { ...evidence, reason: "sesión inusual" }, "medium"),
      event("case.access", new Date(base + 5_000), { ...evidence, action: "consulta de expediente" }, "medium"),
      event("case.export", new Date(base + 10_000), { ...evidence, action: "intento de exportación masiva" }, "high"),
      event("case.assignment_change", new Date(base + 15_000), { ...evidence, action: "intento de cambio de responsable" }, "high"),
      event("case.extraction_alert", new Date(base + 20_000), { ...evidence, action: "alerta de posible extracción" }, "critical")
    ];
  }

  return [];
}

export function runSecurityScenario(
  database: Database.Database,
  site: Pick<Site, "id" | "name">,
  scenarioId: string
) {
  const definition = securityLabScenarios.find((scenario) => scenario.id === scenarioId);
  if (!definition) return null;
  const generatedEvents = createScenarioEvents(scenarioId, new Date());
  const result = processSecurityEvents(database, site, generatedEvents);
  return { scenario: definition, ...result };
}

export function listSimulatedEvents(
  database: Database.Database,
  limit: number
): Array<{
  id: string;
  site_id: string;
  event_type: string;
  timestamp: string;
  source: "simulation";
  simulated: true;
  severity: string;
  evidence: Record<string, unknown>;
  event_group_id: string | null;
}> {
  const safeLimit = Math.min(500, Math.max(1, limit));
  const rows = database.prepare(`
    SELECT id, site_id, event_type, timestamp, source, simulated,
           severity, evidence_json, event_group_id
    FROM security_events
    WHERE source = 'simulation' AND simulated = 1
    ORDER BY timestamp DESC
    LIMIT ?
  `).all(safeLimit) as Array<{
    id: string;
    site_id: string;
    event_type: string;
    timestamp: string;
    source: "simulation";
    simulated: number;
    severity: string;
    evidence_json: string;
    event_group_id: string | null;
  }>;
  return rows.map((row) => ({
    id: row.id,
    site_id: row.site_id,
    event_type: row.event_type,
    timestamp: row.timestamp,
    source: row.source,
    simulated: true,
    severity: row.severity,
    evidence: JSON.parse(row.evidence_json) as Record<string, unknown>,
    event_group_id: row.event_group_id
  }));
}

export function countSimulatedEvents(database: Database.Database): number {
  const row = database.prepare(`
    SELECT COUNT(*) AS count
    FROM security_events
    WHERE source = 'simulation' AND simulated = 1
  `).get() as { count: number };
  return row.count;
}
