export type EventSeverity = "informational" | "low" | "medium" | "high" | "critical";
export type EventSource = "external_monitor" | "simulation";
export const severityLevels: readonly EventSeverity[] = [
  "informational",
  "low",
  "medium",
  "high",
  "critical"
];

export interface NormalizedSecurityEvent {
  id: string;
  event_type: string;
  timestamp: string;
  source: EventSource;
  simulated: boolean;
  severity: EventSeverity;
  evidence: Record<string, unknown>;
}

export interface DetectionResult {
  rule_id: string;
  fingerprint: string;
  title: string;
  description: string;
  impact_potential: string;
  attack_type: string;
  severity: EventSeverity;
  confidence: number;
  source: EventSource;
  simulated: boolean;
  event_ids: string[];
  first_seen_at: string;
  last_seen_at: string;
  evidence: Record<string, unknown>;
  recommended_mitigation: string[];
}

const minute = 60_000;

function stringValue(value: unknown): string | null {
  return typeof value === "string" && value.length > 0 ? value : null;
}

function numberValue(value: unknown): number | null {
  return typeof value === "number" && Number.isFinite(value) ? value : null;
}

function eventTime(event: NormalizedSecurityEvent): number {
  return Date.parse(event.timestamp);
}

function matchesSource(events: NormalizedSecurityEvent[], source: EventSource): NormalizedSecurityEvent[] {
  return events.filter((event) => event.source === source && event.simulated === (source === "simulation"));
}

function groupBy(
  events: NormalizedSecurityEvent[],
  keyFor: (event: NormalizedSecurityEvent) => string | null
): Map<string, NormalizedSecurityEvent[]> {
  const groups = new Map<string, NormalizedSecurityEvent[]>();
  for (const event of events) {
    const key = keyFor(event);
    if (key === null) continue;
    const group = groups.get(key) ?? [];
    group.push(event);
    groups.set(key, group);
  }
  return groups;
}

function detection(
  properties: Omit<DetectionResult, "first_seen_at" | "last_seen_at">,
  events: NormalizedSecurityEvent[]
): DetectionResult {
  const sorted = [...events].sort((a, b) => eventTime(a) - eventTime(b));
  return {
    ...properties,
    first_seen_at: sorted[0]?.timestamp ?? new Date(0).toISOString(),
    last_seen_at: sorted[sorted.length - 1]?.timestamp ?? new Date(0).toISOString()
  };
}

function detectBruteForce(events: NormalizedSecurityEvent[]): DetectionResult[] {
  const candidates = events.filter((event) => event.event_type === "auth.login_failed");
  const results: DetectionResult[] = [];

  for (const [sourceKey, group] of groupBy(candidates, (event) => stringValue(event.evidence.source_key))) {
    const sorted = [...group].sort((a, b) => eventTime(a) - eventTime(b));
    const latest = eventTime(sorted[sorted.length - 1]);
    const window = sorted.filter((event) => eventTime(event) > latest - minute);
    if (window.length < 11) continue;
    results.push(detection({
      rule_id: "auth_brute_force",
      fingerprint: `auth_brute_force:${sourceKey}`,
      title: "Posible ataque de fuerza bruta",
      description: "Se observaron múltiples autenticaciones fallidas desde un mismo origen anonimizado.",
      impact_potential: "La actividad podría facilitar el acceso no autorizado si las credenciales se comprometen; no demuestra que una cuenta haya sido accedida.",
      attack_type: "brute_force",
      severity: "high",
      confidence: 90,
      source: window[0].source,
      simulated: window[0].simulated,
      event_ids: window.map((event) => event.id),
      evidence: {
        failed_attempts: window.length,
        interval_seconds: Math.max(1, Math.round((eventTime(window[window.length - 1]) - eventTime(window[0])) / 1000)),
        resource: stringValue(window[0].evidence.route) ?? "/api/login",
        source_key: sourceKey
      },
      recommended_mitigation: [
        "Aplicar rate limiting al inicio de sesión.",
        "Usar retraso progresivo y bloqueo temporal de cuenta.",
        "Habilitar autenticación multifactor."
      ]
    }, window));
  }
  return results;
}

function detectHttpFlood(events: NormalizedSecurityEvent[]): DetectionResult[] {
  const byRoute = groupBy(
    events.filter((event) => event.event_type === "http.request"),
    (event) => stringValue(event.evidence.route)
  );
  const results: DetectionResult[] = [];
  const absoluteThreshold = Math.max(100, Number(process.env.SENTINEL_HTTP_FLOOD_THRESHOLD) || 1000);
  const multiplier = Math.max(2, Number(process.env.SENTINEL_HTTP_FLOOD_MULTIPLIER) || 5);

  for (const [route, group] of byRoute) {
    const latest = Math.max(...group.map(eventTime));
    const current = group.filter((event) => eventTime(event) > latest - minute);
    if (current.length < absoluteThreshold) continue;

    const baselineCounts = Array.from({ length: 5 }, (_, index) => {
      const end = latest - minute * (index + 1);
      const start = end - minute;
      return group.filter((event) => eventTime(event) > start && eventTime(event) <= end).length;
    });
    const populatedBaseline = baselineCounts.filter((count) => count > 0);
    const baseline = populatedBaseline.length >= 3
      ? populatedBaseline.reduce((sum, count) => sum + count, 0) / populatedBaseline.length
      : null;
    if (baseline !== null && current.length < baseline * multiplier) continue;

    results.push(detection({
      rule_id: "http_request_spike",
      fingerprint: `http_request_spike:${route}`,
      title: "Incremento anormal de solicitudes HTTP",
      description: "El volumen observado en una ruta supera el umbral configurado y es compatible con una inundación HTTP; no confirma un DDoS.",
      impact_potential: "Un incremento sostenido podría degradar la disponibilidad de la ruta o del sitio.",
      attack_type: "http_application_flood",
      severity: "critical",
      confidence: baseline === null ? 75 : 90,
      source: current[0].source,
      simulated: current[0].simulated,
      event_ids: current.map((event) => event.id),
      evidence: {
        route,
        requests_in_window: current.length,
        window_seconds: 60,
        baseline_requests_per_minute: baseline,
        threshold: absoluteThreshold
      },
      recommended_mitigation: [
        "Aplicar límites de solicitudes en la ruta afectada.",
        "Revisar reglas WAF y considerar distribución mediante CDN.",
        "Evaluar protección especializada contra DDoS; este indicador no demuestra un ataque volumétrico."
      ]
    }, current));
  }
  return results;
}

function detectRouteReconnaissance(events: NormalizedSecurityEvent[]): DetectionResult[] {
  const candidates = events.filter((event) => event.event_type === "route.probe");
  const results: DetectionResult[] = [];
  for (const [sourceKey, group] of groupBy(candidates, (event) => stringValue(event.evidence.source_key))) {
    const latest = Math.max(...group.map(eventTime));
    const window = group.filter((event) => eventTime(event) > latest - minute);
    const routes = new Set(window.map((event) => stringValue(event.evidence.route)).filter((route): route is string => route !== null));
    const errorCount = window.filter((event) => {
      const status = numberValue(event.evidence.status_code);
      return status === 403 || status === 404;
    }).length;
    if (routes.size < 6 || errorCount < 3) continue;

    const severity: EventSeverity = routes.size >= 10 ? "high" : "medium";
    results.push(detection({
      rule_id: "web_route_reconnaissance",
      fingerprint: `web_route_reconnaissance:${sourceKey}`,
      title: "Actividad compatible con reconocimiento web",
      description: "Se consultaron múltiples rutas distintas en poco tiempo, incluidas rutas con respuestas 403 o 404.",
      impact_potential: "La exploración podría identificar rutas y recursos que requieren controles adicionales; las respuestas observadas no confirman acceso.",
      attack_type: "web_reconnaissance",
      severity,
      confidence: Math.min(95, 65 + routes.size * 2),
      source: window[0].source,
      simulated: window[0].simulated,
      event_ids: window.map((event) => event.id),
      evidence: {
        distinct_routes: routes.size,
        forbidden_or_not_found: errorCount,
        source_key: sourceKey,
        routes: [...routes].slice(0, 20)
      },
      recommended_mitigation: [
        "Revisar reglas WAF y limitar solicitudes repetitivas.",
        "Restringir rutas administrativas y reducir información innecesaria."
      ]
    }, window));
  }
  return results;
}

function detectApiAbuse(events: NormalizedSecurityEvent[]): DetectionResult[] {
  const candidates = events.filter((event) => event.event_type === "api.request");
  const results: DetectionResult[] = [];
  for (const [key, group] of groupBy(candidates, (event) => {
    const route = stringValue(event.evidence.route);
    const sourceKey = stringValue(event.evidence.source_key);
    return route && sourceKey ? `${sourceKey}|${route}` : null;
  })) {
    const latest = Math.max(...group.map(eventTime));
    const window = group.filter((event) => eventTime(event) > latest - minute);
    if (window.length < 80) continue;
    const [sourceKey, route] = key.split("|");
    results.push(detection({
      rule_id: "api_endpoint_abuse",
      fingerprint: `api_endpoint_abuse:${key}`,
      title: "Posible abuso de endpoint API",
      description: "El mismo origen generó un volumen inusual de solicitudes hacia un endpoint en un intervalo corto.",
      impact_potential: "El volumen podría degradar el endpoint o consumir cuotas y recursos de aplicación.",
      attack_type: "api_abuse",
      severity: "high",
      confidence: 88,
      source: window[0].source,
      simulated: window[0].simulated,
      event_ids: window.map((event) => event.id),
      evidence: {
        route,
        requests_in_window: window.length,
        window_seconds: 60,
        source_key: sourceKey
      },
      recommended_mitigation: [
        "Configurar límites y cuotas por usuario.",
        "Revisar autenticación y aplicar rate limiting al endpoint.",
        "Analizar operaciones sensibles asociadas."
      ]
    }, window));
  }
  return results;
}

function detectCaseAnomaly(events: NormalizedSecurityEvent[]): DetectionResult[] {
  const candidates = events.filter((event) =>
    ["case.access", "case.export", "case.assignment_change"].includes(event.event_type)
  );
  const results: DetectionResult[] = [];
  for (const [caseId, group] of groupBy(candidates, (event) => stringValue(event.evidence.case_id))) {
    const latest = Math.max(...group.map(eventTime));
    const detectedEvents = group.filter((event) => eventTime(event) > latest - 5 * minute);
    const types = new Set(detectedEvents.map((event) => event.event_type));
    if (!types.has("case.access") || !types.has("case.export") || !types.has("case.assignment_change")) continue;
    const window = events.filter((event) =>
      event.evidence.case_id === caseId &&
      event.source === detectedEvents[0].source &&
      event.simulated === detectedEvents[0].simulated &&
      eventTime(event) > latest - 5 * minute
    );
    results.push(detection({
      rule_id: "case_data_extraction_anomaly",
      fingerprint: `case_data_extraction_anomaly:${caseId}`,
      title: "Posible acceso y extracción no autorizada de expediente",
      description: "La secuencia sintética o registrada combina acceso, exportación y cambio de responsable; requiere revisión humana.",
      impact_potential: "Si se confirma, la secuencia podría implicar exposición o modificación no autorizada de información del trámite.",
      attack_type: "case_data_extraction",
      severity: "critical",
      confidence: 90,
      source: window[0].source,
      simulated: window[0].simulated,
      event_ids: window.map((event) => event.id),
      evidence: {
        case_id: caseId,
        sequence: ["case.access", "case.export", "case.assignment_change"],
        event_count: window.length
      },
      recommended_mitigation: [
        "Verificar la identidad y aplicar control de acceso por roles.",
        "Habilitar MFA y registrar las exportaciones.",
        "Requerir autorización adicional para operaciones sensibles.",
        "Revocar sesiones sospechosas tras validación."
      ]
    }, window));
  }
  return results;
}

function detectExternalMonitorFindings(events: NormalizedSecurityEvent[]): DetectionResult[] {
  const titles: Record<string, {
    title: string;
    attackType: string;
    severity: EventSeverity;
    impact: string;
    mitigation: string[];
  }> = {
    "monitor.site_unavailable": {
      title: "Sitio no disponible en comprobación externa",
      attackType: "availability",
      severity: "high",
      impact: "Los usuarios podrían experimentar una interrupción; una comprobación aislada no identifica la causa.",
      mitigation: ["Verificar disponibilidad del servicio y revisar el proveedor de alojamiento."]
    },
    "monitor.dns_failed": {
      title: "Error de resolución DNS",
      attackType: "dns_configuration",
      severity: "high",
      impact: "Una resolución DNS incorrecta podría impedir que usuarios legítimos lleguen al sitio.",
      mitigation: ["Revisar la resolución DNS autoritativa y la configuración del dominio."]
    },
    "monitor.tls_invalid": {
      title: "Certificado TLS inválido o no verificable",
      attackType: "tls_configuration",
      severity: "high",
      impact: "Los navegadores podrían rechazar la conexión segura o mostrar advertencias.",
      mitigation: ["Renovar o reinstalar un certificado TLS válido para el dominio."]
    },
    "monitor.tls_expiring": {
      title: "Certificado TLS próximo a expirar",
      attackType: "tls_expiration",
      severity: "medium",
      impact: "Al expirar el certificado, los navegadores pueden bloquear o advertir sobre conexiones HTTPS.",
      mitigation: ["Renovar el certificado antes de su fecha de expiración."]
    },
    "monitor.security_headers_missing": {
      title: "Faltan encabezados HTTP de seguridad",
      attackType: "http_security_configuration",
      severity: "low",
      impact: "La ausencia de encabezados reduce algunas protecciones del navegador; no demuestra una vulnerabilidad explotable.",
      mitigation: ["Revisar y configurar los encabezados de seguridad recomendados."]
    },
    "monitor.redirect_blocked": {
      title: "Redirección externa bloqueada",
      attackType: "redirect_configuration",
      severity: "medium",
      impact: "Una redirección inesperada puede confundir a usuarios o indicar una configuración incorrecta.",
      mitigation: ["Verificar la configuración de redirección del dominio autorizado."]
    },
    "monitor.access_limited": {
      title: "Acceso de monitoreo limitado por el sitio",
      attackType: "monitor_access_limited",
      severity: "informational",
      impact: "La disponibilidad externa puede quedar parcialmente sin medir mientras se respeta la limitación del sitio.",
      mitigation: ["Revisar manualmente si el sitio limita las comprobaciones automatizadas."]
    }
  };
  const results: DetectionResult[] = [];
  for (const event of events) {
    if (event.source !== "external_monitor" || event.simulated || !titles[event.event_type]) continue;
    const definition = titles[event.event_type];
    const daysRemaining = numberValue(event.evidence.days_remaining);
    results.push(detection({
      rule_id: event.event_type,
      fingerprint: `external_monitor:${event.event_type}`,
      title: definition.title,
      description: stringValue(event.evidence.description) ?? definition.title,
      impact_potential: definition.impact,
      attack_type: definition.attackType,
      severity: event.event_type === "monitor.tls_expiring" && daysRemaining !== null && daysRemaining <= 7
        ? "high"
        : definition.severity,
      confidence: 100,
      source: "external_monitor",
      simulated: false,
      event_ids: [event.id],
      evidence: event.evidence,
      recommended_mitigation: definition.mitigation
    }, [event]));
  }
  return results;
}

export function detectSecurityIncidents(events: NormalizedSecurityEvent[]): DetectionResult[] {
  const results: DetectionResult[] = [];
  results.push(...detectExternalMonitorFindings(matchesSource(events, "external_monitor")));
  const simulations = matchesSource(events, "simulation");
  results.push(...detectBruteForce(simulations));
  results.push(...detectHttpFlood(simulations));
  results.push(...detectRouteReconnaissance(simulations));
  results.push(...detectApiAbuse(simulations));
  results.push(...detectCaseAnomaly(simulations));
  return results;
}
