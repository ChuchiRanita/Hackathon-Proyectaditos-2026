import {
  createHash,
  randomBytes,
  randomUUID,
  timingSafeEqual
} from "node:crypto";
import { isIP } from "node:net";
import { isSiteDnsVerified } from "../sites/site-types";
import type { Site } from "../sites/site-types";
import { ApiError } from "../errors/api-error";
import { database } from "../config/database";

const credentialByteLength = 32;
const credentialPrefixLength = 12;
const maximumEventsPerBatch = 50;
const maximumFutureSkewMs = 5 * 60 * 1000;
const staleAfterMs = 2 * 60 * 1000;
const rateWindowMs = 60 * 1000;
const maximumRequestsPerWindow = 60;

export type IntegrationType = "node_express" | "node_http";
export type IntegrationStatus =
  | "not_connected"
  | "pending_installation"
  | "connected"
  | "inactive"
  | "revoked"
  | "error";

export interface IntegrationSummary {
  id: string;
  site_id: string;
  integration_type: IntegrationType;
  credential_prefix: string;
  status: IntegrationStatus;
  agent_version: string | null;
  created_at: string;
  last_seen_at: string | null;
  revoked_at: string | null;
  total_events: number;
  events_24h: number;
}

export interface TelemetryEventInput {
  event_id: string;
  event_type: string;
  timestamp: string;
  http_method: string;
  route: string;
  status_code: number;
  duration_ms: number;
  response_size: number;
  source_ip_kind: "client_verified" | "proxy_observed" | "unknown";
  source_ip_hash: string | null;
  source_ip_masked: string | null;
  user_agent: string | null;
  integration_id: string;
  agent_version: string;
}

interface IntegrationRow {
  id: string;
  site_id: string;
  integration_type: IntegrationType;
  credential_hash: string;
  credential_prefix: string;
  status: Exclude<IntegrationStatus, "not_connected">;
  agent_version: string | null;
  created_at: string;
  last_seen_at: string | null;
  revoked_at: string | null;
}

const requestBuckets = new Map<string, { startedAt: number; count: number }>();

function hashCredential(token: string): string {
  return createHash("sha256").update(token, "utf8").digest("hex");
}

function newCredential(): string {
  return randomBytes(credentialByteLength).toString("base64url");
}

function requireVerifiedSite(siteId: string): void {
  const site = database.prepare("SELECT * FROM sites WHERE id = ?").get(siteId) as Site | undefined;
  if (!site) throw new ApiError(404, "El sitio no existe.");
  if (!isSiteDnsVerified(site)) {
    throw new ApiError(409, "El sitio debe estar verificado mediante DNS TXT.");
  }
}

function publicStatus(row: IntegrationRow): IntegrationStatus {
  if (row.status === "connected" && row.last_seen_at) {
    if (Date.now() - Date.parse(row.last_seen_at) > staleAfterMs) {
      database.prepare(`
        UPDATE site_integrations SET status = 'inactive'
        WHERE id = ? AND status = 'connected'
      `).run(row.id);
      return "inactive";
    }
  }
  return row.status;
}

function toSummary(row: IntegrationRow): IntegrationSummary {
  return {
    id: row.id,
    site_id: row.site_id,
    integration_type: row.integration_type,
    credential_prefix: row.credential_prefix,
    status: publicStatus(row),
    agent_version: row.agent_version,
    created_at: row.created_at,
    last_seen_at: row.last_seen_at,
    revoked_at: row.revoked_at,
    total_events: Number(
      (database.prepare(
        "SELECT COUNT(*) AS count FROM telemetry_events WHERE site_id = ? AND integration_id = ?"
      ).get(row.site_id, row.id) as { count: number }).count
    ),
    events_24h: Number(
      (database.prepare(
        "SELECT COUNT(*) AS count FROM telemetry_events WHERE site_id = ? AND integration_id = ? AND received_at >= ?"
      ).get(row.site_id, row.id, new Date(Date.now() - 24 * 60 * 60 * 1000).toISOString()) as { count: number }).count
    )
  };
}

export function listIntegrations(siteId: string): IntegrationSummary[] {
  requireVerifiedSite(siteId);
  const rows = database.prepare(
    "SELECT * FROM site_integrations WHERE site_id = ? ORDER BY created_at DESC"
  ).all(siteId) as IntegrationRow[];
  return rows.map(toSummary);
}

export function createIntegration(
  siteId: string,
  integrationType: IntegrationType
): { integration: IntegrationSummary; token: string } {
  requireVerifiedSite(siteId);
  if (integrationType !== "node_express" && integrationType !== "node_http") {
    throw new ApiError(400, "El tipo de integración no es válido.");
  }
  const existing = database.prepare(`
    SELECT 1 FROM site_integrations
    WHERE site_id = ? AND integration_type = ? AND status != 'revoked'
  `).get(siteId, integrationType);
  if (existing) throw new ApiError(409, "Ya existe una integración activa de este tipo.");
  const id = randomUUID();
  const token = newCredential();
  const now = new Date().toISOString();
  try {
    database.prepare(`
      INSERT INTO site_integrations (
        id, site_id, integration_type, credential_hash, credential_prefix,
        status, created_at
      ) VALUES (?, ?, ?, ?, ?, 'pending_installation', ?)
    `).run(id, siteId, integrationType, hashCredential(token), token.slice(0, credentialPrefixLength), now);
  } catch (error) {
    if (
      typeof error === "object" && error !== null && "code" in error &&
      error.code === "SQLITE_CONSTRAINT_UNIQUE"
    ) {
      throw new ApiError(409, "Ya existe una integración activa de este tipo.");
    }
    throw error;
  }
  const row = database.prepare("SELECT * FROM site_integrations WHERE id = ?").get(id) as IntegrationRow;
  return { integration: toSummary(row), token };
}

export function regenerateIntegration(
  siteId: string,
  integrationId: string
): { integration: IntegrationSummary; token: string } {
  requireVerifiedSite(siteId);
  const current = database.prepare(
    "SELECT * FROM site_integrations WHERE id = ? AND site_id = ?"
  ).get(integrationId, siteId) as IntegrationRow | undefined;
  if (!current || current.status === "revoked") {
    throw new ApiError(404, "La integración no existe o fue revocada.");
  }
  const token = newCredential();
  database.prepare(`
    UPDATE site_integrations
    SET credential_hash = ?, credential_prefix = ?, status = 'pending_installation',
        agent_version = NULL, last_seen_at = NULL
    WHERE id = ? AND site_id = ?
  `).run(hashCredential(token), token.slice(0, credentialPrefixLength), integrationId, siteId);
  const row = database.prepare("SELECT * FROM site_integrations WHERE id = ?").get(integrationId) as IntegrationRow;
  return { integration: toSummary(row), token };
}

export function revokeIntegration(siteId: string, integrationId: string): IntegrationSummary {
  requireVerifiedSite(siteId);
  const now = new Date().toISOString();
  const result = database.prepare(`
    UPDATE site_integrations
    SET status = 'revoked', revoked_at = ?
    WHERE id = ? AND site_id = ? AND status != 'revoked'
  `).run(now, integrationId, siteId);
  if (result.changes === 0) throw new ApiError(404, "La integración no existe o ya fue revocada.");
  const row = database.prepare("SELECT * FROM site_integrations WHERE id = ?").get(integrationId) as IntegrationRow;
  return toSummary(row);
}

export function authenticateAgent(authorization: string | undefined): IntegrationRow | null {
  const match = authorization?.match(/^Bearer ([A-Za-z0-9_-]{40,64})$/);
  if (!match) return null;
  const token = match[1];
  const prefix = token.slice(0, credentialPrefixLength);
  const rows = database.prepare(`
    SELECT i.* FROM site_integrations i
    JOIN sites s ON s.id = i.site_id
    WHERE i.credential_prefix = ? AND i.status != 'revoked'
      AND s.verification_status = 'verified'
      AND s.verification_method = 'dns_txt'
      AND s.verified_at IS NOT NULL
      AND s.verified_hostname = s.domain
  `).all(prefix) as IntegrationRow[];
  const tokenHash = Buffer.from(hashCredential(token), "hex");
  for (const row of rows) {
    const storedHash = Buffer.from(row.credential_hash, "hex");
    if (storedHash.length === tokenHash.length && timingSafeEqual(storedHash, tokenHash)) {
      return row;
    }
  }
  return null;
}

export function allowIntegrationRequest(integrationId: string, now = Date.now()): boolean {
  let bucket = requestBuckets.get(integrationId);
  if (!bucket || now - bucket.startedAt >= rateWindowMs) {
    if (!bucket && requestBuckets.size >= 10_000) {
      for (const [key, value] of requestBuckets) {
        if (now - value.startedAt >= rateWindowMs) requestBuckets.delete(key);
      }
    }
    if (!bucket && requestBuckets.size >= 10_000) return false;
    bucket = { startedAt: now, count: 0 };
    requestBuckets.set(integrationId, bucket);
  }
  if (bucket.count >= maximumRequestsPerWindow) return false;
  bucket.count += 1;
  return true;
}

export function markIntegrationError(integrationId: string): void {
  database.prepare(`
    UPDATE site_integrations SET status = 'error'
    WHERE id = ? AND status != 'revoked'
  `).run(integrationId);
}

function validateEvent(value: unknown, integration: IntegrationRow): TelemetryEventInput {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    throw new ApiError(400, "El lote contiene un evento inválido.");
  }
  const event = value as Record<string, unknown>;
  const stringField = (key: string, maxLength: number): string | null => {
    const field = event[key];
    if (field === null && ["source_ip_hash", "source_ip_masked", "user_agent"].includes(key)) return null;
    if (typeof field !== "string" || field.length === 0 || field.length > maxLength) {
      throw new ApiError(400, "El lote contiene un evento inválido.");
    }
    return field;
  };
  const timestamp = stringField("timestamp", 40)!;
  const timestampMs = Date.parse(timestamp);
  if (!Number.isFinite(timestampMs) || timestampMs > Date.now() + maximumFutureSkewMs) {
    throw new ApiError(400, "El lote contiene un evento con fecha inválida.");
  }
  const eventId = stringField("event_id", 64)!;
  const eventType = stringField("event_type", 40)!;
  const method = stringField("http_method", 12)!;
  const route = stringField("route", 512)!;
  const userAgent = stringField("user_agent", 256);
  const sourceHash = stringField("source_ip_hash", 64);
  const sourceMasked = stringField("source_ip_masked", 80);
  const sourceIpKind = event.source_ip_kind === undefined ? "unknown" : event.source_ip_kind;
  if (!isSourceIpKind(sourceIpKind)) {
    throw new ApiError(400, "El lote contiene un evento inválido.");
  }
  const agentVersion = stringField("agent_version", 32)!;
  const numeric = (key: string, min: number, max: number): number => {
    const field = event[key];
    if (typeof field !== "number" || !Number.isFinite(field) || field < min || field > max) {
      throw new ApiError(400, "El lote contiene un evento inválido.");
    }
    return field;
  };
  const statusCode = numeric("status_code", 100, 599);
  const durationMs = numeric("duration_ms", 0, 3_600_000);
  const responseSize = numeric("response_size", 0, 1_000_000_000);
  if (
    !/^[A-Za-z0-9_-]{8,64}$/.test(eventId) ||
    eventType !== "http_request" ||
    !/^[A-Z]{1,12}$/.test(method) ||
    !route.startsWith("/") || /[?#\r\n]/.test(route) ||
    (sourceHash !== null && !/^[a-f0-9]{64}$/.test(sourceHash)) ||
    (sourceMasked !== null && !isValidMaskedAddress(sourceMasked)) ||
    (userAgent !== null && /[\u0000-\u001f\u007f]/.test(userAgent)) ||
    !Number.isInteger(statusCode) ||
    !Number.isInteger(responseSize) ||
    event.integration_id !== integration.id ||
    agentVersion.length === 0
  ) {
    throw new ApiError(400, "El lote contiene un evento inválido.");
  }
  return {
    event_id: eventId,
    event_type: eventType,
    timestamp: new Date(timestampMs).toISOString(),
    http_method: method,
    route,
    status_code: statusCode,
    duration_ms: durationMs,
    response_size: responseSize,
    source_ip_kind: sourceIpKind,
    source_ip_hash: sourceHash,
    source_ip_masked: sourceMasked,
    user_agent: userAgent,
    integration_id: integration.id,
    agent_version: agentVersion
  };
}

function isSourceIpKind(value: unknown): value is TelemetryEventInput["source_ip_kind"] {
  return value === "client_verified" || value === "proxy_observed" || value === "unknown";
}

function isValidMaskedAddress(value: string): boolean {
  const [address, prefix, ...extra] = value.split("/");
  if (extra.length > 0) return false;
  if (prefix === "24" && isIP(address) === 4) {
    return Number(address.split(".")[3]) === 0;
  }
  return prefix === "48" && isIP(address) === 6 && address.endsWith("::");
}

export function ingestTelemetry(
  integration: IntegrationRow,
  body: unknown
): { accepted: number; duplicates: number } {
  if (integration.status === "revoked") throw new ApiError(401, "Credencial no válida.");
  if (
    typeof body !== "object" || body === null || Array.isArray(body) ||
    !("events" in body) || !Array.isArray(body.events) ||
    body.events.length === 0 || body.events.length > maximumEventsPerBatch
  ) {
    throw new ApiError(400, "El lote de telemetría no es válido.");
  }
  const events = body.events.map((event) => validateEvent(event, integration));
  if (events.some((event) => event.agent_version !== events[0].agent_version)) {
    throw new ApiError(400, "El lote contiene versiones de agente inconsistentes.");
  }
  const receivedAt = new Date().toISOString();
  const insert = database.prepare(`
    INSERT OR IGNORE INTO telemetry_events (
      site_id, integration_id, event_id, event_type, timestamp, http_method, route,
      status_code, duration_ms, response_size, source_ip_kind, source_ip_hash, source_ip_masked,
      user_agent, received_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `);
  const updateIntegration = database.prepare(`
    UPDATE site_integrations
    SET status = 'connected', last_seen_at = ?, agent_version = ?
    WHERE id = ? AND site_id = ? AND status != 'revoked'
  `);
  const result = database.transaction(() => {
    const activeIntegration = database.prepare(`
      SELECT 1 FROM site_integrations i
      JOIN sites s ON s.id = i.site_id
      WHERE i.id = ? AND i.site_id = ? AND i.credential_hash = ?
        AND i.status != 'revoked'
        AND s.verification_status = 'verified'
        AND s.verification_method = 'dns_txt'
        AND s.verified_at IS NOT NULL
        AND s.verified_hostname = s.domain
    `).get(integration.id, integration.site_id, integration.credential_hash);
    if (!activeIntegration) throw new ApiError(401, "Credencial no válida.");

    let accepted = 0;
    for (const event of events) {
      accepted += insert.run(
        integration.site_id, integration.id, event.event_id, event.event_type,
        event.timestamp, event.http_method, event.route, event.status_code,
        event.duration_ms, event.response_size, event.source_ip_kind, event.source_ip_hash,
        event.source_ip_masked, event.user_agent, receivedAt
      ).changes;
    }
    updateIntegration.run(receivedAt, events[0].agent_version, integration.id, integration.site_id);
    return { accepted, duplicates: events.length - accepted };
  }).immediate();
  return result;
}

export function getMonitoringSites(): Array<{ id: string; name: string; domain: string }> {
  return database.prepare(`
    SELECT s.id, s.name, s.domain
    FROM sites s
    WHERE s.verification_status = 'verified'
    ORDER BY s.name COLLATE NOCASE
  `).all() as Array<{ id: string; name: string; domain: string }>;
}

export interface MonitoringFilters {
  siteId: string;
  from: string;
  to: string;
  statusCode?: number;
  method?: string;
  route?: string;
}

function eventFilters(filters: MonitoringFilters): { where: string; params: unknown[] } {
  const clauses = ["site_id = ?", "received_at >= ?", "received_at <= ?"];
  const params: unknown[] = [filters.siteId, filters.from, filters.to];
  if (filters.statusCode !== undefined) {
    clauses.push("status_code = ?");
    params.push(filters.statusCode);
  }
  if (filters.method) {
    clauses.push("http_method = ?");
    params.push(filters.method);
  }
  if (filters.route) {
    clauses.push("instr(route, ?) > 0");
    params.push(filters.route);
  }
  return { where: clauses.join(" AND "), params };
}

export function getMonitoringSummary(filters: MonitoringFilters): Record<string, unknown> {
  const { where, params } = eventFilters(filters);
  const summary = database.prepare(`
    SELECT COUNT(*) AS requests,
      COALESCE(AVG(duration_ms), 0) AS average_duration_ms,
      SUM(CASE WHEN status_code >= 400 THEN 1 ELSE 0 END) AS errors,
      COUNT(DISTINCT source_ip_hash) AS anonymized_origins
    FROM telemetry_events WHERE ${where}
  `).get(...params) as Record<string, number>;
  const observationCount = Number(summary.requests);
  const percentile95 = observationCount >= 20
    ? (database.prepare(
      `SELECT duration_ms FROM telemetry_events WHERE ${where} ORDER BY duration_ms LIMIT 1 OFFSET ?`
    ).get(...params, Math.ceil(observationCount * 0.95) - 1) as { duration_ms: number }).duration_ms
    : null;
  const group = (column: "status_code" | "http_method" | "route") => database.prepare(`
    SELECT ${column} AS label, COUNT(*) AS count
    FROM telemetry_events WHERE ${where}
    GROUP BY ${column} ORDER BY count DESC LIMIT 10
  `).all(...params);
  const timeline = database.prepare(`
    SELECT strftime('%Y-%m-%dT%H:00:00Z', received_at) AS bucket, COUNT(*) AS count
    FROM telemetry_events WHERE ${where}
    GROUP BY bucket ORDER BY bucket
  `).all(...params);
  const latest = database.prepare(`
    SELECT event_id, event_type, timestamp, http_method, route, status_code,
      duration_ms, response_size, source, source_ip_kind, source_ip_masked, user_agent, received_at
    FROM telemetry_events WHERE ${where}
    ORDER BY received_at DESC LIMIT 50
  `).all(...params);
  return {
    requests: summary.requests,
    average_duration_ms: summary.average_duration_ms,
    p95_duration_ms: percentile95,
    errors: summary.errors,
    anonymized_origins: summary.anonymized_origins,
    by_status: group("status_code"),
    by_method: group("http_method"),
    by_route: group("route"),
    timeline,
    latest
  };
}

export function parseMonitoringFilters(siteId: unknown, query: Record<string, unknown>): MonitoringFilters {
  if (typeof siteId !== "string" || siteId.length === 0) {
    throw new ApiError(400, "Selecciona un sitio.");
  }
  const now = new Date();
  const from = typeof query.from === "string" ? query.from : new Date(now.getTime() - 24 * 60 * 60 * 1000).toISOString();
  const to = typeof query.to === "string" ? query.to : now.toISOString();
  if (!Number.isFinite(Date.parse(from)) || !Number.isFinite(Date.parse(to)) || Date.parse(from) > Date.parse(to)) {
    throw new ApiError(400, "El rango de fechas no es válido.");
  }
  const siteExists = database.prepare("SELECT 1 FROM sites WHERE id = ? AND verification_status = 'verified'").get(siteId);
  if (!siteExists) throw new ApiError(404, "El sitio verificado no existe.");
  const statusCode = query.status_code === undefined ? undefined : Number(query.status_code);
  if (statusCode !== undefined && (!Number.isInteger(statusCode) || statusCode < 100 || statusCode > 599)) {
    throw new ApiError(400, "El filtro de código HTTP no es válido.");
  }
  const method = typeof query.method === "string" ? query.method.toUpperCase() : undefined;
  if (method !== undefined && !/^[A-Z]{1,12}$/.test(method)) throw new ApiError(400, "El filtro de método no es válido.");
  const route = typeof query.route === "string" ? query.route.slice(0, 200) : undefined;
  return {
    siteId,
    from: new Date(from).toISOString(),
    to: new Date(to).toISOString(),
    statusCode,
    method,
    route
  };
}

export function resetTelemetryStateForTests(): void {
  requestBuckets.clear();
}
