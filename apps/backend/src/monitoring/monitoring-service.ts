import { randomUUID } from "node:crypto";
import type Database from "better-sqlite3";
import { ApiError } from "../errors/api-error";
import { database } from "../config/database";
import { isSiteDnsVerified, type Site } from "../sites/site-types";
import type { EventSeverity } from "../security/detection-engine";
import { processSecurityEvents, type SecurityEventInput } from "../security/security-events-service";
import { probeSite, type HttpMonitorOptions, type SiteProbeResult } from "./http-monitor";

export type CheckTrigger = "manual" | "scheduled";

export interface MonitoringSiteSummary {
  id: string;
  name: string;
  domain: string;
  interval_minutes: number;
  last_checked_at: string | null;
  next_check_at: string | null;
  auto_suspended_until: string | null;
  latest_check: SiteProbeResult | null;
}

export interface MonitorCheckRecord extends SiteProbeResult {
  id: string;
  site_id: string;
  checked_at: string;
  trigger: CheckTrigger;
  incidents: ReturnType<typeof processSecurityEvents>["incidents"];
}

export interface MonitoringServiceOptions extends HttpMonitorOptions {
  now?: () => Date;
}

export function getMonitorIntervalMs(environment = process.env): number {
  const parsed = Number(environment.SENTINEL_MONITOR_INTERVAL_MINUTES);
  const minutes = Number.isFinite(parsed) && parsed > 0 ? Math.floor(parsed) : 10;
  return Math.min(24 * 60, Math.max(5, minutes)) * 60_000;
}

function isDnsVerifiedRow(site: Site): boolean {
  return isSiteDnsVerified(site) && site.status === "active";
}

export function createMonitorEvents(site: Site, result: SiteProbeResult, checkedAt: string): SecurityEventInput[] {
  const events: SecurityEventInput[] = [{
    event_type: "monitor.check_completed",
    timestamp: checkedAt,
    source: "external_monitor",
    simulated: false,
    severity: result.available ? "informational" : "high",
    evidence: {
      domain: site.domain,
      available: result.available,
      http_status: result.http_status,
      response_time_ms: result.response_time_ms,
      error_code: result.error_code
    }
  }];
  const add = (
    eventType: string,
    severity: EventSeverity,
    description: string,
    evidence: Record<string, unknown> = {}
  ) => events.push({
    event_type: eventType,
    timestamp: checkedAt,
    source: "external_monitor",
    simulated: false,
    severity,
    evidence: { description, domain: site.domain, ...evidence }
  });

  if (result.error_code === "private_address_blocked" || result.error_code === "dns_resolution_failed") {
    add("monitor.dns_failed", "high", "No se pudo validar una resolución DNS pública y segura.");
  }
  if (result.error_code === "tls_certificate_invalid") {
    add("monitor.tls_invalid", "high", "La conexión TLS no pudo validarse.");
  }
  if (result.error_code === "redirect_domain_blocked" ||
      result.error_code === "redirect_protocol_blocked" ||
      result.error_code === "unsupported_destination" ||
      result.error_code === "redirect_limit_exceeded") {
    add("monitor.redirect_blocked", "medium", "Se bloqueó una redirección que sale del destino autorizado.", {
      error_code: result.error_code,
      redirect_chain: result.redirect_chain
    });
  }
  if (!result.available && result.error_code !== "tls_certificate_invalid" &&
      result.error_code !== "private_address_blocked" && result.error_code !== "dns_resolution_failed") {
    add("monitor.site_unavailable", "high", "La comprobación externa no obtuvo una respuesta HTTP disponible.", {
      error_code: result.error_code,
      http_status: result.http_status
    });
  }
  if (result.http_status === 403 || result.http_status === 429) {
    add("monitor.access_limited", "informational", `El servidor respondió HTTP ${result.http_status}; se suspenderán temporalmente las comprobaciones automáticas.`, {
      http_status: result.http_status
    });
  }
  if (new URL(site.url).protocol === "http:") {
    add("monitor.tls_invalid", "high", "El sitio registrado no utiliza HTTPS.");
  } else if (result.https_valid === false && result.error_code === null) {
    add("monitor.tls_invalid", "high", "La conexión HTTPS no presentó un certificado válido.");
  }
  if (result.days_until_certificate_expiry !== null &&
      result.days_until_certificate_expiry >= 0 &&
      result.days_until_certificate_expiry <= 30) {
    add(
      "monitor.tls_expiring",
      result.days_until_certificate_expiry <= 7 ? "high" : "medium",
      "El certificado TLS está próximo a expirar.",
      {
        days_remaining: result.days_until_certificate_expiry,
        certificate_expires_at: result.certificate_expires_at
      }
    );
  }
  if (result.missing_headers.length > 0) {
    add("monitor.security_headers_missing", "low", "Faltan uno o más encabezados HTTP de seguridad.", {
      missing_headers: result.missing_headers
    });
  }
  return events;
}

function readProbeResult(value: string): SiteProbeResult {
  return JSON.parse(value) as SiteProbeResult;
}

export function createMonitoringService(
  database: Database.Database,
  options: MonitoringServiceOptions = {}
) {
  const inFlight = new Set<string>();
  const now = options.now ?? (() => new Date());
  const intervalMs = getMonitorIntervalMs();

  function getSite(siteId: string): Site {
    const site = database.prepare("SELECT * FROM sites WHERE id = ?").get(siteId) as Site | undefined;
    if (!site) throw new ApiError(404, "No se encontró el sitio solicitado.");
    if (!isDnsVerifiedRow(site)) {
      throw new ApiError(409, "Solo se pueden monitorear sitios activos con propiedad DNS TXT verificada.");
    }
    return site;
  }

  function getState(siteId: string): {
    last_checked_at: string | null;
    last_manual_check_at: string | null;
    auto_suspended_until: string | null;
  } | undefined {
    return database.prepare(`
      SELECT last_checked_at, last_manual_check_at, auto_suspended_until
      FROM site_monitor_state WHERE site_id = ?
    `).get(siteId) as {
      last_checked_at: string | null;
      last_manual_check_at: string | null;
      auto_suspended_until: string | null;
    } | undefined;
  }

  async function checkSite(siteId: string, trigger: CheckTrigger): Promise<MonitorCheckRecord> {
    const site = getSite(siteId);
    if (inFlight.has(siteId)) {
      throw new ApiError(409, "Ya hay una comprobación en curso para este sitio.");
    }
    const started = now();
    const state = getState(siteId);
    if (trigger === "scheduled" &&
        state?.auto_suspended_until &&
        Date.parse(state.auto_suspended_until) > started.getTime()) {
      throw new ApiError(429, "Las comprobaciones automáticas de este sitio están temporalmente suspendidas.");
    }
    if (trigger === "manual" && state?.last_manual_check_at &&
        started.getTime() - Date.parse(state.last_manual_check_at) < 30_000) {
      throw new ApiError(429, "Espera 30 segundos antes de iniciar otra comprobación manual.");
    }

    inFlight.add(siteId);
    try {
      const result = await probeSite(site, options);
      const checkedAt = now().toISOString();
      const suspendedUntil = result.http_status === 403 || result.http_status === 429
        ? new Date(Date.parse(checkedAt) + 60 * 60_000).toISOString()
        : state?.auto_suspended_until && Date.parse(state.auto_suspended_until) > Date.parse(checkedAt)
          ? state.auto_suspended_until
          : null;
      const nextCheckAt = new Date(
        Math.max(
          Date.parse(checkedAt) + intervalMs,
          suspendedUntil ? Date.parse(suspendedUntil) : 0
        )
      ).toISOString();
      const id = randomUUID();
      const insert = database.transaction(() => {
        database.prepare(`
          INSERT INTO site_monitor_checks (
            id, site_id, checked_at, trigger, available, http_status,
            response_time_ms, https_valid, certificate_expires_at,
            missing_headers_json, dns_json, redirect_chain_json,
            error_code, summary_json
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        `).run(
          id,
          site.id,
          checkedAt,
          trigger,
          result.available ? 1 : 0,
          result.http_status,
          result.response_time_ms,
          result.https_valid === null ? null : result.https_valid ? 1 : 0,
          result.certificate_expires_at,
          JSON.stringify(result.missing_headers),
          JSON.stringify(result.dns_addresses),
          JSON.stringify(result.redirect_chain),
          result.error_code,
          JSON.stringify(result)
        );
        database.prepare(`
          INSERT INTO site_monitor_state (
            site_id, last_checked_at, last_manual_check_at,
            next_check_at, auto_suspended_until, updated_at
          ) VALUES (?, ?, ?, ?, ?, ?)
          ON CONFLICT(site_id) DO UPDATE SET
            last_checked_at = excluded.last_checked_at,
            last_manual_check_at = CASE
              WHEN excluded.last_manual_check_at IS NOT NULL THEN excluded.last_manual_check_at
              ELSE site_monitor_state.last_manual_check_at
            END,
            next_check_at = excluded.next_check_at,
            auto_suspended_until = excluded.auto_suspended_until,
            updated_at = excluded.updated_at
        `).run(
          site.id,
          checkedAt,
          trigger === "manual" ? checkedAt : null,
          nextCheckAt,
          suspendedUntil,
          checkedAt
        );
      });
      insert.immediate();

      const findings = createMonitorEvents(site, result, checkedAt);
      const processed = findings.length > 0
        ? processSecurityEvents(database, site, findings)
        : { incidents: [] };
      return { id, site_id: site.id, checked_at: checkedAt, trigger, ...result, incidents: processed.incidents };
    } finally {
      inFlight.delete(siteId);
    }
  }

  function listSites(): MonitoringSiteSummary[] {
    const rows = database.prepare(`
      SELECT sites.id, sites.name, sites.domain,
        state.last_checked_at, state.next_check_at, state.auto_suspended_until,
        checks.summary_json
      FROM sites
      LEFT JOIN site_monitor_state AS state ON state.site_id = sites.id
      LEFT JOIN site_monitor_checks AS checks
        ON checks.id = (
          SELECT latest.id FROM site_monitor_checks AS latest
          WHERE latest.site_id = sites.id
          ORDER BY latest.checked_at DESC LIMIT 1
        )
      WHERE sites.status = 'active'
        AND sites.verification_status = 'verified'
        AND sites.verification_method = 'dns_txt'
        AND sites.verified_at IS NOT NULL
        AND sites.verified_hostname = sites.domain
      ORDER BY sites.name COLLATE NOCASE
    `).all() as Array<{
      id: string;
      name: string;
      domain: string;
      last_checked_at: string | null;
      next_check_at: string | null;
      auto_suspended_until: string | null;
      summary_json: string | null;
    }>;
    return rows.map((row) => ({
      id: row.id,
      name: row.name,
      domain: row.domain,
      interval_minutes: Math.floor(intervalMs / 60_000),
      last_checked_at: row.last_checked_at,
      next_check_at: row.next_check_at,
      auto_suspended_until: row.auto_suspended_until,
      latest_check: row.summary_json ? readProbeResult(row.summary_json) : null
    }));
  }

  function listHistory(siteId: string, limit: number) {
    getSite(siteId);
    const safeLimit = Math.min(100, Math.max(1, limit));
    const rows = database.prepare(`
      SELECT id, site_id, checked_at, trigger, summary_json
      FROM site_monitor_checks WHERE site_id = ?
      ORDER BY checked_at DESC LIMIT ?
    `).all(siteId, safeLimit) as Array<{
      id: string;
      site_id: string;
      checked_at: string;
      trigger: CheckTrigger;
      summary_json: string;
    }>;
    return rows.map((row) => ({
      id: row.id,
      site_id: row.site_id,
      checked_at: row.checked_at,
      trigger: row.trigger,
      ...readProbeResult(row.summary_json)
    }));
  }

  async function runDueChecks(): Promise<void> {
    const currentTime = now().toISOString();
    const dueSites = database.prepare(`
      SELECT sites.id
      FROM sites
      LEFT JOIN site_monitor_state AS state ON state.site_id = sites.id
      WHERE sites.status = 'active'
        AND sites.verification_status = 'verified'
        AND sites.verification_method = 'dns_txt'
        AND sites.verified_at IS NOT NULL
        AND sites.verified_hostname = sites.domain
        AND (state.next_check_at IS NULL OR state.next_check_at <= ?)
        AND (state.auto_suspended_until IS NULL OR state.auto_suspended_until <= ?)
      ORDER BY COALESCE(state.next_check_at, sites.created_at)
      LIMIT 20
    `).all(currentTime, currentTime) as Array<{ id: string }>;

    for (const site of dueSites) {
      try {
        await checkSite(site.id, "scheduled");
      } catch (error) {
        if (!(error instanceof ApiError && error.statusCode === 409)) {
          const code = error instanceof ApiError ? `http_${error.statusCode}` : "processing_error";
          console.error("Falló una comprobación programada de monitoreo.", { siteId: site.id, code });
        }
      }
    }
  }

  return { checkSite, listSites, listHistory, runDueChecks, intervalMs };
}

export const monitoringService = createMonitoringService(database);

let schedulerTimer: NodeJS.Timeout | null = null;
let schedulerRunning = false;

export function startMonitoringScheduler(): void {
  if (schedulerTimer) return;
  const tick = async () => {
    if (schedulerRunning) return;
    schedulerRunning = true;
    try {
      await monitoringService.runDueChecks();
    } finally {
      schedulerRunning = false;
    }
  };
  void tick().catch((error: unknown) => {
    console.error("Falló el ciclo de monitoreo programado.", error);
  });
  schedulerTimer = setInterval(() => {
    void tick().catch((error: unknown) => {
      console.error("Falló el ciclo de monitoreo programado.", error);
    });
  }, 60_000);
}

export function stopMonitoringScheduler(): void {
  if (schedulerTimer) clearInterval(schedulerTimer);
  schedulerTimer = null;
}
