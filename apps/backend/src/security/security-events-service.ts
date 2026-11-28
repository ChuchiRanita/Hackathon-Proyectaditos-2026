import { randomUUID } from "node:crypto";
import type Database from "better-sqlite3";
import {
  detectSecurityIncidents,
  type DetectionResult,
  type EventSeverity,
  type EventSource,
  type NormalizedSecurityEvent
} from "./detection-engine";

export interface SecurityEventInput {
  event_type: string;
  timestamp: string;
  source: EventSource;
  simulated: boolean;
  severity: EventSeverity;
  evidence: Record<string, unknown>;
}

export interface SecurityIncident {
  id: string;
  site_id: string;
  site_name: string;
  title: string;
  description: string;
  impact_potential: string;
  attack_type: string;
  rule_id: string;
  severity: EventSeverity;
  confidence: number;
  source: EventSource;
  simulated: boolean;
  status: "open" | "acknowledged" | "resolved";
  first_seen_at: string;
  last_seen_at: string;
  event_count: number;
  evidence: Record<string, unknown>;
  recommended_mitigation: string[];
  mitigation_status: string;
  created_at: string;
  updated_at: string;
}

type IncidentRow = Omit<SecurityIncident, "evidence" | "recommended_mitigation" | "simulated"> & {
  evidence_json: string;
  recommended_mitigation: string;
  simulated: number;
};

function parseJson<T>(value: string): T {
  return JSON.parse(value) as T;
}

function persistDetection(
  database: Database.Database,
  siteId: string,
  siteName: string,
  result: DetectionResult,
  now: string
): string {
  const existing = database.prepare(`
    SELECT id FROM security_incidents
    WHERE site_id = ? AND fingerprint = ? AND source = ? AND status != 'resolved'
  `).get(siteId, result.fingerprint, result.source) as { id: string } | undefined;
  const incidentId = existing?.id ?? randomUUID();

  if (existing) {
    database.prepare(`
      UPDATE security_incidents
      SET title = ?, description = ?, impact_potential = ?, severity = ?, confidence = ?,
          last_seen_at = ?, evidence_json = ?, recommended_mitigation = ?,
          updated_at = ?
      WHERE id = ?
    `).run(
      result.title,
      result.description,
      result.impact_potential,
      result.severity,
      result.confidence,
      result.last_seen_at,
      JSON.stringify({ ...result.evidence, rule_id: result.rule_id }),
      JSON.stringify(result.recommended_mitigation),
      now,
      incidentId
    );
  } else {
    database.prepare(`
      INSERT INTO security_incidents (
        id, site_id, site_name, title, description, attack_type, rule_id,
        impact_potential, fingerprint, severity, confidence, source, simulated, status,
        first_seen_at, last_seen_at, event_count, evidence_json,
        recommended_mitigation, mitigation_status, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'open', ?, ?, 0, ?, ?, 'recommended', ?, ?)
    `).run(
      incidentId,
      siteId,
      siteName,
      result.title,
      result.description,
      result.attack_type,
      result.rule_id,
      result.impact_potential,
      result.fingerprint,
      result.severity,
      result.confidence,
      result.source,
      result.simulated ? 1 : 0,
      result.first_seen_at,
      result.last_seen_at,
      JSON.stringify({ ...result.evidence, rule_id: result.rule_id }),
      JSON.stringify(result.recommended_mitigation),
      now,
      now
    );
  }

  const ids = [...new Set(result.event_ids)];
  if (ids.length > 0) {
    const placeholders = ids.map(() => "?").join(", ");
    database.prepare(`
      UPDATE security_events
      SET event_group_id = ?
      WHERE site_id = ? AND id IN (${placeholders}) AND source = ? AND simulated = ?
    `).run(incidentId, siteId, ...ids, result.source, result.simulated ? 1 : 0);
  }
  database.prepare(`
    UPDATE security_incidents
    SET event_count = (
      SELECT COUNT(*) FROM security_events WHERE event_group_id = ?
    )
    WHERE id = ?
  `).run(incidentId, incidentId);
  return incidentId;
}

export function processSecurityEvents(
  database: Database.Database,
  site: { id: string; name: string },
  events: SecurityEventInput[]
): { events: NormalizedSecurityEvent[]; incidents: SecurityIncident[] } {
  if (events.length === 0) return { events: [], incidents: [] };
  for (const event of events) {
    if ((event.source === "simulation") !== event.simulated) {
      throw new Error("La fuente del evento no coincide con su indicador simulated.");
    }
    if (!Number.isFinite(Date.parse(event.timestamp))) {
      throw new Error("La fecha del evento no es válida.");
    }
  }

  const now = new Date().toISOString();
  const inserted = events.map((event) => ({
    ...event,
    id: randomUUID()
  }));
  const persist = database.transaction(() => {
    const insertEvent = database.prepare(`
      INSERT INTO security_events (
        id, site_id, event_type, timestamp, source, simulated,
        severity, evidence_json, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);
    for (const event of inserted) {
      insertEvent.run(
        event.id,
        site.id,
        event.event_type,
        event.timestamp,
        event.source,
        event.simulated ? 1 : 0,
        event.severity,
        JSON.stringify(event.evidence),
        now
      );
    }

    const newest = Math.max(...inserted.map((event) => Date.parse(event.timestamp)));
    const oldest = new Date(newest - 10 * 60_000).toISOString();
    const persistedEvents = database.prepare(`
      SELECT id, event_type, timestamp, source, simulated, severity, evidence_json
      FROM security_events
      WHERE site_id = ? AND timestamp >= ? AND timestamp <= ?
      ORDER BY timestamp ASC
      LIMIT 10000
    `).all(site.id, oldest, new Date(newest).toISOString()) as Array<{
      id: string;
      event_type: string;
      timestamp: string;
      source: EventSource;
      simulated: number;
      severity: EventSeverity;
      evidence_json: string;
    }>;
    const normalized = persistedEvents.map((event): NormalizedSecurityEvent => ({
      id: event.id,
      event_type: event.event_type,
      timestamp: event.timestamp,
      source: event.source,
      simulated: event.simulated === 1,
      severity: event.severity,
      evidence: parseJson<Record<string, unknown>>(event.evidence_json)
    }));

    const newEventIds = new Set<string>(inserted.map((event) => event.id));
    const detections = detectSecurityIncidents(normalized).filter((result) =>
      result.event_ids.some((id) => newEventIds.has(id))
    );
    const incidentIds = new Set<string>();
    for (const result of detections) {
      const incidentId = persistDetection(database, site.id, site.name, result, now);
      incidentIds.add(incidentId);
    }

    const incidents = [...incidentIds].map((id) =>
      getIncident(database, id)
    ).filter((incident): incident is SecurityIncident => incident !== null);
    return { events: inserted.map((event) => ({ ...event })), incidents };
  });
  return persist.immediate();
}

export function getIncident(database: Database.Database, id: string): SecurityIncident | null {
  const row = database.prepare(`
    SELECT incident.*, COALESCE(sites.name, incident.site_name) AS site_name
    FROM security_incidents AS incident
    LEFT JOIN sites ON sites.id = incident.site_id
    WHERE incident.id = ?
  `).get(id) as IncidentRow | undefined;
  if (!row) return null;
  return {
    ...row,
    simulated: row.simulated === 1,
    evidence: parseJson<Record<string, unknown>>(row.evidence_json),
    recommended_mitigation: parseJson<string[]>(row.recommended_mitigation)
  };
}

export function listIncidents(
  database: Database.Database,
  filters: { simulated?: boolean; severity?: EventSeverity; status?: string; siteId?: string; limit?: number }
): SecurityIncident[] {
  const { where, values } = incidentWhere(filters);
  const limit = Math.min(200, Math.max(1, filters.limit ?? 100));
  const rows = database.prepare(`
    SELECT incident.*, COALESCE(sites.name, incident.site_name) AS site_name
    FROM security_incidents AS incident
    LEFT JOIN sites ON sites.id = incident.site_id
    ${where}
    ORDER BY incident.updated_at DESC
    LIMIT ?
  `).all(...values, limit) as IncidentRow[];
  return rows.map((row) => ({
    ...row,
    simulated: row.simulated === 1,
    evidence: parseJson<Record<string, unknown>>(row.evidence_json),
    recommended_mitigation: parseJson<string[]>(row.recommended_mitigation)
  }));
}

export function countIncidents(
  database: Database.Database,
  filters: { simulated?: boolean; severity?: EventSeverity; status?: string; siteId?: string }
): number {
  const { where, values } = incidentWhere(filters);
  const result = database.prepare(`
    SELECT COUNT(*) AS count FROM security_incidents AS incident ${where}
  `).get(...values) as { count: number };
  return result.count;
}

function incidentWhere(filters: {
  simulated?: boolean;
  severity?: EventSeverity;
  status?: string;
  siteId?: string;
}): { where: string; values: Array<string | number> } {
  const conditions: string[] = [];
  const values: Array<string | number> = [];
  if (filters.simulated !== undefined) {
    conditions.push("incident.simulated = ?");
    values.push(filters.simulated ? 1 : 0);
  }
  if (filters.severity) {
    conditions.push("incident.severity = ?");
    values.push(filters.severity);
  }
  if (filters.status) {
    conditions.push("incident.status = ?");
    values.push(filters.status);
  }
  if (filters.siteId) {
    conditions.push("incident.site_id = ?");
    values.push(filters.siteId);
  }
  return {
    where: conditions.length > 0 ? `WHERE ${conditions.join(" AND ")}` : "",
    values
  };
}

export function listIncidentEvents(
  database: Database.Database,
  incidentId: string,
  limit = 300
): Array<NormalizedSecurityEvent> {
  const rows = database.prepare(`
    SELECT id, event_type, timestamp, source, simulated, severity, evidence_json
    FROM security_events
    WHERE event_group_id = ?
    ORDER BY timestamp ASC
    LIMIT ?
  `).all(incidentId, Math.min(500, Math.max(1, limit))) as Array<{
    id: string;
    event_type: string;
    timestamp: string;
    source: EventSource;
    simulated: number;
    severity: EventSeverity;
    evidence_json: string;
  }>;
  return rows.map((event) => ({
    id: event.id,
    event_type: event.event_type,
    timestamp: event.timestamp,
    source: event.source,
    simulated: event.simulated === 1,
    severity: event.severity,
    evidence: parseJson<Record<string, unknown>>(event.evidence_json)
  }));
}

export function setIncidentStatus(
  database: Database.Database,
  id: string,
  status: "acknowledged" | "resolved"
): SecurityIncident | null {
  const now = new Date().toISOString();
  const update = database.prepare(`
    UPDATE security_incidents SET status = ?, updated_at = ? WHERE id = ?
  `).run(status, now, id);
  return update.changes === 0 ? null : getIncident(database, id);
}

export function clearSimulations(database: Database.Database, siteId?: string): number {
  const run = database.transaction(() => {
    const condition = siteId ? "site_id = ? AND simulated = 1 AND source = 'simulation'" : "simulated = 1 AND source = 'simulation'";
    const values = siteId ? [siteId] : [];
    const eventDelete = database.prepare(`DELETE FROM security_events WHERE ${condition}`).run(...values);
    database.prepare(`
      DELETE FROM security_incidents
      WHERE simulated = 1 AND source = 'simulation' ${siteId ? "AND site_id = ?" : ""}
    `).run(...values);
    return eventDelete.changes;
  });
  return run.immediate();
}
