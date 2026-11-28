import type { Site } from "./sites";
import { auth } from "../config/firebase";

export type Severity = "informational" | "low" | "medium" | "high" | "critical";
export type IncidentStatus = "open" | "acknowledged" | "resolved";

export interface ProbeResult {
  available: boolean;
  http_status: number | null;
  response_time_ms: number | null;
  https_valid: boolean | null;
  certificate_expires_at: string | null;
  days_until_certificate_expiry: number | null;
  missing_headers: string[];
  dns_addresses: string[];
  redirect_chain: string[];
  error_code: string | null;
  response_body_truncated: boolean;
}

export interface MonitoredSite extends Pick<Site, "id" | "name" | "domain"> {
  interval_minutes: number;
  last_checked_at: string | null;
  next_check_at: string | null;
  auto_suspended_until: string | null;
  latest_check: ProbeResult | null;
}

export interface MonitorCheck extends ProbeResult {
  id: string;
  site_id: string;
  checked_at: string;
  trigger: "manual" | "scheduled";
  incidents: Incident[];
}

export interface SecurityEvent {
  id: string;
  event_type: string;
  timestamp: string;
  source: "external_monitor" | "simulation";
  simulated: boolean;
  severity: Severity;
  evidence: Record<string, unknown>;
}

export interface Incident {
  id: string;
  site_id: string;
  site_name: string;
  title: string;
  description: string;
  impact_potential: string;
  attack_type: string;
  rule_id: string;
  severity: Severity;
  confidence: number;
  source: "external_monitor" | "simulation";
  simulated: boolean;
  status: IncidentStatus;
  first_seen_at: string;
  last_seen_at: string;
  event_count: number;
  evidence: Record<string, unknown>;
  recommended_mitigation: string[];
  mitigation_status: string;
  created_at: string;
  updated_at: string;
}

export interface IncidentDetail extends Incident {
  events: SecurityEvent[];
  events_truncated: boolean;
}

export interface ExecutiveReport {
  generation_mode: "gemini" | "deterministic_fallback";
  warning: string | null;
  generated_at: string;
  incident_count: number;
  event_count: number;
  real_incident_count: number;
  simulated_incident_count: number;
  executive_summary: string;
  threats: Array<{
    attack_type: string;
    category: string;
    simulated: boolean;
    risk: "alto" | "medio" | "bajo";
    incident_count: number;
    event_count: number;
    real_incident_count: number;
    simulated_incident_count: number;
    description: string;
    mitigations: string[];
  }>;
  general_recommendations: string[];
  caveat: string;
}

export interface MonitorHistory extends ProbeResult {
  id: string;
  site_id: string;
  checked_at: string;
  trigger: "manual" | "scheduled";
}

export interface LabScenario {
  id: "brute-force" | "http-flood" | "route-reconnaissance" | "api-abuse" | "case-theft";
  name: string;
  description: string;
  risk: string;
  detects: string;
  mitigation: readonly string[];
}

export interface LabRunResult {
  scenario: LabScenario;
  generated_count: number;
  events: Array<SecurityEvent & { site_id: string; event_group_id: string | null }>;
  incidents: Incident[];
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const response = await fetch(path, {
    ...init,
    headers: {
      ...(init?.body ? { "Content-Type": "application/json" } : {}),
      ...init?.headers
    }
  });
  if (!response.ok) {
    let message = `Error del API (HTTP ${response.status}).`;
    try {
      const body: unknown = await response.json();
      if (typeof body === "object" && body !== null && "error" in body && typeof body.error === "string") {
        message = body.error;
      }
    } catch {
      // The response may not contain JSON.
    }
    throw new Error(message);
  }
  if (response.status === 204) return undefined as T;
  return response.json() as Promise<T>;
}

async function authenticatedLabRequest<T>(path: string, init?: RequestInit): Promise<T> {
  const user = auth.currentUser;
  if (!user) {
    throw new Error("Inicia sesión con una cuenta administradora para usar Security Lab.");
  }
  const token = await user.getIdToken();
  return request<T>(path, {
    ...init,
    headers: {
      ...init?.headers,
      Authorization: `Bearer ${token}`
    }
  });
}

export function fetchMonitoredSites() {
  return request<MonitoredSite[]>("/api/monitoring/sites");
}

export function runManualCheck(siteId: string) {
  return request<MonitorCheck>(`/api/monitoring/sites/${encodeURIComponent(siteId)}/check`, {
    method: "POST"
  });
}

export function fetchMonitorHistory(siteId: string) {
  return request<MonitorHistory[]>(`/api/monitoring/sites/${encodeURIComponent(siteId)}/history?limit=30`);
}

export function fetchIncidents(filters: { simulated?: boolean; severity?: Severity }) {
  const query = new URLSearchParams();
  if (filters.simulated !== undefined) query.set("simulated", String(filters.simulated));
  if (filters.severity) query.set("severity", filters.severity);
  const suffix = query.size > 0 ? `?${query.toString()}` : "";
  return request<Incident[]>(`/api/incidents${suffix}`);
}

export function fetchIncident(incidentId: string) {
  return request<IncidentDetail>(`/api/incidents/${encodeURIComponent(incidentId)}`);
}

export function updateIncidentStatus(incidentId: string, status: Exclude<IncidentStatus, "open">) {
  return request<Incident>(`/api/incidents/${encodeURIComponent(incidentId)}/status`, {
    method: "PATCH",
    body: JSON.stringify({ status })
  });
}

export async function generateExecutiveReport(filters: { simulated?: boolean; severity?: Severity }) {
  const user = auth.currentUser;
  if (!user) {
    throw new Error("Inicia sesión con una cuenta administradora para generar el informe.");
  }
  const token = await user.getIdToken();
  return request<ExecutiveReport>("/api/incidents/executive-report", {
    method: "POST",
    headers: { Authorization: `Bearer ${token}` },
    body: JSON.stringify(filters)
  });
}

export function fetchLabScenarios() {
  return authenticatedLabRequest<LabScenario[]>("/api/lab/scenarios");
}

export function fetchLabEvents() {
  return authenticatedLabRequest<{
    events: Array<SecurityEvent & { site_id: string; event_group_id: string | null }>;
    total_count: number;
  }>("/api/lab/events?limit=100");
}

export function runLabScenario(scenarioId: LabScenario["id"], siteId: string) {
  return authenticatedLabRequest<LabRunResult>(`/api/lab/scenarios/${encodeURIComponent(scenarioId)}/run`, {
    method: "POST",
    body: JSON.stringify({ site_id: siteId })
  });
}

export function clearLabSimulations() {
  return authenticatedLabRequest<{ deleted_events: number }>("/api/lab/simulations", { method: "DELETE" });
}
