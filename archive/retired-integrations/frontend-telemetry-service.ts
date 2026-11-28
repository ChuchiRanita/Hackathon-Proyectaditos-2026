import type { Site } from "./sites";

export type IntegrationType = "node_express" | "node_http";
export type IntegrationStatus =
  | "not_connected"
  | "pending_installation"
  | "connected"
  | "inactive"
  | "revoked"
  | "error";

export interface SiteIntegration {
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

export interface IntegrationCredentials {
  integration: SiteIntegration;
  token: string;
}

export interface MonitoringEvent {
  event_id: string;
  event_type: string;
  timestamp: string;
  http_method: string;
  route: string;
  status_code: number;
  duration_ms: number;
  response_size: number;
  source: "application_agent" | "reverse_proxy" | "container_log";
  source_ip_kind: "client_verified" | "proxy_observed" | "unknown";
  source_ip_masked: string | null;
  user_agent: string | null;
  received_at: string;
}

export interface MonitoringSummary {
  requests: number;
  average_duration_ms: number;
  p95_duration_ms: number | null;
  errors: number;
  anonymized_origins: number;
  by_status: Array<{ label: number; count: number }>;
  by_method: Array<{ label: string; count: number }>;
  by_route: Array<{ label: string; count: number }>;
  timeline: Array<{ bucket: string; count: number }>;
  latest: MonitoringEvent[];
}

async function request<T>(url: string, init?: RequestInit): Promise<T> {
  const response = await fetch(url, {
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
  return response.json() as Promise<T>;
}

export function fetchIntegrations(siteId: string) {
  return request<SiteIntegration[]>(`/api/sites/${encodeURIComponent(siteId)}/integrations`);
}

export function createIntegration(siteId: string, type: IntegrationType) {
  return request<IntegrationCredentials>(`/api/sites/${encodeURIComponent(siteId)}/integrations`, {
    method: "POST",
    body: JSON.stringify({ integration_type: type })
  });
}

export function regenerateIntegration(siteId: string, integrationId: string) {
  return request<IntegrationCredentials>(
    `/api/sites/${encodeURIComponent(siteId)}/integrations/${encodeURIComponent(integrationId)}/regenerate`,
    { method: "POST" }
  );
}

export function revokeIntegration(siteId: string, integrationId: string) {
  return request<SiteIntegration>(
    `/api/sites/${encodeURIComponent(siteId)}/integrations/${encodeURIComponent(integrationId)}/revoke`,
    { method: "POST" }
  );
}

export function fetchMonitoringSites() {
  return request<Array<Pick<Site, "id" | "name" | "domain">>>("/api/monitoring/sites");
}

export function fetchMonitoringSummary(
  siteId: string,
  filters: { from: string; to: string; status_code?: string; method?: string; route?: string }
) {
  const query = new URLSearchParams({ from: filters.from, to: filters.to });
  if (filters.status_code) query.set("status_code", filters.status_code);
  if (filters.method) query.set("method", filters.method);
  if (filters.route) query.set("route", filters.route);
  return request<MonitoringSummary>(
    `/api/monitoring/${encodeURIComponent(siteId)}/summary?${query.toString()}`
  );
}
