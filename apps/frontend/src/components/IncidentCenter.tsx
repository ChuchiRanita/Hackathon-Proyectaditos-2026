import { useCallback, useEffect, useMemo, useState } from "react";
import {
  AlertTriangle,
  CheckCircle2,
  Clock3,
  FileSearch,
  FlaskConical,
  ShieldAlert
} from "lucide-react";
import {
  fetchIncident,
  fetchIncidents,
  updateIncidentStatus,
  type Incident,
  type IncidentDetail,
  type IncidentStatus,
  type Severity
} from "../services/monitoring";

type OriginFilter = "all" | "real" | "simulated";
type SeverityFilter = "all" | Severity;

const severityLabels: Record<Severity, string> = {
  informational: "Informativo",
  low: "Bajo",
  medium: "Medio",
  high: "Alto",
  critical: "Crítico"
};

function formatDate(value: string): string {
  return new Intl.DateTimeFormat("es-MX", { dateStyle: "medium", timeStyle: "medium" }).format(new Date(value));
}

export function IncidentCenter() {
  const [incidents, setIncidents] = useState<Incident[]>([]);
  const [selectedId, setSelectedId] = useState("");
  const [detail, setDetail] = useState<IncidentDetail | null>(null);
  const [origin, setOrigin] = useState<OriginFilter>("all");
  const [severity, setSeverity] = useState<SeverityFilter>("all");
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [updating, setUpdating] = useState(false);

  const refresh = useCallback(async () => {
    setError(null);
    try {
      const next = await fetchIncidents({
        simulated: origin === "all" ? undefined : origin === "simulated",
        severity: severity === "all" ? undefined : severity
      });
      setIncidents(next);
      setSelectedId((current) => current && next.some((incident) => incident.id === current)
        ? current
        : next[0]?.id ?? "");
    } catch (loadError) {
      setError(loadError instanceof Error ? loadError.message : "No se pudieron cargar los incidentes.");
    } finally {
      setLoading(false);
    }
  }, [origin, severity]);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  useEffect(() => {
    if (!selectedId) {
      setDetail(null);
      return;
    }
    fetchIncident(selectedId)
      .then(setDetail)
      .catch((loadError: unknown) => setError(loadError instanceof Error ? loadError.message : "No se pudo cargar el detalle."));
  }, [selectedId]);

  const realCount = useMemo(() => incidents.filter((incident) => !incident.simulated).length, [incidents]);
  const simulatedCount = incidents.length - realCount;

  async function changeStatus(status: Exclude<IncidentStatus, "open">) {
    if (!detail || updating) return;
    setUpdating(true);
    setError(null);
    try {
      await updateIncidentStatus(detail.id, status);
      await refresh();
      setDetail(await fetchIncident(detail.id));
    } catch (updateError) {
      setError(updateError instanceof Error ? updateError.message : "No se pudo actualizar el incidente.");
    } finally {
      setUpdating(false);
    }
  }

  return (
    <section className="incident-page">
      <div className="sites-heading">
        <div>
          <div className="eyebrow"><ShieldAlert size={15} /><span>EVENTOS PROCESADOS</span></div>
          <h1>Centro de incidentes</h1>
          <p className="intro">Hallazgos del monitoreo externo y escenarios sintéticos, agrupados por las reglas deterministas de Sentinel.</p>
        </div>
      </div>

      <div className="incident-summary">
        <div><ShieldAlert size={18} /><span>Incidentes filtrados</span><strong>{incidents.length}</strong></div>
        <div><CheckCircle2 size={18} /><span>Reales · monitoreo externo</span><strong>{realCount}</strong></div>
        <div><FlaskConical size={18} /><span>Simulados</span><strong>{simulatedCount}</strong></div>
      </div>

      <div className="incident-filters">
        <label>Origen
          <select value={origin} onChange={(event) => setOrigin(event.target.value as OriginFilter)}>
            <option value="all">Todos</option>
            <option value="real">Reales</option>
            <option value="simulated">Simulados</option>
          </select>
        </label>
        <label>Severidad
          <select value={severity} onChange={(event) => setSeverity(event.target.value as SeverityFilter)}>
            <option value="all">Todas</option>
            <option value="critical">Críticos</option>
            <option value="high">Altos</option>
            <option value="medium">Medios</option>
            <option value="low">Bajos</option>
            <option value="informational">Informativos</option>
          </select>
        </label>
        <button className="button button-secondary" type="button" onClick={() => void refresh()}>Actualizar</button>
      </div>

      {error && <div className="sites-error" role="alert"><AlertTriangle size={18} /><span>{error}</span></div>}
      {loading && incidents.length === 0 ? (
        <div className="sites-loading"><span className="loading-spinner" /><span>Cargando incidentes...</span></div>
      ) : incidents.length === 0 ? (
        <div className="sites-empty">
          <div className="empty-icon"><FileSearch size={24} /></div>
          <h2>No hay incidentes para estos filtros</h2>
          <p>Los nuevos hallazgos aparecerán aquí con su fuente, regla y evidencias.</p>
        </div>
      ) : (
        <div className="incident-layout">
          <section className="incident-list" aria-label="Lista de incidentes">
            {incidents.map((incident) => (
              <button
                type="button"
                key={incident.id}
                className={`incident-list-item ${selectedId === incident.id ? "is-selected" : ""}`}
                onClick={() => setSelectedId(incident.id)}
              >
                <span className={`severity-badge severity-${incident.severity}`}>{severityLabels[incident.severity]}</span>
                <strong>{incident.title}</strong>
                <span>{incident.site_name} · {formatDate(incident.first_seen_at)}</span>
                <small>
                  {incident.simulated ? "SIMULADO" : "MONITOREO EXTERNO"} · {incident.event_count} evento(s) · {incident.status}
                </small>
              </button>
            ))}
          </section>

          {detail && (
            <article className="incident-detail">
              <div className="incident-detail-heading">
                <div>
                  <span className={`severity-badge severity-${detail.severity}`}>{severityLabels[detail.severity]}</span>
                  {detail.simulated && <span className="simulation-label"><FlaskConical size={13} /> SIMULADO</span>}
                  <h2>{detail.title}</h2>
                  <p>{detail.description}</p>
                </div>
                <div className="incident-status-actions">
                  {detail.status === "open" && <button className="button button-secondary" onClick={() => void changeStatus("acknowledged")} disabled={updating}>Reconocer</button>}
                  {detail.status !== "resolved" && <button className="button button-secondary" onClick={() => void changeStatus("resolved")} disabled={updating}>Resolver</button>}
                </div>
              </div>

              <dl className="incident-facts">
                <div><dt>Sitio afectado</dt><dd>{detail.site_name}</dd></div>
                <div><dt>Tipo</dt><dd>{detail.attack_type}</dd></div>
                <div><dt>Confianza</dt><dd>{detail.confidence}%</dd></div>
                <div><dt>Eventos asociados</dt><dd>{detail.event_count}</dd></div>
                <div><dt>Origen</dt><dd>{detail.source === "simulation" ? "Simulación" : "Comprobación externa"}</dd></div>
                <div><dt>Estado</dt><dd>{detail.status}</dd></div>
                <div><dt>Primera detección</dt><dd>{formatDate(detail.first_seen_at)}</dd></div>
                <div><dt>Última detección</dt><dd>{formatDate(detail.last_seen_at)}</dd></div>
              </dl>

              <section className="incident-evidence">
                <h3><FileSearch size={16} /> Regla y evidencias</h3>
                <p><strong>Regla activada:</strong> <code>{detail.rule_id}</code></p>
                <p><strong>Impacto potencial:</strong> {detail.impact_potential}</p>
                <pre>{JSON.stringify(detail.evidence, null, 2)}</pre>
              </section>

              <section className="incident-timeline">
                <h3><Clock3 size={16} /> Línea de tiempo</h3>
                {detail.events_truncated && (
                  <p className="verification-help">Se muestran los primeros {detail.events.length} eventos; el incidente contiene {detail.event_count} en total.</p>
                )}
                {detail.events.map((event) => (
                  <div className="timeline-event" key={event.id}>
                    <span className="timeline-point" />
                    <time>{formatDate(event.timestamp)}</time>
                    <strong>{event.event_type}</strong>
                    <pre>{JSON.stringify(event.evidence, null, 2)}</pre>
                  </div>
                ))}
              </section>

              <section className="incident-mitigation">
                <h3>Mitigación recomendada <span>Recomendación, no acción automática</span></h3>
                <ul>{detail.recommended_mitigation.map((item) => <li key={item}>{item}</li>)}</ul>
              </section>
            </article>
          )}
        </div>
      )}
    </section>
  );
}
