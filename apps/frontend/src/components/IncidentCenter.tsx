import { useCallback, useEffect, useMemo, useState } from "react";
import {
  AlertTriangle,
  CheckCircle2,
  Clock3,
  FileSearch,
  FileText,
  FlaskConical,
  LoaderCircle,
  Sparkles,
  ShieldAlert
} from "lucide-react";
import {
  fetchIncident,
  fetchIncidents,
  generateExecutiveReport,
  updateIncidentStatus,
  type ExecutiveReport,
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
  const [executiveReport, setExecutiveReport] = useState<ExecutiveReport | null>(null);
  const [generatingReport, setGeneratingReport] = useState(false);

  const refresh = useCallback(async () => {
    setError(null);
    setExecutiveReport(null);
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

  async function generateReport() {
    if (generatingReport || incidents.length === 0) return;
    setGeneratingReport(true);
    setError(null);
    setExecutiveReport(null);
    try {
      const report = await generateExecutiveReport({
        simulated: origin === "all" ? undefined : origin === "simulated",
        severity: severity === "all" ? undefined : severity
      });
      setExecutiveReport(report);
    } catch (reportError) {
      setError(reportError instanceof Error ? reportError.message : "No se pudo generar el informe ejecutivo.");
    } finally {
      setGeneratingReport(false);
    }
  }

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
          <select value={origin} disabled={generatingReport} onChange={(event) => setOrigin(event.target.value as OriginFilter)}>
            <option value="all">Todos</option>
            <option value="real">Reales</option>
            <option value="simulated">Simulados</option>
          </select>
        </label>
        <label>Severidad
          <select value={severity} disabled={generatingReport} onChange={(event) => setSeverity(event.target.value as SeverityFilter)}>
            <option value="all">Todas</option>
            <option value="critical">Críticos</option>
            <option value="high">Altos</option>
            <option value="medium">Medios</option>
            <option value="low">Bajos</option>
            <option value="informational">Informativos</option>
          </select>
        </label>
        <button className="button button-secondary" type="button" onClick={() => void refresh()} disabled={generatingReport}>
          <FileSearch size={15} /> Actualizar
        </button>
        <button
          className="button button-primary"
          type="button"
          onClick={() => void generateReport()}
          disabled={loading || incidents.length === 0 || generatingReport}
        >
          {generatingReport ? <LoaderCircle className="loading-spinner-icon" size={16} /> : <Sparkles size={16} />}
          {generatingReport ? "Generando informe..." : "Generar informe ejecutivo"}
        </button>
      </div>

      {error && <div className="sites-error" role="alert"><AlertTriangle size={18} /><span>{error}</span></div>}
      <p className="executive-report-privacy" aria-live="polite">
        {generatingReport ? "Generando con Gemini. " : "Al generar el informe, "}
        solo se envían categorías, reglas, severidades, cantidades, fechas y mitigaciones agregadas;
        no se envían nombres de sitios, evidencias ni eventos en bruto.
      </p>
      {executiveReport && (
        <section className="executive-report" aria-labelledby="executive-report-title" aria-live="polite">
          <header className="executive-report-header">
            <div>
              <div className="eyebrow">
                <FileText size={15} />
                <span>{executiveReport.generation_mode === "gemini" ? "INFORME EJECUTIVO · GEMINI" : "INFORME LOCAL DE RESPALDO"}</span>
              </div>
              <h2 id="executive-report-title">Resumen de hallazgos</h2>
              <p>Generado {formatDate(executiveReport.generated_at)}</p>
            </div>
            {executiveReport.simulated_incident_count > 0 && (
              <span className="simulation-label"><FlaskConical size={13} /> INCLUYE SIMULACIONES</span>
            )}
          </header>

          {executiveReport.warning && (
            <p className="executive-report-warning" role="status">{executiveReport.warning}</p>
          )}

          <div className="executive-report-counts">
            <div><span>Incidentes</span><strong>{executiveReport.incident_count}</strong></div>
            <div><span>Eventos asociados</span><strong>{executiveReport.event_count}</strong></div>
            <div><span>Reales · monitoreo externo</span><strong>{executiveReport.real_incident_count}</strong></div>
            <div><span>Simulados</span><strong>{executiveReport.simulated_incident_count}</strong></div>
          </div>

          <section className="executive-report-section">
            <h3>Resumen ejecutivo</h3>
            <p>{executiveReport.executive_summary}</p>
          </section>

          <section className="executive-report-section">
            <h3>Amenazas, categorías y riesgo</h3>
            <div className="executive-threat-list">
              {executiveReport.threats.map((threat) => (
                <article className="executive-threat" key={`${threat.attack_type}-${threat.simulated ? "simulated" : "real"}`}>
                  <div className="executive-threat-heading">
                    <div>
                      {threat.simulated && <span className="simulation-label"><FlaskConical size={12} /> SIMULADO</span>}
                      <span className={`executive-risk executive-risk-${threat.risk}`}>Riesgo {threat.risk}</span>
                      <h4>{threat.category}</h4>
                    </div>
                    <span>{threat.incident_count} incidente(s) · {threat.event_count} evento(s)</span>
                  </div>
                  <p>{threat.description}</p>
                  <p className="executive-threat-sources">
                    {threat.real_incident_count} real(es) · {threat.simulated_incident_count} simulado(s)
                  </p>
                  <h5>Mitigaciones recomendadas</h5>
                  <ul>{threat.mitigations.map((mitigation) => <li key={mitigation}>{mitigation}</li>)}</ul>
                </article>
              ))}
            </div>
          </section>

          <section className="executive-report-section">
            <h3>Recomendaciones generales</h3>
            <ul>{executiveReport.general_recommendations.map((recommendation) => <li key={recommendation}>{recommendation}</li>)}</ul>
          </section>

          <p className="executive-report-caveat">{executiveReport.caveat}</p>
        </section>
      )}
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
