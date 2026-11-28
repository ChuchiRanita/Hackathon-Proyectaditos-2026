import { useEffect, useMemo, useState } from "react";
import {
  Activity,
  AlertTriangle,
  ArrowDownToLine,
  CheckCircle2,
  CircleAlert,
  FileSearch,
  FlaskConical,
  Play,
  RefreshCw,
  ShieldAlert,
  Trash2
} from "lucide-react";
import {
  clearLabSimulations,
  fetchLabEvents,
  fetchLabScenarios,
  fetchSitesForLab,
  runLabScenario,
  type Incident,
  type LabScenario,
  type SecurityEvent
} from "../services/monitoring";
import type { Site } from "../services/sites";

type LabEvent = SecurityEvent & { site_id: string; event_group_id: string | null };

const scenarioIcons: Record<LabScenario["id"], typeof Activity> = {
  "brute-force": ShieldAlert,
  "http-flood": Activity,
  "route-reconnaissance": FileSearch,
  "api-abuse": AlertTriangle,
  "case-theft": ArrowDownToLine
};

function formatTime(value: string): string {
  return new Intl.DateTimeFormat("es-MX", { timeStyle: "medium" }).format(new Date(value));
}

export function SecurityLab({ onExit }: { onExit: () => void }) {
  const [scenarios, setScenarios] = useState<LabScenario[]>([]);
  const [sites, setSites] = useState<Site[]>([]);
  const [events, setEvents] = useState<LabEvent[]>([]);
  const [incidents, setIncidents] = useState<Incident[]>([]);
  const [selectedScenario, setSelectedScenario] = useState<LabScenario["id"]>("brute-force");
  const [siteId, setSiteId] = useState("");
  const [running, setRunning] = useState(false);
  const [clearing, setClearing] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [generatedCount, setGeneratedCount] = useState(0);

  useEffect(() => {
    let active = true;
    Promise.all([fetchLabScenarios(), fetchSitesForLab(), fetchLabEvents()])
      .then(([nextScenarios, nextSites, labData]) => {
        if (!active) return;
        setScenarios(nextScenarios);
        setSites(nextSites);
        setSiteId(nextSites[0]?.id ?? "");
        setEvents([...labData.events].reverse());
        setGeneratedCount(labData.total_count);
      })
      .catch((loadError: unknown) => {
        if (active) setError(loadError instanceof Error ? loadError.message : "Security Lab no está habilitado.");
      });
    return () => { active = false; };
  }, []);

  const selected = useMemo(
    () => scenarios.find((scenario) => scenario.id === selectedScenario),
    [scenarios, selectedScenario]
  );
  const selectedIncident = incidents[0] ?? null;

  async function handleRun() {
    if (!selected || !siteId || running) return;
    setRunning(true);
    setError(null);
    try {
      const result = await runLabScenario(selected.id, siteId);
      setGeneratedCount(result.generated_count);
      setIncidents(result.incidents);
      setEvents([...result.events].reverse());
    } catch (runError) {
      setError(runError instanceof Error ? runError.message : "No se pudo ejecutar la simulación.");
    } finally {
      setRunning(false);
    }
  }

  async function handleClear() {
    if (clearing || running) return;
    setClearing(true);
    setError(null);
    try {
      await clearLabSimulations();
      setEvents([]);
      setIncidents([]);
      setGeneratedCount(0);
    } catch (clearError) {
      setError(clearError instanceof Error ? clearError.message : "No se pudieron limpiar las simulaciones.");
    } finally {
      setClearing(false);
    }
  }

  return (
    <section className="security-lab-page">
      <header className="lab-header">
        <div>
          <div className="lab-eyebrow"><FlaskConical size={16} /> ENTORNO LOCAL · SOLO EVENTOS SINTÉTICOS</div>
          <h1>QRO SENTINEL <span>SECURITY LAB</span></h1>
          <p>Ejercicios deterministas sin solicitudes de ataque, cambios en sitios reales ni acceso a expedientes.</p>
        </div>
        <div className="lab-header-actions">
          <span className="simulation-label"><span className="simulation-dot" /> SIMULADO</span>
          <button type="button" className="button button-secondary" onClick={onExit}>Salir del laboratorio</button>
        </div>
      </header>

      <div className="lab-caution">
        <AlertTriangle size={18} />
        <span>Los indicadores y mitigaciones son demostrativos. No representan ataques confirmados ni acciones aplicadas en servidores.</span>
      </div>

      {error && <div className="sites-error" role="alert"><CircleAlert size={18} /><span>{error}</span></div>}

      <div className="lab-controls">
        <label>Sitio asociado
          <select value={siteId} onChange={(event) => setSiteId(event.target.value)} disabled={running}>
            <option value="">Selecciona un sitio</option>
            {sites.map((site) => <option value={site.id} key={site.id}>{site.name} · {site.domain}</option>)}
          </select>
        </label>
        <div className="lab-control-actions">
          <button className="button button-primary" type="button" onClick={() => void handleRun()} disabled={!siteId || !selected || running}>
            {running ? <RefreshCw size={16} className="is-loading" /> : <Play size={16} />}
            {running ? "Procesando eventos..." : "Ejecutar simulación"}
          </button>
          <button className="button button-secondary" type="button" onClick={() => void handleClear()} disabled={clearing || running}>
            <Trash2 size={16} /> {clearing ? "Limpiando..." : "Limpiar simulaciones"}
          </button>
        </div>
      </div>

      <div className="lab-scenario-grid">
        {scenarios.map((scenario) => {
          const Icon = scenarioIcons[scenario.id];
          return (
            <button
              type="button"
              key={scenario.id}
              className={`lab-scenario-card ${selectedScenario === scenario.id ? "is-selected" : ""}`}
              onClick={() => setSelectedScenario(scenario.id)}
            >
              <span className="lab-card-icon"><Icon size={20} /></span>
              <span className="lab-card-risk">{scenario.risk}</span>
              <strong>{scenario.name}</strong>
              <span className="lab-card-description">{scenario.description}</span>
              <small>DETECTARÁ <b>{scenario.detects}</b></small>
              <small>MITIGACIÓN <b>{scenario.mitigation.join(" · ")}</b></small>
            </button>
          );
        })}
      </div>

      {selectedScenario === "case-theft" && (
        <section className="case-simulation" aria-label="Representación visual de simulación de trámite">
          <div className="case-simulation-heading">
            <span className="simulation-label">SIMULACIÓN DE POSIBLE ROBO DE TRÁMITE</span>
            <span className="case-demo-id">TRM-DEMO-2026-000184</span>
          </div>
          <div className="case-flow">
            <div className="case-record">
              <FileSearch size={25} />
              <strong>CIUDADANO DEMO</strong>
              <small>Expediente ficticio</small>
            </div>
            <div className="case-extraction"><ArrowDownToLine size={21} /><span>Intento de extracción</span></div>
            <div className="case-containment"><ShieldAlert size={25} /><strong>ALERTA DE SEGURIDAD</strong><small>CONTENCIÓN SIMULADA</small></div>
          </div>
          <p>No se consultan ciudadanos ni sistemas externos; no se genera una transacción real.</p>
        </section>
      )}

      <div className="lab-results-grid">
        <section className="lab-result-panel">
          <div className="lab-panel-heading">
            <h2><Activity size={17} /> Cronología de eventos</h2>
            <span className="simulation-label">SIMULADO · {events.length} EN VISTA · {generatedCount} GENERADOS</span>
          </div>
          {events.length === 0 ? <p className="verification-help">Ejecuta un escenario para ver su secuencia sintética.</p> : (
            <div className="lab-event-list">
              {events.map((event) => (
                <article className="lab-event" key={event.id}>
                  <span className="lab-event-marker" />
                  <time>{formatTime(event.timestamp)}</time>
                  <strong>{event.event_type}</strong>
                  <span className={`severity-badge severity-${event.severity}`}>{event.severity}</span>
                  <code>{String(event.evidence.route ?? event.evidence.case_id ?? event.evidence.action ?? "Evento sintético")}</code>
                </article>
              ))}
            </div>
          )}
        </section>

        <section className="lab-result-panel">
          <div className="lab-panel-heading"><h2><ShieldAlert size={17} /> Resultado de detección</h2><span className="simulation-label">SIMULADO</span></div>
          {!selectedIncident ? (
            <p className="verification-help">El resultado de la regla aparecerá después de ejecutar un escenario.</p>
          ) : (
            <div className="lab-detection-result">
              <span className={`severity-badge severity-${selectedIncident.severity}`}>{selectedIncident.severity}</span>
              <h3>{selectedIncident.title}</h3>
              <p>{selectedIncident.description}</p>
              <div><small>REGLA</small><code>{selectedIncident.rule_id}</code></div>
              <div><small>EVENTOS AGRUPADOS</small><strong>{selectedIncident.event_count}</strong></div>
              <div className="lab-mitigations">
                <small>RECOMENDACIONES · NO APLICADAS</small>
                <ul>{selectedIncident.recommended_mitigation.map((item) => <li key={item}>{item}</li>)}</ul>
              </div>
              <span className="simulation-label"><CheckCircle2 size={13} /> PROCESADO POR EL MOTOR COMPARTIDO</span>
            </div>
          )}
        </section>
      </div>
    </section>
  );
}
