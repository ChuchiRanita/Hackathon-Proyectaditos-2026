import { useEffect, useState } from "react";
import {
  CheckCircle2,
  CircleAlert,
  Copy,
  Download,
  RefreshCw,
  Shield,
  XCircle
} from "lucide-react";
import type { Site } from "../services/sites";
import {
  createIntegration,
  fetchIntegrations,
  regenerateIntegration,
  revokeIntegration,
  type IntegrationCredentials,
  type IntegrationStatus,
  type IntegrationType,
  type SiteIntegration
} from "../services/telemetry";

const statusLabels: Record<IntegrationStatus, string> = {
  not_connected: "Sin conexión",
  pending_installation: "Pendiente de instalación",
  connected: "Conectada",
  inactive: "Inactiva",
  revoked: "Revocada",
  error: "Error"
};

const typeLabels: Record<IntegrationType, string> = {
  node_express: "Node.js / Express",
  node_http: "Node.js HTTP nativo"
};

function formatDate(value: string | null): string {
  if (!value) return "Sin comunicación";
  return new Intl.DateTimeFormat("es-MX", {
    dateStyle: "medium",
    timeStyle: "short"
  }).format(new Date(value));
}

interface SiteIntegrationPanelProps {
  site: Site;
}

export function SiteIntegrationPanel({ site }: SiteIntegrationPanelProps) {
  const [integrations, setIntegrations] = useState<SiteIntegration[]>([]);
  const [selectedType, setSelectedType] = useState<IntegrationType>("node_express");
  const [credentials, setCredentials] = useState<IntegrationCredentials | null>(null);
  const [showInstructions, setShowInstructions] = useState(false);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);

  async function refresh() {
    try {
      setIntegrations(await fetchIntegrations(site.id));
      setError(null);
    } catch (loadError) {
      setError(loadError instanceof Error ? loadError.message : "No se pudo consultar la integración.");
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    let active = true;
    const load = async () => {
      try {
        const next = await fetchIntegrations(site.id);
        if (active) {
          setIntegrations(next);
          setError(null);
        }
      } catch (loadError) {
        if (active) setError(loadError instanceof Error ? loadError.message : "No se pudo consultar la integración.");
      } finally {
        if (active) setLoading(false);
      }
    };
    void load();
    const interval = window.setInterval(() => void load(), 15_000);
    return () => {
      active = false;
      window.clearInterval(interval);
    };
  }, [site.id]);

  async function createOrRotate(integration?: SiteIntegration) {
    setBusy(true);
    setError(null);
    try {
      const result = integration
        ? await regenerateIntegration(site.id, integration.id)
        : await createIntegration(site.id, selectedType);
      setCredentials(result);
      setShowInstructions(true);
      await refresh();
    } catch (actionError) {
      setError(actionError instanceof Error ? actionError.message : "No se pudo crear la integración.");
    } finally {
      setBusy(false);
    }
  }

  async function revoke(integration: SiteIntegration) {
    if (!window.confirm("¿Revocar esta integración? El agente dejará de poder enviar eventos.")) return;
    setBusy(true);
    setCredentials(null);
    setError(null);
    try {
      await revokeIntegration(site.id, integration.id);
      await refresh();
    } catch (actionError) {
      setError(actionError instanceof Error ? actionError.message : "No se pudo revocar la integración.");
    } finally {
      setBusy(false);
    }
  }

  async function copyCredentials(value: string) {
    try {
      await navigator.clipboard.writeText(value);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1500);
    } catch {
      setError("No se pudo copiar. Selecciona y copia el valor manualmente.");
    }
  }

  const telemetryEndpoint = `${window.location.origin}/api/telemetry/v1/ingest`;
  const availableType = integrations.some(
    (integration) => integration.integration_type === selectedType && integration.status !== "revoked"
  );

  return (
    <section className="verification-panel integration-panel" aria-labelledby="integration-title">
      <div className="verification-panel-heading">
        <div>
          <span className="modal-eyebrow">AGENTE NODE.JS</span>
          <h3 id="integration-title">Integración de monitoreo</h3>
        </div>
        <Shield size={18} />
      </div>
      {loading ? (
        <p className="verification-help">Consultando estado de la integración...</p>
      ) : (
        <>
          {integrations.map((integration) => (
            <article className="integration-card" key={integration.id}>
              <div className="integration-card-heading">
                <strong>{typeLabels[integration.integration_type]}</strong>
                <span className={`integration-status integration-${integration.status}`}>
                  {integration.status === "connected" ? <CheckCircle2 size={14} /> : <CircleAlert size={14} />}
                  {statusLabels[integration.status]}
                </span>
              </div>
              <dl className="integration-details">
                <div><dt>Última comunicación</dt><dd>{formatDate(integration.last_seen_at)}</dd></div>
                <div><dt>Versión del agente</dt><dd>{integration.agent_version ?? "Sin reportar"}</dd></div>
                <div><dt>Eventos recibidos</dt><dd>{integration.total_events}</dd></div>
                <div><dt>Últimas 24 horas</dt><dd>{integration.events_24h}</dd></div>
                <div><dt>Prefijo de credencial</dt><dd>{integration.credential_prefix}…</dd></div>
              </dl>
              {integration.status !== "revoked" && (
                <div className="verification-actions">
                  <button className="button button-secondary" type="button" disabled={busy} onClick={() => void createOrRotate(integration)}>
                    <RefreshCw size={14} /> Regenerar credenciales
                  </button>
                  <button className="button button-secondary" type="button" onClick={() => void refresh()}>
                    Comprobar conexión
                  </button>
                  <button className="button button-secondary" type="button" onClick={() => setShowInstructions((visible) => !visible)}>
                    Consultar instrucciones
                  </button>
                  <button className="button button-secondary" type="button" disabled={busy} onClick={() => void revoke(integration)}>
                    <XCircle size={14} /> Revocar integración
                  </button>
                </div>
              )}
            </article>
          ))}

          {!credentials && (
            <div className="integration-setup">
              {integrations.length === 0 && (
                <span className="integration-status">{statusLabels.not_connected}</span>
              )}
              <label>
                Tipo de integración
                <select value={selectedType} onChange={(event) => setSelectedType(event.target.value as IntegrationType)}>
                  <option value="node_express">Node.js / Express</option>
                  <option value="node_http">Node.js HTTP nativo</option>
                </select>
              </label>
              <p className="verification-help">
                La integración solo se marcará como conectada después de recibir y validar telemetría.
              </p>
              <button
                className="button button-primary"
                type="button"
                disabled={busy || availableType}
                onClick={() => void createOrRotate()}
              >
                {busy ? "Generando..." : availableType ? "Ya existe una integración activa" : "Crear integración"}
              </button>
            </div>
          )}

          {credentials && (
            <div className="integration-credentials" role="status">
              <strong>Credenciales generadas. El token se muestra únicamente ahora.</strong>
              <p className="form-error">
                No lo pegues en React, archivos públicos, el repositorio ni registros de aplicación.
              </p>
              <label>Integration ID<input readOnly value={credentials.integration.id} /></label>
              <label>Token de autenticación<input readOnly value={credentials.token} /></label>
              <label>Endpoint<input readOnly value={telemetryEndpoint} /></label>
              <button className="button button-secondary" type="button" onClick={() => void copyCredentials(credentials.token)}>
                <Copy size={14} /> {copied ? "Token copiado" : "Copiar token"}
              </button>
              <p><a href="/api/integration-kits/node-agent" download="qro-sentinel-node-agent.zip"><Download size={15} /> Descargar kit Node.js</a></p>
              <button className="button button-secondary" type="button" onClick={() => setCredentials(null)}>
                Cerrar credenciales
              </button>
            </div>
          )}
          {showInstructions && (
            <div className="integration-setup">
              <strong>Instrucciones de instalación</strong>
              <ol className="integration-instructions">
                <li>Descomprime el kit dentro del backend Node.js, nunca en el frontend React.</li>
                <li>Instala la carpeta localmente con <code>npm install ./node-agent</code>.</li>
                <li>Configura endpoint, Integration ID, token y una clave HMAC distinta en el entorno privado del proceso.</li>
                <li>Express: registra el middleware antes de las rutas. HTTP nativo: envuelve el handler existente.</li>
                <li>Despliega/reinicia el proceso Node.js y genera solicitudes normales. Sentinel marcará conectado tras validar el primer lote.</li>
              </ol>
              <p><a href="/api/integration-kits/node-agent" download="qro-sentinel-node-agent.zip"><Download size={15} /> Descargar kit Node.js</a></p>
            </div>
          )}
        </>
      )}
      {error && <div className="form-error" role="alert"><CircleAlert size={16} /><span>{error}</span></div>}
    </section>
  );
}
