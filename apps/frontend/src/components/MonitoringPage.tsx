import { useCallback, useEffect, useMemo, useState } from "react";
import {
  Activity,
  AlertTriangle,
  ArrowUpRight,
  CheckCircle2,
  CircleAlert,
  Clock3,
  Globe2,
  LockKeyhole,
  RefreshCw,
  ShieldCheck
} from "lucide-react";
import {
  fetchMonitorHistory,
  fetchMonitoredSites,
  runManualCheck,
  type MonitoredSite,
  type MonitorHistory
} from "../services/monitoring";

function formatDate(value: string | null): string {
  if (!value) return "Sin comprobaciones";
  return new Intl.DateTimeFormat("es-MX", { dateStyle: "medium", timeStyle: "short" }).format(new Date(value));
}

function statusText(site: MonitoredSite): string {
  if (site.auto_suspended_until && Date.parse(site.auto_suspended_until) > Date.now()) return "Acceso limitado";
  if (!site.latest_check) return "Pendiente";
  if (site.latest_check.error_code) return "Error de comprobación";
  return site.latest_check.available ? "Disponible" : "No disponible";
}

export function MonitoringPage() {
  const [sites, setSites] = useState<MonitoredSite[]>([]);
  const [selectedId, setSelectedId] = useState("");
  const [history, setHistory] = useState<MonitorHistory[]>([]);
  const [loading, setLoading] = useState(true);
  const [checking, setChecking] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const refreshSites = useCallback(async () => {
    const nextSites = await fetchMonitoredSites();
    setSites(nextSites);
    setSelectedId((current) => current && nextSites.some((site) => site.id === current)
      ? current
      : nextSites[0]?.id ?? "");
  }, []);

  const refreshHistory = useCallback(async (siteId: string) => {
    if (!siteId) {
      setHistory([]);
      return;
    }
    setHistory(await fetchMonitorHistory(siteId));
  }, []);

  const refresh = useCallback(async () => {
    setError(null);
    try {
      await refreshSites();
      if (selectedId) await refreshHistory(selectedId);
    } catch (loadError) {
      setError(loadError instanceof Error ? loadError.message : "No se pudo consultar el monitoreo.");
    } finally {
      setLoading(false);
    }
  }, [refreshHistory, refreshSites, selectedId]);

  useEffect(() => {
    void refresh();
    const interval = window.setInterval(() => void refresh(), 60_000);
    return () => window.clearInterval(interval);
  }, [refresh]);

  useEffect(() => {
    if (!selectedId) {
      setHistory([]);
      return;
    }
    fetchMonitorHistory(selectedId)
      .then(setHistory)
      .catch((loadError: unknown) => setError(loadError instanceof Error ? loadError.message : "No se pudo cargar el historial."));
  }, [selectedId]);

  const selectedSite = useMemo(() => sites.find((site) => site.id === selectedId), [sites, selectedId]);
  const availableCount = sites.filter((site) => site.latest_check?.available).length;
  const limitedCount = sites.filter((site) => site.auto_suspended_until && Date.parse(site.auto_suspended_until) > Date.now()).length;

  async function handleManualCheck() {
    if (!selectedSite || checking) return;
    setChecking(true);
    setError(null);
    try {
      await runManualCheck(selectedSite.id);
      await refreshSites();
      await refreshHistory(selectedSite.id);
    } catch (checkError) {
      setError(checkError instanceof Error ? checkError.message : "No se pudo completar la comprobación.");
    } finally {
      setChecking(false);
    }
  }

  return (
    <section className="monitoring-page">
      <div className="sites-heading">
        <div>
          <div className="eyebrow"><Activity size={15} /><span>COMPROBACIONES EXTERNAS</span></div>
          <h1>Monitoreo</h1>
          <p className="intro">
            Sentinel comprueba disponibilidad, TLS, DNS y encabezados de sitios activos verificados por DNS TXT.
            No observa las solicitudes que recibe el servidor ni confirma ataques por sí solo.
          </p>
        </div>
        <button className="button button-secondary" type="button" onClick={() => void refresh()} disabled={loading}>
          <RefreshCw size={16} /> Actualizar
        </button>
      </div>

      <div className="monitoring-metrics">
        <Metric icon={<Globe2 size={18} />} label="Sitios verificados" value={sites.length.toLocaleString("es-MX")} />
        <Metric icon={<CheckCircle2 size={18} />} label="Disponibles en última comprobación" value={availableCount.toLocaleString("es-MX")} />
        <Metric icon={<AlertTriangle size={18} />} label="Acceso limitado" value={limitedCount.toLocaleString("es-MX")} />
        <Metric icon={<Clock3 size={18} />} label="Frecuencia automática" value={`${sites[0]?.interval_minutes ?? 10} minutos`} />
      </div>

      {error && <div className="sites-error" role="alert"><CircleAlert size={18} /><span>{error}</span></div>}
      {loading && sites.length === 0 ? (
        <div className="sites-loading"><span className="loading-spinner" /><span>Cargando comprobaciones...</span></div>
      ) : sites.length === 0 ? (
        <div className="sites-empty">
          <div className="empty-icon"><Globe2 size={24} /></div>
          <h2>No hay sitios listos para monitorear</h2>
          <p>Registra un sitio, completa la verificación DNS TXT y actívalo para habilitar las comprobaciones externas.</p>
        </div>
      ) : (
        <div className="monitoring-layout">
          <section className="monitoring-site-list" aria-label="Sitios monitoreados">
            {sites.map((site) => (
              <button
                type="button"
                key={site.id}
                className={`monitoring-site-card ${selectedId === site.id ? "is-selected" : ""}`}
                onClick={() => setSelectedId(site.id)}
              >
                <span className={`monitoring-status-dot ${site.latest_check?.available ? "is-up" : site.latest_check ? "is-down" : ""}`} />
                <span className="monitoring-site-copy">
                  <strong>{site.name}</strong>
                  <small>{site.domain}</small>
                  <em>{statusText(site)}</em>
                </span>
                <ArrowUpRight size={16} />
              </button>
            ))}
          </section>

          {selectedSite && (
            <section className="monitoring-detail">
              <div className="monitoring-detail-heading">
                <div>
                  <span className="modal-eyebrow">SITIO VERIFICADO</span>
                  <h2>{selectedSite.name}</h2>
                  <p>{selectedSite.domain}</p>
                </div>
                <button className="button button-primary" type="button" onClick={() => void handleManualCheck()} disabled={checking}>
                  <RefreshCw size={15} className={checking ? "is-loading" : ""} />
                  {checking ? "Comprobando..." : "Comprobar ahora"}
                </button>
              </div>

              {selectedSite.auto_suspended_until && Date.parse(selectedSite.auto_suspended_until) > Date.now() && (
                <div className="monitoring-warning">
                  <LockKeyhole size={17} />
                  <span>El sitio respondió 403 o 429. Las comprobaciones automáticas están suspendidas hasta {formatDate(selectedSite.auto_suspended_until)}.</span>
                </div>
              )}

              <div className="monitoring-result-grid">
                <Result label="Disponibilidad" value={statusText(selectedSite)} ok={selectedSite.latest_check?.available} />
                <Result label="HTTP" value={selectedSite.latest_check?.http_status?.toString() ?? "—"} />
                <Result label="Respuesta" value={selectedSite.latest_check?.response_time_ms === null || selectedSite.latest_check?.response_time_ms === undefined ? "—" : `${selectedSite.latest_check.response_time_ms} ms`} />
                <Result label="HTTPS / TLS" value={selectedSite.latest_check?.https_valid === null || selectedSite.latest_check?.https_valid === undefined ? "Sin datos" : selectedSite.latest_check.https_valid ? "Válido" : "Inválido"} ok={selectedSite.latest_check?.https_valid} />
                <Result label="Expiración TLS" value={selectedSite.latest_check?.certificate_expires_at ? formatDate(selectedSite.latest_check.certificate_expires_at) : "No disponible"} />
                <Result label="Última comprobación" value={formatDate(selectedSite.last_checked_at)} />
              </div>

              {selectedSite.latest_check?.error_code && (
                <div className="monitoring-warning"><CircleAlert size={17} /><span>Resultado: {selectedSite.latest_check.error_code}</span></div>
              )}

              <div className="monitoring-detail-columns">
                <section className="monitoring-card">
                  <h3><ShieldCheck size={16} /> Encabezados de seguridad</h3>
                  {selectedSite.latest_check?.missing_headers.length ? (
                    <ul className="monitoring-check-list">
                      {selectedSite.latest_check.missing_headers.map((header) => <li key={header}>{header}<span>Ausente</span></li>)}
                    </ul>
                  ) : <p className="verification-help">Sin faltantes reportados en la última comprobación.</p>}
                </section>
                <section className="monitoring-card">
                  <h3><Globe2 size={16} /> Resolución DNS</h3>
                  {selectedSite.latest_check?.dns_addresses.length ? (
                    <ul className="monitoring-dns-list">
                      {selectedSite.latest_check.dns_addresses.map((address) => <li key={address}><code>{address}</code></li>)}
                    </ul>
                  ) : <p className="verification-help">Sin datos DNS disponibles.</p>}
                </section>
                <section className="monitoring-card">
                  <h3><ArrowUpRight size={16} /> Redirecciones</h3>
                  {selectedSite.latest_check?.redirect_chain.length ? (
                    <ul className="monitoring-dns-list">
                      {selectedSite.latest_check.redirect_chain.map((destination, index) => (
                        <li key={`${destination}-${index}`}><code>{destination}</code></li>
                      ))}
                    </ul>
                  ) : <p className="verification-help">Sin redirecciones registradas.</p>}
                </section>
              </div>

              <section className="monitoring-card monitoring-history">
                <h3><Clock3 size={16} /> Historial de disponibilidad</h3>
                {history.length === 0 ? <p className="verification-help">Aún no hay comprobaciones registradas.</p> : (
                  <div className="monitoring-table-wrap">
                    <table>
                      <thead><tr><th>Fecha</th><th>Origen</th><th>Estado</th><th>HTTP</th><th>Respuesta</th><th>HTTPS</th></tr></thead>
                      <tbody>
                        {history.map((item) => (
                          <tr key={item.id}>
                            <td>{formatDate(item.checked_at)}</td>
                            <td>{item.trigger === "manual" ? "Manual" : "Automático"}</td>
                            <td>{item.available ? "Disponible" : "No disponible"}</td>
                            <td>{item.http_status ?? "—"}</td>
                            <td>{item.response_time_ms === null ? "—" : `${item.response_time_ms} ms`}</td>
                            <td>{item.https_valid === null ? "—" : item.https_valid ? "Válido" : "Inválido"}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </section>
            </section>
          )}
        </div>
      )}
      <footer className="page-footer">Una respuesta 403 o 429 suspende temporalmente los checks automáticos. No se evaden restricciones ni se siguen redirecciones externas.</footer>
    </section>
  );
}

function Metric({ icon, label, value }: { icon: React.ReactNode; label: string; value: string }) {
  return <article className="monitoring-metric">{icon}<span>{label}</span><strong>{value}</strong></article>;
}

function Result({ label, value, ok }: { label: string; value: string; ok?: boolean | null }) {
  return (
    <article className="monitoring-result">
      <small>{label}</small>
      <strong className={ok === false ? "has-warning" : ok === true ? "has-success" : ""}>{value}</strong>
    </article>
  );
}
