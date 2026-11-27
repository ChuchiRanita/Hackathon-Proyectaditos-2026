import { useEffect, useState } from "react";
import {
  CheckCircle2,
  CircleAlert,
  Copy,
  FlaskConical,
  LoaderCircle,
  X
} from "lucide-react";
import {
  createVerificationChallenge,
  disableSiteDemo,
  enableSiteDemo,
  fetchSite,
  fetchSiteDemoState,
  fetchSiteVerification,
  verifySiteDomain,
  type Site,
  type SiteDemoState,
  type SiteVerificationState,
  type VerificationChallenge
} from "../services/sites";

interface SiteDetailsModalProps {
  site: Site;
  onClose: () => void;
  onSiteUpdated: (site: Site) => void;
}

type Notice = { kind: "success" | "pending" | "error"; message: string };

const verificationLabels: Record<SiteVerificationState["status"], string> = {
  pending: "Pendiente de verificación",
  waiting_dns: "Esperando registro DNS",
  verified: "Dominio verificado",
  expired: "Verificación expirada",
  error: "Error de verificación"
};

function formatDate(value: string): string {
  return new Intl.DateTimeFormat("es-MX", {
    dateStyle: "medium",
    timeStyle: "short"
  }).format(new Date(value));
}

export function SiteDetailsModal({
  site,
  onClose,
  onSiteUpdated
}: SiteDetailsModalProps) {
  const [verification, setVerification] =
    useState<SiteVerificationState | null>(null);
  const [demo, setDemo] = useState<SiteDemoState | null>(null);
  const [challenge, setChallenge] = useState<VerificationChallenge | null>(null);
  const [notice, setNotice] = useState<Notice | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [creating, setCreating] = useState(false);
  const [verifying, setVerifying] = useState(false);
  const [changingDemo, setChangingDemo] = useState(false);
  const [copied, setCopied] = useState<"hostname" | "value" | null>(null);

  useEffect(() => {
    let active = true;

    Promise.all([
      fetchSiteVerification(site.id),
      fetchSiteDemoState(site.id)
    ])
      .then(([nextVerification, nextDemo]) => {
        if (!active) return;
        setVerification(nextVerification);
        setDemo(nextDemo);
      })
      .catch((loadError: unknown) => {
        if (active) {
          setError(
            loadError instanceof Error
              ? loadError.message
              : "No se pudo cargar el detalle del sitio."
          );
        }
      })
      .finally(() => {
        if (active) setLoading(false);
      });

    return () => {
      active = false;
    };
  }, [site.id]);

  async function handleCreateChallenge() {
    setCreating(true);
    setError(null);
    setNotice(null);
    try {
      const nextChallenge = await createVerificationChallenge(site.id);
      const nextVerification = await fetchSiteVerification(site.id);
      setChallenge(nextChallenge);
      setVerification(nextVerification);
      setNotice({
        kind: "pending",
        message:
          "Agrega este registro TXT en tu proveedor DNS. El valor secreto se muestra solo esta vez."
      });
    } catch (createError) {
      setError(
        createError instanceof Error
          ? createError.message
          : "No se pudo generar el desafío DNS."
      );
    } finally {
      setCreating(false);
    }
  }

  async function handleVerify() {
    setVerifying(true);
    setError(null);
    setNotice(null);
    try {
      const result = await verifySiteDomain(site.id);
      setNotice({
        kind:
          result.status === "verified"
            ? "success"
            : result.status === "error" || result.status === "expired"
              ? "error"
              : "pending",
        message: result.message
      });
      const nextVerification = await fetchSiteVerification(site.id);
      setVerification(nextVerification);
      if (result.status === "verified") {
        setChallenge(null);
        onSiteUpdated(await fetchSite(site.id));
      }
    } catch (verifyError) {
      setError(
        verifyError instanceof Error
          ? verifyError.message
          : "No se pudo comprobar el registro DNS."
      );
      try {
        setVerification(await fetchSiteVerification(site.id));
      } catch {
        setError("No se pudo consultar el estado de verificación.");
      }
    } finally {
      setVerifying(false);
    }
  }

  async function handleDemoChange() {
    setChangingDemo(true);
    setError(null);
    setNotice(null);
    try {
      const updatedSite = demo?.demo_only
        ? await disableSiteDemo(site.id)
        : await enableSiteDemo(site.id);
      onSiteUpdated(updatedSite);
      setDemo(await fetchSiteDemoState(site.id));
      setNotice({
        kind: "success",
        message: updatedSite.status === "demo_only"
          ? "Modo laboratorio habilitado. El dominio no queda verificado por DNS."
          : "Modo laboratorio deshabilitado."
      });
    } catch (demoError) {
      setError(
        demoError instanceof Error
          ? demoError.message
          : "No se pudo cambiar el modo de demostración."
      );
    } finally {
      setChangingDemo(false);
    }
  }

  async function copyValue(field: "hostname" | "value", value: string) {
    try {
      await navigator.clipboard.writeText(value);
      setCopied(field);
      window.setTimeout(() => setCopied(null), 1500);
    } catch {
      setError("No se pudo copiar. Selecciona y copia el valor manualmente.");
    }
  }

  const displayedStatus = verifying ? "verifying" : verification?.status;
  const statusLabel =
    displayedStatus === "verifying"
      ? "Verificando"
      : displayedStatus
        ? verificationLabels[displayedStatus]
        : "Cargando estado";

  return (
    <div
      className="modal-backdrop"
      onMouseDown={(event) => {
        if (event.target === event.currentTarget && !creating && !verifying) {
          onClose();
        }
      }}
    >
      <section
        className="site-modal site-details-modal"
        role="dialog"
        aria-modal="true"
        aria-labelledby="site-details-title"
      >
        <div className="modal-heading">
          <div>
            <span className="modal-eyebrow">DETALLE DEL SITIO</span>
            <h2 id="site-details-title">{site.name}</h2>
          </div>
          <button
            className="icon-button"
            type="button"
            onClick={onClose}
            aria-label="Cerrar detalle"
            disabled={creating || verifying || changingDemo}
          >
            <X size={19} />
          </button>
        </div>

        <div className="site-details-content">
          <dl className="site-details-list">
            <div><dt>Dominio</dt><dd>{site.domain}</dd></div>
            <div><dt>URL registrada</dt><dd>{site.url}</dd></div>
            <div><dt>Estado</dt><dd>{site.status === "demo_only" ? "Solo laboratorio" : site.status}</dd></div>
          </dl>

          <section className="verification-panel" aria-labelledby="verification-title">
            <div className="verification-panel-heading">
              <div>
                <span className="modal-eyebrow">CONTROL DEL DOMINIO</span>
                <h3 id="verification-title">Verificación de propiedad</h3>
              </div>
              <span className={`verification-state verification-${displayedStatus ?? "pending"}`}>
                {verifying && <LoaderCircle size={14} className="status-icon is-loading" />}
                {!verifying && verification?.status === "verified" && <CheckCircle2 size={14} />}
                {!verifying && (verification?.status === "expired" || verification?.status === "error") && <CircleAlert size={14} />}
                {statusLabel}
              </span>
            </div>

            {loading ? (
              <p className="verification-help">Consultando estado de verificación...</p>
            ) : verification?.status === "verified" ? (
              <div className="verification-success">
                <p>La propiedad del dominio fue comprobada mediante DNS TXT.</p>
                {verification.verified_at && <small>Verificado: {formatDate(verification.verified_at)}</small>}
                {verification.verified_hostname && <small>Dominio verificado: {verification.verified_hostname}</small>}
              </div>
            ) : !verification?.can_verify_dns ? (
              <p className="verification-help">
                DNS TXT solo está disponible para dominios públicos. Para este destino local, usa el modo de laboratorio si está habilitado.
              </p>
            ) : (
              <>
                <p className="verification-help">
                  Crea el registro TXT indicado en el proveedor DNS del dominio. No se harán solicitudes HTTP al sitio.
                </p>
                {verification?.status === "waiting_dns" && !challenge && (
                  <p className="verification-help">
                    Hay un desafío activo, pero su valor secreto solo se mostró al generarlo. Si no lo conservaste, genera uno nuevo.
                  </p>
                )}
                {verification?.status === "expired" && (
                  <p className="verification-help">El token venció después de 60 minutos. Genera un desafío nuevo.</p>
                )}
                {challenge && (
                  <div className="dns-challenge">
                    <label>
                      Nombre del registro
                      <span className="copy-field">
                        <input readOnly value={challenge.hostname} />
                        <button
                          className="button button-secondary"
                          type="button"
                          onClick={() => void copyValue("hostname", challenge.hostname)}
                        >
                          <Copy size={14} /> {copied === "hostname" ? "Copiado" : "Copiar"}
                        </button>
                      </span>
                    </label>
                    <label>
                      Valor TXT
                      <span className="copy-field">
                        <input readOnly value={challenge.value} />
                        <button
                          className="button button-secondary"
                          type="button"
                          onClick={() => void copyValue("value", challenge.value)}
                        >
                          <Copy size={14} /> {copied === "value" ? "Copiado" : "Copiar"}
                        </button>
                      </span>
                    </label>
                    <small>Expira: {formatDate(challenge.expires_at)}</small>
                  </div>
                )}
                {verification?.status === "error" && (
                  <p className="verification-help">
                    Se agotaron los intentos o el registro no coincide. Genera un nuevo desafío para volver a intentarlo.
                  </p>
                )}
                <div className="verification-actions">
                  <button
                    className="button button-primary"
                    type="button"
                    onClick={() => void handleCreateChallenge()}
                    disabled={creating || verifying}
                  >
                    {creating ? "Generando..." : verification?.status === "pending" ? "Verificar dominio" : "Generar nuevo token"}
                  </button>
                  {(challenge || verification?.status === "waiting_dns") && (
                    <button
                      className="button button-secondary"
                      type="button"
                      onClick={() => void handleVerify()}
                      disabled={creating || verifying}
                    >
                      {verifying ? "Verificando..." : "Verificar ahora"}
                    </button>
                  )}
                </div>
              </>
            )}
          </section>

          {(demo?.eligible || demo?.demo_only) && (
            <section className="demo-panel" aria-label="Modo de demostración">
              <div className="demo-panel-copy">
                <FlaskConical size={18} />
                <div>
                  <strong>Entorno de laboratorio</strong>
                  <p>
                    {demo.demo_only
                      ? "Este sitio es solo demostrativo; no equivale a una verificación DNS."
                      : "Destino local autorizado para demostraciones. No se marca como verificado."}
                  </p>
                </div>
              </div>
              <button
                className="button button-secondary"
                type="button"
                onClick={() => void handleDemoChange()}
                disabled={changingDemo}
              >
                {changingDemo
                  ? "Actualizando..."
                  : demo.demo_only
                    ? "Deshabilitar laboratorio"
                    : "Habilitar modo laboratorio"}
              </button>
            </section>
          )}

          {notice && (
            <div className={`verification-notice notice-${notice.kind}`} role="status">
              {notice.kind === "success" ? <CheckCircle2 size={16} /> : <CircleAlert size={16} />}
              <span>{notice.message}</span>
            </div>
          )}
          {error && (
            <div className="form-error" role="alert">
              <CircleAlert size={17} />
              <span>{error}</span>
            </div>
          )}
        </div>
      </section>
    </div>
  );
}
