import { useEffect, useRef, useState } from "react";
import type { MouseEvent } from "react";
import { onAuthStateChanged, signOut, type User } from "firebase/auth";
import { Activity, Globe2, ShieldAlert } from "lucide-react";
import { auth } from "./config/firebase";
import { LoginForm } from "./components/LoginForm";
import { ConnectionStatus } from "./components/ConnectionStatus";
import { SitesPage } from "./components/SitesPage";
import { MonitoringPage } from "./components/MonitoringPage";
import { IncidentCenter } from "./components/IncidentCenter";
import { SecurityLab } from "./components/SecurityLab";
import { AnalizadorProteccion } from "./components/AnalizadorProteccion";
import "./styles/app.css";

type VistaActiva = "sitios" | "monitoreo" | "incidentes" | "lab" | "proteccion";

function listaConfigurada(value?: string): string[] {
  return (value ?? "")
    .split(/[,\s;]+/)
    .map((entry) => entry.trim().toLowerCase().replace(/^@/, ""))
    .filter(Boolean);
}

function esAdministrador(user: User): boolean {
  const email = user.email?.trim().toLowerCase();
  if (!email || !user.emailVerified) return false;

  const domain = email.split("@").pop() ?? "";
  const allowedEmails = listaConfigurada(import.meta.env.VITE_ADMIN_EMAILS);
  const allowedDomains = listaConfigurada(import.meta.env.VITE_ADMIN_DOMAINS);

  return (
    allowedEmails.includes(email) ||
    allowedDomains.some(
      (allowed) => domain === allowed || domain.endsWith(`.${allowed}`)
    )
  );
}

export default function App() {
  const [usuario, setUsuario] = useState<User | null>(null);
  const [cargandoSesion, setCargandoSesion] = useState(true);
  const [vista, setVista] = useState<VistaActiva>("proteccion");
  const logoClicks = useRef({ count: 0, lastAt: 0 });

  useEffect(() => {
    const unsubscribe = onAuthStateChanged(auth, (user) => {
      setUsuario(user);
      if (user) {
        setVista(esAdministrador(user) ? "sitios" : "proteccion");
      }
      setCargandoSesion(false);
    });
    return () => unsubscribe();
  }, []);

  useEffect(() => {
    function handleShortcut(event: KeyboardEvent) {
      if (event.ctrlKey && event.shiftKey && event.key.toLowerCase() === "l") {
        event.preventDefault();
        if (!usuario || !esAdministrador(usuario)) return;
        setVista((current) => (current === "lab" ? "sitios" : "lab"));
      }
    }
    window.addEventListener("keydown", handleShortcut);
    return () => window.removeEventListener("keydown", handleShortcut);
  }, [usuario]);

  if (cargandoSesion) {
    return null;
  }

  if (!usuario?.emailVerified) {
    return <LoginForm />;
  }

  const rol = esAdministrador(usuario) ? "Administrador" : "Ciudadano";
  const puedeAdministrar = rol === "Administrador";
  const vistaActual: VistaActiva = puedeAdministrar ? vista : "proteccion";

  const esProteccion = vistaActual === "proteccion";
  const esMonitoreo = vistaActual === "monitoreo";
  const esIncidentes = vistaActual === "incidentes";
  const esLab = vistaActual === "lab";
  const esSitios = vistaActual === "sitios";

  function handleBrandClick(event: MouseEvent<HTMLButtonElement>) {
    const target = event.target;
    if (target instanceof Element && target.closest(".lab-hotspot")) {
      const currentTime = Date.now();
      logoClicks.current =
        currentTime - logoClicks.current.lastAt <= 1_500
          ? { count: logoClicks.current.count + 1, lastAt: currentTime }
          : { count: 1, lastAt: currentTime };
      if (logoClicks.current.count >= 5) {
        logoClicks.current = { count: 0, lastAt: 0 };
        if (puedeAdministrar) {
          setVista("lab");
          return;
        }
      }
    }
    setVista(puedeAdministrar ? "sitios" : "proteccion");
  }

  const tituloBreadcrumb = esLab
    ? "Security Lab"
    : esIncidentes
      ? "Centro de incidentes"
      : esMonitoreo
        ? "Monitoreo"
        : esProteccion
          ? "Protección ciudadana"
          : "Sitios protegidos";

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <button
          type="button"
          className="brand"
          aria-label="QRO Sentinel, inicio"
          onClick={handleBrandClick}
        >
          <span className="brand-mark">
            <img src="/Logo.png" alt="Logo de QRO Sentinel" />
            <span className="lab-hotspot" aria-hidden="true" />
          </span>
          <span className="brand-name">
            <strong>QRO SENTINEL</strong>
            <small>SEGURIDAD INSTITUCIONAL</small>
          </span>
        </button>

        <div className="sidebar-label">PLATAFORMA</div>
        <nav aria-label="Navegación principal">
          {puedeAdministrar && (
            <>
              <button
                type="button"
                className={`nav-item ${esSitios ? "is-active" : ""}`}
                aria-current={esSitios ? "page" : undefined}
                onClick={() => setVista("sitios")}
              >
                <Globe2 size={18} />
                <span>Sitios protegidos</span>
              </button>

              <button
                type="button"
                className={`nav-item ${esMonitoreo ? "is-active" : ""}`}
                aria-current={esMonitoreo ? "page" : undefined}
                onClick={() => setVista("monitoreo")}
              >
                <Activity size={18} />
                <span>Monitoreo</span>
              </button>

              <button
                type="button"
                className={`nav-item ${esIncidentes ? "is-active" : ""}`}
                aria-current={esIncidentes ? "page" : undefined}
                onClick={() => setVista("incidentes")}
              >
                <ShieldAlert size={18} />
                <span>Centro de incidentes</span>
              </button>
            </>
          )}

          <button
            type="button"
            className={`nav-item ${esProteccion ? "is-active" : ""}`}
            aria-current={esProteccion ? "page" : undefined}
            onClick={() => setVista("proteccion")}
          >
            <ShieldAlert size={18} />
            <span>Protección ciudadana</span>
          </button>
        </nav>

        <div className="sidebar-bottom">
          <span className="environment-dot" />
          <span>Entorno local</span>
        </div>
      </aside>

      <main className="main-content">
        <header className="topbar">
          <div className="breadcrumb">
            Plataforma <span>/</span> {tituloBreadcrumb}
          </div>
          <div className="topbar-tag">
            <ConnectionStatus />
            <span
              className={`role-badge ${puedeAdministrar ? "role-badge-admin" : ""}`}
            >
              {rol}
            </span>
            <button
              type="button"
              onClick={() => signOut(auth)}
              style={{
                marginLeft: 12,
                padding: "4px 10px",
                borderRadius: 6,
                border: "1px solid currentColor",
                background: "transparent",
                color: "inherit",
                fontSize: 12,
                cursor: "pointer",
              }}
            >
              Cerrar sesión
            </button>
          </div>
        </header>

        {esLab ? (
          <SecurityLab
            onExit={() => setVista(puedeAdministrar ? "sitios" : "proteccion")}
          />
        ) : esIncidentes ? (
          <IncidentCenter />
        ) : esMonitoreo ? (
          <MonitoringPage />
        ) : esProteccion ? (
          <AnalizadorProteccion />
        ) : (
          <SitesPage />
        )}
      </main>
    </div>
  );
}