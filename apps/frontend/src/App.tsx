import { useEffect, useRef, useState } from "react";
import type { MouseEvent } from "react";
import { Activity, Globe2, ShieldAlert, ShieldCheck } from "lucide-react";
import { ConnectionStatus } from "./components/ConnectionStatus";
import { SitesPage } from "./components/SitesPage";
import { MonitoringPage } from "./components/MonitoringPage";
import { IncidentCenter } from "./components/IncidentCenter";
import { SecurityLab } from "./components/SecurityLab";
import "./styles/app.css";

type VistaActiva = "sitios" | "monitoreo" | "incidentes" | "lab";

export default function App() {
  const [vista, setVista] = useState<VistaActiva>("sitios");
  const logoClicks = useRef({ count: 0, lastAt: 0 });

  const esMonitoreo = vista === "monitoreo";
  const esIncidentes = vista === "incidentes";
  const esLab = vista === "lab";

  useEffect(() => {
    function handleShortcut(event: KeyboardEvent) {
      if (event.ctrlKey && event.shiftKey && event.key.toLowerCase() === "l") {
        event.preventDefault();
        setVista((current) => current === "lab" ? "sitios" : "lab");
      }
    }
    window.addEventListener("keydown", handleShortcut);
    return () => window.removeEventListener("keydown", handleShortcut);
  }, []);

  function handleBrandClick(event: MouseEvent<HTMLButtonElement>) {
    const target = event.target;
    if (target instanceof Element && target.closest(".lab-hotspot")) {
      const currentTime = Date.now();
      logoClicks.current = currentTime - logoClicks.current.lastAt <= 1_500
        ? { count: logoClicks.current.count + 1, lastAt: currentTime }
        : { count: 1, lastAt: currentTime };
      if (logoClicks.current.count >= 5) {
        logoClicks.current = { count: 0, lastAt: 0 };
        setVista("lab");
        return;
      }
    }
    setVista("sitios");
  }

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
            <ShieldCheck size={23} strokeWidth={2.2} />
            <span className="lab-hotspot" aria-hidden="true" />
          </span>
          <span className="brand-name">
            <strong>QRO SENTINEL</strong>
            <small>SEGURIDAD INSTITUCIONAL</small>
          </span>
        </button>

        <div className="sidebar-label">PLATAFORMA</div>
        <nav aria-label="Navegación principal">
          <button
            type="button"
            className={`nav-item ${vista === "sitios" ? "is-active" : ""}`}
            aria-current={vista === "sitios" ? "page" : undefined}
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
        </nav>

        <div className="sidebar-bottom">
          <span className="environment-dot" />
          <span>Entorno local</span>
        </div>
      </aside>

      <main className="main-content">
        <header className="topbar">
          <div className="breadcrumb">
            Plataforma <span>/</span>{" "}
            {esLab ? "Security Lab" : esIncidentes ? "Centro de incidentes" : esMonitoreo ? "Monitoreo" : "Sitios protegidos"}
          </div>
          <div className="topbar-tag">
            <ConnectionStatus />
          </div>
        </header>

        {esLab
          ? <SecurityLab onExit={() => setVista("sitios")} />
          : esIncidentes
            ? <IncidentCenter />
            : esMonitoreo
              ? <MonitoringPage />
              : <SitesPage />}
      </main>
    </div>
  );
}