import { useState } from "react";
import { Globe2, ShieldAlert, ShieldCheck } from "lucide-react";
import { ConnectionStatus } from "./components/ConnectionStatus";
import { SitesPage } from "./components/SitesPage";
import { AnalizadorProteccion } from "./components/AnalizadorProteccion";
import "./styles/app.css";

type VistaActiva = "sitios" | "proteccion";

export default function App() {
  const [vista, setVista] = useState<VistaActiva>("sitios");

  const esProteccion = vista === "proteccion";

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <button
          type="button"
          className="brand"
          aria-label="QRO Sentinel, inicio"
          onClick={() => setVista("sitios")}
        >
          <span className="brand-mark">
            <ShieldCheck size={23} strokeWidth={2.2} />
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
            className={`nav-item ${!esProteccion ? "is-active" : ""}`}
            aria-current={!esProteccion ? "page" : undefined}
            onClick={() => setVista("sitios")}
          >
            <Globe2 size={18} />
            <span>Sitios protegidos</span>
          </button>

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
            Plataforma <span>/</span>{" "}
            {esProteccion ? "Protección ciudadana" : "Sitios protegidos"}
          </div>
          <div className="topbar-tag">
            <ConnectionStatus />
          </div>
        </header>

        {esProteccion ? <AnalizadorProteccion /> : <SitesPage />}
      </main>
    </div>
  );
}