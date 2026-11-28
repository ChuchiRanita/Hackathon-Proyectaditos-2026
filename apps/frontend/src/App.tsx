import { useEffect, useState } from "react";
import { Globe2, ShieldAlert } from "lucide-react";
import { onAuthStateChanged, signOut, type User } from "firebase/auth";
import { auth } from "./config/firebase";
import { LoginForm } from "./components/LoginForm";
import { ConnectionStatus } from "./components/ConnectionStatus";
import { SitesPage } from "./components/SitesPage";
import { AnalizadorProteccion } from "./components/AnalizadorProteccion";
import "./styles/app.css";

type VistaActiva = "sitios" | "proteccion";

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
  const [vista, setVista] = useState<VistaActiva>("sitios");

  useEffect(() => {
    const unsubscribe = onAuthStateChanged(auth, (user) => {
      setUsuario(user);
      setCargandoSesion(false);
    });
    return () => unsubscribe();
  }, []);

  if (cargandoSesion) {
    return null;
  }

  if (!usuario?.emailVerified) {
    return <LoginForm />;
  }

  const rol = esAdministrador(usuario) ? "Administrador" : "Ciudadano";
  const puedeAdministrar = rol === "Administrador";
  const esProteccion = !puedeAdministrar || vista === "proteccion";

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <button
          type="button"
          className="brand"
          aria-label="QRO Sentinel, inicio"
          onClick={() => setVista(puedeAdministrar ? "sitios" : "proteccion")}
        >
          <span className="brand-mark">
            <img src="/Logo.png" alt="Logo de QRO Sentinel" />
          </span>
          <span className="brand-name">
            <strong>QRO SENTINEL</strong>
            <small>SEGURIDAD INSTITUCIONAL</small>
          </span>
        </button>

        {puedeAdministrar && <div className="sidebar-label">PLATAFORMA</div>}
        <nav aria-label="Navegación principal">
          {puedeAdministrar && (
            <button
              type="button"
              className={`nav-item ${!esProteccion ? "is-active" : ""}`}
              aria-current={!esProteccion ? "page" : undefined}
              onClick={() => setVista("sitios")}
            >
              <Globe2 size={18} />
              <span>Administración de sitios</span>
            </button>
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
            Plataforma <span>/</span>{" "}
            {esProteccion ? "Protección ciudadana" : "Sitios protegidos"}
          </div>
          <div className="topbar-tag">
            <ConnectionStatus />
            <span className={`role-badge ${puedeAdministrar ? "role-badge-admin" : ""}`}>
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

        {esProteccion ? <AnalizadorProteccion /> : <SitesPage />}
      </main>
    </div>
  );
}