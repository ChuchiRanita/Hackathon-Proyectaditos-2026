import { useState, type FormEvent } from "react";
import {
  createUserWithEmailAndPassword,
  signInWithEmailAndPassword,
  signInWithPopup,
  updateProfile,
} from "firebase/auth";
import { auth, googleProvider } from "../config/firebase";

function traducirErrorFirebase(code?: string): string {
  switch (code) {
    case "auth/invalid-credential":
    case "auth/user-not-found":
    case "auth/wrong-password":
      return "Correo o contraseña incorrectos.";
    case "auth/email-already-in-use":
      return "Este correo ya está registrado.";
    case "auth/weak-password":
      return "La contraseña debe tener al menos 6 caracteres.";
    case "auth/popup-closed-by-user":
      return "Se cerró la ventana de inicio de sesión con Google.";
    default:
      return "No se pudo completar la autenticación. Intenta de nuevo.";
  }
}

export function LoginForm() {
  const [modoRegistro, setModoRegistro] = useState(false);
  const [nombre, setNombre] = useState("");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [cargando, setCargando] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function handleSubmit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    setError(null);
    setCargando(true);

    try {
      if (modoRegistro) {
        const cred = await createUserWithEmailAndPassword(auth, email.trim(), password);
        if (nombre.trim()) {
          await updateProfile(cred.user, { displayName: nombre.trim() });
        }
      } else {
        await signInWithEmailAndPassword(auth, email.trim(), password);
      }
    } catch (err: unknown) {
      const code = (err as { code?: string })?.code;
      setError(traducirErrorFirebase(code));
    } finally {
      setCargando(false);
    }
  }

  async function handleGoogleLogin() {
    setError(null);
    setCargando(true);
    try {
      await signInWithPopup(auth, googleProvider);
    } catch (err: unknown) {
      const code = (err as { code?: string })?.code;
      setError(traducirErrorFirebase(code));
    } finally {
      setCargando(false);
    }
  }

  return (
    <section
      style={{
        maxWidth: 420,
        margin: "48px auto",
        padding: 28,
        background: "#ffffff",
        border: "1px solid #e2e8f0",
        borderRadius: 14,
        color: "#0f172a",
      }}
    >
      <p
        style={{
          fontSize: 12,
          fontWeight: 700,
          letterSpacing: "0.08em",
          textTransform: "uppercase",
          color: "#0f766e",
          marginBottom: 4,
        }}
      >
        Pixqui · Protección Ciudadana
      </p>
      <h2 style={{ fontSize: 22, fontWeight: 700, marginBottom: 6 }}>
        {modoRegistro ? "Crea tu cuenta" : "Inicia sesión"}
      </h2>
      <p style={{ color: "#64748b", fontSize: 14, marginBottom: 20 }}>
        {modoRegistro
          ? "Guarda tu historial de enlaces y mensajes analizados."
          : "Accede a tu panel de monitoreo y alertas."}
      </p>

      <form onSubmit={handleSubmit} style={{ display: "grid", gap: 14 }}>
        {modoRegistro && (
          <div>
            <label
              htmlFor="fb-nombre"
              style={{ display: "block", fontSize: 12, fontWeight: 700, color: "#64748b", marginBottom: 6 }}
            >
              Nombre
            </label>
            <input
              id="fb-nombre"
              type="text"
              value={nombre}
              onChange={(e) => setNombre(e.target.value)}
              placeholder="Tu nombre"
              required
              disabled={cargando}
              style={{
                width: "100%",
                padding: "10px 14px",
                borderRadius: 8,
                border: "1px solid #cbd5e1",
                fontSize: 15,
                boxSizing: "border-box",
              }}
            />
          </div>
        )}

        <div>
          <label
            htmlFor="fb-email"
            style={{ display: "block", fontSize: 12, fontWeight: 700, color: "#64748b", marginBottom: 6 }}
          >
            Correo electrónico
          </label>
          <input
            id="fb-email"
            type="email"
            value={email}
            onChange={(e) => setEmail(e.target.value)}
            placeholder="correo@ejemplo.com"
            required
            disabled={cargando}
            style={{
              width: "100%",
              padding: "10px 14px",
              borderRadius: 8,
              border: "1px solid #cbd5e1",
              fontSize: 15,
              boxSizing: "border-box",
            }}
          />
        </div>

        <div>
          <label
            htmlFor="fb-pass"
            style={{ display: "block", fontSize: 12, fontWeight: 700, color: "#64748b", marginBottom: 6 }}
          >
            Contraseña
          </label>
          <input
            id="fb-pass"
            type="password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            placeholder="••••••••"
            required
            minLength={6}
            disabled={cargando}
            style={{
              width: "100%",
              padding: "10px 14px",
              borderRadius: 8,
              border: "1px solid #cbd5e1",
              fontSize: 15,
              boxSizing: "border-box",
            }}
          />
        </div>

        {error && (
          <div
            role="alert"
            style={{
              padding: "10px 12px",
              borderRadius: 8,
              background: "#fef2f2",
              border: "1px solid #fecaca",
              color: "#991b1b",
              fontSize: 14,
            }}
          >
            {error}
          </div>
        )}

        <button
          type="submit"
          disabled={cargando}
          style={{
            marginTop: 4,
            padding: "11px 20px",
            borderRadius: 8,
            border: "none",
            background: "#0f766e",
            color: "#ffffff",
            fontWeight: 600,
            fontSize: 15,
            cursor: cargando ? "not-allowed" : "pointer",
          }}
        >
          {cargando ? "Procesando..." : modoRegistro ? "Registrarme" : "Entrar"}
        </button>
      </form>

      <button
        type="button"
        onClick={handleGoogleLogin}
        disabled={cargando}
        style={{
          width: "100%",
          marginTop: 12,
          padding: "10px 16px",
          borderRadius: 8,
          border: "1px solid #cbd5e1",
          background: "#f8fafc",
          color: "#0f172a",
          fontWeight: 600,
          fontSize: 14,
          cursor: cargando ? "not-allowed" : "pointer",
        }}
      >
        Continuar con Google
      </button>

      <div style={{ marginTop: 18, textAlign: "center", fontSize: 14, color: "#64748b" }}>
        {modoRegistro ? "¿Ya tienes cuenta?" : "¿Aún no tienes cuenta?"}{" "}
        <button
          type="button"
          onClick={() => {
            setModoRegistro(!modoRegistro);
            setError(null);
          }}
          style={{
            background: "none",
            border: "none",
            color: "#0f766e",
            fontWeight: 700,
            cursor: "pointer",
            textDecoration: "underline",
          }}
        >
          {modoRegistro ? "Inicia sesión" : "Regístrate aquí"}
        </button>
      </div>
    </section>
  );
}