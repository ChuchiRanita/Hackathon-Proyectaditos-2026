import { useEffect, useState, type FormEvent } from "react";
import { AlertCircle, CircleCheck } from "lucide-react";
import {
  createUserWithEmailAndPassword,
  sendEmailVerification,
  signInWithEmailAndPassword,
  updateProfile,
} from "firebase/auth";
import { auth } from "../config/firebase";

function obtenerCodigoError(err: unknown): string | undefined {
  if (
    typeof err === "object" &&
    err !== null &&
    "code" in err &&
    typeof err.code === "string"
  ) {
    return err.code;
  }
  return undefined;
}

function traducirErrorFirebase(code?: string): string {
  switch (code) {
    case "auth/invalid-credential":
    case "auth/user-not-found":
    case "auth/wrong-password":
      return "Correo o contraseña incorrectos. Verifica tus datos e intenta de nuevo.";
    case "auth/email-already-in-use":
      return "Este correo ya está registrado.";
    case "auth/invalid-email":
      return "Escribe un correo electrónico válido.";
    case "auth/operation-not-allowed":
      return "El método de acceso por correo no está habilitado en Firebase.";
    case "auth/weak-password":
      return "La contraseña debe tener al menos 6 caracteres.";
    case "auth/popup-closed-by-user":
      return "Se cerró la ventana de inicio de sesión con Google.";
    case "auth/too-many-requests":
      return "Demasiados intentos. Espera unos minutos antes de volver a intentar.";
    case "auth/network-request-failed":
      return "No se pudo conectar con Firebase. Revisa tu conexión.";
    default:
      return "No se pudo completar la autenticación. Intenta de nuevo.";
  }
}

export function LoginForm() {
  const [modoRegistro, setModoRegistro] = useState(false);
  const [nombre, setNombre] = useState("");
  const [email, setEmail] = useState(auth.currentUser?.email ?? "");
  const [password, setPassword] = useState("");
  const [cargando, setCargando] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [mensaje, setMensaje] = useState<string | null>(null);
  const [esperandoVerificacion, setEsperandoVerificacion] = useState(
    Boolean(auth.currentUser && !auth.currentUser.emailVerified)
  );

  useEffect(() => {
    if (!esperandoVerificacion) return;

    let activo = true;
    let timer: ReturnType<typeof setTimeout>;

    async function revisarVerificacion() {
      const user = auth.currentUser;
      if (!user) {
        if (activo) {
          setError("La sesión de verificación terminó. Inicia sesión para continuar.");
          setEsperandoVerificacion(false);
        }
        return;
      }

      try {
        await user.reload();
        if (!activo) return;
        if (user.emailVerified) {
          window.location.reload();
          return;
        }
      } catch (err: unknown) {
        if (activo) {
          setError(
            `No se pudo comprobar la verificación. ${traducirErrorFirebase(
              obtenerCodigoError(err)
            )}`
          );
        }
      }

      if (activo) {
        timer = setTimeout(() => void revisarVerificacion(), 5000);
      }
    }

    timer = setTimeout(() => void revisarVerificacion(), 5000);
    return () => {
      activo = false;
      clearTimeout(timer);
    };
  }, [esperandoVerificacion]);

  async function handleSubmit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    setError(null);
    setMensaje(null);
    setCargando(true);

    try {
      if (modoRegistro) {
        const cred = await createUserWithEmailAndPassword(auth, email.trim(), password);
        if (nombre.trim()) {
          await updateProfile(cred.user, { displayName: nombre.trim() });
        }
        await sendEmailVerification(cred.user);
        setEsperandoVerificacion(true);
        setMensaje(
            "Te enviamos un enlace de verificación. Abre el correo y confirma tu dirección; entrarás automáticamente al panel cuando Firebase confirme la verificación. Revisa spam si no lo encuentras."
        );
      } else {
        const cred = await signInWithEmailAndPassword(auth, email.trim(), password);
        await cred.user.reload();

        if (!cred.user.emailVerified) {
          await sendEmailVerification(cred.user);
          setEsperandoVerificacion(true);
          setMensaje(
            "Tu correo aún no está verificado. Enviamos otro enlace; ábrelo y entrarás automáticamente al panel cuando se confirme. Revisa spam si no aparece en tu bandeja."
          );
          return;
        }
      }
    } catch (err: unknown) {
      if (auth.currentUser && !auth.currentUser.emailVerified) {
        setEsperandoVerificacion(true);
      }
      setError(traducirErrorFirebase(obtenerCodigoError(err)));
    } finally {
      setCargando(false);
    }
  }

  async function handleReenviarVerificacion() {
    setError(null);
    setMensaje(null);
    setCargando(true);

    try {
      const currentUser = auth.currentUser;
      const user =
        currentUser && !currentUser.emailVerified
          ? currentUser
          : (
              await signInWithEmailAndPassword(
                auth,
                email.trim(),
                password
              )
            ).user;
      await user.reload();

      if (user.emailVerified) {
        window.location.reload();
        return;
      }

      await sendEmailVerification(user);
      setMensaje(
        "Reenviamos el correo de verificación. Abre el enlace y entrarás automáticamente al panel; revisa spam si no lo encuentras."
      );
    } catch (err: unknown) {
      setError(traducirErrorFirebase(obtenerCodigoError(err)));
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
        {esperandoVerificacion
          ? "Verifica tu correo"
          : modoRegistro
          ? "Crea tu cuenta"
          : "Inicia sesión"}
      </h2>
      <p style={{ color: "#64748b", fontSize: 14, marginBottom: 20 }}>
        {esperandoVerificacion
          ? `Esperando la confirmación de ${email}.`
          : modoRegistro
          ? "Guarda tu historial de enlaces y mensajes analizados."
          : "Accede a tu panel de monitoreo y alertas."}
      </p>

      {!esperandoVerificacion && (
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
            className="login-feedback login-feedback-error"
            role="alert"
          >
            <AlertCircle size={18} aria-hidden="true" />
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
      )}

      {esperandoVerificacion && (
        <div className="verification-pending">
          {error && (
            <div className="login-feedback login-feedback-error" role="alert">
              <AlertCircle size={18} aria-hidden="true" />
              {error}
            </div>
          )}
          {mensaje && (
            <div className="login-feedback login-feedback-success" role="status">
              <CircleCheck size={18} aria-hidden="true" />
              {mensaje}
            </div>
          )}
          <button
            className="button button-primary"
            type="button"
            onClick={handleReenviarVerificacion}
            disabled={cargando}
          >
            {cargando ? "Enviando..." : "Reenviar correo de verificación"}
          </button>
          <p>Esta pantalla se actualizará automáticamente al confirmar tu correo.</p>
        </div>
      )}

      {!esperandoVerificacion && (
        <div style={{ marginTop: 18, textAlign: "center", fontSize: 14, color: "#64748b" }}>
        {modoRegistro ? "¿Ya tienes cuenta?" : "¿Aún no tienes cuenta?"}{" "}
        <button
          type="button"
          onClick={() => {
            setModoRegistro(!modoRegistro);
            setError(null);
            setMensaje(null);
            setEsperandoVerificacion(false);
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
      )}
    </section>
  );
}