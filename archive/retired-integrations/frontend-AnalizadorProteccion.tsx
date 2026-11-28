import { useEffect, useState, type ChangeEvent, type FormEvent } from "react";
import {
  analizarImagenConIa,
  consultarResultadoUrl,
  iniciarAnalisisUrl,
  normalizarUrl,
  type DecisionImagen,
  type UrlStats,
} from "../services/analizadorService";

type TipoEstado = "error" | "warn" | "ok";

interface EstadoResultado {
  tipo: TipoEstado;
  titulo: string;
  mensaje: string;
  senales?: string[];
  recomendacion?: string;
  stats?: UrlStats;
}

function tienePosibleSuplantacion(url: string): boolean {
  const tieneTerminoInstitucional =
    /(gob|gobierno|verificacion|soporte|banco|seguridad|multa|tramite)/i.test(
      url
    ) && !/\.gob\./i.test(url);

  const tienePunycodeONoAscii =
    /xn--/i.test(url) || /[^\x20-\x7E]/.test(url);

  return tieneTerminoInstitucional || tienePunycodeONoAscii;
}

function construirRecomendacionUrl(
  url: string,
  stats: UrlStats
): Omit<EstadoResultado, "stats"> {
  const maliciosos = stats.malicious ?? 0;
  const sospechosos = stats.suspicious ?? 0;
  const suplantacion = tienePosibleSuplantacion(url);

  if (maliciosos > 0) {
    return {
      tipo: "error",
      titulo: "No abras este enlace",
      mensaje: `Fue marcado como malicioso por ${maliciosos} motor(es) de seguridad.`,
      senales: suplantacion
        ? ["Incluye palabras sensibles o caracteres inusuales en el enlace."]
        : undefined,
      recomendacion:
        "No entres al sitio, no compartas datos personales ni contraseñas y verifica el trámite en un canal oficial.",
    };
  }

  if (sospechosos > 0 || suplantacion) {
    return {
      tipo: "warn",
      titulo: "Revisa con precaución",
      mensaje: suplantacion
        ? "El enlace muestra términos institucionales fuera de un dominio .gob oficial o caracteres/Punycode sospechosos."
        : "Uno o más motores marcaron señales sospechosas para esta URL.",
      recomendacion:
        "Confirma la dirección oficial escribiéndola tú mismo o consultando el sitio institucional desde un canal confiable.",
    };
  }

  return {
    tipo: "ok",
    titulo: "Sin detecciones maliciosas en el análisis",
    mensaje: "Los motores consultados no reportaron amenazas para este enlace.",
    recomendacion:
      "Mantén precaución si el enlace llegó de un remitente desconocido o con tono de urgencia.",
  };
}

function mapearDecisionIa(decision: DecisionImagen): TipoEstado {
  if (decision === "NO_ABRIR") return "error";
  if (decision === "PRECAUCION") return "warn";
  return "ok";
}

function leerArchivoComoBase64(
  file: File
): Promise<{ base64: string; mimeType: string }> {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => {
      const result = typeof reader.result === "string" ? reader.result : "";
      const base64 = result.split(",")[1] || "";
      resolve({ base64, mimeType: file.type || "image/png" });
    };
    reader.onerror = () =>
      reject(new Error("No se pudo leer el archivo seleccionado."));
    reader.readAsDataURL(file);
  });
}

export function AnalizadorProteccion() {
  const [urlInput, setUrlInput] = useState("https://example.com");
  const [analizandoUrl, setAnalizandoUrl] = useState(false);

  const [archivoImagen, setArchivoImagen] = useState<File | null>(null);
  const [previewUrl, setPreviewUrl] = useState<string | null>(null);
  const [analizandoImagen, setAnalizandoImagen] = useState(false);

  const [resultado, setResultado] = useState<EstadoResultado | null>(null);

  useEffect(() => {
    return () => {
      if (previewUrl) {
        URL.revokeObjectURL(previewUrl);
      }
    };
  }, [previewUrl]);

  async function esperarResultadoUrl(analysisId: string): Promise<UrlStats> {
    for (let intento = 0; intento < 8; intento++) {
      const data = await consultarResultadoUrl(analysisId);
      if (data.status === "completed" && data.stats) {
        return data.stats;
      }

      setResultado({
        tipo: "warn",
        titulo: "Analizando enlace...",
        mensaje: `Consultando motores de seguridad (intento ${intento + 1} de 8).`,
      });

      await new Promise((resolve) => setTimeout(resolve, 2500));
    }

    throw new Error(
      "El análisis sigue en proceso. Intenta de nuevo en unos segundos."
    );
  }

  async function handleSubmitUrl(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();

    const urlNormalizada = normalizarUrl(urlInput);
    setUrlInput(urlNormalizada);
    setAnalizandoUrl(true);

    setResultado({
      tipo: "warn",
      titulo: "Enviando URL...",
      mensaje: "Conectando con el backend para iniciar el análisis.",
    });

    try {
      const analysisId = await iniciarAnalisisUrl(urlNormalizada);
      const stats = await esperarResultadoUrl(analysisId);
      const rec = construirRecomendacionUrl(urlNormalizada, stats);

      setResultado({
        ...rec,
        stats,
      });
    } catch (err) {
      setResultado({
        tipo: "error",
        titulo: "No se pudo analizar",
        mensaje:
          err instanceof Error ? err.message : "Ocurrió un error inesperado.",
      });
    } finally {
      setAnalizandoUrl(false);
    }
  }

  function handleChangeImagen(e: ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0] ?? null;
    if (previewUrl) {
      URL.revokeObjectURL(previewUrl);
    }

    if (!file) {
      setArchivoImagen(null);
      setPreviewUrl(null);
      return;
    }

    setArchivoImagen(file);
    setPreviewUrl(URL.createObjectURL(file));
  }

  async function handleAnalizarImagen() {
    if (!archivoImagen) {
      setResultado({
        tipo: "warn",
        titulo: "Selecciona una imagen",
        mensaje:
          "Sube primero una captura de pantalla de un mensaje o correo.",
      });
      return;
    }

    setAnalizandoImagen(true);
    setResultado({
      tipo: "warn",
      titulo: "Analizando imagen con IA...",
      mensaje:
        "Revisando el texto y contexto visual para saber si conviene abrirlo.",
    });

    try {
      const { base64, mimeType } = await leerArchivoComoBase64(archivoImagen);
      const data = await analizarImagenConIa(base64, mimeType);

      setResultado({
        tipo: mapearDecisionIa(data.decision),
        titulo: data.titulo,
        mensaje: data.resumen,
        senales: data.senales,
        recomendacion: data.recomendacion,
      });
    } catch (err) {
      setResultado({
        tipo: "error",
        titulo: "No se pudo analizar la imagen",
        mensaje:
          err instanceof Error ? err.message : "Ocurrió un error inesperado.",
      });
    } finally {
      setAnalizandoImagen(false);
    }
  }

  const ocupado = analizandoUrl || analizandoImagen;

  return (
    <section
      style={{
        maxWidth: 860,
        margin: "32px auto",
        padding: 24,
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
        Protección Ciudadana
      </p>
      <h2 style={{ fontSize: 22, fontWeight: 700, marginBottom: 6 }}>
        ¿Este enlace o mensaje es confiable?
      </h2>
      <p style={{ color: "#64748b", fontSize: 14, marginBottom: 20 }}>
        Revisa una URL con reputación y señales de suplantación, o sube una
        captura de mensaje/correo para consultar con IA.
      </p>

      <form onSubmit={handleSubmitUrl}>
        <label
          htmlFor="url-analizador"
          style={{
            display: "block",
            fontSize: 12,
            fontWeight: 700,
            textTransform: "uppercase",
            color: "#64748b",
            marginBottom: 8,
          }}
        >
          URL a analizar
        </label>
        <div style={{ display: "flex", gap: 12, flexWrap: "wrap" }}>
          <input
            id="url-analizador"
            type="text"
            value={urlInput}
            onChange={(e) => setUrlInput(e.target.value)}
            placeholder="https://ejemplo.com"
            disabled={ocupado}
            required
            style={{
              flex: 1,
              minWidth: 220,
              padding: "10px 14px",
              borderRadius: 8,
              border: "1px solid #cbd5e1",
              fontSize: 15,
            }}
          />
          <button
            type="submit"
            disabled={ocupado}
            style={{
              padding: "10px 20px",
              borderRadius: 8,
              border: "none",
              background: "#0f766e",
              color: "#ffffff",
              fontWeight: 600,
              cursor: ocupado ? "not-allowed" : "pointer",
            }}
          >
            {analizandoUrl ? "Analizando..." : "Analizar enlace"}
          </button>
        </div>
      </form>

      <hr
        style={{
          border: "none",
          borderTop: "1px solid #e2e8f0",
          margin: "24px 0",
        }}
      />

      <div>
        <label
          htmlFor="imagen-mensaje"
          style={{
            display: "block",
            fontSize: 12,
            fontWeight: 700,
            textTransform: "uppercase",
            color: "#64748b",
            marginBottom: 8,
          }}
        >
          O sube la imagen de un mensaje o correo
        </label>
        <input
          id="imagen-mensaje"
          type="file"
          accept="image/*"
          onChange={handleChangeImagen}
          disabled={ocupado}
        />

        {previewUrl && (
          <div style={{ marginTop: 12 }}>
            <img
              src={previewUrl}
              alt="Vista previa del mensaje o correo"
              style={{
                maxWidth: "100%",
                maxHeight: 240,
                borderRadius: 8,
                border: "1px solid #e2e8f0",
              }}
            />
          </div>
        )}

        <button
          type="button"
          onClick={handleAnalizarImagen}
          disabled={ocupado}
          style={{
            marginTop: 12,
            padding: "10px 20px",
            borderRadius: 8,
            border: "none",
            background: "#0f766e",
            color: "#ffffff",
            fontWeight: 600,
            cursor: ocupado ? "not-allowed" : "pointer",
          }}
        >
          {analizandoImagen
            ? "Analizando con IA..."
            : "¿Debo abrirlo? Analizar con IA"}
        </button>
      </div>

      {resultado && (
        <div
          role="alert"
          style={{
            marginTop: 22,
            padding: "16px 18px",
            borderRadius: 10,
            border: "1px solid",
            background:
              resultado.tipo === "error"
                ? "#fef2f2"
                : resultado.tipo === "warn"
                ? "#fffbeb"
                : "#f0fdf4",
            borderColor:
              resultado.tipo === "error"
                ? "#fecaca"
                : resultado.tipo === "warn"
                ? "#fde68a"
                : "#bbf7d0",
            color:
              resultado.tipo === "error"
                ? "#991b1b"
                : resultado.tipo === "warn"
                ? "#92400e"
                : "#166534",
          }}
        >
          <div style={{ fontWeight: 700, fontSize: 16, marginBottom: 4 }}>
            {resultado.titulo}
          </div>
          <div>{resultado.mensaje}</div>

          {resultado.senales && resultado.senales.length > 0 && (
            <ul style={{ marginTop: 8, paddingLeft: 18 }}>
              {resultado.senales.map((senal, idx) => (
                <li key={`${senal}-${idx}`}>{senal}</li>
              ))}
            </ul>
          )}

          {resultado.recomendacion && (
            <p style={{ marginTop: 10, fontWeight: 600 }}>
              Recomendación: {resultado.recomendacion}
            </p>
          )}

          {resultado.stats && (
            <div
              style={{
                display: "grid",
                gridTemplateColumns: "repeat(auto-fit, minmax(110px, 1fr))",
                gap: 10,
                marginTop: 12,
              }}
            >
              <div
                style={{
                  background: "rgba(255,255,255,0.75)",
                  padding: 10,
                  borderRadius: 8,
                }}
              >
                <strong>{resultado.stats.malicious ?? 0}</strong>
                <div>Maliciosos</div>
              </div>
              <div
                style={{
                  background: "rgba(255,255,255,0.75)",
                  padding: 10,
                  borderRadius: 8,
                }}
              >
                <strong>{resultado.stats.suspicious ?? 0}</strong>
                <div>Sospechosos</div>
              </div>
              <div
                style={{
                  background: "rgba(255,255,255,0.75)",
                  padding: 10,
                  borderRadius: 8,
                }}
              >
                <strong>{resultado.stats.harmless ?? 0}</strong>
                <div>Seguros</div>
              </div>
              <div
                style={{
                  background: "rgba(255,255,255,0.75)",
                  padding: 10,
                  borderRadius: 8,
                }}
              >
                <strong>{resultado.stats.undetected ?? 0}</strong>
                <div>Sin clasificar</div>
              </div>
            </div>
          )}
        </div>
      )}
    </section>
  );
}