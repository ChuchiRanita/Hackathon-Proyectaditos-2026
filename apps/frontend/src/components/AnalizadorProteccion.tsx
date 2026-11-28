import { useEffect, useState, type ChangeEvent, type FormEvent } from "react";
import {
  Image as ImageIcon,
  Link2,
  ShieldAlert,
  Sparkles,
  Upload,
} from "lucide-react";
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

const IMAGE_MIME_TYPES = new Set(["image/jpeg", "image/png", "image/webp"]);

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

    if (!IMAGE_MIME_TYPES.has(file.type)) {
      setArchivoImagen(null);
      setPreviewUrl(null);
      setResultado({
        tipo: "error",
        titulo: "Formato no compatible",
        mensaje: "Selecciona una imagen PNG, JPG o WEBP."
      });
      e.currentTarget.value = "";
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
    <section className="analyzer-page">
      <div className="analyzer-heading">
        <div className="eyebrow">
          <ShieldAlert size={15} />
          <span>PROTECCIÓN CIUDADANA</span>
        </div>
        <h1>¿Este enlace o mensaje es confiable?</h1>
        <p className="intro">
          Revisa una URL con reputación y señales de suplantación, o sube una
          captura de mensaje o correo para analizarla con inteligencia artificial.
        </p>
      </div>

      <div className="analyzer-grid">
        <article className="analyzer-card">
          <div className="analyzer-card-heading">
            <span className="analyzer-card-icon"><Link2 size={19} /></span>
            <div>
              <h2>Analizar enlace</h2>
              <p>Consulta su reputación y posibles señales de suplantación.</p>
            </div>
          </div>

          <form className="analyzer-url-form" onSubmit={handleSubmitUrl}>
            <label htmlFor="url-analizador">URL a analizar</label>
            <div className="analyzer-url-row">
              <div className="analyzer-url-input">
                <Link2 size={18} />
                <input
                  id="url-analizador"
                  type="text"
                  value={urlInput}
                  onChange={(e) => setUrlInput(e.target.value)}
                  placeholder="https://ejemplo.com"
                  disabled={ocupado}
                  required
                />
              </div>
              <button
                className="button button-primary analyzer-action"
                type="submit"
                disabled={ocupado}
              >
                <Link2 size={16} />
                {analizandoUrl ? "Analizando..." : "Analizar enlace"}
              </button>
            </div>
          </form>
        </article>

        <article className="analyzer-card">
          <div className="analyzer-card-heading">
            <span className="analyzer-card-icon"><ImageIcon size={19} /></span>
            <div>
              <h2>Analizar imagen</h2>
              <p>
                La imagen se envía a Google Gemini para analizar señales de
                fraude o suplantación.
              </p>
            </div>
          </div>

          <div className="analyzer-image-form">
            <label htmlFor="imagen-mensaje">Imagen a analizar</label>
            <label className="analyzer-upload" htmlFor="imagen-mensaje">
              <Upload size={18} />
              <span>{archivoImagen ? archivoImagen.name : "Seleccionar imagen"}</span>
              <small>PNG, JPG o WEBP</small>
            </label>
            <input
              className="analyzer-file-input"
              id="imagen-mensaje"
              type="file"
              accept="image/jpeg,image/png,image/webp"
              onChange={handleChangeImagen}
              disabled={ocupado}
            />

            {previewUrl && (
              <div className="analyzer-preview">
                <img
                  src={previewUrl}
                  alt="Vista previa del mensaje o correo"
                />
              </div>
            )}

            <button
              className="button button-primary analyzer-action analyzer-image-action"
              type="button"
              onClick={handleAnalizarImagen}
              disabled={ocupado}
            >
              <Sparkles size={16} />
              {analizandoImagen ? "Analizando con IA..." : "Analizar con IA"}
            </button>
          </div>
        </article>
      </div>

      {resultado && (
        <section
          className={`analyzer-result analyzer-result-${resultado.tipo}`}
          role="alert"
        >
          <div className="analyzer-result-main">
            <span className="analyzer-result-icon">
              <ShieldAlert size={21} />
            </span>
            <div>
              <h2>{resultado.titulo}</h2>
              <p>{resultado.mensaje}</p>
              {resultado.senales && resultado.senales.length > 0 && (
                <ul>
                  {resultado.senales.map((senal, idx) => (
                    <li key={`${senal}-${idx}`}>{senal}</li>
                  ))}
                </ul>
              )}
              {resultado.recomendacion && (
                <p className="analyzer-recommendation">
                  Recomendación: {resultado.recomendacion}
                </p>
              )}
            </div>
          </div>

          {resultado.stats && (
            <div className="analyzer-stats">
              <div><strong>{resultado.stats.malicious ?? 0}</strong><span>Maliciosos</span></div>
              <div><strong>{resultado.stats.suspicious ?? 0}</strong><span>Sospechosos</span></div>
              <div><strong>{resultado.stats.harmless ?? 0}</strong><span>Seguros</span></div>
              <div><strong>{resultado.stats.undetected ?? 0}</strong><span>Sin clasificar</span></div>
            </div>
          )}
        </section>
      )}
    </section>
  );
}