import { Router } from "express";
import dns from "node:dns/promises";
import crypto from "node:crypto";

export const analizadorRouter = Router();

interface AnalisisGuardado {
  status: "completed";
  stats: {
    malicious: number;
    suspicious: number;
    harmless: number;
    undetected: number;
  };
  detalles: string[];
}

const cacheResultados = new Map<string, AnalisisGuardado>();

const DOMINIOS_ACORTADORES = new Set([
  "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "rebrand.ly", "cutt.ly"
]);

const TLDS_SOSPECHOSOS = /\.(tk|ml|ga|cf|gq|xyz|top|buzz|club|work|click|link|st)$/i;
const EXTENSIONES_PELIGROSAS = /\.(exe|scr|bat|cmd|ps1|vbs|jar|apk|bin|sh|elf|zip|rar|7z|iso|msi)$/i;
const MARCAS_SENSIBLES = /(gob|gobierno|sat|imss|cfe|bbva|banorte|santander|citibanamex|nu|mercadopago|amazon|estafeta|dhl|fedex|correos|queretaro)/i;

async function seguirRedirecciones(urlInicial: string, maxSaltos = 4): Promise<{ urlFinal: string; saltos: number }> {
  let actual = urlInicial;
  let saltos = 0;

  for (let i = 0; i < maxSaltos; i++) {
    try {
      const controller = new AbortController();
      const timeout = setTimeout(() => controller.abort(), 3500);
      const res = await fetch(actual, {
        method: "HEAD",
        redirect: "manual",
        signal: controller.signal,
      });
      clearTimeout(timeout);

      const location = res.headers.get("location");
      if (res.status >= 300 && res.status < 400 && location) {
        actual = new URL(location, actual).toString();
        saltos++;
      } else {
        break;
      }
    } catch {
      break;
    }
  }
  return { urlFinal: actual, saltos };
}

async function evaluarUrlConGemini(url: string): Promise<{ esPeligrosa: boolean; motivo: string }> {
  const apiKey = process.env.AI_API_KEY;
  if (!apiKey) return { esPeligrosa: false, motivo: "" };

  try {
    const prompt = `Analiza esta URL desde el punto de vista de ciberseguridad (phishing, malware, distribución de troyanos, suplantación de identidad o infraestructura maliciosa): "${url}".
Responde ÚNICAMENTE en JSON válido: {"esPeligrosa": boolean, "motivo": "explicación breve en español de máximo 12 palabras"}`;

    const res = await fetch(
      "https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash:generateContent",
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "x-goog-api-key": apiKey,
        },
        body: JSON.stringify({
          contents: [{ parts: [{ text: prompt }] }],
          generationConfig: { responseMimeType: "application/json" },
        }),
      }
    );

    if (!res.ok) return { esPeligrosa: false, motivo: "" };
    const data = await res.json();
    const raw = data?.candidates?.[0]?.content?.parts?.[0]?.text;
    return raw ? JSON.parse(raw) : { esPeligrosa: false, motivo: "" };
  } catch {
    return { esPeligrosa: false, motivo: "" };
  }
}

async function analizarUrlPropio(rawUrl: string): Promise<AnalisisGuardado> {
  let malicious = 0;
  let suspicious = 0;
  let harmless = 0;
  const detalles: string[] = [];

  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return {
      status: "completed",
      stats: { malicious: 1, suspicious: 0, harmless: 0, undetected: 0 },
      detalles: ["Formato de URL inválido."],
    };
  }

  // 1. Verificar protocolo HTTPS
  if (parsed.protocol !== "https:") {
    suspicious++;
    detalles.push("Conexión no cifrada (usa HTTP en lugar de HTTPS).");
  } else {
    harmless++;
  }

  // 2. IP directa en lugar de dominio o símbolo @
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(parsed.hostname) || rawUrl.includes("@")) {
    malicious += 2;
    detalles.push("Usa una dirección IP directa en lugar de un dominio verificado.");
  }

  // 3. Puertos no estándar
  if (parsed.port && parsed.port !== "80" && parsed.port !== "443") {
    malicious++;
    detalles.push(`Utiliza un puerto de red inusual (${parsed.port}), común en servidores comprometidos o botnets.`);
  }

  // 4. Descarga directa de archivos ejecutables o scripts en la ruta
  if (EXTENSIONES_PELIGROSAS.test(parsed.pathname)) {
    malicious++;
    detalles.push("Apunta directamente a un archivo ejecutable, script o paquete comprimido.");
  }

  // 5. Punycode / Homógrafos
  if (parsed.hostname.includes("xn--") || /[^\x20-\x7E]/.test(rawUrl)) {
    malicious++;
    detalles.push("Contiene caracteres internacionales codificados (Punycode) para imitar dominios.");
  }

  // 6. Acortadores y TLDs riesgosos
  if (DOMINIOS_ACORTADORES.has(parsed.hostname.toLowerCase())) {
    suspicious++;
    detalles.push("Enlace acortado que oculta el destino real.");
  }
  if (TLDS_SOSPECHOSOS.test(parsed.hostname)) {
    suspicious++;
    detalles.push("Extensión de dominio frecuentemente usada en campañas de phishing o malware.");
  }

  // 7. Suplantación de instituciones o bancos
  const esGobiernoOficial = /\.gob\.mx$/i.test(parsed.hostname);
  if (MARCAS_SENSIBLES.test(parsed.hostname) && !esGobiernoOficial) {
    if (parsed.hostname.includes("-") || parsed.hostname.split(".").length > 3) {
      malicious++;
      detalles.push("Posible suplantación de marca o institución pública.");
    }
  }

  // 8. Resolución DNS, redirecciones y clasificación semántica con Gemini
  const [dnsOk, { urlFinal, saltos }, iaEval] = await Promise.all([
    dns.lookup(parsed.hostname).then(() => true).catch(() => false),
    seguirRedirecciones(rawUrl),
    evaluarUrlConGemini(rawUrl),
  ]);

  if (!dnsOk) {
    suspicious++;
    detalles.push("El dominio no responde o no tiene registros DNS activos.");
  } else {
    harmless++;
  }

  if (iaEval.esPeligrosa) {
    malicious++;
    detalles.push(iaEval.motivo || "Patrón de amenaza detectado por el motor de IA.");
  } else {
    harmless++;
  }

  if (saltos > 0) {
    const dominioFinal = new URL(urlFinal).hostname;
    if (dominioFinal !== parsed.hostname) {
      suspicious++;
      detalles.push(`Redirige a un dominio distinto (${dominioFinal}).`);
    }
  }

  return {
    status: "completed",
    stats: { malicious, suspicious, harmless, undetected: 0 },
    detalles,
  };
}

// POST /api/analizar -> Ejecuta nuestro motor propio
analizadorRouter.post("/", async (req, res, next) => {
  const { url } = req.body as { url?: string };
  if (!url || typeof url !== "string") {
    return res.status(400).json({ error: "Debes ingresar una URL" });
  }

  try {
    const resultado = await analizarUrlPropio(url);
    const analysisId = crypto.randomUUID();
    cacheResultados.set(analysisId, resultado);

    return res.json({ analysisId });
  } catch (err) {
    return next(err);
  }
});

// GET /api/analizar/resultado/:id -> Devuelve el resultado de nuestro motor
analizadorRouter.get("/resultado/:id", (req, res) => {
  const resultado = cacheResultados.get(req.params.id);
  if (!resultado) {
    return res.status(404).json({ error: "Análisis no encontrado o expirado" });
  }
  return res.json(resultado);
});

// POST /api/analizar/imagen -> Analiza captura de mensaje o correo con Gemini
analizadorRouter.post("/imagen", async (req, res, next) => {
  const { imageBase64, mimeType } = req.body as {
    imageBase64?: string;
    mimeType?: string;
  };

  if (!process.env.AI_API_KEY) {
    return res.status(500).json({ error: "Falta AI_API_KEY en el entorno" });
  }
  if (!imageBase64 || !mimeType) {
    return res.status(400).json({ error: "Debes subir una imagen válida" });
  }

  try {
    const prompt = `Eres un asistente de protección ciudadana especializado en detectar phishing, fraudes, estafas y suplantación institucional. Analiza esta imagen (captura de un mensaje, correo, chat o aviso) y responde ÚNICAMENTE en JSON válido con esta estructura exacta: { "decision": "NO_ABRIR" | "PRECAUCION" | "PUEDE_SER_SEGURO", "titulo": "frase corta de máximo 6 palabras", "resumen": "explicación clara en español de qué se observa en la imagen", "senales": ["señal 1", "señal 2"], "recomendacion": "qué debe hacer la persona ahora mismo" } Evalúa señales como urgencia falsa, amenazas de bloqueo o multas, premios o reembolsos inesperados, enlaces sospechosos o acortados, remitentes dudosos o suplantación de bancos, paquetería o instituciones gubernamentales.`;

    const aiRes = await fetch(
      "https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash:generateContent",
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "x-goog-api-key": process.env.AI_API_KEY,
        },
        body: JSON.stringify({
          contents: [
            {
              parts: [
                { text: prompt },
                {
                  inlineData: {
                    mimeType,
                    data: imageBase64,
                  },
                },
              ],
            },
          ],
          generationConfig: {
            responseMimeType: "application/json",
          },
        }),
      }
    );

    const data = await aiRes.json();
    if (!aiRes.ok) {
      const providerMessage = data?.error?.message;
      if (
        typeof providerMessage === "string" &&
        /api key not valid|invalid api key/i.test(providerMessage)
      ) {
        return res.status(502).json({
          error:
            "Gemini rechazó AI_API_KEY. Crea una clave válida en Google AI Studio, actualiza AI_API_KEY en apps/backend/.env y reinicia el backend.",
        });
      }

      return res.status(aiRes.status).json({
        error: providerMessage || "Error al analizar la imagen con IA",
      });
    }

    const rawText = data?.candidates?.[0]?.content?.parts?.[0]?.text;
    if (!rawText) {
      return res.status(502).json({ error: "La IA no devolvió un análisis legible" });
    }

    const parsed = JSON.parse(rawText);
    return res.json(parsed);
  } catch (err) {
    return next(err);
  }
});