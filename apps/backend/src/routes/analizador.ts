import { randomUUID } from "node:crypto";
import { isIP } from "node:net";
import { Router } from "express";
import { ApiError } from "../errors/api-error";
import { createRateLimiter } from "../middleware/rate-limiter";
import { requireAuthenticated } from "../middleware/require-authenticated";
import { probeSite } from "../monitoring/http-monitor";

export const analizadorRouter = Router();

interface AnalysisResult {
  status: "completed";
  stats: {
    malicious: number;
    suspicious: number;
    harmless: number;
    undetected: number;
  };
  detalles: string[];
}

const results = new Map<string, { expiresAt: number; result: AnalysisResult }>();
const resultLifetimeMs = 10 * 60_000;
const maximumStoredResults = 1_000;
const imageMimeTypes = new Set(["image/jpeg", "image/png", "image/webp"]);
const shortenerHosts = new Set([
  "bit.ly",
  "tinyurl.com",
  "t.co",
  "goo.gl",
  "ow.ly",
  "is.gd",
  "buff.ly",
  "rebrand.ly",
  "cutt.ly"
]);
const suspiciousTlds = /\.(tk|ml|ga|cf|gq|xyz|top|buzz|club|work|click|link|st)$/i;
const dangerousExtensions =
  /\.(exe|scr|bat|cmd|ps1|vbs|jar|apk|bin|sh|elf|zip|rar|7z|iso|msi)$/i;
const sensitiveBrands =
  /(gob|gobierno|sat|imss|cfe|bbva|banorte|santander|citibanamex|nu|mercadopago|amazon|estafeta|dhl|fedex|correos|queretaro)/i;

const urlRateLimit = createRateLimiter({
  maximumRequests: 10,
  windowMs: 10 * 60_000,
  message: "Se alcanzó el límite de análisis de enlaces. Inténtalo más tarde."
});
const imageRateLimit = createRateLimiter({
  maximumRequests: 5,
  windowMs: 10 * 60_000,
  message: "Se alcanzó el límite de análisis de imágenes. Inténtalo más tarde."
});

analizadorRouter.use(requireAuthenticated);

function pruneResults(now: number): void {
  for (const [id, entry] of results) {
    if (entry.expiresAt <= now) results.delete(id);
  }
  while (results.size >= maximumStoredResults) {
    const oldestId = results.keys().next().value;
    if (oldestId === undefined) break;
    results.delete(oldestId);
  }
}

function validateUrl(rawUrl: string): URL {
  let url: URL;
  try {
    url = new URL(rawUrl);
  } catch {
    throw new ApiError(400, "El formato de la URL no es válido.");
  }

  if (
    (url.protocol !== "http:" && url.protocol !== "https:") ||
    url.username ||
    url.password
  ) {
    throw new ApiError(400, "Usa una URL HTTP o HTTPS sin credenciales.");
  }
  const expectedPort = url.protocol === "https:" ? 443 : 80;
  if (url.port && Number(url.port) !== expectedPort) {
    throw new ApiError(400, "Solo se permiten los puertos web estándar.");
  }

  url.hash = "";
  return url;
}

async function analyzeUrl(url: URL): Promise<AnalysisResult> {
  let malicious = 0;
  let suspicious = 0;
  let harmless = 0;
  const details: string[] = [];
  const hostname = url.hostname.toLowerCase();

  if (url.protocol !== "https:") {
    suspicious += 1;
    details.push("La conexión no usa HTTPS.");
  } else {
    harmless += 1;
  }
  if (isIP(hostname) !== 0) {
    malicious += 1;
    details.push("Usa una dirección IP directa en lugar de un dominio.");
  }
  if (dangerousExtensions.test(url.pathname)) {
    malicious += 1;
    details.push("La ruta apunta a un ejecutable, script o archivo comprimido.");
  }
  if (hostname.includes("xn--") || /[^\x20-\x7E]/.test(url.href)) {
    suspicious += 1;
    details.push("Contiene caracteres internacionales o Punycode.");
  }
  if (shortenerHosts.has(hostname)) {
    suspicious += 1;
    details.push("Es un enlace acortado que oculta el destino.");
  }
  if (suspiciousTlds.test(hostname)) {
    suspicious += 1;
    details.push("Usa una extensión asociada con campañas de abuso.");
  }
  if (
    sensitiveBrands.test(hostname) &&
    !/\.gob\.mx$/i.test(hostname) &&
    (hostname.includes("-") || hostname.split(".").length > 3)
  ) {
    malicious += 1;
    details.push("Puede estar suplantando una marca o institución.");
  }

  const probe = await probeSite({ url: url.toString(), domain: hostname });
  if (probe.error_code === "private_address_blocked") {
    suspicious += 1;
    details.push("El destino no es una dirección pública y no se consultó.");
  } else if (probe.error_code === "redirect_domain_blocked") {
    suspicious += 1;
    details.push("El sitio redirige a otro dominio; no se siguió la redirección.");
  } else if (probe.error_code) {
    suspicious += 1;
    details.push("No se pudo completar una comprobación HTTP segura.");
  } else if (probe.available) {
    harmless += 1;
    details.push("El servidor respondió; esto no garantiza que el sitio sea seguro.");
  }

  return {
    status: "completed",
    stats: { malicious, suspicious, harmless, undetected: 0 },
    detalles: details
  };
}

function isValidImage(mimeType: string, image: Buffer): boolean {
  if (mimeType === "image/png") {
    return image.subarray(0, 8).equals(
      Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a])
    );
  }
  if (mimeType === "image/jpeg") {
    return image.length >= 3 && image[0] === 0xff && image[1] === 0xd8 && image[2] === 0xff;
  }
  return (
    mimeType === "image/webp" &&
    image.length >= 12 &&
    image.toString("ascii", 0, 4) === "RIFF" &&
    image.toString("ascii", 8, 12) === "WEBP"
  );
}

function asRecord(value: unknown): Record<string, unknown> | undefined {
  return typeof value === "object" && value !== null
    ? value as Record<string, unknown>
    : undefined;
}

analizadorRouter.post("/", urlRateLimit, async (request, response, next) => {
  const body: unknown = request.body;
  const rawUrl =
    typeof body === "object" && body !== null && "url" in body
      ? body.url
      : undefined;
  if (typeof rawUrl !== "string" || rawUrl.length > 2_048) {
    next(new ApiError(400, "Debes ingresar una URL de hasta 2048 caracteres."));
    return;
  }

  try {
    const result = await analyzeUrl(validateUrl(rawUrl));
    const now = Date.now();
    pruneResults(now);
    const analysisId = randomUUID();
    results.set(analysisId, { result, expiresAt: now + resultLifetimeMs });
    response.json({ analysisId });
  } catch (error) {
    next(error);
  }
});

analizadorRouter.get("/resultado/:id", (request, response) => {
  const entry = results.get(request.params.id);
  if (!entry || entry.expiresAt <= Date.now()) {
    if (entry) results.delete(request.params.id);
    response.status(404).json({ error: "Análisis no encontrado o expirado." });
    return;
  }
  response.json(entry.result);
});

analizadorRouter.post("/imagen", imageRateLimit, async (request, response, next) => {
  const apiKey = process.env.AI_API_KEY?.trim();
  if (!apiKey) {
    next(new ApiError(503, "El análisis de imágenes no está configurado."));
    return;
  }

  const body: unknown = request.body;
  const input = asRecord(body);
  const imageBase64 = input?.imageBase64;
  const mimeType = input?.mimeType;
  if (
    typeof imageBase64 !== "string" ||
    typeof mimeType !== "string" ||
    !imageMimeTypes.has(mimeType) ||
    !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(imageBase64)
  ) {
    next(new ApiError(400, "Sube una imagen PNG, JPG o WEBP válida."));
    return;
  }

  const image = Buffer.from(imageBase64, "base64");
  if (
    image.length === 0 ||
    image.toString("base64") !== imageBase64 ||
    !isValidImage(mimeType, image)
  ) {
    next(new ApiError(400, "El contenido no coincide con la imagen indicada."));
    return;
  }

  try {
    const aiResponse = await fetch(
      "https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash:generateContent",
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "x-goog-api-key": apiKey
        },
        signal: AbortSignal.timeout(10_000),
        body: JSON.stringify({
          contents: [{
            parts: [
              {
                text: `Analiza esta imagen para detectar phishing, fraudes y suplantación institucional. Responde únicamente JSON con esta estructura: {"decision":"NO_ABRIR"|"PRECAUCION"|"PUEDE_SER_SEGURO","titulo":"máximo 6 palabras","resumen":"explicación en español","senales":["señal"],"recomendacion":"acción recomendada"}. Evalúa urgencia falsa, amenazas de bloqueo o multas, premios inesperados, enlaces sospechosos, remitentes dudosos y suplantación de bancos, paquetería o instituciones.`
              },
              { inlineData: { mimeType, data: imageBase64 } }
            ]
          }],
          generationConfig: { responseMimeType: "application/json" }
        })
      }
    );
    if (!aiResponse.ok) {
      next(new ApiError(502, "El proveedor no pudo completar el análisis de la imagen."));
      return;
    }

    const providerData = asRecord(await aiResponse.json());
    const candidates = providerData?.candidates;
    const firstCandidate = Array.isArray(candidates) ? asRecord(candidates[0]) : undefined;
    const content = asRecord(firstCandidate?.content);
    const parts = content?.parts;
    const generatedText =
      Array.isArray(parts) && typeof asRecord(parts[0])?.text === "string"
        ? asRecord(parts[0])?.text
        : undefined;
    if (typeof generatedText !== "string") {
      next(new ApiError(502, "El proveedor no devolvió un análisis legible."));
      return;
    }

    const result = asRecord(JSON.parse(generatedText));
    const decisions = ["NO_ABRIR", "PRECAUCION", "PUEDE_SER_SEGURO"];
    if (
      !result ||
      typeof result.decision !== "string" ||
      !decisions.includes(result.decision) ||
      typeof result.titulo !== "string" ||
      typeof result.resumen !== "string" ||
      typeof result.recomendacion !== "string" ||
      !Array.isArray(result.senales) ||
      !result.senales.every((signal) => typeof signal === "string")
    ) {
      next(new ApiError(502, "El proveedor devolvió un resultado con formato no válido."));
      return;
    }

    response.json({
      decision: result.decision,
      titulo: result.titulo.slice(0, 120),
      resumen: result.resumen.slice(0, 1_000),
      senales: result.senales.slice(0, 10).map((signal: string) => signal.slice(0, 240)),
      recomendacion: result.recomendacion.slice(0, 1_000)
    });
  } catch (error) {
    next(error);
  }
});
