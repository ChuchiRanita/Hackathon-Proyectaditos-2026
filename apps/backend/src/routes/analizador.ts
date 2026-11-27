import { Router } from "express";

export const analizadorRouter = Router();

const VT_BASE_URL = "https://www.virustotal.com/api/v3";

function getVtHeaders() {
  return {
    "x-apikey": process.env.VT_API_KEY || "",
    Accept: "application/json",
  };
}

// POST /api/analizar -> Envía la URL a VirusTotal
analizadorRouter.post("/", async (req, res, next) => {
  const { url } = req.body as { url?: string };

  if (!url || typeof url !== "string") {
    return res.status(400).json({ error: "Debes ingresar una URL" });
  }

  if (!process.env.VT_API_KEY) {
    return res.status(500).json({ error: "Falta VT_API_KEY en el entorno" });
  }

  try {
    const body = new URLSearchParams({ url }).toString();
    const vtRes = await fetch(`${VT_BASE_URL}/urls`, {
      method: "POST",
      headers: {
        ...getVtHeaders(),
        "Content-Type": "application/x-www-form-urlencoded",
      },
      body,
    });

    const data = await vtRes.json();
    if (!vtRes.ok) {
      return res.status(vtRes.status).json({
        error: data?.error?.message || "Error al enviar la URL a VirusTotal",
      });
    }

    return res.json({ analysisId: data.data.id });
  } catch (err) {
    return next(err);
  }
});

// GET /api/analizar/resultado/:id -> Consulta estado y estadísticas de VirusTotal
analizadorRouter.get("/resultado/:id", async (req, res, next) => {
  if (!process.env.VT_API_KEY) {
    return res.status(500).json({ error: "Falta VT_API_KEY en el entorno" });
  }

  try {
    const vtRes = await fetch(
      `${VT_BASE_URL}/analyses/${encodeURIComponent(req.params.id)}`,
      { headers: getVtHeaders() }
    );

    const data = await vtRes.json();
    if (!vtRes.ok) {
      return res.status(vtRes.status).json({
        error: data?.error?.message || "Error al consultar el análisis",
      });
    }

    const attributes = data.data?.attributes || {};
    return res.json({
      status: attributes.status,
      stats: attributes.stats,
    });
  } catch (err) {
    return next(err);
  }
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
    const prompt = `
Eres un asistente de protección ciudadana especializado en detectar phishing, fraudes, estafas y suplantación institucional.
Analiza esta imagen (captura de un mensaje, correo, chat o aviso) y responde ÚNICAMENTE en JSON válido con esta estructura exacta:
{
  "decision": "NO_ABRIR" | "PRECAUCION" | "PUEDE_SER_SEGURO",
  "titulo": "frase corta de máximo 6 palabras",
  "resumen": "explicación clara en español de qué se observa en la imagen",
  "senales": ["señal 1", "señal 2"],
  "recomendacion": "qué debe hacer la persona ahora mismo"
}
Evalúa señales como urgencia falsa, amenazas de bloqueo o multas, premios o reembolsos inesperados, enlaces sospechosos o acortados, remitentes dudosos o suplantación de bancos, paquetería o instituciones gubernamentales.
`;

    const aiRes = await fetch(
      `https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash:generateContent?key=${process.env.AI_API_KEY}`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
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
      return res.status(aiRes.status).json({
        error: data?.error?.message || "Error al analizar la imagen con IA",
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