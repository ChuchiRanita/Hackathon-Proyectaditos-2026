export interface UrlStats {
  malicious?: number;
  suspicious?: number;
  harmless?: number;
  undetected?: number;
}

export interface ResultadoUrlResponse {
  status: "queued" | "in-progress" | "completed" | string;
  stats?: UrlStats;
}

export type DecisionImagen = "NO_ABRIR" | "PRECAUCION" | "PUEDE_SER_SEGURO";

export interface ResultadoImagenResponse {
  decision: DecisionImagen;
  titulo: string;
  resumen: string;
  senales: string[];
  recomendacion: string;
}

const API_BASE =
  (import.meta.env?.VITE_API_URL as string | undefined)?.replace(/\/$/, "") ||
  "http://localhost:3001";

export function normalizarUrl(raw: string): string {
  const trimmed = raw.trim();
  if (!/^https?:\/\//i.test(trimmed)) {
    return `https://${trimmed}`;
  }
  return trimmed;
}

export async function iniciarAnalisisUrl(url: string): Promise<string> {
  const res = await fetch(`${API_BASE}/api/analizar`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ url }),
  });

  const data = (await res.json()) as { analysisId?: string; error?: string };
  if (!res.ok || !data.analysisId) {
    throw new Error(data.error || "No se pudo iniciar el análisis de la URL");
  }

  return data.analysisId;
}

export async function consultarResultadoUrl(
  analysisId: string
): Promise<ResultadoUrlResponse> {
  const res = await fetch(
    `${API_BASE}/api/analizar/resultado/${encodeURIComponent(analysisId)}`
  );

  const data = (await res.json()) as ResultadoUrlResponse & { error?: string };
  if (!res.ok) {
    throw new Error(data.error || "Error al consultar el resultado");
  }

  return data;
}

export async function analizarImagenConIa(
  imageBase64: string,
  mimeType: string
): Promise<ResultadoImagenResponse> {
  const res = await fetch(`${API_BASE}/api/analizar/imagen`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ imageBase64, mimeType }),
  });

  const data = (await res.json()) as Partial<ResultadoImagenResponse> & {
    error?: string;
  };

  if (!res.ok) {
    throw new Error(data.error || "Error al analizar la imagen con IA");
  }

  return {
    decision: data.decision || "PRECAUCION",
    titulo: data.titulo || "Evaluación de mensaje",
    resumen: data.resumen || "",
    senales: Array.isArray(data.senales) ? data.senales : [],
    recomendacion: data.recomendacion || "",
  };
}