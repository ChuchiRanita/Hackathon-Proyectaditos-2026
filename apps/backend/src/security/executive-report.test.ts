import assert from "node:assert/strict";
import Database from "better-sqlite3";
import { test } from "node:test";
import type { SecurityIncident } from "./security-events-service";
import { generateExecutiveReport } from "./executive-report";
import { countIncidents } from "./security-events-service";

function incident(overrides: Partial<SecurityIncident> = {}): SecurityIncident {
  return {
    id: "incident-1",
    site_id: "site-1",
    site_name: "Nombre privado de sitio",
    title: "Posible ataque de fuerza bruta",
    description: "Se observaron intentos reiterados de autenticación.",
    impact_potential: "Acceso no autorizado potencial.",
    attack_type: "brute_force",
    rule_id: "auth_brute_force",
    severity: "high",
    confidence: 90,
    source: "simulation",
    simulated: true,
    status: "open",
    first_seen_at: "2026-11-28T10:00:00.000Z",
    last_seen_at: "2026-11-28T10:01:00.000Z",
    event_count: 30,
    evidence: { secret: "evidencia sensible no enviada" },
    recommended_mitigation: ["Rate limiting", "Autenticación multifactor"],
    mitigation_status: "recommended",
    created_at: "2026-11-28T10:01:00.000Z",
    updated_at: "2026-11-28T10:01:00.000Z",
    ...overrides
  };
}

test("genera un informe agregado sin enviar sitios ni evidencias a Gemini", async () => {
  let requestBody = "";
  let requestKey = "";
  const generated = {
    executive_summary: "Se registraron indicadores que requieren revisión.",
    threats: [
      {
        group_key: "brute_force:simulated",
        description: "Los intentos repetidos simulados representan fuerza bruta.",
        mitigations: ["Aplicar límites de autenticación."]
      },
      {
        group_key: "brute_force:real",
        description: "Los intentos registrados requieren revisión.",
        mitigations: ["Validar los registros de autenticación."]
      }
    ],
    general_recommendations: [
      "Validar los hallazgos con los registros de la aplicación.",
      "Revisar la configuración de autenticación.",
      "Dar seguimiento a las mitigaciones recomendadas."
    ]
  };
  const incidents = [
    incident(),
    incident({
      id: "incident-2",
      source: "external_monitor",
      simulated: false,
      severity: "medium",
      event_count: 12
    })
  ];

  const report = await generateExecutiveReport(incidents, {
    apiKey: "test-key-not-for-logging",
    fetcher: async (_input, init) => {
      requestBody = String(init?.body);
      requestKey = new Headers(init?.headers).get("x-goog-api-key") ?? "";
      return new Response(JSON.stringify({
        candidates: [{
          content: {
            parts: [{ text: `\`\`\`json\n${JSON.stringify(generated)}\n\`\`\`` }]
          }
        }]
      }), { status: 200 });
    }
  });
  const request = JSON.parse(requestBody) as {
    generationConfig: {
      maxOutputTokens: number;
      responseSchema: {
        properties: {
          threats: {
            items: {
              properties: {
                group_key: { enum: string[] };
              };
            };
          };
        };
      };
    };
  };

  assert.equal(report.generation_mode, "gemini");
  assert.equal(report.warning, null);
  assert.equal(report.incident_count, 2);
  assert.equal(report.event_count, 42);
  assert.equal(report.real_incident_count, 1);
  assert.equal(report.simulated_incident_count, 1);
  assert.equal(report.threats[0].risk, "alto");
  assert.equal(report.threats[0].category, "Fuerza bruta");
  assert.equal(report.threats[0].incident_count, 1);
  assert.equal(report.threats[0].simulated, true);
  assert.equal(report.threats[1].risk, "medio");
  assert.equal(report.threats[1].simulated, false);
  assert.equal(requestKey, "test-key-not-for-logging");
  assert.equal(requestBody.includes("test-key-not-for-logging"), false);
  assert.equal(requestBody.includes("Nombre privado de sitio"), false);
  assert.equal(requestBody.includes("evidencia sensible no enviada"), false);
  assert.equal(requestBody.includes("brute_force"), true);
  assert.equal(request.generationConfig.maxOutputTokens, 8192);
  assert.deepEqual(request.generationConfig.responseSchema.properties.threats.items.properties.group_key.enum, [
    "brute_force:simulated",
    "brute_force:real"
  ]);
});

test("rechaza generar el informe si falta la API key", async () => {
  await assert.rejects(
    generateExecutiveReport([incident()], {
      apiKey: " ",
      fetcher: async () => {
        throw new Error("No debe llamar al proveedor sin clave.");
      }
    }),
    /falta AI_API_KEY/
  );
});

test("devuelve un respaldo visible si Gemini responde con JSON incompleto o inválido", async () => {
  const report = await generateExecutiveReport(
    [incident(), incident({ id: "incident-2", attack_type: "api_abuse" })],
    {
      apiKey: "test-key",
      fetcher: async () => new Response(JSON.stringify({
        candidates: [{
          content: {
            parts: [{ text: "{\"executive_summary\":\"texto truncado\",\"threats\":[}" }]
          }
        }]
      }), { status: 200 })
    }
  );

  assert.equal(report.generation_mode, "deterministic_fallback");
  assert.match(report.warning ?? "", /no un texto generado por IA/);
  assert.equal(report.threats.length, 2);
  assert.equal(report.threats[0].simulated, true);
  assert.ok(report.threats[0].mitigations.length > 0);
  assert.equal(report.general_recommendations.length, 3);
});

test("usa informe de respaldo si Gemini trunca la salida por límite de tokens", async () => {
  const report = await generateExecutiveReport([incident()], {
    apiKey: "test-key",
    fetcher: async () => new Response(JSON.stringify({
      candidates: [{
        finishReason: "MAX_TOKENS",
        content: { parts: [{ text: "{\"executive_summary\":" }] }
      }]
    }), { status: 200 })
  });

  assert.equal(report.generation_mode, "deterministic_fallback");
  assert.match(report.warning ?? "", /truncada/);
});

test("usa informe de respaldo si Gemini omite una categoría requerida", async () => {
  const report = await generateExecutiveReport(
    [incident(), incident({ id: "incident-2", attack_type: "api_abuse" })],
    {
      apiKey: "test-key",
      fetcher: async () => new Response(JSON.stringify({
        candidates: [{
          content: {
            parts: [{
              text: JSON.stringify({
                executive_summary: "Resumen de ejemplo.",
                threats: [{
                  group_key: "brute_force:simulated",
                  description: "Descripción.",
                  mitigations: ["Mitigación."]
                }],
                general_recommendations: ["Una.", "Dos.", "Tres."]
              })
            }]
          }
        }]
      }), { status: 200 })
    }
  );

  assert.equal(report.generation_mode, "deterministic_fallback");
  assert.equal(report.threats.length, 2);
});

test("cuenta incidentes según los filtros del informe", () => {
  const database = new Database(":memory:");
  database.exec(`
    CREATE TABLE security_incidents (
      simulated INTEGER NOT NULL,
      severity TEXT NOT NULL,
      status TEXT NOT NULL,
      site_id TEXT NOT NULL
    );
    INSERT INTO security_incidents VALUES
      (1, 'high', 'open', 'site-1'),
      (0, 'medium', 'resolved', 'site-1'),
      (0, 'high', 'open', 'site-2');
  `);

  try {
    assert.equal(countIncidents(database, { simulated: false, severity: "high" }), 1);
    assert.equal(countIncidents(database, { siteId: "site-1" }), 2);
    assert.equal(countIncidents(database, { simulated: true }), 1);
  } finally {
    database.close();
  }
});
