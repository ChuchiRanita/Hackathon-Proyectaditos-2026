import express, { Router, type RequestHandler } from "express";
import path from "node:path";
import { createRateLimiter } from "../middleware/rate-limiter";
import { ApiError } from "../errors/api-error";
import {
  allowIntegrationRequest,
  authenticateAgent,
  createIntegration,
  getMonitoringSites,
  getMonitoringSummary,
  ingestTelemetry,
  listIntegrations,
  markIntegrationError,
  parseMonitoringFilters,
  regenerateIntegration,
  revokeIntegration,
  type IntegrationType
} from "../telemetry/telemetry-service";

export const telemetryRouter = Router();
export const monitoringRouter = Router();
const noStore: RequestHandler = (_request, response, next) => {
  response.setHeader("Cache-Control", "no-store");
  next();
};
telemetryRouter.use(noStore);
monitoringRouter.use(noStore);
monitoringRouter.use(createRateLimiter({
  maximumRequests: 60,
  windowMs: 60_000,
  message: "Se alcanzó el límite de consultas de monitoreo."
}));
export const kitRouter = Router();

const getSiteId = (value: string | string[]): string => {
  if (typeof value !== "string" || value.length > 128) {
    throw new ApiError(400, "El identificador del sitio no es válido.");
  }
  return value;
};

const integrationType = (value: unknown): IntegrationType => {
  if (value !== "node_express" && value !== "node_http") {
    throw new ApiError(400, "El tipo de integración no es válido.");
  }
  return value;
};

telemetryRouter.post(
  "/api/telemetry/v1/ingest",
  (request, response, next) => {
    const timeout = setTimeout(() => request.destroy(), 10_000);
    if (typeof timeout.unref === "function") timeout.unref();
    response.once("finish", () => clearTimeout(timeout));
    response.once("close", () => clearTimeout(timeout));
    next();
  },
  express.json({ limit: "256kb" }),
  (request, response, next) => {
    const integration = authenticateAgent(request.get("authorization"));
    if (!integration) {
      response.status(401).json({ error: "Credencial no válida." });
      return;
    }
    if (!allowIntegrationRequest(integration.id)) {
      response.setHeader("Retry-After", "60");
      response.status(429).json({ error: "Se alcanzó el límite de telemetría." });
      return;
    }
    response.locals.integration = integration;
    next();
  },
  (request, response) => {
    const integration = response.locals.integration;
    if (!integration) throw new ApiError(401, "Credencial no válida.");
    try {
      response.json(ingestTelemetry(integration, request.body));
    } catch (error) {
      if (error instanceof ApiError && error.statusCode === 400) {
        markIntegrationError(integration.id);
      }
      throw error;
    }
  }
);

const managementRateLimit = createRateLimiter({
  maximumRequests: 60,
  windowMs: 60_000,
  message: "Se alcanzó el límite de solicitudes administrativas."
});

export const siteIntegrationsRouter = Router();
siteIntegrationsRouter.use(noStore);
siteIntegrationsRouter.use(managementRateLimit);

siteIntegrationsRouter.get("/:siteId/integrations", (request, response) => {
  response.json(listIntegrations(getSiteId(request.params.siteId)));
});

siteIntegrationsRouter.post(
  "/:siteId/integrations",
  express.json({ limit: "16kb" }),
  (request, response) => {
    const body: unknown = request.body;
    const type = typeof body === "object" && body !== null && "integration_type" in body
      ? body.integration_type
      : undefined;
    const created = createIntegration(getSiteId(request.params.siteId), integrationType(type));
    response.status(201).json(created);
  }
);

siteIntegrationsRouter.post(
  "/:siteId/integrations/:integrationId/regenerate",
  (request, response) => {
    const result = regenerateIntegration(
      getSiteId(request.params.siteId),
      getSiteId(request.params.integrationId)
    );
    response.json(result);
  }
);

siteIntegrationsRouter.post(
  "/:siteId/integrations/:integrationId/revoke",
  (request, response) => {
    response.json(revokeIntegration(
      getSiteId(request.params.siteId),
      getSiteId(request.params.integrationId)
    ));
  }
);

monitoringRouter.get("/sites", (_request, response) => {
  response.json(getMonitoringSites());
});

monitoringRouter.get("/:siteId/summary", (request, response) => {
  const filters = parseMonitoringFilters(request.params.siteId, request.query);
  response.json(getMonitoringSummary(filters));
});

kitRouter.get("/node-agent", (_request, response, next) => {
  response.download(
    path.resolve(__dirname, "../../../../integration-kits", "node-agent-kit.zip"),
    "qro-sentinel-node-agent.zip",
    (error) => {
      if (error) next(error);
    }
  );
});
