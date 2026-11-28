import { isIP } from "node:net";
import { Router, type Request } from "express";
import { ApiError } from "../errors/api-error";
import { database } from "../config/database";
import { createRateLimiter } from "../middleware/rate-limiter";
import { requireAdmin } from "../middleware/require-admin";
import { getSiteById } from "../sites/sites-repository";
import { clearSimulations } from "../security/security-events-service";
import { countSimulatedEvents, listSimulatedEvents, runSecurityScenario, securityLabScenarios } from "../security/security-lab-service";

export const securityLabRouter = Router();

function isLoopbackRequest(request: Request): boolean {
  const address = request.socket.remoteAddress;
  if (!address) return false;
  if (address === "::1" || address === "127.0.0.1") return true;
  if (isIP(address) === 6 && address.toLowerCase().startsWith("::ffff:127.")) {
    const mapped = address.slice("::ffff:".length);
    return isIP(mapped) === 4 && mapped.startsWith("127.");
  }
  return false;
}

function requireLabAccess(request: Request): void {
  if (
    process.env.NODE_ENV !== "development" ||
    process.env.SENTINEL_LAB_MODE !== "true" ||
    !isLoopbackRequest(request)
  ) {
    throw new ApiError(403, "Security Lab solo está disponible en modo desarrollo local autorizado.");
  }
}

securityLabRouter.use((request, _response, next) => {
  try {
    requireLabAccess(request);
    next();
  } catch (error) {
    next(error);
  }
});
securityLabRouter.use(requireAdmin);

const scenarioRateLimit = createRateLimiter({
  maximumRequests: 10,
  windowMs: 10 * 60 * 1000,
  message: "Se alcanzó el límite de simulaciones. Espera antes de ejecutar más."
});

securityLabRouter.get("/status", (_request, response) => {
  response.json({ enabled: true, mode: "development-local" });
});

securityLabRouter.get("/scenarios", (_request, response) => {
  response.json(securityLabScenarios);
});

securityLabRouter.get("/events", (request, response) => {
  const limit = request.query.limit === undefined ? 100 : Number(request.query.limit);
  if (!Number.isInteger(limit) || limit < 1 || limit > 500) {
    throw new ApiError(400, "El límite solicitado debe ser de 1 a 500.");
  }
  response.json({
    events: listSimulatedEvents(database, limit),
    total_count: countSimulatedEvents(database)
  });
});

securityLabRouter.post("/scenarios/:scenarioId/run", scenarioRateLimit, (request, response) => {
  const scenarioId = request.params.scenarioId;
  if (typeof scenarioId !== "string") throw new ApiError(400, "El escenario solicitado no es válido.");
  const siteId = request.body?.site_id;
  if (typeof siteId !== "string" || siteId.length === 0 || siteId.length > 100) {
    throw new ApiError(400, "Selecciona un sitio para asociar la simulación.");
  }
  const site = getSiteById(siteId);
  if (!site) throw new ApiError(404, "No se encontró el sitio solicitado.");

  const result = runSecurityScenario(database, site, scenarioId);
  if (!result) throw new ApiError(404, "El escenario solicitado no existe.");
  response.status(201).json({
    scenario: result.scenario,
    generated_count: result.events.length,
    events: listSimulatedEvents(database, 100),
    incidents: result.incidents
  });
});

securityLabRouter.delete("/simulations", scenarioRateLimit, (request, response) => {
  const siteId = request.query.site_id;
  if (siteId !== undefined && (typeof siteId !== "string" || siteId.length === 0 || siteId.length > 100)) {
    throw new ApiError(400, "El filtro del sitio no es válido.");
  }
  response.json({ deleted_events: clearSimulations(database, siteId as string | undefined) });
});
