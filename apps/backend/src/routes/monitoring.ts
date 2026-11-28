import { Router } from "express";
import { ApiError } from "../errors/api-error";
import { createRateLimiter } from "../middleware/rate-limiter";
import { monitoringService } from "../monitoring/monitoring-service";

export const monitoringRouter = Router();

const manualCheckRateLimit = createRateLimiter({
  maximumRequests: 20,
  windowMs: 60_000,
  message: "Se alcanzó el límite de comprobaciones manuales."
});

monitoringRouter.get("/sites", (_request, response) => {
  response.json(monitoringService.listSites());
});

monitoringRouter.get("/sites/:siteId/history", (request, response) => {
  const siteId = request.params.siteId;
  if (typeof siteId !== "string") throw new ApiError(400, "El identificador del sitio no es válido.");
  const limit = request.query.limit === undefined ? 50 : Number(request.query.limit);
  if (!Number.isInteger(limit) || limit < 1 || limit > 100) {
    throw new ApiError(400, "El límite solicitado debe ser de 1 a 100.");
  }
  response.json(monitoringService.listHistory(siteId, limit));
});

monitoringRouter.post("/sites/:siteId/check", manualCheckRateLimit, async (request, response) => {
  const siteId = request.params.siteId;
  if (typeof siteId !== "string") throw new ApiError(400, "El identificador del sitio no es válido.");
  const body: unknown = request.body;
  if (typeof body === "object" && body !== null && Object.keys(body).length > 0) {
    throw new ApiError(400, "La comprobación utiliza únicamente la URL almacenada del sitio.");
  }
  response.json(await monitoringService.checkSite(siteId, "manual"));
});
