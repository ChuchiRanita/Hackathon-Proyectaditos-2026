import { Router } from "express";
import { ApiError } from "../errors/api-error";
import { createRateLimiter } from "../middleware/rate-limiter";
import { requireAdmin } from "../middleware/require-admin";
import { siteStatuses, type SiteStatus } from "../sites/site-types";
import {
  disableDemoSite,
  enableDemoSite,
  getDemoState
} from "../sites/demo-service";
import {
  changeSiteStatus,
  editSite,
  getSite,
  getSites,
  getSiteStatsSummary,
  registerSite,
  unregisterSite
} from "../sites/sites-service";
import {
  createVerificationChallenge,
  getVerificationState,
  verifySiteDomain
} from "../sites/verification-service";

export const sitesRouter = Router();
sitesRouter.use(requireAdmin);

function readSiteId(id: string | string[]): string {
  if (typeof id !== "string") {
    throw new ApiError(400, "El identificador del sitio no es válido.");
  }
  return id;
}

const createChallengeRateLimit = createRateLimiter({
  maximumRequests: 5,
  windowMs: 60 * 60 * 1000,
  message: "Se alcanzó el límite para generar desafíos. Inténtalo más tarde."
});
const verifyRateLimit = createRateLimiter({
  maximumRequests: 15,
  windowMs: 10 * 60 * 1000,
  message: "Se alcanzó el límite de solicitudes de verificación. Inténtalo más tarde."
});
const demoRateLimit = createRateLimiter({
  maximumRequests: 10,
  windowMs: 10 * 60 * 1000,
  message: "Se alcanzó el límite de solicitudes de demostración."
});

sitesRouter.get("/stats", (_request, response) => {
  response.json(getSiteStatsSummary());
});

sitesRouter.get("/", (request, response) => {
  const search =
    typeof request.query.search === "string"
      ? request.query.search.trim()
      : undefined;
  const requestedStatus = request.query.status;

  if (
    requestedStatus !== undefined &&
    (typeof requestedStatus !== "string" ||
      !siteStatuses.includes(requestedStatus as SiteStatus))
  ) {
    throw new ApiError(400, "El filtro de estado no es válido.");
  }

  response.json(
    getSites(search, requestedStatus as SiteStatus | undefined)
  );
});

sitesRouter.get("/:id", (request, response) => {
  response.json(getSite(request.params.id));
});

sitesRouter.post("/", (request, response) => {
  response.status(201).json(registerSite(request.body));
});

sitesRouter.get("/:id/verification", (request, response) => {
  response.json(getVerificationState(readSiteId(request.params.id)));
});

sitesRouter.post(
  "/:id/verification/challenge",
  createChallengeRateLimit,
  (request, response) => {
    response
      .status(201)
      .json(createVerificationChallenge(readSiteId(request.params.id)));
  }
);

sitesRouter.post(
  "/:id/verification/verify",
  verifyRateLimit,
  async (request, response) => {
    response.json(await verifySiteDomain(readSiteId(request.params.id)));
  }
);

sitesRouter.get("/:id/demo", (request, response) => {
  response.json(getDemoState(readSiteId(request.params.id)));
});

sitesRouter.post(
  "/:id/demo/enable",
  demoRateLimit,
  (request, response) => {
    response.json(enableDemoSite(readSiteId(request.params.id)));
  }
);

sitesRouter.post(
  "/:id/demo/disable",
  demoRateLimit,
  (request, response) => {
    response.json(disableDemoSite(readSiteId(request.params.id)));
  }
);

sitesRouter.put("/:id", (request, response) => {
  response.json(editSite(request.params.id, request.body));
});

sitesRouter.patch("/:id/status", (request, response) => {
  const body: unknown = request.body;
  if (typeof body !== "object" || body === null || !("status" in body)) {
    throw new ApiError(400, "Indica el estado solicitado.");
  }

  response.json(changeSiteStatus(request.params.id, body.status));
});

sitesRouter.delete("/:id", (request, response) => {
  unregisterSite(request.params.id);
  response.status(204).end();
});
