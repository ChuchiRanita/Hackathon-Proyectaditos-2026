import { Router } from "express";
import { ApiError } from "../errors/api-error";
import { database } from "../config/database";
import { getIncident, listIncidentEvents, listIncidents, setIncidentStatus } from "../security/security-events-service";
import { severityLevels, type EventSeverity } from "../security/detection-engine";

export const incidentsRouter = Router();

incidentsRouter.get("/", (request, response) => {
  const simulatedQuery = request.query.simulated;
  if (simulatedQuery !== undefined && simulatedQuery !== "true" && simulatedQuery !== "false") {
    throw new ApiError(400, "El filtro simulated debe ser true o false.");
  }
  const severity = request.query.severity;
  if (severity !== undefined && (typeof severity !== "string" || !severityLevels.includes(severity as EventSeverity))) {
    throw new ApiError(400, "El filtro de severidad no es válido.");
  }
  const status = request.query.status;
  if (status !== undefined && (status !== "open" && status !== "acknowledged" && status !== "resolved")) {
    throw new ApiError(400, "El filtro de estado no es válido.");
  }
  const siteId = request.query.site_id;
  if (siteId !== undefined && (typeof siteId !== "string" || siteId.length > 100)) {
    throw new ApiError(400, "El filtro del sitio no es válido.");
  }
  const limitValue = request.query.limit === undefined ? 100 : Number(request.query.limit);
  if (!Number.isInteger(limitValue) || limitValue < 1 || limitValue > 200) {
    throw new ApiError(400, "El límite solicitado debe ser de 1 a 200.");
  }

  response.json(listIncidents(database, {
    simulated: simulatedQuery === undefined ? undefined : simulatedQuery === "true",
    severity: severity as EventSeverity | undefined,
    status: status as string | undefined,
    siteId: siteId as string | undefined,
    limit: limitValue
  }));
});

incidentsRouter.get("/:id", (request, response) => {
  const incident = getIncident(database, request.params.id);
  if (!incident) throw new ApiError(404, "No se encontró el incidente solicitado.");
  const events = listIncidentEvents(database, incident.id);
  response.json({
    ...incident,
    events,
    events_truncated: incident.event_count > events.length
  });
});

incidentsRouter.patch("/:id/status", (request, response) => {
  const body: unknown = request.body;
  if (typeof body !== "object" || body === null || !("status" in body) ||
      (body.status !== "acknowledged" && body.status !== "resolved")) {
    throw new ApiError(400, "El estado debe ser acknowledged o resolved.");
  }
  const incident = setIncidentStatus(database, request.params.id, body.status);
  if (!incident) throw new ApiError(404, "No se encontró el incidente solicitado.");
  response.json(incident);
});
