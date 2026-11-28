import { createRemoteJWKSet, jwtVerify } from "jose";
import type { RequestHandler } from "express";
import { ApiError } from "../errors/api-error";

const projectId = process.env.FIREBASE_PROJECT_ID?.trim();
const firebaseKeys = createRemoteJWKSet(
  new URL(
    process.env.FIREBASE_AUTH_JWKS_URL ??
      "https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com"
  )
);

export const requireAuthenticated: RequestHandler = async (
  request,
  _response,
  next
) => {
  if (!projectId) {
    next(new ApiError(503, "La autenticación del API no está configurada."));
    return;
  }

  const authorization = request.get("authorization") ?? "";
  const tokenMatch = /^Bearer\s+(.+)$/i.exec(authorization);
  if (!tokenMatch) {
    next(new ApiError(401, "Se requiere una sesión autenticada."));
    return;
  }

  try {
    const { payload } = await jwtVerify(tokenMatch[1], firebaseKeys, {
      issuer: `https://securetoken.google.com/${projectId}`,
      audience: projectId
    });

    if (
      typeof payload.sub !== "string" ||
      typeof payload.email !== "string" ||
      payload.email_verified !== true
    ) {
      next(new ApiError(403, "Se requiere una cuenta con correo verificado."));
      return;
    }

    next();
  } catch {
    next(new ApiError(401, "La sesión no es válida o expiró."));
  }
};
