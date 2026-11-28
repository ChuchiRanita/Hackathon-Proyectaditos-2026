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

function parseList(value?: string): string[] {
  return (value ?? "")
    .split(/[,\s;]+/)
    .map((entry) => entry.trim().toLowerCase().replace(/^@/, ""))
    .filter(Boolean);
}

function isAuthorizedAdmin(email: string): boolean {
  const normalizedEmail = email.trim().toLowerCase();
  const domain = normalizedEmail.split("@").pop() ?? "";
  const emails = parseList(process.env.ADMIN_EMAILS);
  const domains = parseList(process.env.ADMIN_DOMAINS);

  return (
    emails.includes(normalizedEmail) ||
    domains.some(
      (allowed) => domain === allowed || domain.endsWith(`.${allowed}`)
    )
  );
}

export const requireAdmin: RequestHandler = async (request, _response, next) => {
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
      typeof payload.email !== "string" ||
      payload.email_verified !== true ||
      !isAuthorizedAdmin(payload.email)
    ) {
      next(new ApiError(403, "Tu cuenta no tiene permisos de administración."));
      return;
    }

    next();
  } catch {
    next(new ApiError(401, "La sesión no es válida o expiró."));
  }
};
