import { createHash, randomBytes, randomUUID, timingSafeEqual } from "node:crypto";
import { resolveTxt } from "node:dns/promises";
import { ApiError } from "../errors/api-error";
import { getSite } from "./sites-service";
import { isPublicDomain } from "./domain-utils";
import { isSiteDnsVerified } from "./site-types";
import {
  getChallengeForSite,
  incrementChallengeAttempts,
  markVerificationError,
  markSiteVerified,
  replaceChallenge,
  type VerificationChallengeRecord
} from "./verification-repository";

export const verificationTtlMs = 60 * 60 * 1000;
export const maximumVerificationAttempts = 5;
const verificationRecordPrefix = "qro-sentinel-verification=";

export type TxtResolver = (hostname: string) => Promise<string[][]>;

export interface VerificationChallenge {
  hostname: string;
  value: string;
  expires_at: string;
}

export interface VerificationState {
  status: "pending" | "waiting_dns" | "verified" | "expired" | "error";
  can_verify_dns: boolean;
  hostname: string | null;
  expires_at: string | null;
  attempts: number;
  maximum_attempts: number;
  verified_at: string | null;
  verification_method: "dns_txt" | null;
  verified_hostname: string | null;
}

export interface VerificationResult {
  status: "pending" | "verified" | "expired" | "error";
  message: string;
  attempts: number;
  maximum_attempts: number;
  expires_at: string | null;
}

function isDnsRecordMissing(error: unknown): boolean {
  return (
    typeof error === "object" &&
    error !== null &&
    "code" in error &&
    (error.code === "ENODATA" || error.code === "ENOTFOUND")
  );
}

function tokenMatchesRecord(value: string, tokenHash: string): boolean {
  if (!value.startsWith(verificationRecordPrefix)) return false;

  const token = value.slice(verificationRecordPrefix.length);
  if (!/^[A-Za-z0-9_-]{43}$/.test(token)) return false;

  const candidateHash = createHash("sha256").update(token).digest();
  const expectedHash = Buffer.from(tokenHash, "hex");
  return (
    candidateHash.length === expectedHash.length &&
    timingSafeEqual(candidateHash, expectedHash)
  );
}

function stateForChallenge(
  challenge: VerificationChallengeRecord,
  now: number
): VerificationState["status"] {
  if (Date.parse(challenge.expires_at) <= now) return "expired";
  if (challenge.attempts >= maximumVerificationAttempts) return "error";
  return "waiting_dns";
}

export function createVerificationService(
  resolveTxtLookup: TxtResolver = resolveTxt,
  now: () => number = Date.now
) {
  function getState(siteId: string): VerificationState {
    const site = getSite(siteId);
    const challenge = getChallengeForSite(siteId);

    if (isSiteDnsVerified(site)) {
      return {
        status: "verified",
        can_verify_dns: isPublicDomain(site.domain),
        hostname: null,
        expires_at: null,
        attempts: 0,
        maximum_attempts: maximumVerificationAttempts,
        verified_at: site.verified_at,
        verification_method: site.verification_method,
        verified_hostname: site.verified_hostname
      };
    }

    if (!challenge) {
      return {
        status: site.verification_status === "error" ? "error" : "pending",
        can_verify_dns: isPublicDomain(site.domain),
        hostname: null,
        expires_at: null,
        attempts: 0,
        maximum_attempts: maximumVerificationAttempts,
        verified_at: null,
        verification_method: null,
        verified_hostname: null
      };
    }

    const challengeStatus = stateForChallenge(challenge, now());
    return {
      status:
        challengeStatus === "waiting_dns" &&
        site.verification_status === "error"
          ? "error"
          : challengeStatus,
      can_verify_dns: isPublicDomain(site.domain),
      hostname: challenge.hostname,
      expires_at: challenge.expires_at,
      attempts: challenge.attempts,
      maximum_attempts: maximumVerificationAttempts,
      verified_at: null,
      verification_method: null,
      verified_hostname: null
    };
  }

  function createChallenge(siteId: string): VerificationChallenge {
    const site = getSite(siteId);
    if (isSiteDnsVerified(site)) {
      throw new ApiError(409, "El dominio ya está verificado.");
    }
    if (!isPublicDomain(site.domain)) {
      throw new ApiError(
        400,
        "La verificación DNS requiere un dominio público válido."
      );
    }

    const hostname = `_qro-sentinel-verification.${site.domain}`;
    if (hostname.length > 253) {
      throw new ApiError(400, "El dominio no admite un nombre de verificación DNS válido.");
    }

    const token = randomBytes(32).toString("base64url");
    const createdAt = now();
    const expiresAt = createdAt + verificationTtlMs;
    replaceChallenge({
      id: randomUUID(),
      site_id: site.id,
      token_hash: createHash("sha256").update(token).digest("hex"),
      hostname,
      created_at: new Date(createdAt).toISOString(),
      expires_at: new Date(expiresAt).toISOString(),
      attempts: 0
    });

    return {
      hostname,
      value: `${verificationRecordPrefix}${token}`,
      expires_at: new Date(expiresAt).toISOString()
    };
  }

  async function verify(siteId: string): Promise<VerificationResult> {
    const site = getSite(siteId);
    if (isSiteDnsVerified(site)) {
      return {
        status: "verified",
        message: "El dominio ya está verificado.",
        attempts: 0,
        maximum_attempts: maximumVerificationAttempts,
        expires_at: null
      };
    }

    const currentChallenge = getChallengeForSite(siteId);
    if (!currentChallenge) {
      throw new ApiError(409, "Primero genera un desafío de verificación.");
    }

    const nowDate = now();
    if (Date.parse(currentChallenge.expires_at) <= nowDate) {
      return {
        status: "expired",
        message: "El desafío expiró. Genera uno nuevo para continuar.",
        attempts: currentChallenge.attempts,
        maximum_attempts: maximumVerificationAttempts,
        expires_at: currentChallenge.expires_at
      };
    }

    const challenge = incrementChallengeAttempts(
      siteId,
      currentChallenge.id,
      maximumVerificationAttempts,
      new Date(nowDate).toISOString()
    );
    if (!challenge) {
      throw new ApiError(
        429,
        "Se alcanzó el límite de intentos. Genera un nuevo desafío."
      );
    }

    let records: string[][];
    try {
      records = await resolveTxtLookup(challenge.hostname);
    } catch (error) {
      if (isDnsRecordMissing(error)) {
        const exhausted =
          challenge.attempts >= maximumVerificationAttempts;
        if (exhausted) {
          markVerificationError(
            siteId,
            challenge.id,
            new Date(now()).toISOString()
          );
        }
        return {
          status: exhausted ? "error" : "pending",
          message: exhausted
            ? "Se alcanzó el límite de intentos. Genera un nuevo desafío."
            : "El registro TXT aún no se encuentra. Espera la propagación DNS e inténtalo de nuevo.",
          attempts: challenge.attempts,
          maximum_attempts: maximumVerificationAttempts,
          expires_at: challenge.expires_at
        };
      }

      throw new ApiError(
        503,
        "No se pudo consultar DNS. Inténtalo de nuevo más tarde."
      );
    }

    if (records.length === 0) {
      const exhausted = challenge.attempts >= maximumVerificationAttempts;
      if (exhausted) {
        markVerificationError(
          siteId,
          challenge.id,
          new Date(now()).toISOString()
        );
      }
      return {
        status: exhausted ? "error" : "pending",
        message: exhausted
          ? "Se alcanzó el límite de intentos. Genera un nuevo desafío."
          : "El registro TXT aún no se encuentra. Espera la propagación DNS e inténtalo de nuevo.",
        attempts: challenge.attempts,
        maximum_attempts: maximumVerificationAttempts,
        expires_at: challenge.expires_at
      };
    }

    const tokenFound = records.some((fragments) =>
      tokenMatchesRecord(fragments.join(""), challenge.token_hash)
    );

    if (!tokenFound) {
      const exhausted = challenge.attempts >= maximumVerificationAttempts;
      markVerificationError(
        siteId,
        challenge.id,
        new Date(now()).toISOString()
      );
      return {
        status: "error",
        message: exhausted
          ? "Se alcanzó el límite de intentos. Genera un nuevo desafío."
          : "El registro TXT existe, pero su valor no coincide con este desafío.",
        attempts: challenge.attempts,
        maximum_attempts: maximumVerificationAttempts,
        expires_at: challenge.expires_at
      };
    }

    const verifiedAt = new Date(now()).toISOString();
    const verifiedSite = markSiteVerified(
      siteId,
      challenge.id,
      challenge.hostname,
      maximumVerificationAttempts,
      verifiedAt
    );
    if (!verifiedSite) {
      throw new ApiError(
        409,
        "El sitio o el desafío cambió durante la comprobación. Genera un nuevo desafío."
      );
    }

    return {
      status: "verified",
      message: "El dominio fue verificado correctamente.",
      attempts: challenge.attempts,
      maximum_attempts: maximumVerificationAttempts,
      expires_at: challenge.expires_at
    };
  }

  return { getState, createChallenge, verify };
}

const verificationService = createVerificationService();

export const getVerificationState = verificationService.getState;
export const createVerificationChallenge = verificationService.createChallenge;
export const verifySiteDomain = verificationService.verify;
