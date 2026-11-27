import { ApiError } from "../errors/api-error";
import { getSite } from "./sites-service";
import { updateSiteStatus } from "./sites-repository";
import { isSiteDnsVerified, type Site, type SiteStatus } from "./site-types";

export interface DemoConfig {
  enabled: boolean;
  targets: string[];
}

export interface DemoEnvironment {
  NODE_ENV?: string;
  SENTINEL_DEMO_MODE?: string;
  SENTINEL_DEMO_TARGETS?: string;
}

function isLocalHost(hostname: string): boolean {
  const host = hostname.toLowerCase().replace(/^\[|\]$/g, "");
  return (
    host === "localhost" ||
    host.endsWith(".localhost") ||
    host === "::1" ||
    (host.startsWith("127.") &&
      host.split(".").length === 4 &&
      host.split(".").every((part) => /^\d{1,3}$/.test(part) && Number(part) <= 255))
  );
}

export function readDemoConfig(environment: DemoEnvironment): DemoConfig {
  if (
    environment.SENTINEL_DEMO_MODE !== undefined &&
    environment.SENTINEL_DEMO_MODE !== "true" &&
    environment.SENTINEL_DEMO_MODE !== "false"
  ) {
    throw new Error("SENTINEL_DEMO_MODE debe ser 'true' o 'false'.");
  }
  if (
    environment.SENTINEL_DEMO_MODE === "true" &&
    environment.NODE_ENV === "production"
  ) {
    throw new Error("SENTINEL_DEMO_MODE no puede habilitarse en producción.");
  }

  const targets = (environment.SENTINEL_DEMO_TARGETS ?? "")
    .split(",")
    .map((target) => target.trim())
    .filter(Boolean)
    .map((target) => {
      let url: URL;
      try {
        url = new URL(target);
      } catch {
        throw new Error("SENTINEL_DEMO_TARGETS contiene una URL no válida.");
      }

      if (
        url.protocol !== "http:" ||
        !isLocalHost(url.hostname) ||
        url.username ||
        url.password ||
        url.pathname !== "/" ||
        url.search ||
        url.hash
      ) {
        throw new Error(
          "SENTINEL_DEMO_TARGETS debe incluir orígenes HTTP locales exactos."
        );
      }

      return url.toString();
    });

  return {
    enabled: environment.SENTINEL_DEMO_MODE === "true",
    targets: [...new Set(targets)]
  };
}

export function createDemoService(config: DemoConfig) {
  function getState(siteId: string) {
    const site = getSite(siteId);
    return {
      mode_enabled: config.enabled,
      eligible: config.enabled && config.targets.includes(site.url),
      demo_only: site.status === "demo_only"
    };
  }

  function enable(siteId: string): Site {
    if (!config.enabled) {
      throw new ApiError(403, "El modo de demostración no está habilitado.");
    }

    const site = getSite(siteId);
    if (!config.targets.includes(site.url)) {
      throw new ApiError(
        403,
        "Este sitio no coincide con un destino de demostración autorizado."
      );
    }

    if (site.status === "demo_only") return site;

    const updatedSite = updateSiteStatus(siteId, "demo_only");
    if (!updatedSite) {
      throw new ApiError(404, "No se encontró el sitio solicitado.");
    }
    return updatedSite;
  }

  function disable(siteId: string): Site {
    const site = getSite(siteId);
    if (site.status !== "demo_only") {
      throw new ApiError(409, "El sitio no está habilitado como demostración.");
    }

    const restoredStatus: SiteStatus =
      isSiteDnsVerified(site)
        ? "active"
        : site.verification_status === "error"
          ? "configuration_error"
          : "pending_verification";
    const updatedSite = updateSiteStatus(siteId, restoredStatus);
    if (!updatedSite) {
      throw new ApiError(404, "No se encontró el sitio solicitado.");
    }
    return updatedSite;
  }

  return { getState, enable, disable };
}

const demoService = createDemoService(readDemoConfig(process.env));

export const getDemoState = demoService.getState;
export const enableDemoSite = demoService.enable;
export const disableDemoSite = demoService.disable;
