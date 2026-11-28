import type { LookupAddress } from "node:dns";
import { request as httpRequest, type IncomingMessage } from "node:http";
import { performance } from "node:perf_hooks";
import { isIP, type LookupFunction } from "node:net";
import { TLSSocket } from "node:tls";
import { request as httpsRequest } from "node:https";
import { ApiError } from "../errors/api-error";
import { isPublicIpAddress, systemHostResolver, type HostResolver, type ResolvedAddress } from "./safe-network";

export interface SiteProbeResult {
  available: boolean;
  http_status: number | null;
  response_time_ms: number | null;
  https_valid: boolean | null;
  certificate_expires_at: string | null;
  days_until_certificate_expiry: number | null;
  missing_headers: string[];
  dns_addresses: string[];
  redirect_chain: string[];
  error_code: string | null;
  response_body_truncated: boolean;
}

interface ResponseSnapshot {
  statusCode: number;
  headers: IncomingMessage["headers"];
  httpsValid: boolean | null;
  certificateExpiresAt: string | null;
  bodyTruncated: boolean;
}

class ProbeFailure extends Error {
  constructor(public readonly code: string) {
    super(code);
  }
}

export interface HttpMonitorOptions {
  resolver?: HostResolver;
  timeoutMs?: number;
  maxResponseBytes?: number;
  allowPrivateAddressesForTests?: boolean;
  allowNonStandardPortsForTests?: boolean;
}

function publicUrlText(url: URL): string {
  return `${url.protocol}//${url.hostname}${url.pathname}`;
}

function isRedirect(statusCode: number): boolean {
  return [301, 302, 303, 307, 308].includes(statusCode);
}

function errorCode(error: unknown): string {
  if (error instanceof ProbeFailure) return error.code;
  if (typeof error === "object" && error !== null && "code" in error && typeof error.code === "string") {
    if (
      error.code.startsWith("CERT_") ||
      error.code.startsWith("ERR_TLS_CERT_") ||
      error.code.startsWith("DEPTH_ZERO_SELF_SIGNED") ||
      error.code.startsWith("SELF_SIGNED_CERT") ||
      error.code.startsWith("UNABLE_TO_VERIFY") ||
      error.code.startsWith("UNABLE_TO_GET_ISSUER")
    ) {
      return "tls_certificate_invalid";
    }
    if (error.code === "ENOTFOUND" || error.code === "EAI_AGAIN" || error.code === "ENODATA") {
      return "dns_resolution_failed";
    }
    if (error.code === "ETIMEDOUT" || error.code === "ERR_SOCKET_CONNECTION_TIMEOUT") {
      return "timeout";
    }
  }
  if (error instanceof Error && error.message === "MONITOR_TIMEOUT") return "timeout";
  return "connection_failed";
}

function makePinnedLookup(hostname: string, address: ResolvedAddress): LookupFunction {
  return (requestedHostname, options, callback) => {
    if (requestedHostname.toLowerCase() !== hostname.toLowerCase()) {
      callback(Object.assign(new Error("Hostname no fijado."), { code: "ENOTFOUND" }), "", 0);
      return;
    }
    if (typeof options === "object" && options.all) {
      const entries: LookupAddress[] = [{ address: address.address, family: address.family }];
      callback(null, entries);
      return;
    }
    callback(null, address.address, address.family);
  };
}

function readCertificate(socket: unknown): { valid: boolean; expiresAt: string | null } | null {
  if (!(socket instanceof TLSSocket)) return null;
  const certificate = socket.getPeerCertificate();
  const expiresAt = certificate.valid_to && Number.isFinite(Date.parse(certificate.valid_to))
    ? new Date(certificate.valid_to).toISOString()
    : null;
  return { valid: socket.authorized, expiresAt };
}

function requestOnce(
  url: URL,
  method: "HEAD" | "GET",
  address: ResolvedAddress,
  deadline: number,
  maxResponseBytes: number
): Promise<ResponseSnapshot> {
  return new Promise((resolve, reject) => {
    const remaining = deadline - Date.now();
    if (remaining <= 0) {
      reject(new ProbeFailure("timeout"));
      return;
    }
    const requestFunction = url.protocol === "https:" ? httpsRequest : httpRequest;
    const request = requestFunction({
      protocol: url.protocol,
      hostname: url.hostname,
      port: url.port || undefined,
      path: `${url.pathname || "/"}${url.search}`,
      method,
      agent: false,
      lookup: makePinnedLookup(url.hostname, address),
      servername: url.protocol === "https:" ? url.hostname : undefined,
      maxHeaderSize: 16 * 1024,
      headers: {
        "User-Agent": "QRO-Sentinel-Monitor/1.0",
        Accept: "*/*",
        Connection: "close"
      }
    }, (response) => {
      const certificate = readCertificate(response.socket);
      const contentLength = Number(response.headers["content-length"]);
      const snapshot: ResponseSnapshot = {
        statusCode: response.statusCode ?? 0,
        headers: response.headers,
        httpsValid: url.protocol === "https:" ? certificate?.valid ?? false : null,
        certificateExpiresAt: certificate?.expiresAt ?? null,
        bodyTruncated: method === "GET" && Number.isFinite(contentLength) && contentLength > maxResponseBytes
      };
      let settled = false;
      const finish = () => {
        if (settled) return;
        settled = true;
        resolve(snapshot);
      };
      if (method === "HEAD") {
        response.resume();
        response.once("end", finish);
        response.once("error", finish);
        return;
      }
      if (snapshot.bodyTruncated) {
        response.destroy();
        finish();
        return;
      }
      let received = 0;
      response.on("data", (chunk: Buffer) => {
        received += chunk.length;
        if (received > maxResponseBytes) {
          snapshot.bodyTruncated = true;
          response.destroy();
          finish();
        }
      });
      response.once("end", finish);
      response.once("error", finish);
      response.once("close", finish);
    });

    request.setTimeout(remaining, () => request.destroy(new ProbeFailure("timeout")));
    request.once("error", (error) => reject(error));
    request.end();
  });
}

async function requestWithRedirects(
  initialUrl: URL,
  authorizedHostname: string,
  resolver: HostResolver,
  deadline: number,
  maxResponseBytes: number,
  allowPrivateAddresses: boolean,
  allowNonStandardPorts: boolean
): Promise<{ response: ResponseSnapshot; addresses: ResolvedAddress[]; redirects: string[]; errorCode: string | null }> {
  let currentUrl = new URL(initialUrl);
  let currentResponse: ResponseSnapshot | null = null;
  let currentAddresses: ResolvedAddress[] = [];
  const redirects: string[] = [];

  for (let hop = 0; hop <= 5; hop += 1) {
    if (currentUrl.hostname.toLowerCase() !== authorizedHostname.toLowerCase()) {
      if (currentResponse) {
        return { response: currentResponse, addresses: currentAddresses, redirects, errorCode: "redirect_domain_blocked" };
      }
      throw new ProbeFailure("redirect_domain_blocked");
    }
    const port = currentUrl.port ? Number(currentUrl.port) : currentUrl.protocol === "https:" ? 443 : 80;
    if ((currentUrl.protocol !== "http:" && currentUrl.protocol !== "https:") ||
        (!allowNonStandardPorts && currentUrl.protocol === "https:" && port !== 443) ||
        (!allowNonStandardPorts && currentUrl.protocol === "http:" && port !== 80)) {
      if (currentResponse) {
        return { response: currentResponse, addresses: currentAddresses, redirects, errorCode: "unsupported_destination" };
      }
      throw new ProbeFailure("unsupported_destination");
    }

    let addresses: ResolvedAddress[];
    try {
      addresses = await resolveWithDeadline(resolver, currentUrl.hostname, deadline);
    } catch (error) {
      if (currentResponse) {
        return {
          response: currentResponse,
          addresses: currentAddresses,
          redirects,
          errorCode: errorCode(error)
        };
      }
      throw error;
    }
    if (addresses.length === 0 || addresses.some((entry) => isIP(entry.address) !== entry.family)) {
      if (currentResponse) {
        return { response: currentResponse, addresses: currentAddresses, redirects, errorCode: "dns_resolution_failed" };
      }
      throw new ProbeFailure("dns_resolution_failed");
    }
    if (!allowPrivateAddresses && addresses.some((entry) => !isPublicIpAddress(entry.address))) {
      if (currentResponse) {
        return { response: currentResponse, addresses: currentAddresses, redirects, errorCode: "private_address_blocked" };
      }
      throw new ProbeFailure("private_address_blocked");
    }
    currentAddresses = addresses;
    const address = addresses[0];
    currentResponse = await requestOnce(currentUrl, "HEAD", address, deadline, maxResponseBytes);
    if ([405, 501].includes(currentResponse.statusCode)) {
      currentResponse = await requestOnce(currentUrl, "GET", address, deadline, maxResponseBytes);
    }

    if (!isRedirect(currentResponse.statusCode)) {
      return { response: currentResponse, addresses, redirects, errorCode: null };
    }
    const location = currentResponse.headers.location;
    if (typeof location !== "string") {
      return { response: currentResponse, addresses, redirects, errorCode: null };
    }
    let destination: URL;
    try {
      destination = new URL(location, currentUrl);
    } catch {
      return { response: currentResponse, addresses, redirects, errorCode: "invalid_redirect" };
    }
    redirects.push(publicUrlText(destination));
    if (destination.username || destination.password ||
        destination.hostname.toLowerCase() !== authorizedHostname.toLowerCase()) {
      return { response: currentResponse, addresses, redirects, errorCode: "redirect_domain_blocked" };
    }
    if (destination.protocol !== initialUrl.protocol) {
      return { response: currentResponse, addresses, redirects, errorCode: "redirect_protocol_blocked" };
    }
    const destinationPort = destination.port
      ? Number(destination.port)
      : destination.protocol === "https:" ? 443 : 80;
    if (destinationPort !== port) {
      return { response: currentResponse, addresses, redirects, errorCode: "unsupported_destination" };
    }
    if (hop === 5) {
      return { response: currentResponse, addresses, redirects, errorCode: "redirect_limit_exceeded" };
    }
    destination.search = "";
    destination.hash = "";
    currentUrl = destination;
  }

  function resolveWithDeadline(
    resolver: HostResolver,
    hostname: string,
    deadline: number
  ): Promise<ResolvedAddress[]> {
    const remaining = deadline - Date.now();
    if (remaining <= 0) return Promise.reject(new ProbeFailure("timeout"));
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new ProbeFailure("timeout")), remaining);
      resolver(hostname).then(
        (addresses) => {
          clearTimeout(timer);
          resolve(addresses);
        },
        (error: unknown) => {
          clearTimeout(timer);
          reject(error);
        }
      );
    });
  }

  throw new ProbeFailure("redirect_limit_exceeded");
}

function emptyResult(startedAt: number, code: string): SiteProbeResult {
  return {
    available: false,
    http_status: null,
    response_time_ms: Math.max(0, Math.round(performance.now() - startedAt)),
    https_valid: null,
    certificate_expires_at: null,
    days_until_certificate_expiry: null,
    missing_headers: [],
    dns_addresses: [],
    redirect_chain: [],
    error_code: code,
    response_body_truncated: false
  };
}

export async function probeSite(
  site: { url: string; domain: string },
  options: HttpMonitorOptions = {}
): Promise<SiteProbeResult> {
  const startedAt = performance.now();
  const timeoutMs = options.timeoutMs ?? 5_000;
  const maxResponseBytes = options.maxResponseBytes ?? 32 * 1024;
  const deadline = Date.now() + timeoutMs;
  const resolver = options.resolver ?? systemHostResolver;

  try {
    const url = new URL(site.url);
    if (url.username || url.password || url.hostname.toLowerCase() !== site.domain.toLowerCase()) {
      throw new ApiError(400, "La URL almacenada no coincide con el dominio verificado.");
    }
    if (url.protocol !== "https:" && url.protocol !== "http:") {
      throw new ProbeFailure("unsupported_destination");
    }
    const initialPort = url.port ? Number(url.port) : url.protocol === "https:" ? 443 : 80;
    const allowNonStandardPorts =
      options.allowNonStandardPortsForTests === true && process.env.NODE_ENV === "test";
    if (!allowNonStandardPorts &&
        ((url.protocol === "https:" && initialPort !== 443) || (url.protocol === "http:" && initialPort !== 80))) {
      throw new ProbeFailure("unsupported_destination");
    }
    url.hash = "";
    url.search = "";
    const result = await requestWithRedirects(
      url,
      site.domain,
      resolver,
      deadline,
      maxResponseBytes,
      options.allowPrivateAddressesForTests === true && process.env.NODE_ENV === "test",
      allowNonStandardPorts
    );
    const expires = result.response.certificateExpiresAt
      ? Date.parse(result.response.certificateExpiresAt)
      : null;
    const daysUntilExpiry = expires === null
      ? null
      : Math.floor((expires - Date.now()) / 86_400_000);
    const missingHeaders = [
      ["strict-transport-security", "Strict-Transport-Security"],
      ["content-security-policy", "Content-Security-Policy"],
      ["x-content-type-options", "X-Content-Type-Options"],
      ["referrer-policy", "Referrer-Policy"],
      ["permissions-policy", "Permissions-Policy"]
    ].filter(([header]) => result.response.headers[header] === undefined).map(([, label]) => label);
    return {
      available: result.response.statusCode < 500,
      http_status: result.response.statusCode,
      response_time_ms: Math.max(0, Math.round(performance.now() - startedAt)),
      https_valid: result.response.httpsValid,
      certificate_expires_at: result.response.certificateExpiresAt,
      days_until_certificate_expiry: daysUntilExpiry,
      missing_headers: missingHeaders,
      dns_addresses: result.addresses.map((entry) => entry.address),
      redirect_chain: result.redirects,
      error_code: result.errorCode,
      response_body_truncated: result.response.bodyTruncated
    };
  } catch (error) {
    const code = errorCode(error);
    return emptyResult(startedAt, code);
  }
}
