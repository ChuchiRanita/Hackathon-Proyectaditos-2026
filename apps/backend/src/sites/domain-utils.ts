import { isIP } from "node:net";
import { domainToASCII } from "node:url";

const nonPublicSuffixes = new Set([
  "arpa",
  "corp",
  "example",
  "home",
  "internal",
  "invalid",
  "lan",
  "local",
  "localdomain",
  "localhost",
  "onion",
  "test"
]);

export function isLocalHost(hostname: string): boolean {
  const host = hostname.toLowerCase().replace(/^\[|\]$/g, "");

  return (
    host === "localhost" ||
    host.endsWith(".localhost") ||
    host === "::1" ||
    (isIP(host) === 4 && host.startsWith("127."))
  );
}

export function isPublicDomain(hostname: string): boolean {
  const asciiDomain = domainToASCII(hostname)
    .toLowerCase()
    .replace(/\.$/, "");

  if (
    !asciiDomain ||
    asciiDomain.length > 253 ||
    isIP(asciiDomain) !== 0 ||
    isLocalHost(asciiDomain)
  ) {
    return false;
  }

  const labels = asciiDomain.split(".");
  if (labels.length < 2) return false;

  const hasValidLabels = labels.every(
    (label) =>
      label.length >= 1 &&
      label.length <= 63 &&
      /^[a-z0-9-]+$/.test(label) &&
      !label.startsWith("-") &&
      !label.endsWith("-")
  );
  const suffix = labels[labels.length - 1];

  return (
    hasValidLabels &&
    suffix.length >= 2 &&
    (/^[a-z]{2,63}$/.test(suffix) ||
      /^xn--[a-z0-9-]{2,59}$/.test(suffix)) &&
    !nonPublicSuffixes.has(suffix)
  );
}
