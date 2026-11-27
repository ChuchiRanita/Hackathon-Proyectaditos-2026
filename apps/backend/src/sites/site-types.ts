export const siteEnvironments = ["production", "testing", "development"] as const;
export type SiteEnvironment = (typeof siteEnvironments)[number];

export const siteStatuses = [
  "pending_verification",
  "active",
  "paused",
  "configuration_error",
  "demo_only"
] as const;
export type SiteStatus = (typeof siteStatuses)[number];

export type VerificationStatus = "pending" | "verified" | "error";

export interface Site {
  id: string;
  name: string;
  url: string;
  domain: string;
  environment: SiteEnvironment;
  description: string | null;
  status: SiteStatus;
  verification_status: VerificationStatus;
  created_at: string;
  updated_at: string;
  last_scan_at: string | null;
  verified_at: string | null;
  verification_method: "dns_txt" | null;
  verified_hostname: string | null;
}

export function isSiteDnsVerified(site: Site): boolean {
  return (
    site.verification_status === "verified" &&
    site.verification_method === "dns_txt" &&
    site.verified_at !== null &&
    site.verified_at.length > 0 &&
    site.verified_hostname === site.domain
  );
}

export interface SiteInput {
  name: string;
  url: string;
  domain: string;
  environment: SiteEnvironment;
  description: string | null;
}

export interface SiteStats {
  total: number;
  active: number;
  pendingVerification: number;
}
