import { lookup } from "node:dns/promises";
import { isIP } from "node:net";

export interface ResolvedAddress {
  address: string;
  family: 4 | 6;
}

export type HostResolver = (hostname: string) => Promise<ResolvedAddress[]>;

const ipv4BlockedCidrs = [
  ["0.0.0.0", 8],
  ["10.0.0.0", 8],
  ["100.64.0.0", 10],
  ["127.0.0.0", 8],
  ["169.254.0.0", 16],
  ["172.16.0.0", 12],
  ["192.0.0.0", 24],
  ["192.0.2.0", 24],
  ["192.88.99.0", 24],
  ["192.168.0.0", 16],
  ["198.18.0.0", 15],
  ["198.51.100.0", 24],
  ["203.0.113.0", 24],
  ["224.0.0.0", 4],
  ["240.0.0.0", 4]
] as const;

const ipv6BlockedCidrs = [
  ["2001:0:0:0:0:0:0:0", 23],
  ["2001:db8:0:0:0:0:0:0", 32],
  ["2002:0:0:0:0:0:0:0", 16],
  ["3fff:0:0:0:0:0:0:0", 20]
] as const;

function ipv4ToBigInt(address: string): bigint | null {
  const parts = address.split(".");
  if (parts.length !== 4) return null;
  let value = 0n;
  for (const part of parts) {
    const octet = Number(part);
    if (!Number.isInteger(octet) || octet < 0 || octet > 255) return null;
    value = (value << 8n) | BigInt(octet);
  }
  return value;
}

function ipv6ToBigInt(address: string): bigint | null {
  const withoutZone = address.split("%")[0].toLowerCase();
  if (!withoutZone || isIP(withoutZone) !== 6) return null;
  let normalized = withoutZone;
  if (normalized.includes(".")) {
    const separator = normalized.lastIndexOf(":");
    const ipv4Value = ipv4ToBigInt(normalized.slice(separator + 1));
    if (ipv4Value === null) return null;
    const high = Number((ipv4Value >> 16n) & 0xffffn).toString(16);
    const low = Number(ipv4Value & 0xffffn).toString(16);
    normalized = `${normalized.slice(0, separator)}:${high}:${low}`;
  }

  const [leftValue, rightValue] = normalized.split("::");
  const left = leftValue ? leftValue.split(":") : [];
  const right = rightValue ? rightValue.split(":") : [];
  const missing = 8 - left.length - right.length;
  if (missing < 0 || (normalized.includes("::") && missing < 1)) return null;
  const groups = [...left, ...Array(missing).fill("0"), ...right];
  if (groups.length !== 8) return null;

  let value = 0n;
  for (const group of groups) {
    if (!/^[0-9a-f]{1,4}$/.test(group)) return null;
    value = (value << 16n) | BigInt(`0x${group}`);
  }
  return value;
}

function isInCidr(value: bigint, network: bigint, prefix: number, bitLength: number): boolean {
  const shift = BigInt(bitLength - prefix);
  return (value >> shift) === (network >> shift);
}

export function isPublicIpAddress(address: string): boolean {
  const family = isIP(address);
  if (family === 4) {
    const value = ipv4ToBigInt(address);
    return value !== null && !ipv4BlockedCidrs.some(([network, prefix]) => {
      const networkValue = ipv4ToBigInt(network);
      return networkValue !== null && isInCidr(value, networkValue, prefix, 32);
    });
  }
  if (family === 6) {
    const value = ipv6ToBigInt(address);
    if (value === null || (value >> 125n) !== 1n) return false;
    return !ipv6BlockedCidrs.some(([network, prefix]) => {
      const networkValue = ipv6ToBigInt(network);
      return networkValue !== null && isInCidr(value, networkValue, prefix, 128);
    });
  }
  return false;
}

export const systemHostResolver: HostResolver = async (hostname) => {
  const addresses = await lookup(hostname, { all: true, verbatim: true });
  return addresses.map((entry) => ({
    address: entry.address,
    family: entry.family as 4 | 6
  }));
};
