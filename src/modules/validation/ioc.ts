import { isIP } from "node:net";

export type IocType = "IP" | "DOMAIN" | "URL" | "SHA256";

export type IocValidationErrorCode =
  "EMPTY_INPUT" | "INPUT_TOO_LONG" | "PRIVATE_RANGE" | "UNSUPPORTED_IOC_TYPE" | "INVALID_IOC";

export class IocValidationError extends Error {
  constructor(
    public readonly code: IocValidationErrorCode,
    message: string,
  ) {
    super(message);
    this.name = "IocValidationError";
  }
}

export interface NormalizedIoc {
  type: IocType;
  value: string;
  displayValue: string;
}

const MAX_INPUT_LENGTH = 2048;
const SHA256_RE = /^[a-f0-9]{64}$/i;
const DOMAIN_LABEL_RE = /^(?!-)[a-z0-9-]{1,63}(?<!-)$/i;

function ipv4ToNumber(address: string): number {
  return address.split(".").reduce((total, part) => ((total << 8) | Number(part)) >>> 0, 0);
}

function inV4Cidr(address: string, network: string, prefix: number): boolean {
  const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
  return (ipv4ToNumber(address) & mask) === (ipv4ToNumber(network) & mask);
}

const V4_BLOCKED: ReadonlyArray<readonly [string, number]> = [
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
  ["240.0.0.0", 4],
];

function expandIpv6(address: string): bigint | null {
  let input = address.toLowerCase();
  if (input.includes(".")) {
    const lastColon = input.lastIndexOf(":");
    const v4 = input.slice(lastColon + 1);
    if (isIP(v4) !== 4) return null;
    const n = ipv4ToNumber(v4);
    input = `${input.slice(0, lastColon)}:${((n >>> 16) & 0xffff).toString(16)}:${(n & 0xffff).toString(16)}`;
  }

  const halves = input.split("::");
  if (halves.length > 2) return null;
  const left = halves[0] ? halves[0]!.split(":") : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(":") : [];
  const fill = 8 - left.length - right.length;
  if ((halves.length === 1 && fill !== 0) || (halves.length === 2 && fill < 1)) return null;
  const words = [...left, ...Array.from({ length: fill }, () => "0"), ...right];
  if (words.length !== 8 || words.some((word) => !/^[0-9a-f]{1,4}$/.test(word))) return null;
  return words.reduce((value, word) => (value << 16n) | BigInt(`0x${word}`), 0n);
}

function inV6Cidr(address: bigint, network: bigint, prefix: number): boolean {
  const shift = BigInt(128 - prefix);
  return address >> shift === network >> shift;
}

function isBlockedIp(address: string): boolean {
  const version = isIP(address);
  if (version === 4)
    return V4_BLOCKED.some(([network, prefix]) => inV4Cidr(address, network, prefix));
  if (version !== 6) return false;

  const parsed = expandIpv6(address);
  if (parsed === null) return true;
  const mappedPrefix = BigInt("0xffff") << 32n;
  if (parsed >> 32n === mappedPrefix) {
    const low32 = Number(parsed & 0xffffffffn);
    const mappedV4 = `${(low32 >>> 24) & 255}.${(low32 >>> 16) & 255}.${(low32 >>> 8) & 255}.${low32 & 255}`;
    return isBlockedIp(mappedV4);
  }

  const blockedV6: ReadonlyArray<readonly [string, number]> = [
    ["::", 128],
    ["::1", 128],
    ["fc00::", 7],
    ["fe80::", 10],
    ["ff00::", 8],
    ["2001:db8::", 32],
  ];
  return blockedV6.some(([network, prefix]) => inV6Cidr(parsed, expandIpv6(network)!, prefix));
}

function normalizeDomain(candidate: string): string | null {
  const domain = candidate.toLowerCase().replace(/\.$/, "");
  if (domain.length > 253 || domain.length === 0 || isIP(domain) !== 0) return null;
  const labels = domain.split(".");
  if (labels.length < 2 || labels.some((label) => !DOMAIN_LABEL_RE.test(label))) return null;
  const tld = labels.at(-1)!;
  if (!/[a-z]/i.test(tld) && !/^xn--[a-z0-9-]+$/i.test(tld)) return null;
  return domain;
}

function validateIp(candidate: string): NormalizedIoc | null {
  if (isIP(candidate) === 0) return null;
  if (isBlockedIp(candidate)) {
    throw new IocValidationError(
      "PRIVATE_RANGE",
      "Private, reserved, or non-routable IP addresses are not supported.",
    );
  }
  return { type: "IP", value: candidate.toLowerCase(), displayValue: candidate.toLowerCase() };
}

export function normalizeIoc(input: string): NormalizedIoc {
  const trimmed = input.trim();
  if (!trimmed)
    throw new IocValidationError(
      "EMPTY_INPUT",
      "Enter an IP address, domain, URL, or SHA-256 hash.",
    );
  if (trimmed.length > MAX_INPUT_LENGTH) {
    throw new IocValidationError(
      "INPUT_TOO_LONG",
      `Indicator must be at most ${MAX_INPUT_LENGTH} characters.`,
    );
  }

  const candidate = trimmed.toLowerCase();
  if (SHA256_RE.test(candidate))
    return { type: "SHA256", value: candidate, displayValue: candidate };

  const ip = validateIp(candidate);
  if (ip) return ip;

  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(trimmed)) {
    let parsed: URL;
    try {
      parsed = new URL(trimmed);
    } catch {
      throw new IocValidationError("INVALID_IOC", "Enter a valid HTTP or HTTPS URL.");
    }
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      throw new IocValidationError("INVALID_IOC", "Only HTTP and HTTPS URLs are supported.");
    }
    const hostname = parsed.hostname.toLowerCase().replace(/^\[(.*)\]$/, "$1");
    const urlIp = validateIp(hostname);
    const domain = urlIp ? null : normalizeDomain(hostname);
    if (!urlIp && !domain)
      throw new IocValidationError("INVALID_IOC", "URL must contain a valid public IP or domain.");
    parsed.username = "";
    parsed.password = "";
    parsed.hash = "";
    parsed.hostname = domain ?? (isIP(hostname) === 6 ? `[${hostname}]` : hostname);
    const value = parsed.toString();
    return { type: "URL", value, displayValue: value };
  }

  if (/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(candidate)) {
    throw new IocValidationError(
      "UNSUPPORTED_IOC_TYPE",
      "Email indicators are not supported in V0.1.",
    );
  }

  const domain = normalizeDomain(candidate);
  if (domain) return { type: "DOMAIN", value: domain, displayValue: domain };

  throw new IocValidationError(
    "INVALID_IOC",
    "Input is not a supported IPv4 address, domain, HTTP(S) URL, or SHA-256 hash.",
  );
}
