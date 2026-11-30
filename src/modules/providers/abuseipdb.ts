/** AbuseIPDB API v2 check adapter (IP indicators only). */

import type { NormalizedIoc } from "../validation/ioc.js";
import type { ProviderSignal } from "../scoring/risk.js";
import { fetchJson, PROVIDER_TIMEOUT_MS } from "./http.js";
import { failureResult, notConfiguredResult } from "./support.js";
import type { ProviderResult, ThreatProvider } from "./types.js";

const CHECK_URL = "https://api.abuseipdb.com/api/v2/check";
const ATTRIBUTION = "AbuseIPDB API v2 - live provider data.";

function asRecord(value: unknown): Record<string, unknown> | null {
  return typeof value === "object" && value !== null && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : null;
}

export interface AbuseIpdbCheck {
  ipAddress: string;
  abuseConfidenceScore: number;
  totalReports: number;
  lastReportedAt: string | null;
}

export function normalizeAbuseIpdbCheck(body: unknown): AbuseIpdbCheck | null {
  const data = asRecord(asRecord(body)?.data);
  const ipAddress = data?.ipAddress;
  const abuseConfidenceScore = data?.abuseConfidenceScore;
  const totalReports = data?.totalReports;
  const lastReportedAt = data?.lastReportedAt;

  if (
    typeof ipAddress !== "string" ||
    typeof abuseConfidenceScore !== "number" ||
    !Number.isInteger(abuseConfidenceScore) ||
    abuseConfidenceScore < 0 ||
    abuseConfidenceScore > 100 ||
    typeof totalReports !== "number" ||
    !Number.isInteger(totalReports) ||
    totalReports < 0 ||
    (lastReportedAt !== null &&
      lastReportedAt !== undefined &&
      (typeof lastReportedAt !== "string" || !Number.isFinite(Date.parse(lastReportedAt))))
  ) {
    return null;
  }

  return {
    ipAddress,
    abuseConfidenceScore,
    totalReports,
    lastReportedAt:
      typeof lastReportedAt === "string" ? new Date(lastReportedAt).toISOString() : null,
  };
}

export class AbuseIpdbProvider implements ThreatProvider {
  readonly key = "abuseipdb" as const;

  constructor(private readonly apiKey: string | undefined) {}

  supports(type: NormalizedIoc["type"]): boolean {
    return type === "IP";
  }

  async fetch(ioc: NormalizedIoc): Promise<ProviderResult> {
    if (ioc.type !== "IP") {
      return {
        provider: "abuseipdb",
        status: "NOT_APPLICABLE",
        sourceMode: "LIVE",
        fetchedAt: null,
        latencyMs: null,
        errorCode: null,
        signals: [],
        attackIds: [],
        attackAssertions: [],
        attribution: "AbuseIPDB supports IP indicators only.",
      };
    }
    if (!this.apiKey) return notConfiguredResult("abuseipdb", "ABUSEIPDB_API_KEY");

    const url = new URL(CHECK_URL);
    url.searchParams.set("ipAddress", ioc.value);
    url.searchParams.set("maxAgeInDays", "90");
    const response = await fetchJson(url.toString(), { Key: this.apiKey }, PROVIDER_TIMEOUT_MS);
    if (!response.ok) return failureResult("abuseipdb", response, ATTRIBUTION);

    const fetchedAt = new Date().toISOString();
    const check = normalizeAbuseIpdbCheck(response.body);
    if (!check || check.ipAddress !== ioc.value) {
      return {
        provider: "abuseipdb",
        status: "PROVIDER_ERROR",
        sourceMode: "LIVE",
        fetchedAt,
        latencyMs: response.latencyMs,
        errorCode: "PROVIDER_BAD_RESPONSE",
        signals: [],
        attackIds: [],
        attackAssertions: [],
        attribution: ATTRIBUTION,
      };
    }

    const signal: ProviderSignal = {
      key: "abuse_confidence",
      provider: "abuseipdb",
      value: check.abuseConfidenceScore / 100,
      label: "AbuseIPDB abuse confidence",
      observedAt: check.lastReportedAt ?? fetchedAt,
    };

    return {
      provider: "abuseipdb",
      status: "OK_WITH_DATA",
      sourceMode: "LIVE",
      fetchedAt,
      latencyMs: response.latencyMs,
      errorCode: null,
      signals: [signal],
      attackIds: [],
      attackAssertions: [],
      attribution: ATTRIBUTION,
    };
  }
}
