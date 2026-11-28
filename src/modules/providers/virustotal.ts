/**
 * VirusTotal API v3 adapter.
 *
 * Endpoints (official documentation):
 *   GET /ip_addresses/{ip}
 *   GET /domains/{domain}
 *   GET /urls/{base64url(url-without-padding)}
 *   GET /files/{sha256}
 *
 * Authentication: `x-apikey` header.
 * Signal: `vt_detection_ratio` = (malicious + 0.5 x suspicious) / engines,
 * where engines excludes timeouts, as defined in the approved v1.1 design.
 * The signal is treated as unavailable when fewer than five engines reported,
 * so a thin scan is not mistaken for a clean result.
 */

import type { NormalizedIoc } from "../validation/ioc.js";
import type { ProviderSignal } from "../scoring/risk.js";
import { fetchJson, PROVIDER_TIMEOUT_MS } from "./http.js";
import { clamp01, failureResult, notConfiguredResult } from "./support.js";
import type { ProviderResult, ThreatProvider } from "./types.js";

const VT_BASE = "https://www.virustotal.com/api/v3";
const ATTRIBUTION = "VirusTotal API v3 - live provider data.";
const MINIMUM_ENGINES = 5;

function endpoint(ioc: NormalizedIoc): string {
  switch (ioc.type) {
    case "IP":
      return `/ip_addresses/${encodeURIComponent(ioc.value)}`;
    case "DOMAIN":
      return `/domains/${encodeURIComponent(ioc.value)}`;
    case "URL":
      // VT URL identifiers are the unpadded base64url encoding of the URL.
      return `/urls/${Buffer.from(ioc.value, "utf8").toString("base64url")}`;
    case "SHA256":
      return `/files/${ioc.value}`;
  }
}

function asRecord(value: unknown): Record<string, unknown> | null {
  return typeof value === "object" && value !== null ? (value as Record<string, unknown>) : null;
}

function count(value: unknown): number {
  return typeof value === "number" && Number.isFinite(value) && value >= 0 ? value : 0;
}

export interface VirusTotalAnalysis {
  malicious: number;
  suspicious: number;
  harmless: number;
  undetected: number;
  observedAt: string | null;
}

export function normalizeVirusTotalAnalysis(body: unknown): VirusTotalAnalysis | null {
  const data = asRecord(asRecord(body)?.data);
  const attributes = asRecord(data?.attributes);
  const stats = asRecord(attributes?.last_analysis_stats);
  if (!stats) return null;

  const lastAnalysis = attributes?.last_analysis_date;
  const observedAt =
    typeof lastAnalysis === "number" && Number.isFinite(lastAnalysis)
      ? new Date(lastAnalysis * 1000).toISOString()
      : null;

  return {
    malicious: count(stats.malicious),
    suspicious: count(stats.suspicious),
    harmless: count(stats.harmless),
    undetected: count(stats.undetected),
    observedAt,
  };
}

export class VirusTotalProvider implements ThreatProvider {
  readonly key = "virustotal" as const;

  constructor(private readonly apiKey: string | undefined) {}

  supports(): boolean {
    return true;
  }

  async fetch(ioc: NormalizedIoc): Promise<ProviderResult> {
    if (!this.apiKey) return notConfiguredResult("virustotal", "VIRUSTOTAL_API_KEY");

    const response = await fetchJson(
      `${VT_BASE}${endpoint(ioc)}`,
      { "x-apikey": this.apiKey },
      PROVIDER_TIMEOUT_MS,
    );
    if (!response.ok) return failureResult("virustotal", response, ATTRIBUTION);

    const fetchedAt = new Date().toISOString();
    const analysis = normalizeVirusTotalAnalysis(response.body);
    if (!analysis) {
      return {
        provider: "virustotal",
        status: "PROVIDER_ERROR",
        sourceMode: "LIVE",
        fetchedAt,
        latencyMs: response.latencyMs,
        errorCode: "PROVIDER_BAD_RESPONSE",
        signals: [],
        attackIds: [],
        attribution: ATTRIBUTION,
      };
    }

    const engines =
      analysis.malicious + analysis.suspicious + analysis.harmless + analysis.undetected;
    if (engines < MINIMUM_ENGINES) {
      return {
        provider: "virustotal",
        status: "OK_NO_DATA",
        sourceMode: "LIVE",
        fetchedAt,
        latencyMs: response.latencyMs,
        errorCode: "INSUFFICIENT_ENGINES",
        signals: [],
        attackIds: [],
        attribution: ATTRIBUTION,
      };
    }

    const observedAt = analysis.observedAt ?? fetchedAt;
    const signal: ProviderSignal = {
      key: "vt_detection_ratio",
      provider: "virustotal",
      value: clamp01((analysis.malicious + 0.5 * analysis.suspicious) / engines),
      label: "VirusTotal detection ratio",
      observedAt,
    };

    return {
      provider: "virustotal",
      status: "OK_WITH_DATA",
      sourceMode: "LIVE",
      fetchedAt,
      latencyMs: response.latencyMs,
      errorCode: null,
      signals: [signal],
      attackIds: [],
      attribution: ATTRIBUTION,
    };
  }
}
