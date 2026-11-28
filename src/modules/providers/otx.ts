/**
 * AlienVault OTX (LevelBlue Open Threat Exchange) API v1 adapter.
 *
 * Endpoints (official documentation):
 *   GET /indicators/IPv4/{ip}/general
 *   GET /indicators/domain/{domain}/general
 *   GET /indicators/url/{urlencoded-url}/general
 *   GET /indicators/file/{sha256}/general
 *
 * Authentication: `X-OTX-API-KEY` header.
 * Signal: `otx_pulse_pressure` = min(1, log10(1 + pulse_count) / 2), as defined
 * in the approved v1.1 design. ATT&CK technique IDs are taken only from pulses
 * that explicitly assert them.
 *
 * OTX publishes no documented per-minute quota, so the adapter treats a 429 as
 * a rate-limit status rather than guessing a retry time.
 */

import type { NormalizedIoc } from "../validation/ioc.js";
import type { ProviderSignal } from "../scoring/risk.js";
import { fetchJson, PROVIDER_TIMEOUT_MS } from "./http.js";
import { clamp01, failureResult, notConfiguredResult } from "./support.js";
import type { ProviderResult, ThreatProvider } from "./types.js";

const OTX_BASE = "https://otx.alienvault.com/api/v1";
const ATTRIBUTION = "AlienVault OTX API v1 - live provider data.";
const TECHNIQUE_ID = /^T\d{4}(?:\.\d{3})?$/;

function endpoint(ioc: NormalizedIoc): string {
  switch (ioc.type) {
    case "IP":
      return `/indicators/IPv4/${encodeURIComponent(ioc.value)}/general`;
    case "DOMAIN":
      return `/indicators/domain/${encodeURIComponent(ioc.value)}/general`;
    case "URL":
      return `/indicators/url/${encodeURIComponent(ioc.value)}/general`;
    case "SHA256":
      return `/indicators/file/${ioc.value}/general`;
  }
}

function asRecord(value: unknown): Record<string, unknown> | null {
  return typeof value === "object" && value !== null ? (value as Record<string, unknown>) : null;
}

export interface OtxPulseSummary {
  pulseCount: number;
  attackIds: string[];
  observedAt: string | null;
}

export function normalizeOtxPulses(body: unknown): OtxPulseSummary | null {
  const pulseInfo = asRecord(asRecord(body)?.pulse_info);
  if (!pulseInfo) return null;

  const pulses = Array.isArray(pulseInfo.pulses) ? pulseInfo.pulses : [];
  const declared = pulseInfo.count;
  const pulseCount =
    typeof declared === "number" && Number.isFinite(declared) && declared >= 0
      ? Math.floor(declared)
      : pulses.length;

  const attackIds = new Set<string>();
  let latest: number | null = null;

  for (const entry of pulses) {
    const pulse = asRecord(entry);
    if (!pulse) continue;

    const ids = pulse.attack_ids;
    if (Array.isArray(ids)) {
      for (const item of ids) {
        const id = typeof item === "string" ? item : asRecord(item)?.id;
        if (typeof id === "string" && TECHNIQUE_ID.test(id)) attackIds.add(id);
      }
    }

    const modified = pulse.modified;
    if (typeof modified === "string") {
      const parsed = Date.parse(modified);
      if (Number.isFinite(parsed) && (latest === null || parsed > latest)) latest = parsed;
    }
  }

  return {
    pulseCount,
    attackIds: [...attackIds],
    observedAt: latest === null ? null : new Date(latest).toISOString(),
  };
}

export class OtxProvider implements ThreatProvider {
  readonly key = "otx" as const;

  constructor(private readonly apiKey: string | undefined) {}

  supports(): boolean {
    return true;
  }

  async fetch(ioc: NormalizedIoc): Promise<ProviderResult> {
    if (!this.apiKey) return notConfiguredResult("otx", "OTX_API_KEY");

    const response = await fetchJson(
      `${OTX_BASE}${endpoint(ioc)}`,
      { "X-OTX-API-KEY": this.apiKey },
      PROVIDER_TIMEOUT_MS,
    );
    if (!response.ok) return failureResult("otx", response, ATTRIBUTION);

    const fetchedAt = new Date().toISOString();
    const summary = normalizeOtxPulses(response.body);
    if (!summary) {
      return {
        provider: "otx",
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

    const observedAt = summary.observedAt ?? fetchedAt;
    const signal: ProviderSignal = {
      key: "otx_pulse_pressure",
      provider: "otx",
      value: clamp01(Math.log10(1 + summary.pulseCount) / 2),
      label: "OTX pulse pressure",
      observedAt,
    };

    return {
      provider: "otx",
      status: "OK_WITH_DATA",
      sourceMode: "LIVE",
      fetchedAt,
      latencyMs: response.latencyMs,
      errorCode: null,
      signals: [signal],
      attackIds: summary.attackIds,
      attribution: ATTRIBUTION,
    };
  }
}
