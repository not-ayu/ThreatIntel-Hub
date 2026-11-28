import type { HttpFailure } from "./http.js";
import type { ProviderKey, ProviderResult } from "./types.js";

export function clamp01(value: number): number {
  if (!Number.isFinite(value)) return 0;
  return Math.max(0, Math.min(1, value));
}

/**
 * A provider is selected but its key is absent from the environment.
 * No network call is made and no synthetic data is substituted.
 */
export function notConfiguredResult(provider: ProviderKey, variable: string): ProviderResult {
  return {
    provider,
    status: "NOT_CONFIGURED",
    sourceMode: "LIVE",
    fetchedAt: null,
    latencyMs: null,
    errorCode: "MISSING_API_KEY",
    signals: [],
    attackIds: [],
    attribution: `Live key not configured (${variable}). No request was made.`,
  };
}

/**
 * Translate a transport failure into a provider status. A 404 means the
 * provider has no record for this indicator, which is missing data - not a
 * clean verdict and not an error.
 */
export function failureResult(
  provider: ProviderKey,
  failure: HttpFailure,
  attribution: string,
): ProviderResult {
  const base = {
    provider,
    sourceMode: "LIVE" as const,
    fetchedAt: null,
    latencyMs: failure.latencyMs,
    signals: [],
    attackIds: [],
    attribution,
  };

  if (failure.status === 404) {
    return { ...base, status: "OK_NO_DATA", errorCode: "NOT_FOUND" };
  }

  switch (failure.kind) {
    case "TIMEOUT":
      return { ...base, status: "TIMEOUT", errorCode: "TIMEOUT" };
    case "NETWORK":
      return { ...base, status: "PROVIDER_ERROR", errorCode: "NETWORK_ERROR" };
    case "MALFORMED":
    case "TOO_LARGE":
      return { ...base, status: "PROVIDER_ERROR", errorCode: "PROVIDER_BAD_RESPONSE" };
    case "HTTP":
      if (failure.status === 429) {
        return { ...base, status: "RATE_LIMITED", errorCode: "PROVIDER_RATE_LIMITED" };
      }
      return { ...base, status: "PROVIDER_ERROR", errorCode: failure.errorCode };
  }
}
