import { env } from "../../config/env.js";
import type { IocType, NormalizedIoc } from "../validation/ioc.js";
import type { ProviderProfile, ProviderSignal } from "../scoring/risk.js";
import { MockProvider } from "./mock.js";
import { OtxProvider } from "./otx.js";
import { VirusTotalProvider } from "./virustotal.js";
import { fetchWithProviderCache } from "./cache.js";
import type { ProviderResult, ThreatProvider } from "./types.js";
import type { ProviderAttackAssertion } from "./types.js";

export interface Collection {
  results: ProviderResult[];
  signals: ProviderSignal[];
  attackIds: string[];
  attackAssertions: ProviderAttackAssertion[];
}

const DEMO_INITIAL = [new MockProvider("virustotal"), new MockProvider("otx")];
const DEMO_FALLBACK = [new MockProvider("virustotal"), new MockProvider("abuseipdb")];

/**
 * Synthetic fixtures. Only reachable when DEMO_MODE is true; live mode never
 * falls back to this function.
 */
export async function collectDemoEvidence(
  ioc: NormalizedIoc,
  profile: ProviderProfile,
): Promise<Collection> {
  const providers =
    profile === "INITIAL"
      ? DEMO_INITIAL
      : ioc.type === "IP"
        ? DEMO_FALLBACK
        : [new MockProvider("virustotal")];
  const results = await Promise.all(providers.map((provider) => provider.fetch(ioc)));
  return {
    results,
    signals: results.flatMap((result) => result.signals),
    attackIds: results.flatMap((result) => result.attackIds),
    attackAssertions: results.flatMap(
      (result) =>
        result.attackAssertions ?? result.attackIds.map((id) => ({ id, sourceRef: null })),
    ),
  };
}

/**
 * AbuseIPDB is the documented fallback for the 12 December gate. Until that
 * decision is taken it is reported as gated and is never called.
 */
class GatedAbuseIpdbProvider implements ThreatProvider {
  readonly key = "abuseipdb" as const;

  supports(type: IocType): boolean {
    return type === "IP";
  }

  async fetch(): Promise<ProviderResult> {
    return {
      provider: "abuseipdb",
      status: "NOT_CONFIGURED",
      sourceMode: "LIVE",
      fetchedAt: null,
      latencyMs: null,
      errorCode: "FALLBACK_GATED",
      signals: [],
      attackIds: [],
      attackAssertions: [],
      attribution: "AbuseIPDB fallback is gated to the 12 December decision point.",
    };
  }
}

export function liveProviders(ioc: NormalizedIoc, profile: ProviderProfile): ThreatProvider[] {
  const virustotal = new VirusTotalProvider(env.VIRUSTOTAL_API_KEY);
  if (profile === "INITIAL") {
    return [virustotal, new OtxProvider(env.OTX_API_KEY)];
  }
  return ioc.type === "IP" ? [virustotal, new GatedAbuseIpdbProvider()] : [virustotal];
}

function adapterFailure(provider: ThreatProvider): ProviderResult {
  return {
    provider: provider.key,
    status: "PROVIDER_ERROR",
    sourceMode: "LIVE",
    fetchedAt: null,
    latencyMs: null,
    errorCode: "ADAPTER_FAILURE",
    signals: [],
    attackIds: [],
    attackAssertions: [],
    attribution: "Live adapter failed unexpectedly; no synthetic data was substituted.",
  };
}

type ProviderFetcher = (provider: ThreatProvider, ioc: NormalizedIoc) => Promise<ProviderResult>;
export const TOTAL_PROVIDER_BUDGET_MS = 12_000;

export async function collectProviderResults(
  providers: ThreatProvider[],
  ioc: NormalizedIoc,
  fetchProvider: ProviderFetcher = fetchWithProviderCache,
  budgetMs: number = TOTAL_PROVIDER_BUDGET_MS,
): Promise<Collection> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  const timedOut = new Promise<null>((resolve) => {
    timer = setTimeout(() => resolve(null), budgetMs);
  });
  const completed = Promise.allSettled(providers.map((provider) => fetchProvider(provider, ioc)));
  const settled = await Promise.race([completed, timedOut]);
  if (timer) clearTimeout(timer);
  if (settled === null) {
    return {
      results: providers.map((provider) => ({
        ...adapterFailure(provider),
        errorCode: "TOTAL_BUDGET_EXCEEDED",
        attribution: "Provider collection exceeded the 12 second request budget.",
      })),
      signals: [],
      attackIds: [],
      attackAssertions: [],
    };
  }
  const results = settled.map((outcome, index) => {
    if (outcome.status === "fulfilled") return outcome.value;
    return adapterFailure(providers[index]!);
  });
  return {
    results,
    signals: results.flatMap((result) => result.signals),
    attackIds: results.flatMap((result) => result.attackIds),
    attackAssertions: results.flatMap(
      (result) =>
        result.attackAssertions ?? result.attackIds.map((id) => ({ id, sourceRef: null })),
    ),
  };
}

/**
 * Live collection. Providers run in parallel, each with its own 5 s timeout,
 * so the worst case stays inside the 12 s request budget. One provider failing
 * yields a partial result; it never yields fixture data.
 */
export async function collectLiveEvidence(
  ioc: NormalizedIoc,
  profile: ProviderProfile,
): Promise<Collection> {
  return collectProviderResults(liveProviders(ioc, profile), ioc);
}

export async function collectEvidence(
  ioc: NormalizedIoc,
  profile: ProviderProfile,
): Promise<Collection> {
  return env.DEMO_MODE ? collectDemoEvidence(ioc, profile) : collectLiveEvidence(ioc, profile);
}
