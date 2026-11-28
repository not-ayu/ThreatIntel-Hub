import type { IocType, NormalizedIoc } from "../validation/ioc.js";
import type { ProviderSignal } from "../scoring/risk.js";

export type ProviderKey = ProviderSignal["provider"] | "mock";
export type ProviderStatus =
  | "OK_WITH_DATA"
  | "OK_NO_DATA"
  | "NOT_APPLICABLE"
  | "NOT_CONFIGURED"
  | "RATE_LIMITED"
  | "TIMEOUT"
  | "PROVIDER_ERROR";

export interface ProviderResult {
  provider: ProviderKey;
  status: ProviderStatus;
  sourceMode: "LIVE" | "DEMO";
  fetchedAt: string | null;
  latencyMs: number | null;
  errorCode: string | null;
  signals: ProviderSignal[];
  attackIds: string[];
  attribution: string;
}

export interface ThreatProvider {
  key: ProviderKey;
  supports(type: IocType): boolean;
  fetch(ioc: NormalizedIoc): Promise<ProviderResult>;
}
