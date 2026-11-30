import type { ProviderProfile } from "./risk.js";

export const SCORING_CONFIG = {
  versions: {
    INITIAL: "v0.1.0",
    OTX_FALLBACK: "v0.1.1-fallback",
  },
  weights: {
    INITIAL: { virustotal: 0.6, otx: 0.4, abuseipdb: 0 },
    OTX_FALLBACK_IP: { virustotal: 0.6, otx: 0, abuseipdb: 0.4 },
    OTX_FALLBACK_NON_IP: { virustotal: 0.6, otx: 0, abuseipdb: 0 },
  },
  sourceQuality: { virustotal: 0.9, otx: 0.6, abuseipdb: 0.8 },
  confidence: {
    lowBelow: 0.5,
    mediumBelow: 0.75,
    coverageWeight: 0.5,
    agreementWeight: 0.3,
    sourceQualityWeight: 0.2,
    singleSourceAgreement: 0.6,
    maxLabelledSourceCount: 3,
  },
  bandThresholds: [
    { maxExclusive: 20, band: "CLEAN" },
    { maxExclusive: 40, band: "LOW_RISK" },
    { maxExclusive: 60, band: "SUSPICIOUS" },
    { maxExclusive: 80, band: "HIGH_RISK" },
  ],
} as const;

export type ScoringConfigProfile = ProviderProfile | "OTX_FALLBACK_NON_IP";
