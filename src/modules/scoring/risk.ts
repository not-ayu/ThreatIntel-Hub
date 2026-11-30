import type { IocType } from "../validation/ioc.js";
import { SCORING_CONFIG } from "./constants.js";

export type ProviderProfile = "INITIAL" | "OTX_FALLBACK";
export type ConfidenceLabel = "LOW" | "MEDIUM" | "HIGH";
export type RiskBand = "CLEAN" | "LOW_RISK" | "SUSPICIOUS" | "HIGH_RISK" | "CRITICAL" | "UNKNOWN";

export interface ProviderSignal {
  key: string;
  provider: "virustotal" | "otx" | "abuseipdb";
  value: number;
  label: string;
  observedAt: string;
}

export interface ScoredSignal extends ProviderSignal {
  weight: number;
  contribution: number;
}

export interface RiskAssessment {
  scoringVersion: string;
  profile: ProviderProfile;
  score: number | null;
  band: RiskBand;
  verdict: RiskBand;
  qualifier: "PROVISIONAL" | null;
  confidence: number | null;
  confidenceLabel: ConfidenceLabel | "UNKNOWN";
  sourceCount: number;
  breadthNote: string;
  factors: {
    coverage: number;
    agreement: number;
    sourceQuality: number;
  } | null;
  signals: ScoredSignal[];
  missing: string[];
}

function applicableWeights(
  type: IocType,
  profile: ProviderProfile,
): Record<ProviderSignal["provider"], number> {
  if (profile === "OTX_FALLBACK") {
    return type === "IP"
      ? { ...SCORING_CONFIG.weights.OTX_FALLBACK_IP }
      : { ...SCORING_CONFIG.weights.OTX_FALLBACK_NON_IP };
  }
  return { ...SCORING_CONFIG.weights.INITIAL };
}

function bandFor(score: number | null): RiskBand {
  if (score === null) return "UNKNOWN";
  for (const threshold of SCORING_CONFIG.bandThresholds) {
    if (score < threshold.maxExclusive) return threshold.band;
  }
  return "CRITICAL";
}

function confidenceLabel(value: number): ConfidenceLabel {
  if (value < SCORING_CONFIG.confidence.lowBelow) return "LOW";
  if (value < SCORING_CONFIG.confidence.mediumBelow) return "MEDIUM";
  return "HIGH";
}

export function scoreRisk(
  type: IocType,
  profile: ProviderProfile,
  inputs: ProviderSignal[],
): RiskAssessment {
  const weights = applicableWeights(type, profile);
  const applicableTotal = Object.values(weights).reduce((sum, weight) => sum + weight, 0);
  const byProvider = new Map(inputs.map((signal) => [signal.provider, signal]));
  const active = [...byProvider.values()].filter((signal) => weights[signal.provider] > 0);
  const availableWeight = active.reduce((sum, signal) => sum + weights[signal.provider], 0);
  const missing = (Object.keys(weights) as ProviderSignal["provider"][]).filter(
    (provider) => weights[provider] > 0 && !byProvider.has(provider),
  );

  if (active.length === 0) {
    return {
      scoringVersion: SCORING_CONFIG.versions[profile],
      profile,
      score: null,
      band: "UNKNOWN",
      verdict: "UNKNOWN",
      qualifier: null,
      confidence: null,
      confidenceLabel: "UNKNOWN",
      sourceCount: 0,
      breadthNote: "No applicable source returned scoreable evidence.",
      factors: null,
      signals: [],
      missing,
    };
  }

  const weightedMean =
    active.reduce((sum, signal) => sum + signal.value * weights[signal.provider], 0) /
    availableWeight;
  const score = Math.max(0, Math.min(100, Math.round(weightedMean * 100)));
  const coverage = applicableTotal === 0 ? 0 : availableWeight / applicableTotal;
  const agreement =
    active.length > 1
      ? Math.max(0, 1 - 0.5 * Math.abs(active[0]!.value - active[1]!.value))
      : SCORING_CONFIG.confidence.singleSourceAgreement;
  const sourceQuality =
    active.reduce(
      (sum, signal) =>
        sum + SCORING_CONFIG.sourceQuality[signal.provider] * weights[signal.provider],
      0,
    ) / availableWeight;
  const confidence = Math.max(
    0,
    Math.min(
      1,
      SCORING_CONFIG.confidence.coverageWeight * coverage +
        SCORING_CONFIG.confidence.agreementWeight * agreement +
        SCORING_CONFIG.confidence.sourceQualityWeight * sourceQuality,
    ),
  );
  let label = confidenceLabel(confidence);
  if (active.length < SCORING_CONFIG.confidence.maxLabelledSourceCount && label === "HIGH") {
    label = "MEDIUM";
  }

  const scoredSignals = active.map((signal) => ({
    ...signal,
    weight: weights[signal.provider] / availableWeight,
    contribution:
      Math.round(((100 * signal.value * weights[signal.provider]) / availableWeight) * 10) / 10,
  }));
  const band = bandFor(score);
  const qualifier = coverage < 0.5 || label === "LOW" ? "PROVISIONAL" : null;
  const breadthNote = `Evidence from ${active.length} of ${Object.values(weights).filter((weight) => weight > 0).length} applicable sources. Confidence is capped at MEDIUM below three sources.`;

  return {
    scoringVersion: SCORING_CONFIG.versions[profile],
    profile,
    score,
    band,
    verdict: band === "CLEAN" && (coverage < 0.5 || active.length === 0) ? "UNKNOWN" : band,
    qualifier,
    confidence,
    confidenceLabel: label,
    sourceCount: active.length,
    breadthNote,
    factors: { coverage, agreement, sourceQuality },
    signals: scoredSignals,
    missing,
  };
}
