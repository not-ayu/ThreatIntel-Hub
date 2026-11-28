import type { ProviderStatus } from "../providers/types.js";

export type InvestigationStatus = "COMPLETE" | "PARTIAL" | "FAILED";

export function determineInvestigationStatus(
  score: number | null,
  providerStatuses: readonly ProviderStatus[],
): InvestigationStatus {
  if (score === null) return "FAILED";
  if (providerStatuses.some((status) => status !== "OK_WITH_DATA")) return "PARTIAL";
  return "COMPLETE";
}
