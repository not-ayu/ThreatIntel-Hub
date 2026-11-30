import { Prisma } from "../../generated/prisma/client.js";
import { env } from "../../config/env.js";
import { prisma } from "../../db/prisma.js";
import { mapAssertedTechniques, ATTACK_VERSION } from "../attack/techniques.js";
import { collectEvidence } from "../providers/collect.js";
import { scoreRisk } from "../scoring/risk.js";
import { normalizeIoc } from "../validation/ioc.js";
import { determineInvestigationStatus } from "./status.js";
import type { ProviderProfile } from "../scoring/risk.js";

export const providerProfile: ProviderProfile = env.PROVIDER_PROFILE;

export class InvestigationNotFoundError extends Error {
  constructor() {
    super("Investigation was not found.");
    this.name = "InvestigationNotFoundError";
  }
}

function toJson(value: unknown): Prisma.InputJsonValue {
  return JSON.parse(JSON.stringify(value)) as Prisma.InputJsonValue;
}

export async function createInvestigation(
  rawIoc: string,
  dependencies: { database?: typeof prisma; collector?: typeof collectEvidence } = {},
) {
  const database = dependencies.database ?? prisma;
  const collector = dependencies.collector ?? collectEvidence;
  const ioc = normalizeIoc(rawIoc);
  const collection = await collector(ioc, providerProfile);
  const assessment = scoreRisk(ioc.type, providerProfile, collection.signals);
  const assertedAt = new Date().toISOString();
  const attackMappings =
    providerProfile === "INITIAL"
      ? mapAssertedTechniques(collection.attackAssertions, assertedAt)
      : [];
  const status = determineInvestigationStatus(
    assessment.score,
    collection.results.map((result) => result.status),
  );

  const saved = await database.investigation.create({
    data: {
      iocValue: rawIoc.trim(),
      iocNormalised: ioc.value,
      iocType: ioc.type,
      status,
      dataMode: env.DEMO_MODE ? "DEMO" : "LIVE",
      riskScore: assessment.score,
      riskBand: assessment.band,
      confidence: assessment.confidence,
      confidenceLabel: assessment.confidenceLabel,
      sourceCount: assessment.sourceCount,
      verdict: assessment.verdict,
      verdictQualifier: assessment.qualifier,
      scoringVersion: assessment.scoringVersion,
      attackVersion: ATTACK_VERSION,
      scoreBreakdown: toJson(assessment),
      missingSignals: toJson(assessment.missing),
      attackMappings: toJson(attackMappings),
      completedAt: new Date(),
      providerResults: {
        create: collection.results.map((result) => ({
          providerKey: result.provider,
          status: result.status,
          sourceMode: result.sourceMode,
          latencyMs: result.latencyMs,
          fetchedAt: result.fetchedAt ? new Date(result.fetchedAt) : null,
          errorCode: result.errorCode,
          signals: toJson(result.signals),
          attribution: result.attribution,
        })),
      },
    },
    include: { providerResults: true },
  });
  return presentInvestigation(saved, attackMappings);
}

export function presentInvestigation(
  row: {
    id: string;
    iocValue: string;
    iocNormalised: string;
    iocType: string;
    status: string;
    dataMode: string;
    riskScore: number | null;
    riskBand: string | null;
    confidence: number | null;
    confidenceLabel: string | null;
    sourceCount: number;
    verdict: string;
    verdictQualifier: string | null;
    scoringVersion: string;
    attackVersion: string;
    scoreBreakdown: Prisma.JsonValue | null;
    missingSignals: Prisma.JsonValue;
    attackMappings: Prisma.JsonValue;
    createdAt: Date;
    completedAt: Date | null;
    providerResults: Array<{
      providerKey: string;
      status: string;
      sourceMode: string;
      latencyMs: number | null;
      fetchedAt: Date | null;
      errorCode: string | null;
      signals: Prisma.JsonValue;
      attribution: string;
      rawPayload?: Prisma.JsonValue | null;
      rawExpiresAt?: Date | null;
    }>;
  },
  attackMappings?: unknown,
) {
  return {
    id: row.id,
    ioc: { value: row.iocValue, normalised: row.iocNormalised, type: row.iocType },
    status: row.status,
    dataMode: row.dataMode,
    score: row.riskScore,
    band: row.riskBand,
    verdict: row.verdict,
    qualifier: row.verdictQualifier,
    confidence: row.confidence,
    confidenceLabel: row.confidenceLabel,
    sourceCount: row.sourceCount,
    scoringVersion: row.scoringVersion,
    attackVersion: row.attackVersion,
    breakdown: row.scoreBreakdown,
    missing: row.missingSignals,
    attackMappings: attackMappings ?? row.attackMappings,
    createdAt: row.createdAt.toISOString(),
    completedAt: row.completedAt?.toISOString() ?? null,
    providers: row.providerResults.map((result) => ({
      key: result.providerKey,
      status: result.status,
      sourceMode: result.sourceMode,
      latencyMs: result.latencyMs,
      fetchedAt: result.fetchedAt?.toISOString() ?? null,
      errorCode: result.errorCode,
      signals: result.signals,
      attribution: result.attribution,
    })),
  };
}

export async function listInvestigations(
  options: { q?: string; limit: number; cursor?: string },
  database: typeof prisma = prisma,
) {
  const rows = await database.investigation.findMany({
    ...(options.q
      ? { where: { iocNormalised: { contains: options.q.trim().toLowerCase() } } }
      : {}),
    orderBy: { createdAt: "desc" },
    take: options.limit,
    ...(options.cursor ? { skip: 1, cursor: { id: options.cursor } } : {}),
    include: { providerResults: true },
  });
  type InvestigationWithResults = Prisma.InvestigationGetPayload<{
    include: { providerResults: true };
  }>;
  return rows.map((row: InvestigationWithResults) => presentInvestigation(row));
}

export async function getInvestigation(id: string, database: typeof prisma = prisma) {
  const row = await database.investigation.findUnique({
    where: { id },
    include: { providerResults: true },
  });
  if (!row) throw new InvestigationNotFoundError();
  return presentInvestigation(row);
}

export async function deleteInvestigation(
  id: string,
  database: typeof prisma = prisma,
): Promise<void> {
  const row = await database.investigation.findUnique({ where: { id }, select: { id: true } });
  if (!row) throw new InvestigationNotFoundError();
  await database.$transaction([
    database.investigation.delete({ where: { id } }),
    database.auditEvent.create({
      data: {
        action: "INVESTIGATION_DELETED",
        targetType: "INVESTIGATION",
        targetId: id,
        metadata: toJson({ actorType: "SINGLE_PRINCIPAL" }),
      },
    }),
  ]);
}
