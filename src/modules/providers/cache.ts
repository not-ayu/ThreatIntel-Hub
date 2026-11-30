import { Prisma } from "../../generated/prisma/client.js";
import { prisma } from "../../db/prisma.js";
import type { NormalizedIoc } from "../validation/ioc.js";
import { reserveProviderCall } from "./usage.js";
import type { ProviderResult, ThreatProvider } from "./types.js";

const HOUR_MS = 60 * 60 * 1000;
const MAX_TTL_MS = 24 * HOUR_MS;
const PROVIDER_TTL_MS: Partial<Record<ProviderResult["provider"], number>> = {
  virustotal: 12 * HOUR_MS,
  otx: 6 * HOUR_MS,
  abuseipdb: 12 * HOUR_MS,
};

const CACHEABLE_STATUSES = new Set(["OK_WITH_DATA", "OK_NO_DATA"]);
const PROVIDER_STATUSES = new Set([
  "OK_WITH_DATA",
  "OK_NO_DATA",
  "NOT_APPLICABLE",
  "NOT_CONFIGURED",
  "RATE_LIMITED",
  "TIMEOUT",
  "PROVIDER_ERROR",
]);

interface CacheRow {
  id: string;
  payload: unknown;
  fetchedAt: Date;
  expiresAt: Date;
}

export interface ProviderCacheStore {
  get(ioc: NormalizedIoc, providerKey: ProviderResult["provider"]): Promise<CacheRow | null>;
  delete(id: string): Promise<void>;
  set(
    ioc: NormalizedIoc,
    providerKey: ProviderResult["provider"],
    payload: unknown,
    fetchedAt: Date,
    expiresAt: Date,
  ): Promise<void>;
}

export interface ProviderUsageGuard {
  reserve(providerKey: ProviderResult["provider"], now: Date): Promise<boolean>;
}

const prismaCacheStore: ProviderCacheStore = {
  async get(ioc, providerKey) {
    return prisma.providerCache.findUnique({
      where: {
        iocType_iocNormalised_providerKey: {
          iocType: ioc.type,
          iocNormalised: ioc.value,
          providerKey,
        },
      },
      select: { id: true, payload: true, fetchedAt: true, expiresAt: true },
    });
  },
  async delete(id) {
    await prisma.providerCache.deleteMany({ where: { id } });
  },
  async set(ioc, providerKey, payload, fetchedAt, expiresAt) {
    await prisma.providerCache.upsert({
      where: {
        iocType_iocNormalised_providerKey: {
          iocType: ioc.type,
          iocNormalised: ioc.value,
          providerKey,
        },
      },
      create: {
        iocType: ioc.type,
        iocNormalised: ioc.value,
        providerKey,
        payload: payload as Prisma.InputJsonValue,
        fetchedAt,
        expiresAt,
      },
      update: { payload: payload as Prisma.InputJsonValue, fetchedAt, expiresAt },
    });
  },
};

const prismaUsageGuard: ProviderUsageGuard = { reserve: reserveProviderCall };

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function decodeCachedResult(
  value: unknown,
  providerKey: ProviderResult["provider"],
): ProviderResult | null {
  if (!isRecord(value)) return null;
  if (value.provider !== providerKey || value.sourceMode !== "LIVE") return null;
  if (
    typeof value.status !== "string" ||
    !PROVIDER_STATUSES.has(value.status) ||
    !CACHEABLE_STATUSES.has(value.status)
  )
    return null;
  if (typeof value.fetchedAt !== "string" || !Number.isFinite(Date.parse(value.fetchedAt)))
    return null;
  if (
    value.latencyMs !== null &&
    (typeof value.latencyMs !== "number" || !Number.isFinite(value.latencyMs))
  )
    return null;
  if (value.errorCode !== null && typeof value.errorCode !== "string") return null;
  if (!Array.isArray(value.signals) || !Array.isArray(value.attackIds)) return null;
  if (typeof value.attribution !== "string") return null;

  return value as unknown as ProviderResult;
}

async function readCache(
  store: ProviderCacheStore,
  ioc: NormalizedIoc,
  providerKey: ProviderResult["provider"],
  now: Date,
): Promise<ProviderResult | null> {
  const row = await store.get(ioc, providerKey);
  if (!row) return null;

  const hardExpiry = new Date(row.fetchedAt.getTime() + MAX_TTL_MS);
  if (row.expiresAt <= now || hardExpiry <= now) {
    await store.delete(row.id);
    return null;
  }

  const result = decodeCachedResult(row.payload, providerKey);
  if (!result) {
    await store.delete(row.id);
  }
  return result;
}

async function writeCache(
  store: ProviderCacheStore,
  ioc: NormalizedIoc,
  result: ProviderResult,
  ttlMs: number,
): Promise<void> {
  if (!CACHEABLE_STATUSES.has(result.status) || result.sourceMode !== "LIVE") return;
  if (!result.fetchedAt) return;

  const fetchedAt = new Date(result.fetchedAt);
  if (!Number.isFinite(fetchedAt.getTime())) return;

  const expiresAt = new Date(
    Math.min(fetchedAt.getTime() + ttlMs, fetchedAt.getTime() + MAX_TTL_MS),
  );
  const payload = JSON.parse(JSON.stringify(result)) as unknown;
  await store.set(ioc, result.provider, payload, fetchedAt, expiresAt);
}

/**
 * Reuse successful normalized LIVE results for the provider-specific TTL.
 * Cache data is keyed independently of investigations and contains no raw
 * provider payload. DEMO and gated providers bypass this cache.
 */
export async function fetchWithProviderCache(
  provider: ThreatProvider,
  ioc: NormalizedIoc,
  store: ProviderCacheStore = prismaCacheStore,
  clock: () => Date = () => new Date(),
  usageGuard: ProviderUsageGuard = prismaUsageGuard,
): Promise<ProviderResult> {
  const ttlMs = PROVIDER_TTL_MS[provider.key];
  if (!ttlMs) return provider.fetch(ioc);

  const now = clock();
  let cached: ProviderResult | null = null;
  try {
    cached = await readCache(store, ioc, provider.key, now);
  } catch {
    // Cache availability must not prevent the provider lookup.
  }
  if (cached) return cached;

  let reserved: boolean;
  try {
    reserved = await usageGuard.reserve(provider.key, clock());
  } catch {
    return {
      provider: provider.key,
      status: "PROVIDER_ERROR",
      sourceMode: "LIVE",
      fetchedAt: null,
      latencyMs: null,
      errorCode: "USAGE_GUARD_UNAVAILABLE",
      signals: [],
      attackIds: [],
      attribution: "Provider usage could not be checked; no request was made.",
    };
  }
  if (!reserved) {
    return {
      provider: provider.key,
      status: "RATE_LIMITED",
      sourceMode: "LIVE",
      fetchedAt: null,
      latencyMs: null,
      errorCode: "DAILY_LIMIT_REACHED",
      signals: [],
      attackIds: [],
      attribution: "The configured daily application call limit was reached; no request was made.",
    };
  }

  const result = await provider.fetch(ioc);
  try {
    await writeCache(store, ioc, result, Math.min(ttlMs, MAX_TTL_MS));
  } catch {
    // A cache write failure must not discard fresh provider evidence.
  }
  return result;
}
