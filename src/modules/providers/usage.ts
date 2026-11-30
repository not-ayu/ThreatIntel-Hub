import { Prisma } from "../../generated/prisma/client.js";
import { env } from "../../config/env.js";
import { prisma } from "../../db/prisma.js";
import type { ProviderResult } from "./types.js";

type MeteredProvider = "virustotal" | "otx" | "abuseipdb";

const DAILY_LIMITS: Record<MeteredProvider, number> = {
  virustotal: env.VIRUSTOTAL_DAILY_REQUEST_LIMIT,
  otx: env.OTX_DAILY_REQUEST_LIMIT,
  abuseipdb: env.ABUSEIPDB_DAILY_REQUEST_LIMIT,
};

/**
 * Atomically reserve one external provider call in the current UTC day.
 * Returning false means the configured application safety limit was reached.
 */
export async function reserveProviderCall(
  providerKey: ProviderResult["provider"],
  now: Date,
): Promise<boolean> {
  if (providerKey !== "virustotal" && providerKey !== "otx" && providerKey !== "abuseipdb")
    return true;
  const limit = DAILY_LIMITS[providerKey];

  const rows = await prisma.$queryRaw<Array<{ used: number }>>(Prisma.sql`
    INSERT INTO provider_usage (provider_key, window_type, window_start, used, "limit")
    VALUES (
      ${providerKey},
      'DAILY',
      date_trunc('day', ${now}::timestamptz AT TIME ZONE 'UTC') AT TIME ZONE 'UTC',
      1,
      ${limit}
    )
    ON CONFLICT (provider_key, window_type, window_start)
    DO UPDATE SET
      used = provider_usage.used + 1,
      "limit" = EXCLUDED."limit"
    WHERE provider_usage.used < EXCLUDED."limit"
    RETURNING used
  `);

  return rows.length === 1;
}
