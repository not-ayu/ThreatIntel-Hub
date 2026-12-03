import { z } from "zod";

const schema = z.object({
  NODE_ENV: z.enum(["development", "test", "production"]).default("development"),
  PORT: z.coerce.number().int().min(1).max(65_535).default(3000),
  HOST: z.string().default("127.0.0.1"),
  APP_ORIGIN: z.string().url().default("http://127.0.0.1:3000"),
  DATABASE_URL: z.string().min(1),
  SESSION_PASSPHRASE: z.string().min(16),
  SESSION_SECRET: z.string().min(32),
  LOGIN_RATE_LIMIT_MAX: z.coerce.number().int().min(1).max(5).default(5),
  PROVIDER_PROFILE: z.enum(["INITIAL", "OTX_FALLBACK"]).default("INITIAL"),
  DEMO_MODE: z
    .enum(["true", "false"])
    .default("true")
    .transform((value) => value === "true"),
  VIRUSTOTAL_API_KEY: z.string().optional(),
  OTX_API_KEY: z.string().optional(),
  ABUSEIPDB_API_KEY: z.string().optional(),
  VIRUSTOTAL_DAILY_REQUEST_LIMIT: z.coerce.number().int().min(1).max(2_147_483_647).default(400),
  OTX_DAILY_REQUEST_LIMIT: z.coerce.number().int().min(1).max(2_147_483_647).default(100),
  ABUSEIPDB_DAILY_REQUEST_LIMIT: z.coerce.number().int().min(1).max(2_147_483_647).default(100),
});

const parsed = schema.safeParse(process.env);

if (!parsed.success) {
  const fields = parsed.error.issues.map((issue) => issue.path.join(".")).join(", ");
  throw new Error(`Invalid environment configuration. Check: ${fields}`);
}

export const env = parsed.data;
