import assert from "node:assert/strict";
import test from "node:test";

process.env.DATABASE_URL ??= "postgresql://test:test@127.0.0.1:5432/test";
process.env.SESSION_PASSPHRASE ??= "live-mode-test-passphrase";
process.env.SESSION_SECRET ??= "live-mode-test-signing-secret-32-bytes";
process.env.DEMO_MODE = "false";
process.env.PROVIDER_PROFILE = "INITIAL";
delete process.env.VIRUSTOTAL_API_KEY;
delete process.env.OTX_API_KEY;
delete process.env.ABUSEIPDB_API_KEY;

const { collectEvidence } = await import("../src/modules/providers/collect.ts");
const { normalizeIoc } = await import("../src/modules/validation/ioc.ts");

test("LIVE mode with unavailable usage guard fails safely and never substitutes DEMO data", async () => {
  const result = await collectEvidence(normalizeIoc("example.com"), "INITIAL");

  assert.deepEqual(
    result.results.map(({ provider, status, errorCode, sourceMode }) => ({
      provider,
      status,
      errorCode,
      sourceMode,
    })),
    [
      {
        provider: "virustotal",
        status: "PROVIDER_ERROR",
        errorCode: "USAGE_GUARD_UNAVAILABLE",
        sourceMode: "LIVE",
      },
      {
        provider: "otx",
        status: "PROVIDER_ERROR",
        errorCode: "USAGE_GUARD_UNAVAILABLE",
        sourceMode: "LIVE",
      },
    ],
  );
  assert.deepEqual(result.signals, []);
  assert.deepEqual(result.attackIds, []);
  assert.ok(result.results.every((provider) => provider.sourceMode !== "DEMO"));
});
