import assert from "node:assert/strict";
import test from "node:test";

process.env.DATABASE_URL ??= "postgresql://test:test@127.0.0.1:5432/test";
process.env.SESSION_PASSPHRASE ??= "demo-mode-test-passphrase";
process.env.SESSION_SECRET ??= "demo-mode-test-signing-secret-at-least-32-bytes";
process.env.DEMO_MODE = "true";
process.env.PROVIDER_PROFILE = "INITIAL";
delete process.env.VIRUSTOTAL_API_KEY;
delete process.env.OTX_API_KEY;
delete process.env.ABUSEIPDB_API_KEY;

const { collectEvidence } = await import("../src/modules/providers/collect.ts");
const { normalizeIoc } = await import("../src/modules/validation/ioc.ts");

test("DEMO mode returns deterministic synthetic results with all provider keys unset", async () => {
  const ioc = normalizeIoc("185.220.101.1");
  const first = await collectEvidence(ioc, "INITIAL");
  const second = await collectEvidence(ioc, "INITIAL");

  assert.deepEqual(
    first.results.map(({ provider, status, sourceMode, signals, attackIds }) => ({
      provider,
      status,
      sourceMode,
      signals: signals.map(({ key, value }) => ({ key, value })),
      attackIds,
    })),
    second.results.map(({ provider, status, sourceMode, signals, attackIds }) => ({
      provider,
      status,
      sourceMode,
      signals: signals.map(({ key, value }) => ({ key, value })),
      attackIds,
    })),
  );
  assert.deepEqual(
    first.results.map(({ provider, status, sourceMode }) => ({ provider, status, sourceMode })),
    [
      { provider: "virustotal", status: "OK_WITH_DATA", sourceMode: "DEMO" },
      { provider: "otx", status: "OK_WITH_DATA", sourceMode: "DEMO" },
    ],
  );
  assert.ok(first.signals.length > 0);
});
