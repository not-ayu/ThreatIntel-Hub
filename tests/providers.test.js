import "dotenv/config";
import assert from "node:assert/strict";
import test from "node:test";
import { normalizeIoc } from "../src/modules/validation/ioc.ts";

process.env.DATABASE_URL ??= "postgresql://test:test@127.0.0.1:5432/test";
process.env.SESSION_PASSPHRASE ??= "phase-one-test-passphrase";
process.env.SESSION_SECRET ??= "phase-one-test-signing-secret-32-bytes-minimum";
const { collectDemoEvidence } = await import("../src/modules/providers/collect.ts");

test("DEMO provider fixtures are deterministic and label their source", async () => {
  const ioc = normalizeIoc("185.220.101.1");
  const first = await collectDemoEvidence(ioc, "INITIAL");
  const second = await collectDemoEvidence(ioc, "INITIAL");

  assert.deepEqual(
    first.results.map((result) => result.provider),
    ["virustotal", "otx"],
  );
  assert.deepEqual(
    first.signals.map(({ provider, value }) => [provider, value]),
    [
      ["virustotal", 0.72],
      ["otx", 0.65],
    ],
  );
  assert.deepEqual(
    first.signals.map(({ provider, value }) => [provider, value]),
    second.signals.map(({ provider, value }) => [provider, value]),
  );
  assert.deepEqual(first.attackIds.sort(), ["T1071", "T1566"]);
  assert.ok(first.results.every((result) => result.sourceMode === "DEMO"));
});
