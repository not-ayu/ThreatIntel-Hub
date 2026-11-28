import "dotenv/config";
import assert from "node:assert/strict";
import test from "node:test";

process.env.DATABASE_URL ??= "postgresql://test:test@127.0.0.1:5432/test";
process.env.SESSION_PASSPHRASE ??= "phase-one-test-passphrase";
process.env.SESSION_SECRET ??= "phase-one-test-signing-secret-32-bytes-minimum";

const [{ VirusTotalProvider }, { OtxProvider }, { determineInvestigationStatus }] =
  await Promise.all([
    import("../src/modules/providers/virustotal.ts"),
    import("../src/modules/providers/otx.ts"),
    import("../src/modules/investigations/status.ts"),
  ]);

async function withStubbedFetch(response, action) {
  const originalFetch = globalThis.fetch;
  globalThis.fetch = async () => response;
  try {
    return await action();
  } finally {
    globalThis.fetch = originalFetch;
  }
}

const indicators = {
  IP: { type: "IP", value: "8.8.8.8" },
  DOMAIN: { type: "DOMAIN", value: "example.com" },
  URL: { type: "URL", value: "https://example.com/path" },
  SHA256: { type: "SHA256", value: "a".repeat(64) },
};

test("429 and authorization failures become safe provider statuses", async () => {
  for (const [statusCode, expectedStatus, expectedCode] of [
    [429, "RATE_LIMITED", "PROVIDER_RATE_LIMITED"],
    [401, "PROVIDER_ERROR", "AUTH_FAILED"],
    [403, "PROVIDER_ERROR", "FORBIDDEN"],
  ]) {
    const result = await withStubbedFetch(
      new globalThis.Response("private provider error body", { status: statusCode }),
      () => new VirusTotalProvider("dummy-key").fetch(indicators.IP),
    );
    assert.equal(result.status, expectedStatus);
    assert.equal(result.errorCode, expectedCode);
    assert.deepEqual(result.signals, []);
  }
});

test("provider 5xx and malformed responses are recorded without escaping", async () => {
  const serverError = await withStubbedFetch(new globalThis.Response("", { status: 503 }), () =>
    new OtxProvider("dummy-key").fetch(indicators.DOMAIN),
  );
  assert.equal(serverError.status, "PROVIDER_ERROR");
  assert.equal(serverError.errorCode, "SERVER_ERROR");

  const malformedJson = await withStubbedFetch(
    new globalThis.Response("{not-json", { status: 200 }),
    () => new VirusTotalProvider("dummy-key").fetch(indicators.SHA256),
  );
  assert.equal(malformedJson.status, "PROVIDER_ERROR");
  assert.equal(malformedJson.errorCode, "PROVIDER_BAD_RESPONSE");

  const malformedShape = await withStubbedFetch(
    globalThis.Response.json({ data: { attributes: {} } }),
    () => new VirusTotalProvider("dummy-key").fetch(indicators.URL),
  );
  assert.equal(malformedShape.status, "PROVIDER_ERROR");
  assert.equal(malformedShape.errorCode, "PROVIDER_BAD_RESPONSE");
});

test("404 is represented as no provider data, not a clean finding", async () => {
  const result = await withStubbedFetch(new globalThis.Response("", { status: 404 }), () =>
    new OtxProvider("dummy-key").fetch(indicators.SHA256),
  );

  assert.equal(result.status, "OK_NO_DATA");
  assert.equal(result.errorCode, "NOT_FOUND");
  assert.deepEqual(result.signals, []);
});

test("investigation status is PARTIAL for one usable source and FAILED with no score", () => {
  assert.equal(determineInvestigationStatus(42, ["OK_WITH_DATA", "RATE_LIMITED"]), "PARTIAL");
  assert.equal(determineInvestigationStatus(null, ["PROVIDER_ERROR", "TIMEOUT"]), "FAILED");
  assert.equal(determineInvestigationStatus(0, ["OK_WITH_DATA", "OK_WITH_DATA"]), "COMPLETE");
});
