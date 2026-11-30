import "dotenv/config";
import assert from "node:assert/strict";
import test from "node:test";

process.env.DATABASE_URL ??= "postgresql://test:test@127.0.0.1:5432/test";
process.env.SESSION_PASSPHRASE ??= "abuseipdb-test-passphrase";
process.env.SESSION_SECRET ??= "abuseipdb-test-signing-secret-32-bytes-minimum";

const [{ AbuseIpdbProvider, normalizeAbuseIpdbCheck }, { normalizeIoc }, { liveProviders }] =
  await Promise.all([
    import("../src/modules/providers/abuseipdb.ts"),
    import("../src/modules/validation/ioc.ts"),
    import("../src/modules/providers/collect.ts"),
  ]);

async function withStubbedFetch(response, action) {
  const originalFetch = globalThis.fetch;
  globalThis.fetch = async (...args) =>
    typeof response === "function" ? response(...args) : response;
  try {
    return await action();
  } finally {
    globalThis.fetch = originalFetch;
  }
}

test("AbuseIPDB normalizer validates the check response and retains only needed fields", () => {
  assert.deepEqual(
    normalizeAbuseIpdbCheck({
      data: {
        ipAddress: "185.220.101.1",
        abuseConfidenceScore: 72,
        totalReports: 14,
        lastReportedAt: "2026-11-29T12:00:00Z",
        isp: "not retained",
      },
    }),
    {
      ipAddress: "185.220.101.1",
      abuseConfidenceScore: 72,
      totalReports: 14,
      lastReportedAt: "2026-11-29T12:00:00.000Z",
    },
  );
  assert.equal(
    normalizeAbuseIpdbCheck({ data: { ipAddress: "8.8.8.8", abuseConfidenceScore: 101 } }),
    null,
  );
  assert.equal(normalizeAbuseIpdbCheck({ data: {} }), null);
});

test("AbuseIPDB provider requests only IP checks and normalizes the abuse score", async () => {
  let requestedUrl;
  let requestHeaders;
  const response = globalThis.Response.json({
    data: {
      ipAddress: "185.220.101.1",
      abuseConfidenceScore: 72,
      totalReports: 14,
      lastReportedAt: "2026-11-29T12:00:00Z",
    },
  });
  const result = await withStubbedFetch(
    (url, options) => {
      requestedUrl = new globalThis.URL(url);
      requestHeaders = options.headers;
      return response;
    },
    () => new AbuseIpdbProvider("dummy-key").fetch(normalizeIoc("185.220.101.1")),
  );

  assert.equal(
    requestedUrl.origin + requestedUrl.pathname,
    "https://api.abuseipdb.com/api/v2/check",
  );
  assert.equal(requestedUrl.searchParams.get("ipAddress"), "185.220.101.1");
  assert.equal(requestedUrl.searchParams.get("maxAgeInDays"), "90");
  assert.equal(requestHeaders.Key, "dummy-key");
  assert.equal(result.status, "OK_WITH_DATA");
  assert.equal(result.signals[0].key, "abuse_confidence");
  assert.equal(result.signals[0].provider, "abuseipdb");
  assert.equal(result.signals[0].value, 0.72);
  assert.deepEqual(result.attackIds, []);

  const nonIp = await new AbuseIpdbProvider("dummy-key").fetch(normalizeIoc("example.com"));
  assert.equal(nonIp.status, "NOT_APPLICABLE");
});

test("AbuseIPDB handles missing keys and failed or mismatched responses safely", async () => {
  const missingKey = await new AbuseIpdbProvider(undefined).fetch(normalizeIoc("8.8.8.8"));
  assert.equal(missingKey.status, "NOT_CONFIGURED");
  assert.equal(missingKey.errorCode, "MISSING_API_KEY");

  const mismatch = await withStubbedFetch(
    globalThis.Response.json({
      data: {
        ipAddress: "1.1.1.1",
        abuseConfidenceScore: 0,
        totalReports: 0,
        lastReportedAt: null,
      },
    }),
    () => new AbuseIpdbProvider("dummy-key").fetch(normalizeIoc("8.8.8.8")),
  );
  assert.equal(mismatch.status, "PROVIDER_ERROR");
  assert.equal(mismatch.errorCode, "PROVIDER_BAD_RESPONSE");

  const unauthorized = await withStubbedFetch(
    new globalThis.Response("private body", { status: 401 }),
    () => new AbuseIpdbProvider("dummy-key").fetch(normalizeIoc("8.8.8.8")),
  );
  assert.equal(unauthorized.status, "PROVIDER_ERROR");
  assert.equal(unauthorized.errorCode, "AUTH_FAILED");
});

test("fallback profile selects AbuseIPDB for IP and VirusTotal alone for non-IP", () => {
  assert.deepEqual(
    liveProviders(normalizeIoc("8.8.8.8"), "OTX_FALLBACK").map((provider) => provider.key),
    ["virustotal", "abuseipdb"],
  );
  for (const value of ["example.com", "https://example.com/", "a".repeat(64)]) {
    assert.deepEqual(
      liveProviders(normalizeIoc(value), "OTX_FALLBACK").map((provider) => provider.key),
      ["virustotal"],
    );
  }
});
