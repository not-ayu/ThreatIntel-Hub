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
const [
  { fetchJson },
  { collectProviderResults },
  { scoreRisk },
  { normalizeIoc },
  { presentInvestigation },
  { normalizeVirusTotalAnalysis },
  { normalizeOtxPulses },
  { liveProviders },
] = await Promise.all([
  import("../src/modules/providers/http.ts"),
  import("../src/modules/providers/collect.ts"),
  import("../src/modules/scoring/risk.ts"),
  import("../src/modules/validation/ioc.ts"),
  import("../src/modules/investigations/service.ts"),
  import("../src/modules/providers/virustotal.ts"),
  import("../src/modules/providers/otx.ts"),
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

test("VT and OTX fixtures normalize successfully for all four IOC types", async () => {
  const inputs = [
    [
      "8.8.8.8",
      "https://www.virustotal.com/api/v3/ip_addresses/8.8.8.8",
      "https://otx.alienvault.com/api/v1/indicators/IPv4/8.8.8.8/general",
    ],
    [
      "Example.COM",
      "https://www.virustotal.com/api/v3/domains/example.com",
      "https://otx.alienvault.com/api/v1/indicators/domain/example.com/general",
    ],
    [
      "https://example.com/path",
      "https://www.virustotal.com/api/v3/urls/aHR0cHM6Ly9leGFtcGxlLmNvbS9wYXRo",
      "https://otx.alienvault.com/api/v1/indicators/url/https%3A%2F%2Fexample.com%2Fpath/general",
    ],
    [
      "a".repeat(64),
      `https://www.virustotal.com/api/v3/files/${"a".repeat(64)}`,
      `https://otx.alienvault.com/api/v1/indicators/file/${"a".repeat(64)}/general`,
    ],
  ];
  const vtFixture = {
    data: {
      attributes: {
        last_analysis_stats: { malicious: 2, suspicious: 1, harmless: 15, undetected: 32 },
        last_analysis_date: 1_700_000_000,
      },
    },
  };
  const otxFixture = {
    pulse_info: {
      count: 4,
      pulses: [
        {
          id: "pulse-123",
          name: "Example pulse",
          attack_ids: ["T1566", { id: "T1071.001" }, "bad-id"],
          modified: "2026-11-20T10:00:00Z",
        },
      ],
    },
  };

  for (const [value, expectedVtUrl, expectedOtxUrl] of inputs) {
    const ioc = normalizeIoc(value);
    let vtRequest;
    const vt = await withStubbedFetch(
      (url, options) => {
        vtRequest = { url, headers: options.headers };
        return globalThis.Response.json(vtFixture);
      },
      () => new VirusTotalProvider("dummy-vt-key").fetch(ioc),
    );
    assert.equal(vtRequest.url, expectedVtUrl);
    assert.equal(vtRequest.headers["x-apikey"], "dummy-vt-key");
    assert.equal(vt.status, "OK_WITH_DATA");
    assert.equal(vt.signals[0].key, "vt_detection_ratio");
    assert.equal(vt.signals[0].value, 0.05);

    let otxRequest;
    const otx = await withStubbedFetch(
      (url, options) => {
        otxRequest = { url, headers: options.headers };
        return globalThis.Response.json(otxFixture);
      },
      () => new OtxProvider("dummy-otx-key").fetch(ioc),
    );
    assert.equal(otxRequest.url, expectedOtxUrl);
    assert.equal(otxRequest.headers["X-OTX-API-KEY"], "dummy-otx-key");
    assert.equal(otx.status, "OK_WITH_DATA");
    assert.equal(otx.signals[0].key, "otx_pulse_pressure");
    assert.deepEqual(otx.attackIds.sort(), ["T1071.001", "T1566"]);
    assert.deepEqual(otx.attackAssertions, [
      { id: "T1566", sourceRef: "pulse-123" },
      { id: "T1071.001", sourceRef: "pulse-123" },
    ]);
  }
});

test("request timeout becomes a typed result", async () => {
  const result = await withStubbedFetch(
    (_url, { signal }) =>
      new Promise((_resolve, reject) => {
        signal.addEventListener(
          "abort",
          () => reject(Object.assign(new Error("aborted"), { name: "AbortError" })),
          { once: true },
        );
      }),
    () => fetchJson("https://provider.test/lookup", {}, 20),
  );

  assert.equal(result.ok, false);
  assert.equal(result.kind, "TIMEOUT");
  assert.equal(result.errorCode, "TIMEOUT");
});

test("one provider's 5xx failure preserves the other provider's score", async () => {
  const ioc = normalizeIoc("example.com");
  const providers = [new VirusTotalProvider("dummy-vt-key"), new OtxProvider("dummy-otx-key")];
  const collection = await withStubbedFetch(
    (url) =>
      url.startsWith("https://www.virustotal.com/")
        ? globalThis.Response.json({
            data: {
              attributes: {
                last_analysis_stats: { malicious: 2, suspicious: 1, harmless: 15, undetected: 32 },
              },
            },
          })
        : new globalThis.Response("", { status: 503 }),
    () =>
      collectProviderResults(providers, ioc, (provider, normalizedIoc) =>
        provider.fetch(normalizedIoc),
      ),
  );
  const assessment = scoreRisk(ioc.type, "INITIAL", collection.signals);

  assert.deepEqual(
    collection.results.map((result) => result.status),
    ["OK_WITH_DATA", "PROVIDER_ERROR"],
  );
  assert.equal(assessment.score, 5);
  assert.equal(
    determineInvestigationStatus(
      assessment.score,
      collection.results.map((r) => r.status),
    ),
    "PARTIAL",
  );
});

test("provider collection returns a clear failure when its total budget expires", async () => {
  const provider = new VirusTotalProvider("dummy-key");
  const collection = await collectProviderResults(
    [provider],
    normalizeIoc("example.com"),
    () => new Promise(() => {}),
    20,
  );

  assert.equal(collection.results[0].status, "PROVIDER_ERROR");
  assert.equal(collection.results[0].errorCode, "TOTAL_BUDGET_EXCEEDED");
  assert.deepEqual(collection.signals, []);
});

test("investigation API projection never includes stored raw provider payloads", () => {
  const result = presentInvestigation({
    id: "00000000-0000-4000-8000-000000000001",
    iocValue: "example.com",
    iocNormalised: "example.com",
    iocType: "DOMAIN",
    status: "COMPLETE",
    dataMode: "LIVE",
    riskScore: 5,
    riskBand: "CLEAN",
    confidence: 0.5,
    confidenceLabel: "MEDIUM",
    sourceCount: 2,
    verdict: "CLEAN",
    verdictQualifier: null,
    scoringVersion: "v0.1.0",
    attackVersion: "test",
    scoreBreakdown: {},
    missingSignals: [],
    attackMappings: [],
    createdAt: new Date("2026-11-28T00:00:00Z"),
    completedAt: new Date("2026-11-28T00:00:01Z"),
    providerResults: [
      {
        providerKey: "virustotal",
        status: "OK_WITH_DATA",
        sourceMode: "LIVE",
        latencyMs: 10,
        fetchedAt: new Date("2026-11-28T00:00:00Z"),
        errorCode: null,
        signals: [],
        attribution: "VirusTotal",
        rawPayload: { privateResponse: "must-not-escape" },
        rawExpiresAt: new Date("2026-11-29T00:00:00Z"),
      },
    ],
  });

  assert.equal("rawPayload" in result.providers[0], false);
  assert.equal("rawExpiresAt" in result.providers[0], false);
  assert.equal(JSON.stringify(result).includes("must-not-escape"), false);
});

test("pure normalizers accept the observed VT and OTX field shapes", () => {
  const vt = normalizeVirusTotalAnalysis({
    data: {
      attributes: {
        last_analysis_stats: {
          malicious: 0,
          suspicious: 0,
          undetected: 31,
          harmless: 61,
          timeout: 0,
        },
        last_analysis_date: 1795879660,
      },
    },
  });
  assert.deepEqual(vt, {
    malicious: 0,
    suspicious: 0,
    harmless: 61,
    undetected: 31,
    observedAt: new Date(1795879660 * 1000).toISOString(),
  });

  const otx = normalizeOtxPulses({
    pulse_info: {
      count: 50,
      pulses: [{ attack_ids: [], modified: "2026-11-20T10:00:00Z" }],
    },
  });
  assert.deepEqual(otx, {
    pulseCount: 50,
    attackIds: [],
    attackAssertions: [],
    observedAt: "2026-11-20T10:00:00.000Z",
  });
});

test("fallback provider capability is IP-only", () => {
  for (const value of ["8.8.8.8", "example.com", "https://example.com/", "a".repeat(64)]) {
    const ioc = normalizeIoc(value);
    const keys = liveProviders(ioc, "OTX_FALLBACK").map((provider) => provider.key);
    assert.deepEqual(keys, ioc.type === "IP" ? ["virustotal", "abuseipdb"] : ["virustotal"]);
  }
});
