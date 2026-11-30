import assert from "node:assert/strict";
import test from "node:test";

const { scoreRisk } = await import("../src/modules/scoring/risk.ts");
const { SCORING_CONFIG } = await import("../src/modules/scoring/constants.ts");

function signal(provider, value, key = `${provider}_signal`) {
  return {
    key,
    provider,
    value,
    label: `${provider} signal`,
    observedAt: "2026-11-30T00:00:00.000Z",
  };
}

test("approved scoring weights and quality values live in one config module", () => {
  assert.deepEqual(SCORING_CONFIG.weights.INITIAL, {
    virustotal: 0.6,
    otx: 0.4,
    abuseipdb: 0,
  });
  assert.deepEqual(SCORING_CONFIG.sourceQuality, {
    virustotal: 0.9,
    otx: 0.6,
    abuseipdb: 0.8,
  });
});

test("a one-signal score renormalizes its weight to 1 and records the missing source", () => {
  const result = scoreRisk("IP", "INITIAL", [signal("otx", 0.2)]);

  assert.equal(result.score, 20);
  assert.equal(result.signals[0].weight, 1);
  assert.equal(result.signals[0].contribution, 20);
  assert.deepEqual(result.missing, ["virustotal"]);
  assert.equal(result.factors.coverage, 0.4);
  assert.equal(result.qualifier, "PROVISIONAL");
});

test("no available signals produce UNKNOWN with a null score", () => {
  const result = scoreRisk("DOMAIN", "INITIAL", []);

  assert.equal(result.score, null);
  assert.equal(result.band, "UNKNOWN");
  assert.equal(result.verdict, "UNKNOWN");
  assert.equal(result.confidence, null);
  assert.deepEqual(result.missing, ["virustotal", "otx"]);
});

test("risk band boundaries include the lower edge and exclude the upper edge", () => {
  const cases = [
    [19, "CLEAN"],
    [20, "LOW_RISK"],
    [39, "LOW_RISK"],
    [40, "SUSPICIOUS"],
    [59, "SUSPICIOUS"],
    [60, "HIGH_RISK"],
    [79, "HIGH_RISK"],
    [80, "CRITICAL"],
  ];

  for (const [score, band] of cases) {
    const result = scoreRisk("IP", "INITIAL", [signal("virustotal", score / 100)]);
    assert.equal(result.score, score);
    assert.equal(result.band, band);
    assert.equal(result.verdict, band);
  }
});

test("confidence uses coverage, agreement, and source quality, then caps at MEDIUM", () => {
  const result = scoreRisk("IP", "INITIAL", [signal("virustotal", 0.2), signal("otx", 0.4)]);

  assert.equal(result.factors.coverage, 1);
  assert.equal(result.factors.agreement, 0.9);
  assert.equal(result.factors.sourceQuality, 0.78);
  assert.ok(Math.abs(result.confidence - 0.926) < Number.EPSILON * 4);
  assert.equal(result.confidenceLabel, "MEDIUM");
  assert.match(result.breadthNote, /2 of 2 applicable sources/);
});

test("a CLEAN result requires at least half the applicable weight", () => {
  const lowCoverage = scoreRisk("IP", "INITIAL", [signal("otx", 0.1)]);
  const sufficientCoverage = scoreRisk("IP", "INITIAL", [signal("virustotal", 0.1)]);

  assert.equal(lowCoverage.score, 10);
  assert.equal(lowCoverage.band, "CLEAN");
  assert.equal(lowCoverage.verdict, "UNKNOWN");
  assert.equal(lowCoverage.qualifier, "PROVISIONAL");
  assert.equal(sufficientCoverage.verdict, "CLEAN");
});

test("fallback profile uses AbuseIPDB only for IPs and renormalizes VT for other types", () => {
  const ip = scoreRisk("IP", "OTX_FALLBACK", [signal("virustotal", 0.2), signal("abuseipdb", 0.8)]);
  const domain = scoreRisk("DOMAIN", "OTX_FALLBACK", [signal("virustotal", 0.3)]);

  assert.equal(ip.score, 44);
  assert.equal(ip.scoringVersion, "v0.1.1-fallback");
  assert.deepEqual(ip.missing, []);
  assert.equal(domain.score, 30);
  assert.equal(domain.signals[0].weight, 1);
  assert.equal(domain.factors.coverage, 1);
  assert.deepEqual(domain.missing, []);
});

test("explanation values retain provenance and contributions sum within rounding", () => {
  const result = scoreRisk("DOMAIN", "INITIAL", [
    signal("virustotal", 0.201, "vt_detection_ratio"),
    signal("otx", 0.301, "otx_pulse_pressure"),
  ]);
  const contributionSum = result.signals.reduce((sum, item) => sum + item.contribution, 0);

  assert.equal(result.scoringVersion, "v0.1.0");
  assert.deepEqual(
    result.signals.map(({ key, provider, weight }) => ({ key, provider, weight })),
    [
      { key: "vt_detection_ratio", provider: "virustotal", weight: 0.6 },
      { key: "otx_pulse_pressure", provider: "otx", weight: 0.4 },
    ],
  );
  assert.ok(Math.abs(contributionSum - result.score) <= 0.100001);
});

test("identical inputs produce identical assessments", () => {
  const inputs = [signal("virustotal", 0.21), signal("otx", 0.3)];

  assert.deepEqual(scoreRisk("URL", "INITIAL", inputs), scoreRisk("URL", "INITIAL", inputs));
});
