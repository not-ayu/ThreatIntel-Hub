import assert from "node:assert/strict";
import test from "node:test";

const [
  { CURATED_TECHNIQUES, mapAssertedTechniques, MAX_ATTACK_MAPPINGS },
  { seedAttackTechniques },
] = await Promise.all([
  import("../src/modules/attack/techniques.ts"),
  import("../src/modules/attack/seed.ts"),
]);

test("curated Enterprise ATT&CK catalog has 20–40 complete, linked technique records", () => {
  const techniques = Object.values(CURATED_TECHNIQUES);
  assert.ok(techniques.length >= 20 && techniques.length <= 40);
  assert.equal(new Set(techniques.map((technique) => technique.id)).size, techniques.length);

  for (const technique of techniques) {
    assert.match(technique.id, /^T\d{4}$/);
    assert.ok(technique.name.length > 0);
    assert.ok(technique.tactics.length > 0);
    assert.match(
      technique.url,
      new RegExp(`^https://attack\\.mitre\\.org/techniques/${technique.id}/$`),
    );
    assert.ok(technique.description.length > 0);
  }
});

test("asserted mapping drops unknown IDs, deduplicates, caps at ten and retains provenance", () => {
  const ids = Object.keys(CURATED_TECHNIQUES);
  const assertions = [
    { id: ids[0], sourceRef: "pulse-1" },
    { id: ids[0], sourceRef: "pulse-2" },
    { id: "T9999", sourceRef: "unknown" },
    ...ids.slice(1, MAX_ATTACK_MAPPINGS + 2).map((id, index) => ({
      id,
      sourceRef: `pulse-${index + 3}`,
    })),
  ];
  const mapped = mapAssertedTechniques(assertions, "2026-11-30T00:00:00.000Z");

  assert.equal(mapped.length, MAX_ATTACK_MAPPINGS);
  assert.equal(new Set(mapped.map((mapping) => mapping.techniqueId)).size, mapped.length);
  assert.equal(mapped[0].source, "OTX_PULSE");
  assert.equal(mapped[0].sourceRef, "pulse-1");
  assert.equal(mapped[0].confidence, "LOW");
  assert.equal(mapped[0].assertedAt, "2026-11-30T00:00:00.000Z");
  assert.ok(mapped[0].tactics.length > 0);
  assert.match(mapped[0].url, /^https:\/\/attack\.mitre\.org\//);
  assert.equal(
    mapped.some((mapping) => mapping.techniqueId === "T9999"),
    false,
  );
});

test("ATT&CK database seed safely upserts and is idempotent", async () => {
  const rows = new Map();
  let upsertCalls = 0;
  const store = {
    attackTechnique: {
      async upsert({ where, create, update }) {
        upsertCalls += 1;
        rows.set(where.id, rows.has(where.id) ? { ...rows.get(where.id), ...update } : create);
      },
    },
  };

  const firstCount = await seedAttackTechniques(store);
  const firstRows = [...rows.entries()];
  const secondCount = await seedAttackTechniques(store);

  assert.equal(firstCount, Object.keys(CURATED_TECHNIQUES).length);
  assert.equal(secondCount, firstCount);
  assert.equal(rows.size, firstCount);
  assert.equal(upsertCalls, firstCount * 2);
  assert.deepEqual([...rows.entries()], firstRows);
});
