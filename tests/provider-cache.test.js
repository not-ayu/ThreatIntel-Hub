import "dotenv/config";
import assert from "node:assert/strict";
import test from "node:test";
import { normalizeIoc } from "../src/modules/validation/ioc.ts";

process.env.DATABASE_URL ??= "postgresql://test:test@127.0.0.1:5432/test";
process.env.SESSION_PASSPHRASE ??= "phase-one-test-passphrase";
process.env.SESSION_SECRET ??= "phase-one-test-signing-secret-32-bytes-minimum";

const { fetchWithProviderCache } = await import("../src/modules/providers/cache.ts");
const ioc = normalizeIoc("example.com");

function createStore(initialRow = null) {
  let row = initialRow;
  const deletedIds = [];

  return {
    deletedIds,
    async get() {
      return row;
    },
    async delete(id) {
      deletedIds.push(id);
      row = null;
    },
    async set(_ioc, providerKey, payload, fetchedAt, expiresAt) {
      row = { id: "cache-row", payload, fetchedAt, expiresAt, providerKey };
    },
    get row() {
      return row;
    },
  };
}

function createProvider(now, resultStatus = "OK_WITH_DATA") {
  let calls = 0;
  return {
    provider: {
      key: "virustotal",
      supports: () => true,
      async fetch() {
        calls += 1;
        return {
          provider: "virustotal",
          status: resultStatus,
          sourceMode: "LIVE",
          fetchedAt: now.toISOString(),
          latencyMs: 17,
          errorCode: null,
          signals: [],
          attackIds: [],
          attribution: "VirusTotal",
        };
      },
    },
    get calls() {
      return calls;
    },
  };
}

test("successful LIVE result is cached and a hit avoids another provider call", async () => {
  const now = new Date("2026-11-28T12:00:00.000Z");
  const store = createStore();
  const provider = createProvider(now);

  const first = await fetchWithProviderCache(provider.provider, ioc, store, () => now);
  const second = await fetchWithProviderCache(provider.provider, ioc, store, () => now);

  assert.equal(first.status, "OK_WITH_DATA");
  assert.deepEqual(second, first);
  assert.equal(provider.calls, 1);
  assert.equal(store.row.expiresAt.toISOString(), "2026-11-29T00:00:00.000Z");
});

test("expired cache entry is removed and triggers a fresh provider call", async () => {
  const now = new Date("2026-11-28T12:00:00.000Z");
  const store = createStore({
    id: "expired-row",
    payload: {},
    fetchedAt: new Date("2026-11-28T05:00:00.000Z"),
    expiresAt: new Date("2026-11-28T11:00:00.000Z"),
  });
  const provider = createProvider(now);

  const result = await fetchWithProviderCache(provider.provider, ioc, store, () => now);

  assert.equal(result.status, "OK_WITH_DATA");
  assert.equal(provider.calls, 1);
  assert.deepEqual(store.deletedIds, ["expired-row"]);
  assert.equal(store.row.expiresAt.toISOString(), "2026-11-29T00:00:00.000Z");
});

test("24-hour hard maximum rejects an entry even if its stored expiry is later", async () => {
  const now = new Date("2026-11-28T12:00:00.000Z");
  const store = createStore({
    id: "over-age-row",
    payload: {},
    fetchedAt: new Date("2026-11-27T11:59:59.000Z"),
    expiresAt: new Date("2026-11-29T12:00:00.000Z"),
  });
  const provider = createProvider(now);

  await fetchWithProviderCache(provider.provider, ioc, store, () => now);

  assert.equal(provider.calls, 1);
  assert.deepEqual(store.deletedIds, ["over-age-row"]);
});
