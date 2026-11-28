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

function createUsageGuard(reserve = async () => true) {
  let calls = 0;
  return {
    async reserve(...args) {
      calls += 1;
      return reserve(...args);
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
  const usage = createUsageGuard();

  const first = await fetchWithProviderCache(provider.provider, ioc, store, () => now, usage);
  const second = await fetchWithProviderCache(provider.provider, ioc, store, () => now, usage);

  assert.equal(first.status, "OK_WITH_DATA");
  assert.deepEqual(second, first);
  assert.equal(provider.calls, 1);
  assert.equal(usage.calls, 1, "a cache hit must not consume daily quota");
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
  const usage = createUsageGuard();

  const result = await fetchWithProviderCache(provider.provider, ioc, store, () => now, usage);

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
  const usage = createUsageGuard();

  await fetchWithProviderCache(provider.provider, ioc, store, () => now, usage);

  assert.equal(provider.calls, 1);
  assert.deepEqual(store.deletedIds, ["over-age-row"]);
});

test("daily usage limit blocks the external provider call", async () => {
  const now = new Date("2026-11-28T12:00:00.000Z");
  const store = createStore();
  const provider = createProvider(now);
  const usage = createUsageGuard(async () => false);

  const result = await fetchWithProviderCache(provider.provider, ioc, store, () => now, usage);

  assert.equal(result.status, "RATE_LIMITED");
  assert.equal(result.errorCode, "DAILY_LIMIT_REACHED");
  assert.equal(provider.calls, 0);
  assert.equal(store.row, null, "a blocked call must not write a cache entry");
});

test("usage guard failure blocks the provider call safely", async () => {
  const now = new Date("2026-11-28T12:00:00.000Z");
  const store = createStore();
  const provider = createProvider(now);
  const usage = createUsageGuard(async () => {
    throw new Error("database details must not escape");
  });

  const result = await fetchWithProviderCache(provider.provider, ioc, store, () => now, usage);

  assert.equal(result.status, "PROVIDER_ERROR");
  assert.equal(result.errorCode, "USAGE_GUARD_UNAVAILABLE");
  assert.equal(provider.calls, 0);
});
