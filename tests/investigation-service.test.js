import assert from "node:assert/strict";
import test from "node:test";

process.env.DATABASE_URL ??= "postgresql://test:test@127.0.0.1:5432/test";
process.env.SESSION_PASSPHRASE ??= "test-passphrase-for-unit-tests";
process.env.SESSION_SECRET ??= "test-only-session-secret-at-least-32-bytes";

const { createInvestigation, deleteInvestigation, getInvestigation, listInvestigations } =
  await import("../src/modules/investigations/service.ts");

function rowFromCreate(args) {
  const data = args.data;
  const createdAt = new Date("2026-11-30T10:00:00.000Z");
  return {
    id: "investigation-1",
    iocValue: data.iocValue,
    iocNormalised: data.iocNormalised,
    iocType: data.iocType,
    status: data.status,
    dataMode: data.dataMode,
    riskScore: data.riskScore,
    riskBand: data.riskBand,
    confidence: data.confidence,
    confidenceLabel: data.confidenceLabel,
    sourceCount: data.sourceCount,
    verdict: data.verdict,
    verdictQualifier: data.verdictQualifier,
    scoringVersion: data.scoringVersion,
    attackVersion: data.attackVersion,
    scoreBreakdown: data.scoreBreakdown,
    missingSignals: data.missingSignals,
    attackMappings: data.attackMappings,
    createdAt,
    completedAt: data.completedAt,
    providerResults: data.providerResults.create.map((provider) => ({
      providerKey: provider.providerKey,
      status: provider.status,
      sourceMode: provider.sourceMode,
      latencyMs: provider.latencyMs,
      fetchedAt: provider.fetchedAt,
      errorCode: provider.errorCode,
      signals: provider.signals,
      attribution: provider.attribution,
    })),
  };
}

test("investigation create persists versioned score explanation and provider details", async () => {
  let createArgs;
  let providerCalls = 0;
  const fakeDatabase = {
    investigation: {
      async create(args) {
        createArgs = args;
        return rowFromCreate(args);
      },
    },
  };
  const fakeCollector = async () => {
    providerCalls += 1;
    return {
      signals: [
        {
          key: "detection_ratio",
          provider: "virustotal",
          value: 0.5,
          label: "5 of 10 engines flagged",
          observedAt: "2026-11-30T09:00:00.000Z",
        },
      ],
      attackAssertions: [],
      results: [
        {
          provider: "virustotal",
          status: "OK_WITH_DATA",
          sourceMode: "DEMO",
          fetchedAt: "2026-11-30T09:00:00.000Z",
          latencyMs: 5,
          errorCode: null,
          signals: [],
          attackIds: [],
          attribution: "VirusTotal",
        },
      ],
    };
  };

  const created = await createInvestigation("example.com", {
    database: fakeDatabase,
    collector: fakeCollector,
  });

  assert.equal(providerCalls, 1);
  assert.equal(createArgs.data.scoringVersion, created.scoringVersion);
  assert.equal(createArgs.data.scoreBreakdown.signals[0].key, "detection_ratio");
  assert.equal(createArgs.data.scoreBreakdown.signals[0].provider, "virustotal");
  assert.equal(createArgs.data.scoreBreakdown.signals[0].weight, 1);
  assert.equal(typeof createArgs.data.scoreBreakdown.signals[0].contribution, "number");
  assert.equal(createArgs.data.providerResults.create[0].providerKey, "virustotal");
});

test("history queries newest first and detail reopens without collecting evidence", async () => {
  const older = {
    id: "older",
    iocValue: "example.net",
    iocNormalised: "example.net",
    iocType: "DOMAIN",
    status: "COMPLETE",
    dataMode: "DEMO",
    riskScore: 0,
    riskBand: "CLEAN",
    confidence: 0.6,
    confidenceLabel: "MEDIUM",
    sourceCount: 1,
    verdict: "CLEAN",
    verdictQualifier: null,
    scoringVersion: "v0.1.0",
    attackVersion: "enterprise-17.1-curated",
    scoreBreakdown: { signals: [] },
    missingSignals: [],
    attackMappings: [],
    createdAt: new Date("2026-11-29T10:00:00.000Z"),
    completedAt: null,
    providerResults: [
      {
        providerKey: "virustotal",
        status: "OK_WITH_DATA",
        sourceMode: "DEMO",
        latencyMs: 4,
        fetchedAt: new Date("2026-11-29T10:00:00.000Z"),
        errorCode: null,
        signals: [],
        attribution: "VirusTotal",
      },
    ],
  };
  const newer = { ...older, id: "newer", createdAt: new Date("2026-11-30T10:00:00.000Z") };
  let query;
  const fakeDatabase = {
    investigation: {
      async findMany(args) {
        query = args;
        return [newer, older];
      },
      async findUnique() {
        return newer;
      },
    },
  };
  const history = await listInvestigations({ limit: 50 }, fakeDatabase);
  const reopened = await getInvestigation("newer", fakeDatabase);

  assert.deepEqual(query.orderBy, { createdAt: "desc" });
  assert.deepEqual(
    history.map((item) => item.id),
    ["newer", "older"],
  );
  assert.equal(history[0].ioc.value, "example.net");
  assert.equal(history[0].ioc.normalised, "example.net");
  assert.equal(history[0].ioc.type, "DOMAIN");
  assert.equal(history[0].status, "COMPLETE");
  assert.equal(history[0].score, 0);
  assert.equal(history[0].band, "CLEAN");
  assert.equal(history[0].confidenceLabel, "MEDIUM");
  assert.equal(history[0].dataMode, "DEMO");
  assert.deepEqual(history[0].breakdown.signals, []);
  assert.deepEqual(history[0].missing, []);
  assert.equal(history[0].providers[0].key, "virustotal");
  assert.equal(history[0].providers[0].status, "OK_WITH_DATA");
  assert.deepEqual(history[0].attackMappings, []);
  assert.deepEqual(reopened, history[0]);
});

test("delete removes investigation with cascading results and creates IOC-free tombstone", async () => {
  let deleteArgs;
  let auditArgs;
  let transactionOperations;
  const fakeDatabase = {
    investigation: {
      async findUnique() {
        return { id: "investigation-1" };
      },
      delete(args) {
        deleteArgs = args;
        return Promise.resolve({ id: args.where.id });
      },
    },
    auditEvent: {
      create(args) {
        auditArgs = args;
        return Promise.resolve({ id: "audit-1" });
      },
    },
    async $transaction(operations) {
      transactionOperations = operations;
      return Promise.all(operations);
    },
  };

  await deleteInvestigation("investigation-1", fakeDatabase);

  assert.deepEqual(deleteArgs, { where: { id: "investigation-1" } });
  assert.equal(transactionOperations.length, 2);
  assert.equal(auditArgs.data.action, "INVESTIGATION_DELETED");
  assert.equal(auditArgs.data.targetId, "investigation-1");
  assert.equal(JSON.stringify(auditArgs.data).includes("iocValue"), false);
  assert.equal(JSON.stringify(auditArgs.data).includes("example.com"), false);
});
