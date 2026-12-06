import "dotenv/config";
import assert from "node:assert/strict";
import test from "node:test";

// Give these in-process tests dummy configuration. They use Fastify inject and
// never open a database connection or make provider requests.
process.env.DATABASE_URL = "postgresql://test:test@127.0.0.1:5432/test";
process.env.SESSION_PASSPHRASE = "phase-one-test-passphrase";
process.env.SESSION_SECRET = "phase-one-test-signing-secret-32-bytes-minimum";
process.env.APP_ORIGIN = "https://threatintel.test";
process.env.NODE_ENV = "test";
process.env.DEMO_MODE = "true";
process.env.LOGIN_RATE_LIMIT_MAX = "5";
delete process.env.VIRUSTOTAL_API_KEY;
delete process.env.OTX_API_KEY;

const { env } = await import("../src/config/env.ts");
const { buildApp } = await import("../src/app.ts");

test("anonymous investigation routes return safe Problem Details errors", async (t) => {
  const app = await buildApp();
  t.after(() => app.close());

  const requests = [
    { method: "GET", url: "/api/investigations?limit=1" },
    { method: "GET", url: "/api/investigations/00000000-0000-4000-8000-000000000000" },
    { method: "DELETE", url: "/api/investigations/00000000-0000-4000-8000-000000000000" },
    { method: "POST", url: "/api/investigations", payload: { ioc: "example.com" } },
    { method: "POST", url: "/api/auth/logout" },
    { method: "GET", url: "/api/techniques" },
  ];

  for (const request of requests) {
    const response = await app.inject(request);
    assert.equal(response.statusCode, 401);
    assert.match(response.headers["content-type"], /^application\/problem\+json/);
    const body = response.json();
    assert.equal(body.code, "UNAUTHENTICATED");
    assert.equal(body.status, 401);
    assert.equal("stack" in body, false);
  }
});

test("login issues a signed session cookie with the required safeguards", async (t) => {
  const app = await buildApp();
  t.after(() => app.close());

  const response = await app.inject({
    method: "POST",
    url: "/api/auth/login",
    headers: { origin: env.APP_ORIGIN },
    payload: { passphrase: env.SESSION_PASSPHRASE },
  });

  assert.equal(response.statusCode, 200);
  const cookie = response.headers["set-cookie"];
  assert.equal(typeof cookie, "string");
  assert.match(cookie, /HttpOnly/i);
  assert.match(cookie, /Secure/i);
  assert.match(cookie, /SameSite=Lax/i);
  assert.match(cookie, /Expires=/i);
  assert.doesNotMatch(cookie, /example\.com|api.?key|payload/i);

  const expiryText = cookie.match(/Expires=([^;]+)/i)?.[1];
  assert.ok(expiryText);
  const remainingSeconds = (Date.parse(expiryText) - Date.now()) / 1000;
  assert.ok(remainingSeconds > 6 * 24 * 60 * 60 && remainingSeconds <= 7 * 24 * 60 * 60);

  const cookiePair = cookie.split(";")[0];
  const session = await app.inject({
    method: "GET",
    url: "/api/auth/session",
    headers: { cookie: cookiePair },
  });
  assert.deepEqual(session.json(), { authenticated: true });
});

test("same-origin guard returns a safe 403 Problem Details response", async (t) => {
  const app = await buildApp();
  t.after(() => app.close());

  const response = await app.inject({
    method: "POST",
    url: "/api/auth/login",
    payload: { passphrase: "phase-one-test-passphrase" },
  });

  assert.equal(response.statusCode, 403);
  assert.match(response.headers["content-type"], /^application\/problem\+json/);
  assert.equal(response.json().code, "ORIGIN_REJECTED");

  const login = await app.inject({
    method: "POST",
    url: "/api/auth/login",
    headers: { origin: env.APP_ORIGIN },
    payload: { passphrase: env.SESSION_PASSPHRASE },
  });
  const cookie = login.headers["set-cookie"].split(";")[0];
  const csrfRejected = await app.inject({
    method: "POST",
    url: "/api/investigations",
    headers: { cookie },
    payload: { ioc: "example.com" },
  });
  assert.equal(csrfRejected.statusCode, 403);
  assert.equal(csrfRejected.json().code, "ORIGIN_REJECTED");
});

test("security headers are present and unknown routes return safe errors", async (t) => {
  const app = await buildApp();
  t.after(() => app.close());

  const health = await app.inject({ method: "GET", url: "/health" });
  assert.match(health.headers["content-security-policy"], /default-src 'self'/);
  assert.match(health.headers["content-security-policy"], /frame-ancestors 'none'/);
  assert.equal(health.headers["x-content-type-options"], "nosniff");
  assert.equal(health.headers["x-frame-options"], "SAMEORIGIN");
  assert.equal(health.headers["referrer-policy"], "no-referrer");

  const missing = await app.inject({ method: "GET", url: "/does-not-exist" });
  assert.equal(missing.statusCode, 404);
  assert.match(missing.headers["content-type"], /^application\/problem\+json/);
  assert.equal("stack" in missing.json(), false);
});

test("login rate limit allows five failures and blocks the sixth", async (t) => {
  const app = await buildApp();
  t.after(() => app.close());
  const request = {
    method: "POST",
    url: "/api/auth/login",
    headers: { origin: env.APP_ORIGIN },
    payload: { passphrase: "wrong-passphrase" },
  };

  for (let attempt = 0; attempt < 5; attempt += 1) {
    assert.equal((await app.inject(request)).statusCode, 401);
  }

  const blocked = await app.inject(request);
  assert.equal(blocked.statusCode, 429);
  assert.match(blocked.headers["retry-after"], /^\d+$/);
  assert.ok(Number(blocked.headers["retry-after"]) > 0);
  assert.match(blocked.headers["content-type"], /^application\/problem\+json/);
  assert.equal(blocked.json().code, "RATE_LIMITED");
  assert.equal(typeof blocked.json().message, "string");
});

test("authenticated investigation routes create, list, reopen, and delete without provider calls", async (t) => {
  const id = "a3d53d0f-3ad8-4a33-9e18-250d3e7f9ad0";
  let deleted = false;
  let submittedIoc;
  let listedQuery;
  const saved = { id, ioc: { value: "example.com", normalised: "example.com", type: "DOMAIN" } };
  const app = await buildApp({
    async createInvestigation(ioc) {
      submittedIoc = ioc;
      deleted = false;
      return saved;
    },
    async listInvestigations(query) {
      listedQuery = query;
      return deleted ? [] : [saved];
    },
    async getInvestigation(requestedId) {
      if (requestedId !== id || deleted) {
        const { InvestigationNotFoundError } =
          await import("../src/modules/investigations/service.ts");
        throw new InvestigationNotFoundError();
      }
      return saved;
    },
    async deleteInvestigation(requestedId) {
      if (requestedId !== id || deleted) {
        const { InvestigationNotFoundError } =
          await import("../src/modules/investigations/service.ts");
        throw new InvestigationNotFoundError();
      }
      deleted = true;
    },
  });
  t.after(() => app.close());

  const login = await app.inject({
    method: "POST",
    url: "/api/auth/login",
    headers: { origin: env.APP_ORIGIN },
    payload: { passphrase: env.SESSION_PASSPHRASE },
  });
  const sessionCookie = login.headers["set-cookie"].split(";")[0];
  const headers = { cookie: sessionCookie, origin: env.APP_ORIGIN };

  const created = await app.inject({
    method: "POST",
    url: "/api/investigations",
    headers,
    payload: { ioc: "example.com" },
  });
  assert.equal(created.statusCode, 201);
  assert.equal(submittedIoc, "example.com");
  assert.deepEqual(created.json(), saved);

  const history = await app.inject({
    method: "GET",
    url: "/api/investigations?limit=10&q=example",
    headers,
  });
  assert.equal(history.statusCode, 200);
  assert.deepEqual(history.json().items, [saved]);
  assert.equal(listedQuery.limit, 10);
  assert.equal(listedQuery.q, "example");

  const reopened = await app.inject({ method: "GET", url: `/api/investigations/${id}`, headers });
  assert.equal(reopened.statusCode, 200);
  assert.deepEqual(reopened.json(), saved);

  const removed = await app.inject({
    method: "DELETE",
    url: `/api/investigations/${id}`,
    headers,
  });
  assert.equal(removed.statusCode, 204);
  const afterDelete = await app.inject({
    method: "GET",
    url: `/api/investigations/${id}`,
    headers,
  });
  assert.equal(afterDelete.statusCode, 404);
  const refreshedHistory = await app.inject({
    method: "GET",
    url: "/api/investigations?limit=10",
    headers,
  });
  assert.deepEqual(refreshedHistory.json().items, []);
});

test("authenticated investigation routes return safe errors for invalid requests", async (t) => {
  const app = await buildApp({
    async createInvestigation() {
      throw new Error("unexpected create call");
    },
    async getInvestigation() {
      throw new Error("unexpected detail call");
    },
    async listInvestigations() {
      throw new Error("unexpected history call");
    },
    async deleteInvestigation() {
      throw new Error("unexpected delete call");
    },
  });
  t.after(() => app.close());

  const login = await app.inject({
    method: "POST",
    url: "/api/auth/login",
    headers: { origin: env.APP_ORIGIN },
    payload: { passphrase: env.SESSION_PASSPHRASE },
  });
  const headers = {
    cookie: login.headers["set-cookie"].split(";")[0],
    origin: env.APP_ORIGIN,
  };
  const cases = [
    { method: "POST", url: "/api/investigations", payload: { ioc: "" }, status: 422 },
    {
      method: "POST",
      url: "/api/investigations",
      payload: { ioc: "example.com", extra: true },
      status: 422,
    },
    { method: "GET", url: "/api/investigations?limit=0", status: 400 },
    { method: "GET", url: "/api/investigations/not-a-uuid", status: 400 },
    { method: "DELETE", url: "/api/investigations/not-a-uuid", status: 400 },
  ];

  for (const { status, ...request } of cases) {
    const response = await app.inject({ ...request, headers });
    assert.equal(response.statusCode, status);
    assert.match(response.headers["content-type"], /^application\/problem\+json/);
    assert.equal("stack" in response.json(), false);
  }

  const internalFailure = await app.inject({
    method: "POST",
    url: "/api/investigations",
    headers,
    payload: { ioc: "example.com" },
  });
  assert.equal(internalFailure.statusCode, 500);
  assert.equal(internalFailure.json().code, "INTERNAL_ERROR");
  assert.equal(internalFailure.json().message, "The request could not be completed.");
  assert.equal(JSON.stringify(internalFailure.json()).includes("unexpected create call"), false);
  assert.equal("stack" in internalFailure.json(), false);
});

test("login failure limit expires after one minute and successful login resets it", async () => {
  const { createLoginFailureLimiter } = await import("../src/modules/auth/login-rate-limit.ts");
  let now = 10_000;
  const limiter = createLoginFailureLimiter(5, () => now);

  for (let attempt = 0; attempt < 5; attempt += 1) limiter.recordFailure("192.0.2.10");
  assert.equal(limiter.isLimited("192.0.2.10"), true);
  assert.equal(limiter.isLimited("192.0.2.11"), false);
  now += 60_000;
  assert.equal(limiter.isLimited("192.0.2.10"), false);
  limiter.recordFailure("192.0.2.10");
  limiter.reset("192.0.2.10");
  assert.equal(limiter.isLimited("192.0.2.10"), false);
});
