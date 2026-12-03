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
  assert.match(blocked.headers["content-type"], /^application\/problem\+json/);
  assert.equal(blocked.json().code, "RATE_LIMITED");
  assert.equal(typeof blocked.json().message, "string");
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
