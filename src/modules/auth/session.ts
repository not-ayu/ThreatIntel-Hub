import { randomBytes, timingSafeEqual, createHash } from "node:crypto";
import type { FastifyReply, FastifyRequest } from "fastify";
import { env } from "../../config/env.js";
import { sendProblem } from "../../http/problem.js";

export const SESSION_COOKIE = "threatintel_session";
const SESSION_TTL_SECONDS = 7 * 24 * 60 * 60;

export function verifyPassphrase(candidate: string): boolean {
  const expected = createHash("sha256").update(env.SESSION_PASSPHRASE).digest();
  const supplied = createHash("sha256").update(candidate).digest();
  return timingSafeEqual(expected, supplied);
}

export function issueSession(reply: FastifyReply): void {
  const expiresAt = Math.floor(Date.now() / 1000) + SESSION_TTL_SECONDS;
  const payload = `${expiresAt}.${randomBytes(24).toString("base64url")}`;
  reply.setCookie(SESSION_COOKIE, payload, {
    signed: true,
    httpOnly: true,
    secure: true,
    sameSite: "lax",
    path: "/",
    expires: new Date(expiresAt * 1000),
  });
}

export function clearSession(reply: FastifyReply): void {
  reply.clearCookie(SESSION_COOKIE, {
    httpOnly: true,
    secure: true,
    sameSite: "lax",
    path: "/",
  });
}

export function hasValidSession(request: FastifyRequest): boolean {
  const signed = request.cookies[SESSION_COOKIE];
  if (!signed) return false;
  const result = request.unsignCookie(signed);
  if (!result.valid || !result.value) return false;
  const [expiresAt, nonce, extra] = result.value.split(".");
  if (!expiresAt || !nonce || extra !== undefined) return false;
  const expiry = Number(expiresAt);
  return Number.isSafeInteger(expiry) && expiry > Math.floor(Date.now() / 1000);
}

export async function requireSession(request: FastifyRequest, reply: FastifyReply): Promise<void> {
  if (!hasValidSession(request)) {
    await sendProblem(reply, 401, "UNAUTHENTICATED", "Sign in to continue.");
  }
}

export async function requireSameOrigin(
  request: FastifyRequest,
  reply: FastifyReply,
): Promise<void> {
  const origin = request.headers.origin;
  if (!origin || origin !== env.APP_ORIGIN) {
    await sendProblem(reply, 403, "ORIGIN_REJECTED", "Request origin is not allowed.");
  }
}
