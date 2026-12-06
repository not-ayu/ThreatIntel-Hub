import cookie from "@fastify/cookie";
import helmet from "@fastify/helmet";
import rateLimit from "@fastify/rate-limit";
import Fastify, { type FastifyInstance } from "fastify";
import { readFile } from "node:fs/promises";
import { join } from "node:path";
import { z } from "zod";
import { env } from "./config/env.js";
import { prisma } from "./db/prisma.js";
import { sendProblem } from "./http/problem.js";
import { ATTACK_VERSION, CURATED_TECHNIQUES } from "./modules/attack/techniques.js";
import { createLoginFailureLimiter } from "./modules/auth/login-rate-limit.js";
import {
  clearSession,
  hasValidSession,
  issueSession,
  requireSameOrigin,
  requireSession,
  verifyPassphrase,
} from "./modules/auth/session.js";
import {
  deleteInvestigation,
  createInvestigation,
  getInvestigation,
  InvestigationNotFoundError,
  listInvestigations,
} from "./modules/investigations/service.js";
import { IocValidationError } from "./modules/validation/ioc.js";

const loginSchema = z.object({ passphrase: z.string().min(1).max(1024) }).strict();
const investigationSchema = z.object({ ioc: z.string().min(1).max(2048) }).strict();
const idSchema = z.string().uuid();

interface AppServices {
  createInvestigation: typeof createInvestigation;
  getInvestigation: typeof getInvestigation;
  listInvestigations: typeof listInvestigations;
  deleteInvestigation: typeof deleteInvestigation;
}

export async function buildApp(overrides: Partial<AppServices> = {}): Promise<FastifyInstance> {
  const services: AppServices = {
    createInvestigation,
    getInvestigation,
    listInvestigations,
    deleteInvestigation,
    ...overrides,
  };
  const publicRoot = join(process.cwd(), "public");
  const loginFailureLimiter = createLoginFailureLimiter(env.LOGIN_RATE_LIMIT_MAX);
  const app = Fastify({
    logger:
      env.NODE_ENV === "test"
        ? false
        : {
            level: env.NODE_ENV === "production" ? "info" : "debug",
            redact: {
              paths: [
                "req.headers.cookie",
                "req.headers.authorization",
                "req.body.passphrase",
                "req.body.ioc",
              ],
              censor: "[REDACTED]",
            },
          },
    bodyLimit: 16 * 1024,
    requestTimeout: 12_000,
    trustProxy: false,
  });

  await app.register(helmet, {
    contentSecurityPolicy: {
      directives: {
        defaultSrc: ["'self'"],
        baseUri: ["'self'"],
        formAction: ["'self'"],
        frameAncestors: ["'none'"],
        objectSrc: ["'none'"],
        scriptSrc: ["'self'"],
        styleSrc: ["'self'", "'unsafe-inline'"],
        fontSrc: ["'self'", "data:"],
        imgSrc: ["'self'", "data:"],
      },
    },
    referrerPolicy: { policy: "no-referrer" },
  });
  await app.register(cookie, { secret: env.SESSION_SECRET, hook: "onRequest" });
  await app.register(rateLimit, { global: false, hook: "onRequest" });

  app.setErrorHandler((error, request, reply) => {
    if (error instanceof IocValidationError) {
      return sendProblem(reply, 422, error.code, error.message);
    }
    if (error instanceof InvestigationNotFoundError) {
      return sendProblem(reply, 404, "NOT_FOUND", error.message);
    }
    if (error instanceof z.ZodError) {
      return sendProblem(
        reply,
        422,
        "INVALID_REQUEST",
        "Request did not match the expected format.",
      );
    }
    const statusCode = (error as { statusCode?: number }).statusCode;
    if (typeof statusCode === "number" && statusCode >= 400 && statusCode < 500) {
      const code =
        statusCode === 429
          ? "RATE_LIMITED"
          : statusCode === 413
            ? "PAYLOAD_TOO_LARGE"
            : "BAD_REQUEST";
      const message =
        statusCode === 429
          ? "Too many requests. Try again later."
          : statusCode === 413
            ? "Request body is too large."
            : "The request could not be processed.";
      return sendProblem(reply, statusCode, code, message);
    }
    request.log.error({ err: error }, "Request failed");
    return sendProblem(reply, 500, "INTERNAL_ERROR", "The request could not be completed.");
  });

  app.addHook("onClose", async () => {
    await prisma.$disconnect();
  });

  app.get("/health", async () => ({ status: "ok" }));
  app.get("/api/config", async () => ({
    dataMode: env.DEMO_MODE ? "DEMO" : "LIVE",
    authenticatedAccessRequired: true,
  }));
  app.get("/", async (_request, reply) =>
    reply.type("text/html; charset=utf-8").send(await readFile(join(publicRoot, "index.html"))),
  );
  app.get("/app.css", async (_request, reply) =>
    reply.type("text/css; charset=utf-8").send(await readFile(join(publicRoot, "app.css"))),
  );
  app.get("/app.js", async (_request, reply) =>
    reply.type("text/javascript; charset=utf-8").send(await readFile(join(publicRoot, "app.js"))),
  );

  app.post(
    "/api/auth/login",
    {
      preHandler: [
        requireSameOrigin,
        async (request, reply) => {
          if (loginFailureLimiter.isLimited(request.ip)) {
            reply.header("Retry-After", loginFailureLimiter.retryAfterSeconds(request.ip));
            return sendProblem(reply, 429, "RATE_LIMITED", "Too many requests. Try again later.");
          }
        },
      ],
    },
    async (request, reply) => {
      const parsed = loginSchema.safeParse(request.body);
      if (!parsed.success)
        return sendProblem(reply, 400, "INVALID_REQUEST", "Passphrase is required.");
      if (!verifyPassphrase(parsed.data.passphrase)) {
        loginFailureLimiter.recordFailure(request.ip);
        return sendProblem(reply, 401, "INVALID_CREDENTIALS", "Passphrase is incorrect.");
      }
      loginFailureLimiter.reset(request.ip);
      issueSession(reply);
      return reply.code(200).send({ authenticated: true });
    },
  );

  app.get("/api/auth/session", async (request) => ({ authenticated: hasValidSession(request) }));
  app.post(
    "/api/auth/logout",
    {
      preHandler: [requireSession, requireSameOrigin],
    },
    async (_request, reply) => {
      clearSession(reply);
      return reply.code(204).send();
    },
  );

  app.post(
    "/api/investigations",
    {
      config: { rateLimit: { max: 10, timeWindow: 10 * 60 * 1000 } },
      preHandler: [requireSession, requireSameOrigin],
    },
    async (request, reply) => {
      const parsed = investigationSchema.safeParse(request.body);
      if (!parsed.success)
        return sendProblem(
          reply,
          422,
          "INVALID_REQUEST",
          "Provide an IOC as a string in the `ioc` field.",
        );
      const result = await services.createInvestigation(parsed.data.ioc);
      // The investigation and provider outcomes are persisted even when every
      // provider is unavailable. Return the saved result so the UI can show the
      // per-provider state instead of treating a completed lookup as a lost request.
      return reply.code(201).send(result);
    },
  );

  app.get(
    "/api/investigations",
    {
      preHandler: [requireSession],
    },
    async (request, reply) => {
      const query = request.query as Record<string, unknown>;
      const limit = Number(query.limit ?? 25);
      if (!Number.isInteger(limit) || limit < 1 || limit > 50) {
        return sendProblem(reply, 400, "INVALID_QUERY", "Limit must be an integer from 1 to 50.");
      }
      if (
        query.cursor !== undefined &&
        (typeof query.cursor !== "string" || !idSchema.safeParse(query.cursor).success)
      ) {
        return sendProblem(reply, 400, "INVALID_QUERY", "Cursor must be a valid investigation ID.");
      }
      const rows = await services.listInvestigations({
        limit,
        ...(typeof query.q === "string" ? { q: query.q.slice(0, 253) } : {}),
        ...(typeof query.cursor === "string" ? { cursor: query.cursor } : {}),
      });
      return { items: rows, nextCursor: rows.length === limit ? (rows.at(-1)?.id ?? null) : null };
    },
  );

  app.get<{ Params: { id: string } }>(
    "/api/investigations/:id",
    {
      preHandler: [requireSession],
    },
    async (request, reply) => {
      if (!idSchema.safeParse(request.params.id).success)
        return sendProblem(reply, 400, "INVALID_ID", "Investigation ID is invalid.");
      return services.getInvestigation(request.params.id);
    },
  );

  app.delete<{ Params: { id: string } }>(
    "/api/investigations/:id",
    {
      preHandler: [requireSession, requireSameOrigin],
    },
    async (request, reply) => {
      if (!idSchema.safeParse(request.params.id).success)
        return sendProblem(reply, 400, "INVALID_ID", "Investigation ID is invalid.");
      await services.deleteInvestigation(request.params.id);
      return reply.code(204).send();
    },
  );

  app.get("/api/techniques", { preHandler: [requireSession] }, async () => ({
    version: ATTACK_VERSION,
    items: Object.values(CURATED_TECHNIQUES),
  }));

  app.setNotFoundHandler((_request, reply) =>
    sendProblem(reply, 404, "NOT_FOUND", "Route was not found."),
  );
  return app;
}

export async function startServer(): Promise<void> {
  const app = await buildApp();
  try {
    await app.listen({ port: env.PORT, host: env.HOST });
  } catch (error) {
    app.log.error({ err: error }, "Server failed to start");
    await app.close();
    process.exitCode = 1;
  }
}
