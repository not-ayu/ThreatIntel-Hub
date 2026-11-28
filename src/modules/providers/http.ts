/**
 * Minimal JSON-over-HTTPS client for threat-intelligence providers.
 *
 * Design constraints:
 * - one timeout per request (default 5 s, the approved V0.1 provider budget);
 * - never throws: every failure is returned as a typed result;
 * - never logs or embeds request headers (API keys stay in memory only);
 * - caps response size so a hostile or broken endpoint cannot exhaust memory.
 */

export const PROVIDER_TIMEOUT_MS = 5_000;
const MAX_RESPONSE_BYTES = 2_000_000;

export type HttpFailureKind = "TIMEOUT" | "NETWORK" | "HTTP" | "MALFORMED" | "TOO_LARGE";

export interface HttpSuccess {
  ok: true;
  status: number;
  body: unknown;
  latencyMs: number;
}

export interface HttpFailure {
  ok: false;
  kind: HttpFailureKind;
  status: number | null;
  errorCode: string;
  latencyMs: number;
}

export type HttpResult = HttpSuccess | HttpFailure;

function statusErrorCode(status: number): string {
  if (status === 401) return "AUTH_FAILED";
  if (status === 403) return "FORBIDDEN";
  if (status === 404) return "NOT_FOUND";
  if (status === 429) return "RATE_LIMITED";
  if (status >= 500) return "SERVER_ERROR";
  return "BAD_REQUEST";
}

export async function fetchJson(
  url: string,
  headers: Readonly<Record<string, string>>,
  timeoutMs: number = PROVIDER_TIMEOUT_MS,
): Promise<HttpResult> {
  const started = Date.now();
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);

  try {
    const response = await fetch(url, {
      method: "GET",
      headers: { accept: "application/json", ...headers },
      signal: controller.signal,
      redirect: "error",
    });
    const latencyMs = Date.now() - started;

    if (!response.ok) {
      // Do not read error bodies: they are not needed and may echo request data.
      return {
        ok: false,
        kind: "HTTP",
        status: response.status,
        errorCode: statusErrorCode(response.status),
        latencyMs,
      };
    }

    const declaredLength = Number(response.headers.get("content-length") ?? "0");
    if (Number.isFinite(declaredLength) && declaredLength > MAX_RESPONSE_BYTES) {
      return {
        ok: false,
        kind: "TOO_LARGE",
        status: response.status,
        errorCode: "RESPONSE_TOO_LARGE",
        latencyMs,
      };
    }

    const text = await response.text();
    if (text.length > MAX_RESPONSE_BYTES) {
      return {
        ok: false,
        kind: "TOO_LARGE",
        status: response.status,
        errorCode: "RESPONSE_TOO_LARGE",
        latencyMs,
      };
    }

    let body: unknown;
    try {
      body = JSON.parse(text) as unknown;
    } catch {
      return {
        ok: false,
        kind: "MALFORMED",
        status: response.status,
        errorCode: "PROVIDER_BAD_RESPONSE",
        latencyMs,
      };
    }

    return { ok: true, status: response.status, body, latencyMs };
  } catch (error) {
    const latencyMs = Date.now() - started;
    const name = (error as { name?: string }).name;
    if (name === "AbortError" || name === "TimeoutError") {
      return { ok: false, kind: "TIMEOUT", status: null, errorCode: "TIMEOUT", latencyMs };
    }
    return { ok: false, kind: "NETWORK", status: null, errorCode: "NETWORK_ERROR", latencyMs };
  } finally {
    clearTimeout(timer);
  }
}
