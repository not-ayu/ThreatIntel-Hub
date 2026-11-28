import type { FastifyReply } from "fastify";

export function sendProblem(
  reply: FastifyReply,
  statusCode: number,
  code: string,
  message: string,
) {
  return reply
    .code(statusCode)
    .type("application/problem+json")
    .send({
      type: "about:blank",
      title: code.replaceAll("_", " "),
      status: statusCode,
      detail: message,
      code,
      // Keep `message` for the existing browser client while exposing the
      // standard Problem Details fields to API clients.
      message,
    });
}
