import type { GenericEndpointContext } from "better-auth";
import { createAuthEndpoint, getIp } from "better-auth/api";
import { z } from "zod";
import { hashSubject, powSaltKey } from "../store/keys";
import type { SentinelStore } from "../types";
import {
  consumeSalt,
  issueChallenge,
  reserveSalt,
  type Solution,
  verifySolution,
} from "./pow";
import { issueToken } from "./token";

/** Resolved, defaulted proof-of-work configuration the endpoints close over. */
export interface ChallengeConfig {
  /** The store backing salt anti-replay. */
  store: SentinelStore;
  /** Required leading-zero bits for an issued challenge. */
  difficulty: number;
  /** Challenge lifetime, ms. */
  ttlMs: number;
  /** `pow-ok` token lifetime, ms. */
  tokenTtlMs: number;
  /** Injectable clock (epoch ms). */
  now: () => number;
}

/** The HTTP header carrying a presented `pow-ok` token. */
export const POW_TOKEN_HEADER = "x-sentinel-pow";

/**
 * Resolve the challenge subject a `pow-ok` token is bound to, peppered with the
 * server secret so the binding is forgery-resistant and the store never holds
 * raw identifiers.
 *
 * Security: the subject is derived ONLY from server-trusted signals — the
 * authenticated user id when a session exists, otherwise the IP as resolved by
 * Better Auth's own `getIp` (which honours the app's trusted-proxy / IP-header
 * configuration). It deliberately does NOT read the raw `x-visitor-id` or
 * `x-forwarded-for` headers: those are client-controlled, so binding a challenge
 * token to them would let an attacker pre-solve a challenge for an arbitrary
 * subject and present the resulting token from any address, defeating the gate.
 * Falls back to the `"unknown"` bucket only when no trusted identity is available.
 */
export function challengeSubject(
  ctx: GenericEndpointContext,
  secret: string,
): string {
  const anyCtx = ctx as unknown as {
    request?: Request;
    context?: {
      options?: unknown;
      session?: { user?: { id?: string } } | null;
    };
  };
  const userId = anyCtx.context?.session?.user?.id ?? null;
  let ip: string | null = null;
  try {
    if (anyCtx.request && anyCtx.context?.options) {
      ip = getIp(anyCtx.request, anyCtx.context.options as never) ?? null;
    }
  } catch {
    ip = null;
  }
  return hashSubject(userId ?? ip ?? "unknown", secret);
}

const solutionSchema = z.object({
  salt: z.string(),
  difficulty: z.number(),
  expires: z.number(),
  signature: z.string(),
  nonce: z.number(),
});

/**
 * Build the proof-of-work challenge endpoints:
 *
 * - `GET /sentinel/challenge` — issues a fresh signed {@link import("./pow").Challenge}
 *   `{algorithm, salt(with embedded expires), difficulty, expires, signature}` HMAC'd
 *   with the server secret, and reserves the salt in the store for single-use.
 * - `POST /sentinel/verify` — verifies a submitted solution (signature, expiry,
 *   leading-zero bits), consumes the salt via `store.getAndDelete` (anti-replay),
 *   and on success mints a short-lived `pow-ok` token bound to the visitor subject.
 *   The token is returned in the body and echoed in the `X-Sentinel-Pow` header for
 *   the client to present on the protected endpoint.
 *
 * The server secret is read from `ctx.context.secret` at request time, so the
 * endpoints don't capture it at plugin-init.
 */
export function challengeEndpoints(config: ChallengeConfig) {
  return {
    getSentinelChallenge: createAuthEndpoint(
      "/sentinel/challenge",
      {
        method: "GET",
        metadata: {
          openapi: {
            operationId: "getSentinelChallenge",
            description:
              "Issue a proof-of-work challenge to be solved before a gated request.",
            responses: {
              200: {
                description: "A signed proof-of-work challenge.",
                content: {
                  "application/json": {
                    schema: {
                      type: "object",
                      properties: {
                        algorithm: { type: "string" },
                        salt: { type: "string" },
                        difficulty: { type: "number" },
                        expires: { type: "number" },
                        signature: { type: "string" },
                      },
                    },
                  },
                },
              },
            },
          },
        },
      },
      async (ctx) => {
        const secret = ctx.context.secret;
        const challenge = await issueChallenge({
          secret,
          difficulty: config.difficulty,
          ttlMs: config.ttlMs,
          now: config.now(),
        });
        // Reserve the salt so a solution can be consumed exactly once.
        await reserveSalt(
          config.store,
          challenge.salt,
          powSaltKey,
          Math.ceil(config.ttlMs / 1000),
        );
        return ctx.json(challenge);
      },
    ),

    verifySentinelChallenge: createAuthEndpoint(
      "/sentinel/verify",
      {
        method: "POST",
        body: solutionSchema,
        metadata: {
          openapi: {
            operationId: "verifySentinelChallenge",
            description:
              "Verify a solved proof-of-work challenge and mint a short-lived pow-ok token.",
            responses: {
              200: {
                description:
                  "Verification result and (on success) a pow-ok token.",
                content: {
                  "application/json": {
                    schema: {
                      type: "object",
                      properties: {
                        verified: { type: "boolean" },
                        token: { type: "string" },
                        reason: { type: "string" },
                      },
                    },
                  },
                },
              },
            },
          },
        },
      },
      async (ctx) => {
        const secret = ctx.context.secret;
        const solution = ctx.body as Solution;
        const now = config.now();

        const result = await verifySolution(solution, {
          secret,
          now,
          minDifficulty: config.difficulty,
        });
        if (!result.ok) {
          return ctx.json({ verified: false, reason: result.reason });
        }

        // Anti-replay: the salt must still be reserved (consumed exactly once).
        const consumed = await consumeSalt(
          config.store,
          solution.salt,
          powSaltKey,
        );
        if (!consumed) {
          return ctx.json({ verified: false, reason: "replayed" as const });
        }

        const subject = challengeSubject(ctx, secret);
        const token = await issueToken({
          secret,
          subject,
          ttlMs: config.tokenTtlMs,
          now,
        });
        ctx.setHeader(POW_TOKEN_HEADER, token);
        return ctx.json({ verified: true, token });
      },
    ),
  };
}
