import type { BetterAuthClientPlugin } from "better-auth/client";
import { type Challenge, type Solution, solveChallenge } from "./challenge/pow";
import { SENTINEL_ERROR_CODES } from "./error-codes";
import type { sentinel } from "./plugin";

/** The HTTP header carrying a presented `pow-ok` token (mirrors the server). */
const POW_TOKEN_HEADER = "x-sentinel-pow";

/** The HTTP header carrying the client's opaque visitor fingerprint. */
const VISITOR_ID_HEADER = "x-visitor-id";

/** The error code a `challenge` verdict surfaces (see {@link SENTINEL_ERROR_CODES}). */
const CHALLENGE_REQUIRED = "CHALLENGE_REQUIRED";

/** localStorage key the persisted visitor id is cached under (browser only). */
const VISITOR_ID_STORAGE_KEY = "better-auth.sentinel.visitor-id";

/** Configuration for {@link sentinelClient}. */
export interface SentinelClientOptions {
  /**
   * Send a stable, opaque visitor fingerprint as the `X-Visitor-Id` header on
   * every request, giving the server a second per-visitor counter axis beyond
   * the IP. The value is a random, client-generated id persisted in
   * `localStorage` (browser) or in-memory (otherwise); it carries **no** PII and
   * is **not** a security boundary — the server treats a client-supplied
   * visitor id as advisory only (the server-issued, HMAC-signed visitor cookie
   * is the trusted axis). Default `true`.
   */
  fingerprint?: boolean;
  /**
   * Automatically solve a proof-of-work challenge and transparently retry the
   * original request when the server answers `403 CHALLENGE_REQUIRED`. The
   * client performs the `GET /sentinel/challenge` → solve → `POST
   * /sentinel/verify` round-trip, then replays the original request once with
   * the resulting `X-Sentinel-Pow` token. Default `true`.
   */
  autoSolveChallenge?: boolean;
  /**
   * Safety cap on the proof-of-work brute-force search. A challenge whose
   * difficulty cannot be cleared within this many iterations aborts the
   * auto-solve and the original `403` is surfaced unchanged. Default `2 ** 24`.
   */
  maxIterations?: number;
  /**
   * Override the visitor-id source (e.g. to derive a real device fingerprint).
   * Returns a stable opaque string for this client; called once per request and
   * may be async. When omitted, a random persisted id is used.
   */
  getVisitorId?: () => string | Promise<string>;
  /**
   * The auth server's mount path (e.g. `/api/auth`), used **only** when an
   * outgoing request carries no better-fetch `baseURL`. In practice the auth
   * client always sets `baseURL` (origin + base path) so this is unused; supply
   * it for a constrained caller without a `baseURL` whose auth — and therefore
   * the sibling `/sentinel/challenge`/`/sentinel/verify` routes — is mounted at
   * a sub-path. Without it the fallback addresses the bare origin, which only
   * resolves correctly for a root-mounted (`/sentinel/*`) server. Leading/
   * trailing slashes are normalized; a bare `/` is treated as root.
   */
  basePath?: string;
}

/** A minimal fetch shape both the browser `fetch` and a test impl satisfy. */
type FetchLike = (
  input: string | URL | Request,
  init?: RequestInit,
) => Promise<Response>;

/**
 * The better-fetch plugin element type, derived from the client-plugin surface
 * so we don't take a direct dependency on `@better-fetch/fetch` (it's a
 * transitive dep of `better-auth`, not a first-party one here).
 */
type FetchPlugin = NonNullable<BetterAuthClientPlugin["fetchPlugins"]>[number];

/**
 * The client `$ERROR_CODES` shape is `{ code, message }` per key (vs. the
 * server's flat `code -> message` map), so re-project the server codes into the
 * client-expected structure once at module load.
 */
const CLIENT_ERROR_CODES = Object.fromEntries(
  Object.entries(SENTINEL_ERROR_CODES).map(([code, message]) => [
    code,
    { code, message },
  ]),
) as Record<
  keyof typeof SENTINEL_ERROR_CODES,
  { code: string; message: string }
>;

let inMemoryVisitorId: string | null = null;

/** Generate a random opaque visitor id (no PII; just a per-client correlation key). */
function generateVisitorId(): string {
  // `crypto.randomUUID` is available in browsers and modern Node; fall back to a
  // random-hex string if a constrained runtime lacks it.
  const c = (globalThis as { crypto?: Crypto }).crypto;
  if (c && typeof c.randomUUID === "function") return c.randomUUID();
  const bytes = new Uint8Array(16);
  if (c && typeof c.getRandomValues === "function") c.getRandomValues(bytes);
  else
    for (let i = 0; i < bytes.length; i++)
      bytes[i] = Math.floor(Math.random() * 256);
  let out = "";
  for (const b of bytes) out += b.toString(16).padStart(2, "0");
  return out;
}

/** Read (and lazily create + persist) the stable visitor id for this client. */
function resolveVisitorId(): string {
  const storage = (globalThis as { localStorage?: Storage }).localStorage;
  if (storage) {
    try {
      const existing = storage.getItem(VISITOR_ID_STORAGE_KEY);
      if (existing) return existing;
      const next = generateVisitorId();
      storage.setItem(VISITOR_ID_STORAGE_KEY, next);
      return next;
    } catch {
      /* storage unavailable (private mode / quota); fall through to in-memory */
    }
  }
  if (!inMemoryVisitorId) inMemoryVisitorId = generateVisitorId();
  return inMemoryVisitorId;
}

/** Normalize a configured base path to a leading-slash, no-trailing-slash form (or `""` for root). */
function normalizeBasePath(basePath: string | undefined): string {
  if (!basePath) return "";
  const trimmed = basePath.trim().replace(/\/+$/, "");
  if (trimmed === "" || trimmed === "/") return "";
  return trimmed.startsWith("/") ? trimmed : `/${trimmed}`;
}

/**
 * Resolve the auth base URL (origin + base path, e.g.
 * `http://host/api/auth`) for an outgoing request so the sibling
 * `/sentinel/challenge` and `/sentinel/verify` routes can be addressed. Prefers
 * the better-fetch `baseURL` carried on the request context; otherwise derives
 * it from the absolute request URL's origin, appending the configured
 * `basePath` (when supplied) so a sub-path auth mount still resolves the real
 * `/sentinel/*` location rather than the bare origin.
 */
function resolveAuthBaseUrl(
  requestUrl: string | URL,
  baseURL: string | undefined,
  basePath?: string,
): string | null {
  if (baseURL) return baseURL.replace(/\/$/, "");
  try {
    const url =
      typeof requestUrl === "string" ? new URL(requestUrl) : requestUrl;
    // Without an explicit baseURL we cannot know how many leading path segments
    // belong to the auth mount, so fall back to the origin plus the caller's
    // configured base path. With no `basePath` this is the bare origin, which
    // resolves correctly only for a root-mounted (`/sentinel/*`) server.
    return `${url.origin}${normalizeBasePath(basePath)}`;
  } catch {
    return null;
  }
}

/** Parse a JSON body defensively; returns `null` on any failure. */
async function readJson(response: Response): Promise<unknown> {
  try {
    return await response.clone().json();
  } catch {
    return null;
  }
}

/** Does this response represent a sentinel `challenge` verdict (403 + code)? */
async function isChallengeRequired(response: Response): Promise<boolean> {
  if (response.status !== 403) return false;
  const body = (await readJson(response)) as { code?: string } | null;
  return body?.code === CHALLENGE_REQUIRED;
}

/**
 * Run the proof-of-work round-trip against the server and return a fresh
 * `pow-ok` token, or `null` if any step fails (so the caller surfaces the
 * original `403` unchanged rather than masking it).
 */
async function obtainPowToken(
  fetchImpl: FetchLike,
  authBaseUrl: string,
  maxIterations: number,
): Promise<string | null> {
  try {
    const challengeResponse = await fetchImpl(
      `${authBaseUrl}/sentinel/challenge`,
      {
        method: "GET",
        headers: { accept: "application/json" },
      },
    );
    if (!challengeResponse.ok) return null;
    const challenge = (await challengeResponse.json()) as Challenge;
    if (!challenge || typeof challenge.salt !== "string") return null;

    const solution: Solution = await solveChallenge(challenge, maxIterations);

    const verifyResponse = await fetchImpl(`${authBaseUrl}/sentinel/verify`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        accept: "application/json",
      },
      body: JSON.stringify(solution),
    });
    if (!verifyResponse.ok) return null;
    const verify = (await verifyResponse.json()) as {
      verified?: boolean;
      token?: string;
    };
    if (!verify?.verified || !verify.token) return null;
    return verify.token;
  } catch {
    return null;
  }
}

/**
 * The client-side companion to the `sentinel()` server plugin. It makes the
 * "drop-in" challenge story real by:
 *
 * 1. **Fingerprint** — attaching a stable, opaque `X-Visitor-Id` header to every
 *    request, giving detectors a second per-visitor counter axis (advisory; the
 *    server-signed visitor cookie remains the trusted one).
 * 2. **Auto-solve proof-of-work** — when the server answers `403
 *    CHALLENGE_REQUIRED`, transparently running the `/sentinel/challenge` →
 *    solve → `/sentinel/verify` round-trip and **retrying the original request
 *    once** with the minted `X-Sentinel-Pow` token. The retry is attempted at
 *    most once per request; if the round-trip fails (or the difficulty can't be
 *    cleared within `maxIterations`), the original `403` is surfaced unchanged.
 *
 * Both behaviours are opt-out via {@link SentinelClientOptions}. The plugin also
 * re-exports the server's `$ERROR_CODES` so `CHALLENGE_REQUIRED`/
 * `RATE_LIMIT_EXCEEDED`/… are typed on the client.
 *
 * @example
 * ```ts
 * import { createAuthClient } from "better-auth/client";
 * import { sentinelClient } from "better-auth-sentinel/client";
 *
 * export const authClient = createAuthClient({
 *   plugins: [sentinelClient()],
 * });
 * ```
 */
export const sentinelClient = (
  options: SentinelClientOptions = {},
): BetterAuthClientPlugin => {
  const fingerprint = options.fingerprint ?? true;
  const autoSolveChallenge = options.autoSolveChallenge ?? true;
  const maxIterations = options.maxIterations ?? 2 ** 24;
  const getVisitorId = options.getVisitorId ?? resolveVisitorId;
  const basePath = options.basePath;

  const fetchPlugin: FetchPlugin = {
    id: "sentinel",
    name: "sentinel",
    hooks: {
      onRequest: async (context) => {
        if (!fingerprint) return context;
        // Never overwrite an explicitly-set visitor id.
        if (!context.headers.has(VISITOR_ID_HEADER)) {
          try {
            context.headers.set(VISITOR_ID_HEADER, await getVisitorId());
          } catch {
            /* fingerprint is best-effort; a failure must not break the request */
          }
        }
        return context;
      },
      onResponse: async (context) => {
        if (!autoSolveChallenge) return;
        const { response, request } = context;
        if (!(await isChallengeRequired(response))) return;

        // Guard against an infinite loop: the replayed request already carries a
        // pow token, so a second `CHALLENGE_REQUIRED` is surfaced unchanged.
        if (request.headers?.get(POW_TOKEN_HEADER)) return;

        const fetchImpl =
          (request.customFetchImpl as FetchLike | undefined) ??
          ((globalThis as { fetch?: FetchLike }).fetch as
            | FetchLike
            | undefined);
        if (!fetchImpl) return;

        const authBaseUrl = resolveAuthBaseUrl(
          request.url,
          request.baseURL,
          basePath,
        );
        if (!authBaseUrl) return;

        const token = await obtainPowToken(
          fetchImpl,
          authBaseUrl,
          maxIterations,
        );
        if (!token) return;

        // Replay the original request exactly once, now carrying the pow-ok token.
        const headers = new Headers(request.headers as Headers);
        headers.set(POW_TOKEN_HEADER, token);
        const init: RequestInit = {
          method: request.method,
          headers,
          ...(request.signal ? { signal: request.signal } : {}),
        };
        if (request.body !== undefined && request.body !== null) {
          init.body =
            typeof request.body === "string"
              ? request.body
              : JSON.stringify(request.body);
        }
        try {
          const retried = await fetchImpl(String(request.url), init);
          return retried;
        } catch {
          // Replay failed at the transport level; surface the original 403.
          return;
        }
      },
    },
  };

  return {
    id: "sentinel",
    $InferServerPlugin: {} as ReturnType<typeof sentinel>,
    pathMethods: {
      "/sentinel/challenge": "GET",
      "/sentinel/verify": "POST",
    },
    fetchPlugins: [fetchPlugin],
    $ERROR_CODES: CLIENT_ERROR_CODES,
  } satisfies BetterAuthClientPlugin;
};

export { POW_TOKEN_HEADER, VISITOR_ID_HEADER };

/**
 * Internal helpers exposed for unit testing only. Not part of the public API —
 * do not import in application code.
 */
export const __test = {
  generateVisitorId,
  resolveVisitorId,
  resolveAuthBaseUrl,
  normalizeBasePath,
  isChallengeRequired,
  CLIENT_ERROR_CODES,
  VISITOR_ID_STORAGE_KEY,
};
