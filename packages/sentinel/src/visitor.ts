/**
 * Privacy-respecting visitor fingerprint.
 *
 * A *server-issued*, HMAC-signed, rotating opaque visitor id. On the first
 * request that matches a sentinel-watched path with no valid id present, the
 * plugin mints a fresh random id, signs it with the server secret, and sets it
 * as an `httpOnly` + `SameSite=Lax` cookie (echoed back in the `X-Visitor-Id`
 * response header so non-browser clients can persist it too). Subsequent
 * requests present the signed cookie/header; the plugin verifies the signature
 * before trusting it.
 *
 * Why server-issued and signed: a raw client-supplied `X-Visitor-Id` is
 * trivially forgeable, so detectors that key counters on it (a second axis
 * alongside the hashed IP) could be defeated by simply rotating the header per
 * request. By signing the id with the server secret and rejecting any value that
 * fails verification, sentinel guarantees a presented visitor id was issued by
 * *this* server — an attacker cannot forge a fresh-looking identity, nor reuse
 * one across a signature change. The opaque random id carries no device or PII
 * signal (no canvas/font/WebGL fingerprinting), so it is privacy-respecting:
 * it only lets the server correlate requests it already issued an id to.
 *
 * Wire format of the cookie/header value: `<id>.<signature>` where `<id>` is
 * high-entropy random hex and `<signature>` is the hex HMAC-SHA256 of `<id>`
 * under the server secret. This mirrors {@link import("./challenge/token")}'s
 * stateless, Web-Crypto-only signing so no store round-trip is needed to verify.
 */

import { randomBytes } from "node:crypto";

/** Field separator inside the signed value. The id is hex, so `.` is unambiguous. */
const SEP = ".";

/** The cookie / response-header name carrying the signed visitor id. */
export const VISITOR_ID_COOKIE = "sentinel.visitor_id";

/** The response (and request) header echoing the signed visitor id. */
export const VISITOR_ID_HEADER = "x-visitor-id";

/** UTF-8 encoder shared across signing calls. */
const ENCODER = new TextEncoder();

/** Encode an `ArrayBuffer` as lowercase hex. */
function toHex(buffer: ArrayBuffer): string {
  const bytes = new Uint8Array(buffer);
  let out = "";
  for (const byte of bytes) out += byte.toString(16).padStart(2, "0");
  return out;
}

/** Import a raw secret as an HMAC-SHA256 signing key. */
async function importHmacKey(secret: string): Promise<CryptoKey> {
  return crypto.subtle.importKey(
    "raw",
    ENCODER.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
}

/** Compute the hex HMAC-SHA256 of `payload` under `secret`. */
async function hmacHex(secret: string, payload: string): Promise<string> {
  const keyObject = await importHmacKey(secret);
  const sig = await crypto.subtle.sign(
    "HMAC",
    keyObject,
    ENCODER.encode(payload),
  );
  return toHex(sig);
}

/** Constant-time hex-string comparison (folds in length differences). */
function timingSafeEqualHex(a: string, b: string): boolean {
  const len = Math.max(a.length, b.length);
  let diff = a.length ^ b.length;
  for (let i = 0; i < len; i++) {
    diff |= (a.charCodeAt(i) || 0) ^ (b.charCodeAt(i) || 0);
  }
  return diff === 0;
}

/**
 * Generate a fresh opaque visitor id: 16 random bytes as lowercase hex (128
 * bits of entropy). Carries no device signal — it is just a random label the
 * server can correlate requests under, so it is privacy-respecting.
 */
export function generateVisitorId(): string {
  return randomBytes(16).toString("hex");
}

/**
 * Sign a visitor id with the server secret, producing the `<id>.<signature>`
 * value stored in the cookie / header.
 */
export async function signVisitorId(
  id: string,
  secret: string,
): Promise<string> {
  const signature = await hmacHex(secret, id);
  return `${id}${SEP}${signature}`;
}

/** Why a {@link verifyVisitorId} attempt was rejected. */
export type VisitorVerifyFailure = "malformed" | "bad_signature";

/** The discriminated result of verifying a signed visitor id. */
export type VisitorVerifyResult =
  | { ok: true; id: string }
  | { ok: false; reason: VisitorVerifyFailure };

/**
 * Verify a signed `<id>.<signature>` visitor value: structure and a
 * constant-time HMAC check against the server secret. On success returns the
 * bare `id`; any tampering (a forged id, a swapped signature, a missing part)
 * yields `{ ok: false }` so the caller mints a fresh, genuinely server-issued id
 * instead of trusting the presented one.
 */
export async function verifyVisitorId(
  value: string | null | undefined,
  secret: string,
): Promise<VisitorVerifyResult> {
  if (typeof value !== "string" || value.length === 0) {
    return { ok: false, reason: "malformed" };
  }
  const parts = value.split(SEP);
  if (parts.length !== 2) return { ok: false, reason: "malformed" };
  const [id, signature] = parts as [string, string];
  if (id.length === 0 || signature.length === 0) {
    return { ok: false, reason: "malformed" };
  }
  const expected = await hmacHex(secret, id);
  if (!timingSafeEqualHex(expected, signature)) {
    return { ok: false, reason: "bad_signature" };
  }
  return { ok: true, id };
}

/**
 * Resolve a trusted visitor id for a request, minting one when none is present
 * or the presented value fails verification.
 *
 * Reads the candidate signed value from (in order) the `sentinel.visitor_id`
 * cookie then the `X-Visitor-Id` header. A value that verifies under `secret`
 * yields `{ id, issued: false }` (the request already carries a server-issued
 * id). Anything else — absent, malformed, or a forged/expired signature —
 * causes a fresh id to be generated and signed, yielding `{ id, signedValue,
 * issued: true }` so the caller can set the cookie + echo header.
 */
export async function resolveOrIssueVisitorId(input: {
  /** The signed value read from the cookie, if any. */
  cookieValue: string | null | undefined;
  /** The signed value read from the `X-Visitor-Id` header, if any. */
  headerValue: string | null | undefined;
  /** The server secret the id is signed under. */
  secret: string;
}): Promise<{
  /** The trusted bare visitor id (never the signed wire value). */
  id: string;
  /** The signed `<id>.<signature>` value to persist; present only when issued. */
  signedValue?: string;
  /** `true` when a fresh id was minted this request (cookie must be set). */
  issued: boolean;
}> {
  const candidate = input.cookieValue ?? input.headerValue ?? null;
  const verified = await verifyVisitorId(candidate, input.secret);
  if (verified.ok) {
    return { id: verified.id, issued: false };
  }
  const id = generateVisitorId();
  const signedValue = await signVisitorId(id, input.secret);
  return { id, signedValue, issued: true };
}
