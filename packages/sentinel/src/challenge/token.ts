/**
 * The short-lived `pow-ok` token minted after a visitor solves a proof-of-work
 * challenge, and presented to gate the protected endpoint.
 *
 * Like the challenge envelope it is **stateless and HMAC-signed** (Web-Crypto-only):
 * the server can verify it without a store lookup. The token binds the proof to a
 * `subject` (the hashed visitor / IP) and an expiry, so a token minted for one
 * visitor can't be replayed by another, and it stops working shortly after issue.
 *
 * Wire format: `<subject>.<expires>.<signature>` — all dot-separated, signature is
 * the hex HMAC-SHA256 over `<subject>.<expires>` under the server secret.
 */

/** Field separator inside the token. The subject is a hex digest, so `.` is safe. */
const SEP = ".";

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

/** Options for {@link issueToken}. */
export interface IssueTokenOptions {
  /** Server secret the token is HMAC-signed with. */
  secret: string;
  /** Opaque subject the token is bound to (e.g. a hashed visitor id / IP). */
  subject: string;
  /** Token lifetime in milliseconds. Keep short (seconds–minutes). */
  ttlMs: number;
  /** Current time, epoch ms. Injectable for tests. Default `Date.now()`. */
  now?: number;
}

/**
 * Mint a `pow-ok` token bound to `subject` and expiring `ttlMs` from now. Returns
 * the opaque `<subject>.<expires>.<signature>` string the client sends back.
 */
export async function issueToken(options: IssueTokenOptions): Promise<string> {
  const now = options.now ?? Date.now();
  const expires = now + Math.max(0, options.ttlMs);
  const payload = `${options.subject}${SEP}${expires}`;
  const signature = await hmacHex(options.secret, payload);
  return `${payload}${SEP}${signature}`;
}

/** Why a {@link verifyToken} attempt was rejected. */
export type TokenFailure =
  | "malformed"
  | "bad_signature"
  | "expired"
  | "wrong_subject";

/** The discriminated result of verifying a `pow-ok` token. */
export type TokenResult = { ok: true } | { ok: false; reason: TokenFailure };

/** Options for {@link verifyToken}. */
export interface VerifyTokenOptions {
  /** The same server secret the token was issued under. */
  secret: string;
  /** The subject the presenter must match (binds the token to one visitor). */
  subject: string;
  /** Current time, epoch ms. Injectable for tests. Default `Date.now()`. */
  now?: number;
}

/**
 * Verify a `pow-ok` token: structure, constant-time signature, subject binding,
 * and expiry. Returns a discriminated result so callers can map the reason onto
 * telemetry or a re-challenge.
 */
export async function verifyToken(
  token: string,
  options: VerifyTokenOptions,
): Promise<TokenResult> {
  if (typeof token !== "string") return { ok: false, reason: "malformed" };
  const parts = token.split(SEP);
  if (parts.length !== 3) return { ok: false, reason: "malformed" };
  const [subject, expiresRaw, signature] = parts as [string, string, string];
  const expires = Number.parseInt(expiresRaw, 10);
  if (!Number.isFinite(expires)) return { ok: false, reason: "malformed" };

  const expected = await hmacHex(options.secret, `${subject}${SEP}${expires}`);
  if (!timingSafeEqualHex(expected, signature)) {
    return { ok: false, reason: "bad_signature" };
  }
  if (subject !== options.subject) {
    return { ok: false, reason: "wrong_subject" };
  }
  const now = options.now ?? Date.now();
  if (now >= expires) return { ok: false, reason: "expired" };
  return { ok: true };
}
