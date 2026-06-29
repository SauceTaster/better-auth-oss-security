/**
 * Stateless proof-of-work (PoW) challenge — a Hashcash leading-zero-**bits**
 * variant carried in an ALTCHA-style envelope.
 *
 * The server issues a {@link Challenge} signed (HMAC-SHA256) with its own secret;
 * no per-challenge state is stored to *issue* it (the expiry is embedded in the
 * salt and covered by the signature). The client searches for a `nonce` such that
 * `SHA-256(salt:nonce)` has at least `difficulty` leading zero bits. The server
 * re-verifies in O(1): recompute the HMAC (constant-time compare), check expiry,
 * recompute the one hash, count its leading zero bits. Anti-replay (single-use)
 * is enforced separately by consuming the salt from the {@link SentinelStore} via
 * `getAndDelete` — see {@link consumeSalt}.
 *
 * Everything here uses **Web Crypto only** (`globalThis.crypto.subtle`) so the
 * exact same module powers an in-browser solver and the server verifier with no
 * Node built-ins.
 */

/** The HMAC algorithm the envelope signature uses. */
const HMAC_ALGORITHM = { name: "HMAC", hash: "SHA-256" } as const;

/** Field separator inside the salt and the signed payload. Must not appear in a field. */
const SEP = ".";

/** Separator between salt and nonce in the hashed preimage. */
const NONCE_SEP = ":";

/**
 * The signed challenge envelope the server hands the client. Deliberately close
 * to ALTCHA's `{algorithm, salt, signature}` shape so existing client widgets are
 * a small adaptation, while replacing ALTCHA's target-number with a
 * leading-zero-**bits** difficulty (Hashcash).
 */
export interface Challenge {
  /** The hashing algorithm the client must use. Always `"SHA-256"`. */
  algorithm: "SHA-256";
  /**
   * Opaque random salt with the expiry epoch-ms embedded as `<random>.<expires>`.
   * The whole salt is what the client prefixes to its nonce when hashing, and is
   * also the anti-replay key consumed on verify.
   */
  salt: string;
  /** Required leading zero **bits** of `SHA-256(salt:nonce)`. */
  difficulty: number;
  /** Absolute challenge expiry, epoch ms. Redundant with the salt; sent for the client. */
  expires: number;
  /** HMAC-SHA256 over `salt.difficulty.expires`, hex. Forgery-resistant. */
  signature: string;
}

/** The client's answer to a {@link Challenge}: the envelope plus the found nonce. */
export interface Solution {
  /** Echo of the issued salt (carries the embedded expiry). */
  salt: string;
  /** Echo of the issued difficulty. */
  difficulty: number;
  /** Echo of the issued expiry. */
  expires: number;
  /** Echo of the issued signature. */
  signature: string;
  /** The nonce the client found so `SHA-256(salt:nonce)` clears `difficulty` bits. */
  nonce: number;
}

/** Why a {@link verifySolution} attempt was rejected, for telemetry / error codes. */
export type VerifyFailure =
  | "bad_signature"
  | "expired"
  | "insufficient_work"
  | "malformed";

/** The discriminated result of verifying a solution (before anti-replay consumption). */
export type VerifyResult = { ok: true } | { ok: false; reason: VerifyFailure };

/** Encode an `ArrayBuffer` as lowercase hex. */
function toHex(buffer: ArrayBuffer): string {
  const bytes = new Uint8Array(buffer);
  let out = "";
  for (const byte of bytes) out += byte.toString(16).padStart(2, "0");
  return out;
}

/** UTF-8 encode a string to bytes (shared encoder). */
const ENCODER = new TextEncoder();

/** Import a raw secret as an HMAC-SHA256 signing key. */
async function importHmacKey(secret: string): Promise<CryptoKey> {
  return crypto.subtle.importKey(
    "raw",
    ENCODER.encode(secret),
    HMAC_ALGORITHM,
    false,
    ["sign"],
  );
}

/** The canonical signed payload for a challenge: `salt.difficulty.expires`. */
function signedPayload(
  salt: string,
  difficulty: number,
  expires: number,
): string {
  return [salt, difficulty, expires].join(SEP);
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

/**
 * Constant-time comparison of two equal-or-differing-length hex strings. Avoids
 * leaking, via timing, how many leading characters of a forged signature matched.
 * Length differences are folded in so the comparison is still total-time-constant.
 */
function timingSafeEqualHex(a: string, b: string): boolean {
  const len = Math.max(a.length, b.length);
  let diff = a.length ^ b.length;
  for (let i = 0; i < len; i++) {
    diff |= (a.charCodeAt(i) || 0) ^ (b.charCodeAt(i) || 0);
  }
  return diff === 0;
}

/**
 * Count the leading zero **bits** of a SHA-256 digest given as hex. Iterates
 * nibble-by-nibble: a `0` hex char contributes 4 zero bits; the first non-zero
 * nibble contributes its own leading-zero count and stops the walk.
 */
function leadingZeroBits(hex: string): number {
  let bits = 0;
  for (const char of hex) {
    const nibble = Number.parseInt(char, 16);
    if (Number.isNaN(nibble)) break;
    if (nibble === 0) {
      bits += 4;
      continue;
    }
    // Leading zeros within this 4-bit nibble: 8→0, 4→1, 2→2, 1→3.
    bits += Math.clz32(nibble) - 28;
    break;
  }
  return bits;
}

/** Compute `SHA-256(salt:nonce)` as hex — the PoW preimage hash. */
async function powHashHex(salt: string, nonce: number): Promise<string> {
  const digest = await crypto.subtle.digest(
    "SHA-256",
    ENCODER.encode(`${salt}${NONCE_SEP}${nonce}`),
  );
  return toHex(digest);
}

/** Generate `bytes` of cryptographically-random lowercase hex. */
function randomHex(bytes: number): string {
  const buf = new Uint8Array(bytes);
  crypto.getRandomValues(buf);
  let out = "";
  for (const byte of buf) out += byte.toString(16).padStart(2, "0");
  return out;
}

/** Options for {@link issueChallenge}. */
export interface IssueOptions {
  /** Server secret the envelope is HMAC-signed with (e.g. Better Auth's secret). */
  secret: string;
  /** Required leading zero bits. Higher = more client work. */
  difficulty: number;
  /** Challenge lifetime in milliseconds before it expires. */
  ttlMs: number;
  /** Current time, epoch ms. Injectable for deterministic tests. Default `Date.now()`. */
  now?: number;
  /** Random-bytes source override for tests; default 16 random bytes of hex. */
  randomSalt?: () => string;
}

/**
 * Issue a fresh, signed {@link Challenge}. Stateless: the expiry is embedded in
 * the salt and the whole thing is HMAC-signed, so no storage is needed to *issue*
 * (anti-replay on *verify* is a separate, store-backed concern).
 */
export async function issueChallenge(
  options: IssueOptions,
): Promise<Challenge> {
  const now = options.now ?? Date.now();
  const expires = now + Math.max(0, options.ttlMs);
  const random = (options.randomSalt ?? (() => randomHex(16)))();
  // Embed the expiry inside the salt so it is covered by the signature *and*
  // travels as the single anti-replay key.
  const salt = `${random}${SEP}${expires}`;
  const difficulty = Math.max(0, Math.floor(options.difficulty));
  const signature = await hmacHex(
    options.secret,
    signedPayload(salt, difficulty, expires),
  );
  return { algorithm: "SHA-256", salt, difficulty, expires, signature };
}

/** Options for {@link verifySolution}. */
export interface VerifyOptions {
  /** The same server secret used to issue the challenge. */
  secret: string;
  /** Current time, epoch ms. Injectable for tests. Default `Date.now()`. */
  now?: number;
  /**
   * Minimum difficulty the server will accept, independent of the value echoed in
   * the solution. Defends against a client that tampers the difficulty down (the
   * signature would already fail, but this is belt-and-braces). Default `0`,
   * meaning "trust the signed difficulty".
   */
  minDifficulty?: number;
}

/**
 * Verify a {@link Solution} against the server secret. Performs, in order:
 * 1. structural validation,
 * 2. constant-time HMAC signature check over the echoed `salt.difficulty.expires`,
 * 3. expiry check (rejects an expired challenge even with a valid signature),
 * 4. proof-of-work check: `SHA-256(salt:nonce)` must clear `difficulty` leading bits.
 *
 * This is the **pure** check — it does NOT consume the salt. Single-use enforcement
 * (anti-replay) is the caller's job via {@link consumeSalt}, so the same function is
 * unit-testable without a store.
 */
export async function verifySolution(
  solution: Solution,
  options: VerifyOptions,
): Promise<VerifyResult> {
  if (
    typeof solution.salt !== "string" ||
    typeof solution.signature !== "string" ||
    !Number.isFinite(solution.difficulty) ||
    !Number.isFinite(solution.expires) ||
    !Number.isFinite(solution.nonce)
  ) {
    return { ok: false, reason: "malformed" };
  }

  const difficulty = Math.floor(solution.difficulty);
  if (difficulty < (options.minDifficulty ?? 0)) {
    return { ok: false, reason: "insufficient_work" };
  }

  const expected = await hmacHex(
    options.secret,
    signedPayload(solution.salt, difficulty, solution.expires),
  );
  if (!timingSafeEqualHex(expected, solution.signature)) {
    return { ok: false, reason: "bad_signature" };
  }

  const now = options.now ?? Date.now();
  if (now >= solution.expires) {
    return { ok: false, reason: "expired" };
  }

  const hash = await powHashHex(solution.salt, solution.nonce);
  if (leadingZeroBits(hash) < difficulty) {
    return { ok: false, reason: "insufficient_work" };
  }

  return { ok: true };
}

/**
 * Solve a {@link Challenge} client-side: brute-force `nonce = 0,1,2,…` until
 * `SHA-256(salt:nonce)` clears `difficulty` leading bits. Web-Crypto-only, so the
 * exact same routine runs in a browser worker.
 *
 * @param challenge - the issued envelope.
 * @param maxIterations - safety cap so a too-high difficulty can't hang forever.
 *   Default `2 ** 24`. Throws if exhausted.
 * @returns a {@link Solution} ready to POST back for verification.
 */
export async function solveChallenge(
  challenge: Challenge,
  maxIterations = 2 ** 24,
): Promise<Solution> {
  for (let nonce = 0; nonce < maxIterations; nonce++) {
    const hash = await powHashHex(challenge.salt, nonce);
    if (leadingZeroBits(hash) >= challenge.difficulty) {
      return {
        salt: challenge.salt,
        difficulty: challenge.difficulty,
        expires: challenge.expires,
        signature: challenge.signature,
        nonce,
      };
    }
  }
  throw new Error(
    `proof-of-work not solved within ${maxIterations} iterations (difficulty ${challenge.difficulty})`,
  );
}

/**
 * Atomically consume a challenge salt for single-use (anti-replay). Returns
 * `true` exactly once per salt: the first caller that reserved the salt (via
 * {@link reserveSalt} at issue time) and then consumes it here wins; a replay
 * with the same salt finds nothing to consume and gets `false`.
 *
 * Requires a store with `getAndDelete`. If the store lacks it, the caller should
 * treat PoW anti-replay as unavailable (fail per the plugin's open/closed policy).
 */
export async function consumeSalt(
  store: Pick<
    import("../types").SentinelStore,
    "getAndDelete" | "get" | "delete"
  >,
  salt: string,
  keyer: (salt: string) => string,
): Promise<boolean> {
  const storeKey = keyer(salt);
  if (store.getAndDelete) {
    const existing = await store.getAndDelete(storeKey);
    return existing !== null;
  }
  // Fallback for stores without atomic getAndDelete: read-then-delete. Carries a
  // documented race under concurrency, acceptable for the single-instance default.
  const existing = await store.get(storeKey);
  if (existing === null) return false;
  await store.delete(storeKey);
  return true;
}

/**
 * Reserve a challenge salt at issue time so {@link consumeSalt} can later confirm
 * single-use. Stores a marker under the salt key with the challenge TTL.
 */
export async function reserveSalt(
  store: Pick<import("../types").SentinelStore, "set">,
  salt: string,
  keyer: (salt: string) => string,
  ttlSeconds: number,
): Promise<void> {
  await store.set(keyer(salt), "1", Math.max(1, Math.ceil(ttlSeconds)));
}

/** Exposed for testing: count leading zero bits of a hex digest. */
export const __test = { leadingZeroBits, powHashHex, timingSafeEqualHex };
