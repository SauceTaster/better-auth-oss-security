import { describe, expect, it } from "vitest";
import {
  __test,
  type Challenge,
  consumeSalt,
  issueChallenge,
  reserveSalt,
  solveChallenge,
  verifySolution,
} from "../src/challenge/pow";
import { powSaltKey } from "../src/store/keys";
import { memoryStore } from "../src/store/memory";

const SECRET = "test-secret-test-secret-test-secret";

/** Low difficulty keeps the brute-force solver fast in CI. */
const EASY = 8;

describe("leadingZeroBits", () => {
  it("counts whole-nibble zeros", () => {
    expect(__test.leadingZeroBits("0000ffff")).toBe(16);
    expect(__test.leadingZeroBits("00ffffff")).toBe(8);
    expect(__test.leadingZeroBits("ffffffff")).toBe(0);
  });

  it("counts sub-nibble leading zeros in the first non-zero nibble", () => {
    // 0x1 = 0b0001 -> 3 leading zeros within the nibble.
    expect(__test.leadingZeroBits("1fffffff")).toBe(3);
    // 0x08... -> first nibble 0x0 (4) then 0x8 = 0b1000 (0) -> 4.
    expect(__test.leadingZeroBits("08ffffff")).toBe(4);
    // 0x02 -> nibble 0x0 (4) + 0x2=0b0010 (2) = 6.
    expect(__test.leadingZeroBits("02ffffff")).toBe(6);
  });
});

describe("timingSafeEqualHex", () => {
  it("is true only for identical strings", () => {
    expect(__test.timingSafeEqualHex("abcd", "abcd")).toBe(true);
    expect(__test.timingSafeEqualHex("abcd", "abce")).toBe(false);
    expect(__test.timingSafeEqualHex("abcd", "abcde")).toBe(false);
    expect(__test.timingSafeEqualHex("", "")).toBe(true);
  });
});

describe("issueChallenge", () => {
  it("embeds the expiry in the salt and signs the envelope", async () => {
    const now = 1_000_000;
    const challenge = await issueChallenge({
      secret: SECRET,
      difficulty: EASY,
      ttlMs: 60_000,
      now,
      randomSalt: () => "deadbeef",
    });
    expect(challenge.algorithm).toBe("SHA-256");
    expect(challenge.difficulty).toBe(EASY);
    expect(challenge.expires).toBe(now + 60_000);
    expect(challenge.salt).toBe(`deadbeef.${now + 60_000}`);
    expect(challenge.signature).toMatch(/^[0-9a-f]{64}$/);
  });

  it("produces different salts on repeated issuance", async () => {
    const a = await issueChallenge({
      secret: SECRET,
      difficulty: EASY,
      ttlMs: 60_000,
    });
    const b = await issueChallenge({
      secret: SECRET,
      difficulty: EASY,
      ttlMs: 60_000,
    });
    expect(a.salt).not.toBe(b.salt);
  });
});

describe("solveChallenge + verifySolution (happy path)", () => {
  it("a solved challenge clears the difficulty and verifies", async () => {
    const now = 1_000_000;
    const challenge = await issueChallenge({
      secret: SECRET,
      difficulty: EASY,
      ttlMs: 60_000,
      now,
    });
    const solution = await solveChallenge(challenge);
    expect(solution.nonce).toBeGreaterThanOrEqual(0);

    // The found nonce really clears the difficulty.
    const hash = await __test.powHashHex(solution.salt, solution.nonce);
    expect(__test.leadingZeroBits(hash)).toBeGreaterThanOrEqual(EASY);

    const result = await verifySolution(solution, { secret: SECRET, now });
    expect(result).toEqual({ ok: true });
  });
});

describe("verifySolution (rejection paths)", () => {
  async function freshSolution(now: number): Promise<{
    challenge: Challenge;
    solution: Awaited<ReturnType<typeof solveChallenge>>;
  }> {
    const challenge = await issueChallenge({
      secret: SECRET,
      difficulty: EASY,
      ttlMs: 60_000,
      now,
    });
    const solution = await solveChallenge(challenge);
    return { challenge, solution };
  }

  it("rejects a forged signature", async () => {
    const now = 1_000_000;
    const { solution } = await freshSolution(now);
    const tampered = { ...solution, signature: "0".repeat(64) };
    const result = await verifySolution(tampered, { secret: SECRET, now });
    expect(result).toEqual({ ok: false, reason: "bad_signature" });
  });

  it("rejects a signature minted under a different secret", async () => {
    const now = 1_000_000;
    const { solution } = await freshSolution(now);
    const result = await verifySolution(solution, {
      secret: "other-secret",
      now,
    });
    expect(result).toEqual({ ok: false, reason: "bad_signature" });
  });

  it("rejects an expired challenge even with a valid signature", async () => {
    const now = 1_000_000;
    const { solution } = await freshSolution(now);
    const result = await verifySolution(solution, {
      secret: SECRET,
      now: now + 60_001,
    });
    expect(result).toEqual({ ok: false, reason: "expired" });
  });

  it("rejects insufficient work (wrong nonce)", async () => {
    const now = 1_000_000;
    const { solution } = await freshSolution(now);
    // Deterministically find a nonce whose hash does NOT clear the difficulty
    // bits (a random `nonce + 1` clears 8 bits ~1/256 of the time, so scan for a
    // provably-insufficient one instead of relying on chance).
    let badNonce = solution.nonce + 1;
    for (let i = 0; i < 4096; i++) {
      const hash = await __test.powHashHex(solution.salt, badNonce);
      if (__test.leadingZeroBits(hash) < EASY) break;
      badNonce += 1;
    }
    const bad = { ...solution, nonce: badNonce };
    // Re-sign is not needed: the signature covers salt/difficulty/expires, not nonce.
    const result = await verifySolution(bad, { secret: SECRET, now });
    expect(result.ok).toBe(false);
    if (!result.ok) expect(result.reason).toBe("insufficient_work");
  });

  it("rejects a difficulty below the server minimum", async () => {
    const now = 1_000_000;
    const { solution } = await freshSolution(now);
    const result = await verifySolution(solution, {
      secret: SECRET,
      now,
      minDifficulty: EASY + 8,
    });
    expect(result).toEqual({ ok: false, reason: "insufficient_work" });
  });

  it("rejects a malformed solution", async () => {
    const result = await verifySolution(
      {
        salt: "x",
        difficulty: Number.NaN,
        expires: 1,
        signature: "y",
        nonce: 0,
      },
      { secret: SECRET, now: 0 },
    );
    expect(result).toEqual({ ok: false, reason: "malformed" });
  });
});

describe("consumeSalt anti-replay", () => {
  it("consumes a reserved salt exactly once across the store", async () => {
    const store = memoryStore();
    const now = 1_000_000;
    const challenge = await issueChallenge({
      secret: SECRET,
      difficulty: EASY,
      ttlMs: 60_000,
      now,
    });
    await reserveSalt(store, challenge.salt, powSaltKey, 60);

    const first = await consumeSalt(store, challenge.salt, powSaltKey);
    const second = await consumeSalt(store, challenge.salt, powSaltKey);
    expect(first).toBe(true);
    expect(second).toBe(false);
  });

  it("returns false for a salt that was never reserved", async () => {
    const store = memoryStore();
    expect(await consumeSalt(store, "never.reserved", powSaltKey)).toBe(false);
  });

  it("falls back to get+delete when the store lacks getAndDelete", async () => {
    const backing = memoryStore();
    const store = {
      get: backing.get,
      set: backing.set,
      delete: backing.delete,
    };
    await reserveSalt(store, "salt.123", powSaltKey, 60);
    expect(await consumeSalt(store, "salt.123", powSaltKey)).toBe(true);
    expect(await consumeSalt(store, "salt.123", powSaltKey)).toBe(false);
  });
});
