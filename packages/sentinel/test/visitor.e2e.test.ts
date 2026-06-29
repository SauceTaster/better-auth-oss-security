import { betterAuth } from "better-auth";
import { memoryAdapter } from "better-auth/adapters/memory";
import { describe, expect, it } from "vitest";
import { sentinel } from "../src/plugin";
import { memoryStore } from "../src/store/memory";
import type { Detector, DetectorContext } from "../src/types";
import { VISITOR_ID_COOKIE, verifyVisitorId } from "../src/visitor";

const SECRET = "test-secret-test-secret-test-secret";

/** Memory adapter throws on reads of unseeded models, so seed the standard tables. */
function freshDb(): Record<string, unknown[]> {
  return { user: [], session: [], account: [], verification: [] };
}

/**
 * A no-op detector that watches `/sign-in/email` purely to record the visitor id
 * threaded into the detector context, so the test can assert the trusted id (not
 * a raw header) reaches detectors.
 */
function recordingDetector(seen: Array<string | null | undefined>): Detector {
  return {
    id: "recorder",
    matches: (path) => path === "/sign-in/email",
    detect: (ctx: DetectorContext) => {
      seen.push(ctx.visitorId);
      return null;
    },
  };
}

function makeAuth(opts: {
  seen: Array<string | null | undefined>;
  fingerprint?: boolean;
}) {
  const db = freshDb();
  const auth = betterAuth({
    baseURL: "http://localhost:3000",
    secret: SECRET,
    database: memoryAdapter(db),
    emailAndPassword: { enabled: true },
    plugins: [
      sentinel({
        store: memoryStore(),
        detectors: [recordingDetector(opts.seen)],
        ...(opts.fingerprint === undefined
          ? {}
          : { fingerprint: opts.fingerprint }),
      }),
    ],
  });
  return { auth, db };
}

async function seedUser(
  auth: ReturnType<typeof makeAuth>["auth"],
  email: string,
) {
  await auth.api.signUpEmail({
    body: { email, password: "Correct-Password-1!", name: "U" },
  });
}

/** Pull the signed visitor-id value out of a Set-Cookie response header. */
function visitorCookieFrom(headers: Headers): string | null {
  const setCookies = headers.getSetCookie?.() ?? [];
  for (const cookie of setCookies) {
    if (cookie.startsWith(`${VISITOR_ID_COOKIE}=`)) {
      const value = cookie.slice(`${VISITOR_ID_COOKIE}=`.length).split(";")[0];
      return decodeURIComponent(value ?? "");
    }
  }
  return null;
}

describe("visitor fingerprint (end-to-end)", () => {
  it("issues a signed, httpOnly visitor-id cookie + X-Visitor-Id header on first request", async () => {
    const seen: Array<string | null | undefined> = [];
    const { auth } = makeAuth({ seen });
    await seedUser(auth, "victim@example.com");

    // Drive a real Request so Set-Cookie response headers are observable.
    const res = await auth.handler(
      new Request("http://localhost:3000/api/auth/sign-in/email", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          email: "victim@example.com",
          password: "Wrong-Password-9!",
        }),
      }),
    );

    const signedCookie = visitorCookieFrom(res.headers);
    expect(signedCookie).not.toBeNull();

    // The cookie value is a genuine server-signed id (verifies under the secret).
    const verified = await verifyVisitorId(signedCookie!, SECRET);
    expect(verified.ok).toBe(true);

    // It is httpOnly + SameSite=Lax (forge-resistant, not JS-readable).
    const rawSetCookie = (res.headers.getSetCookie?.() ?? []).find((c) =>
      c.startsWith(`${VISITOR_ID_COOKIE}=`),
    );
    expect(rawSetCookie?.toLowerCase()).toContain("httponly");
    expect(rawSetCookie?.toLowerCase()).toContain("samesite=lax");

    // It is echoed in the response header for non-cookie clients.
    expect(res.headers.get("x-visitor-id")).toBe(signedCookie);

    // The detector saw the *bare trusted id*, not the signed wire value.
    expect(seen.length).toBeGreaterThan(0);
    if (verified.ok) {
      expect(seen).toContain(verified.id);
    }
  });

  it("threads a stable trusted id across requests presenting the signed cookie", async () => {
    const seen: Array<string | null | undefined> = [];
    const { auth } = makeAuth({ seen });
    await seedUser(auth, "stable@example.com");

    const first = await auth.handler(
      new Request("http://localhost:3000/api/auth/sign-in/email", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          email: "stable@example.com",
          password: "Wrong-Password-9!",
        }),
      }),
    );
    const signedCookie = visitorCookieFrom(first.headers);
    expect(signedCookie).not.toBeNull();

    // Replay the signed cookie on a second request: it must be trusted as-is,
    // NOT re-issued (no new Set-Cookie), and the same id reaches the detector.
    const second = await auth.handler(
      new Request("http://localhost:3000/api/auth/sign-in/email", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          cookie: `${VISITOR_ID_COOKIE}=${encodeURIComponent(signedCookie!)}`,
        },
        body: JSON.stringify({
          email: "stable@example.com",
          password: "Wrong-Password-9!",
        }),
      }),
    );

    expect(visitorCookieFrom(second.headers)).toBeNull();

    const verified = await verifyVisitorId(signedCookie!, SECRET);
    expect(verified.ok).toBe(true);
    if (verified.ok) {
      const idOccurrences = seen.filter((v) => v === verified.id).length;
      // Seen on both requests (before-hook detect runs each time).
      expect(idOccurrences).toBeGreaterThanOrEqual(2);
    }
  });

  it("discards a forged X-Visitor-Id header and issues a fresh signed id", async () => {
    const seen: Array<string | null | undefined> = [];
    const { auth } = makeAuth({ seen });
    await seedUser(auth, "forge@example.com");

    const forged = "ffffffffffffffffffffffffffffffff.deadbeefdeadbeef";
    const res = await auth.handler(
      new Request("http://localhost:3000/api/auth/sign-in/email", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          "x-visitor-id": forged,
        },
        body: JSON.stringify({
          email: "forge@example.com",
          password: "Wrong-Password-9!",
        }),
      }),
    );

    // A fresh id was minted (the forged one was rejected).
    const signedCookie = visitorCookieFrom(res.headers);
    expect(signedCookie).not.toBeNull();
    expect(signedCookie).not.toBe(forged);

    // The detector never saw the forged id.
    expect(seen).not.toContain("ffffffffffffffffffffffffffffffff");
  });

  it("issues no visitor cookie when fingerprint is disabled", async () => {
    const seen: Array<string | null | undefined> = [];
    const { auth } = makeAuth({ seen, fingerprint: false });
    await seedUser(auth, "nofp@example.com");

    const res = await auth.handler(
      new Request("http://localhost:3000/api/auth/sign-in/email", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          email: "nofp@example.com",
          password: "Wrong-Password-9!",
        }),
      }),
    );

    expect(visitorCookieFrom(res.headers)).toBeNull();
    // Detectors see a null visitor id when fingerprinting is off.
    expect(seen.every((v) => v === null)).toBe(true);
  });
});
