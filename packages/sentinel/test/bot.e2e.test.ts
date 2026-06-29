import { betterAuth } from "better-auth";
import { memoryAdapter } from "better-auth/adapters/memory";
import { describe, expect, it } from "vitest";
import { botDetector } from "../src/detectors/bot";
import { sentinel } from "../src/plugin";
import { memoryStore } from "../src/store/memory";
import type { SecurityEvent } from "../src/types";

const SECRET = "test-secret-test-secret-test-secret";

/** Memory adapter throws on reads of unseeded models, so seed the standard tables. */
function freshDb(): Record<string, unknown[]> {
  return { user: [], session: [], account: [], verification: [] };
}

function captureEmitter(): {
  emit: (event: SecurityEvent) => void;
  events: SecurityEvent[];
} {
  const events: SecurityEvent[] = [];
  return { emit: (event) => events.push(event), events };
}

function makeAuth(emit?: (e: SecurityEvent) => void) {
  const db = freshDb();
  const auth = betterAuth({
    baseURL: "http://localhost:3000",
    secret: SECRET,
    database: memoryAdapter(db),
    emailAndPassword: { enabled: true },
    plugins: [
      sentinel({
        store: memoryStore(),
        // Disable the server fingerprint so it doesn't add an extra detector
        // pass; the bot detector under test runs on its own.
        fingerprint: false,
        // Scope to sign-in only so the (header-less) programmatic sign-up used to
        // seed test users isn't itself flagged as a bot.
        detectors: [botDetector({ paths: ["/sign-in/email"] })],
        ...(emit ? { emit } : {}),
      }),
    ],
  });
  return { auth, db };
}

/** A complete, browser-like header set so a real user is never flagged. */
const BROWSER_HEADERS: Record<string, string> = {
  "content-type": "application/json",
  "user-agent":
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36",
  accept: "text/html,application/json,*/*",
  "sec-fetch-mode": "cors",
  "sec-fetch-site": "same-origin",
};

async function seedUser(
  auth: ReturnType<typeof makeAuth>["auth"],
  email: string,
) {
  await auth.api.signUpEmail({
    body: { email, password: "Correct-Password-1!", name: "U" },
  });
}

describe("bot detector (end-to-end)", () => {
  it("blocks a known-bot user-agent before the credential check", async () => {
    const cap = captureEmitter();
    const { auth } = makeAuth(cap.emit);
    await seedUser(auth, "victim@example.com");

    const res = await auth.handler(
      new Request("http://localhost:3000/api/auth/sign-in/email", {
        method: "POST",
        // curl UA → bot; even though the password is correct, the bot gate fires
        // first and the request never reaches the credential check.
        headers: {
          "content-type": "application/json",
          "user-agent": "curl/8.4.0",
        },
        body: JSON.stringify({
          email: "victim@example.com",
          password: "Correct-Password-1!",
        }),
      }),
    );

    expect(res.status).toBe(403);
    const body = (await res.json()) as { code?: string };
    expect(body.code).toBe("BOT_DETECTED");

    const event = cap.events.find(
      (e) => e.eventName === "security_bot_blocked",
    );
    expect(event).toBeTruthy();
    expect(event?.action).toBe("block");
    expect(event?.detector).toBe("bot");
  });

  it("lets a real browser through to the (normal) credential flow", async () => {
    const cap = captureEmitter();
    const { auth } = makeAuth(cap.emit);
    await seedUser(auth, "human@example.com");

    // Correct credentials + a browser-like header set must sign in normally.
    const res = await auth.handler(
      new Request("http://localhost:3000/api/auth/sign-in/email", {
        method: "POST",
        headers: BROWSER_HEADERS,
        body: JSON.stringify({
          email: "human@example.com",
          password: "Correct-Password-1!",
        }),
      }),
    );

    expect(res.status).toBe(200);
    expect(cap.events.some((e) => e.eventName === "security_bot_blocked")).toBe(
      false,
    );
  });
});
