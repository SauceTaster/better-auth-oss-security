import { afterEach, describe, expect, it } from "vitest";
import { __test, POW_TOKEN_HEADER, VISITOR_ID_HEADER } from "../src/client";

/** A minimal in-memory `Storage` stand-in for the `localStorage` path. */
function fakeStorage(): Storage {
  const map = new Map<string, string>();
  return {
    get length() {
      return map.size;
    },
    clear: () => map.clear(),
    getItem: (k: string) => (map.has(k) ? (map.get(k) as string) : null),
    key: (i: number) => Array.from(map.keys())[i] ?? null,
    removeItem: (k: string) => void map.delete(k),
    setItem: (k: string, v: string) => void map.set(k, v),
  } as Storage;
}

afterEach(() => {
  (globalThis as { localStorage?: Storage }).localStorage = undefined;
});

describe("sentinelClient header constants", () => {
  it("uses the headers the server reads", () => {
    expect(VISITOR_ID_HEADER).toBe("x-visitor-id");
    expect(POW_TOKEN_HEADER).toBe("x-sentinel-pow");
  });
});

describe("generateVisitorId", () => {
  it("produces distinct, non-empty opaque ids", () => {
    const a = __test.generateVisitorId();
    const b = __test.generateVisitorId();
    expect(a).toBeTruthy();
    expect(b).toBeTruthy();
    expect(a).not.toBe(b);
  });
});

describe("resolveVisitorId persistence", () => {
  it("persists and reuses the id across calls via localStorage", () => {
    const storage = fakeStorage();
    (globalThis as { localStorage?: Storage }).localStorage = storage;

    const first = __test.resolveVisitorId();
    const second = __test.resolveVisitorId();

    expect(first).toBe(second);
    expect(storage.getItem(__test.VISITOR_ID_STORAGE_KEY)).toBe(first);
  });

  it("reads a pre-existing persisted id instead of minting a new one", () => {
    const storage = fakeStorage();
    storage.setItem(__test.VISITOR_ID_STORAGE_KEY, "preexisting-id");
    (globalThis as { localStorage?: Storage }).localStorage = storage;

    expect(__test.resolveVisitorId()).toBe("preexisting-id");
  });
});

describe("resolveAuthBaseUrl", () => {
  it("prefers the better-fetch baseURL (trailing slash trimmed)", () => {
    expect(
      __test.resolveAuthBaseUrl(
        "http://host/api/auth/sign-in/email",
        "http://host/api/auth/",
      ),
    ).toBe("http://host/api/auth");
  });

  it("falls back to the request origin when no baseURL is provided", () => {
    expect(
      __test.resolveAuthBaseUrl(
        "http://host:3000/api/auth/sign-in/email",
        undefined,
      ),
    ).toBe("http://host:3000");
  });

  it("appends the configured basePath to the origin fallback (sub-path mount)", () => {
    expect(
      __test.resolveAuthBaseUrl(
        "http://host:3000/api/auth/sign-in/email",
        undefined,
        "/api/auth",
      ),
    ).toBe("http://host:3000/api/auth");
  });

  it("normalizes a basePath lacking a leading slash / carrying a trailing one", () => {
    expect(
      __test.resolveAuthBaseUrl(
        "http://host/auth/sign-in/email",
        undefined,
        "auth/",
      ),
    ).toBe("http://host/auth");
  });

  it("ignores the basePath when an explicit baseURL is present", () => {
    expect(
      __test.resolveAuthBaseUrl(
        "http://host/api/auth/sign-in/email",
        "http://host/api/auth",
        "/ignored",
      ),
    ).toBe("http://host/api/auth");
  });

  it("returns null for an unparseable url with no baseURL", () => {
    expect(
      __test.resolveAuthBaseUrl("/relative/only", undefined, "/api/auth"),
    ).toBeNull();
  });
});

describe("normalizeBasePath", () => {
  it("returns the empty string for undefined, empty, and a bare slash", () => {
    expect(__test.normalizeBasePath(undefined)).toBe("");
    expect(__test.normalizeBasePath("")).toBe("");
    expect(__test.normalizeBasePath("/")).toBe("");
  });

  it("ensures a single leading slash and strips trailing slashes", () => {
    expect(__test.normalizeBasePath("api/auth")).toBe("/api/auth");
    expect(__test.normalizeBasePath("/api/auth/")).toBe("/api/auth");
    expect(__test.normalizeBasePath("  /api/auth//  ")).toBe("/api/auth");
  });
});

describe("isChallengeRequired", () => {
  it("matches a 403 with the CHALLENGE_REQUIRED code", async () => {
    const res = new Response(JSON.stringify({ code: "CHALLENGE_REQUIRED" }), {
      status: 403,
    });
    expect(await __test.isChallengeRequired(res)).toBe(true);
  });

  it("ignores a 403 with a different code", async () => {
    const res = new Response(JSON.stringify({ code: "RATE_LIMIT_EXCEEDED" }), {
      status: 403,
    });
    expect(await __test.isChallengeRequired(res)).toBe(false);
  });

  it("ignores a non-403 even with the challenge code", async () => {
    const res = new Response(JSON.stringify({ code: "CHALLENGE_REQUIRED" }), {
      status: 429,
    });
    expect(await __test.isChallengeRequired(res)).toBe(false);
  });

  it("ignores a 403 with a non-JSON body", async () => {
    const res = new Response("not json", { status: 403 });
    expect(await __test.isChallengeRequired(res)).toBe(false);
  });
});

describe("CLIENT_ERROR_CODES projection", () => {
  it("projects the flat server codes into {code,message} entries", () => {
    expect(__test.CLIENT_ERROR_CODES.CHALLENGE_REQUIRED).toEqual({
      code: "CHALLENGE_REQUIRED",
      message: "Security challenge required",
    });
  });
});
