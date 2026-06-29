import type { GenericEndpointContext } from "better-auth";
import { hashSubject, key } from "../store/keys";
import type { Detector, DetectorContext, DetectorResult } from "../types";

/** The detector id for the impossible-travel detector. */
const TRAVEL_DETECTOR_ID = "impossible-travel";

/** The detector id for the geo allow/deny detector. */
const GEO_DETECTOR_ID = "geo-block";

/**
 * The default paths the impossible-travel detector watches: the credential and
 * social sign-in entry points, where a successful authentication pins a user to
 * an IP-derived location we can compare against the last-seen one.
 */
const DEFAULT_TRAVEL_PATHS = [
  "/sign-in/email",
  "/sign-in/username",
  "/sign-in/social",
];

/**
 * The default paths the geo-block detector watches: the sign-in and sign-up
 * entry points. Geo policy is evaluated from the request IP alone, before the
 * credential check, so it can run in the BEFORE phase.
 */
const DEFAULT_GEO_PATHS = [
  "/sign-in/email",
  "/sign-in/username",
  "/sign-in/social",
  "/sign-up/email",
];

/**
 * A resolved geographic location for an IP address. `latitude`/`longitude` are
 * decimal degrees (WGS-84); `country` is an ISO-3166 alpha-2 code (uppercase).
 * Either coordinate pair or country may be absent depending on the database
 * precision (a country-only fallback yields `latitude`/`longitude: null`).
 */
export interface GeoLocation {
  /** Latitude in decimal degrees, or `null` when only country-level data exists. */
  latitude: number | null;
  /** Longitude in decimal degrees, or `null` when only country-level data exists. */
  longitude: number | null;
  /** ISO-3166 alpha-2 country code (uppercase), or `null` when unknown. */
  country: string | null;
}

/**
 * Resolves an IP address to a {@link GeoLocation}. Pluggable so the detector
 * never bundles a multi-megabyte GeoLite2 `.mmdb` — a deployment wires a
 * lazy-loaded `maxmind`/`@maxmind/geoip2-node` reader (or a country-only
 * fallback) and passes it in. Return `null` to abstain (location unknown), which
 * the detectors treat per the fail-open policy.
 */
export type GeoLookup = (
  ip: string,
) => GeoLocation | null | Promise<GeoLocation | null>;

/** The persisted last-seen location for a user, JSON-encoded in the store. */
interface LastSeen {
  /** Latitude in decimal degrees. */
  lat: number;
  /** Longitude in decimal degrees. */
  lon: number;
  /** ISO-3166 alpha-2 country code, when known. */
  country: string | null;
  /** Epoch-ms timestamp of the observation. */
  at: number;
}

/** Mean Earth radius in kilometres, used by the Haversine formula. */
const EARTH_RADIUS_KM = 6371;

/** Degrees → radians. */
function toRadians(degrees: number): number {
  return (degrees * Math.PI) / 180;
}

/**
 * Great-circle distance in kilometres between two lat/lon points via the
 * Haversine formula. Exported for unit testing.
 */
export function haversineKm(
  a: { lat: number; lon: number },
  b: { lat: number; lon: number },
): number {
  const dLat = toRadians(b.lat - a.lat);
  const dLon = toRadians(b.lon - a.lon);
  const lat1 = toRadians(a.lat);
  const lat2 = toRadians(b.lat);
  const h =
    Math.sin(dLat / 2) ** 2 +
    Math.cos(lat1) * Math.cos(lat2) * Math.sin(dLon / 2) ** 2;
  return 2 * EARTH_RADIUS_KM * Math.asin(Math.min(1, Math.sqrt(h)));
}

/** Read the Better Auth server secret off the context to pepper hashed subjects. */
function resolveSecret(ctx: GenericEndpointContext): string | undefined {
  return (ctx as unknown as { context?: { secret?: string } }).context?.secret;
}

/** Pull a string off an unknown value, or `null`. */
function readString(value: unknown): string | null {
  return typeof value === "string" && value.length > 0 ? value : null;
}

/**
 * Resolve a STABLE user subject for the request, used to key the per-user
 * last-seen location and the risk flag.
 *
 * The subject must be identical across the BEFORE phase (`detect`, which has only
 * the request body — the user is not yet authenticated) and the AFTER phase
 * (`observe`, which additionally has the freshly minted session). The body
 * identifier (`email`/`username`/`identifier`) is present in *both* phases for a
 * credential sign-in, so it is preferred; the session user's email/id is only a
 * fallback for flows where the body carries no identifier (e.g. a social
 * callback), and is consistent within that flow.
 */
function resolveUserSubject(ctx: GenericEndpointContext): string | null {
  const anyCtx = ctx as unknown as {
    body?: { email?: unknown; username?: unknown; identifier?: unknown };
    context?: {
      newSession?: { user?: { id?: unknown; email?: unknown } } | null;
      session?: { user?: { id?: unknown; email?: unknown } } | null;
    };
  };
  const active = anyCtx.context?.newSession ?? anyCtx.context?.session ?? null;
  return (
    readString(anyCtx.body?.email) ??
    readString(anyCtx.body?.username) ??
    readString(anyCtx.body?.identifier) ??
    readString(active?.user?.email) ??
    readString(active?.user?.id)
  );
}

/** Build the per-user last-seen-location key (hashed subject). */
function lastSeenKey(userDigest: string): string {
  return key(TRAVEL_DETECTOR_ID, "last", userDigest);
}

/** Build the per-user "flagged risky" key consumed by the BEFORE phase. */
function flagKey(userDigest: string): string {
  return key(TRAVEL_DETECTOR_ID, "flag", userDigest);
}

/**
 * Options for {@link impossibleTravelDetector}.
 *
 * The detector compares a user's current sign-in location against the location
 * of their previous successful sign-in. When the great-circle distance exceeds
 * {@link minDistanceKm} **and** the implied travel speed exceeds
 * {@link maxSpeedKmh}, the jump is physically impossible — the account is flagged
 * and the *next* authentication attempt is challenged (the current one already
 * succeeded; impossible travel is only knowable after the user is identified).
 */
export interface ImpossibleTravelOptions {
  /**
   * The {@link GeoLookup} resolving an IP to coordinates. Required — without it
   * the detector cannot place a request and abstains on every call.
   */
  geo: GeoLookup;
  /**
   * Minimum great-circle distance (km) between consecutive sign-ins for a jump
   * to count. Below this, even a fast apparent speed is ignored (two points in
   * the same metro can geolocate hundreds of km apart). Default: 500.
   */
  minDistanceKm?: number;
  /**
   * Minimum implied speed (km/h) — `distance / elapsedHours` — for a jump to be
   * flagged as impossible. ~900 km/h is roughly commercial-jet cruise; above it
   * the traveller cannot have moved between the two points in the elapsed time.
   * Default: 900.
   */
  maxSpeedKmh?: number;
  /**
   * How long (seconds) a flagged user stays challenge-gated after an impossible
   * jump, and the TTL of the stored last-seen location. Default: 86_400 (1 day).
   */
  ttlSeconds?: number;
  /**
   * The action when a flagged user next authenticates. `challenge` (default) is
   * a step-up, not a lockout — a legitimate traveller can clear it; `block`
   * hard-denies.
   */
  action?: "challenge" | "block";
  /**
   * The request paths this detector applies to. Default: the email/username/
   * social sign-in routes.
   */
  paths?: string[];
}

/**
 * An impossible-travel detector.
 *
 * Wiring:
 * - `observe()` (after a *successful* sign-in) geolocates the request IP and
 *   compares it to the user's stored last-seen location. A jump that is both far
 *   ({@link ImpossibleTravelOptions.minDistanceKm}) and faster than
 *   {@link ImpossibleTravelOptions.maxSpeedKmh} flags the account (a short-lived
 *   store key) and emits `security_impossible_travel`. The last-seen location is
 *   then updated to the current one.
 * - `detect()` (before the handler) challenges/blocks a user that was flagged by
 *   a recent impossible jump, before their credentials are checked.
 *
 * The user subject and IP are hashed with the server secret as a pepper, so the
 * store holds no raw PII. Pure function of `(ctx)` with an injectable clock, so
 * it is deterministically unit-testable against the in-memory store.
 */
export function impossibleTravelDetector(
  options: ImpossibleTravelOptions,
): Detector {
  const geo = options.geo;
  const minDistanceKm = options.minDistanceKm ?? 500;
  const maxSpeedKmh = options.maxSpeedKmh ?? 900;
  const ttlSeconds = options.ttlSeconds ?? 86_400;
  const action = options.action ?? "challenge";
  const paths = options.paths ?? DEFAULT_TRAVEL_PATHS;

  /** The hashed user subject for this request, or `null` when unresolvable. */
  function userDigest(ctx: DetectorContext): string | null {
    const secret = resolveSecret(ctx.request);
    const subject = resolveUserSubject(ctx.request);
    return subject ? hashSubject(subject, secret) : null;
  }

  return {
    id: TRAVEL_DETECTOR_ID,
    matches: (path) => paths.includes(path),

    async detect(ctx): Promise<DetectorResult | null> {
      const digest = userDigest(ctx);
      if (!digest) return null;
      const flagged = await ctx.store.get(flagKey(digest));
      if (!flagged) return null;

      let metadata: Record<string, unknown> = { detector: TRAVEL_DETECTOR_ID };
      try {
        const parsed = JSON.parse(flagged) as Record<string, unknown>;
        metadata = { ...metadata, ...parsed };
      } catch {
        /* flag carried no structured payload */
      }

      return {
        action,
        event: "security_impossible_travel",
        reason: "impossible travel: account flagged by a prior far/fast jump",
        score: 90,
        ttl: ttlSeconds,
        code:
          action === "challenge" ? "CHALLENGE_REQUIRED" : "IMPOSSIBLE_TRAVEL",
        metadata,
      };
    },

    async observe(ctx, outcome): Promise<void> {
      // Only a *successful* sign-in pins a user to a location worth comparing;
      // a failed attempt never establishes a session.
      if (outcome.status !== "success") return;
      const digest = userDigest(ctx);
      if (!digest) return;
      const ip = ctx.ipAddress ?? null;
      if (!ip) return;

      const here = await geo(ip);
      if (!here || here.latitude === null || here.longitude === null) {
        // No coordinates → cannot compute travel. Leave any prior last-seen
        // intact (fail-open: a single un-geolocatable request never blesses or
        // flags the account).
        return;
      }
      const now = ctx.now().getTime();
      const current: LastSeen = {
        lat: here.latitude,
        lon: here.longitude,
        country: here.country,
        at: now,
      };

      const prevRaw = await ctx.store.get(lastSeenKey(digest));
      let prev: LastSeen | null = null;
      if (prevRaw) {
        try {
          prev = JSON.parse(prevRaw) as LastSeen;
        } catch {
          prev = null;
        }
      }

      // Always advance the last-seen location so the next comparison is against
      // the most recent known position.
      await ctx.store.set(
        lastSeenKey(digest),
        JSON.stringify(current),
        ttlSeconds,
      );

      if (!prev) return; // First observation: nothing to compare against.

      const distanceKm = haversineKm(
        { lat: prev.lat, lon: prev.lon },
        { lat: current.lat, lon: current.lon },
      );
      const elapsedHours = Math.max(0, (now - prev.at) / 3_600_000);
      // Guard a zero/near-zero elapsed time: two near-simultaneous sign-ins from
      // distant locations imply an unbounded speed, which is the strongest
      // possible signal — treat it as exceeding the cap.
      const speedKmh =
        elapsedHours > 0 ? distanceKm / elapsedHours : Number.POSITIVE_INFINITY;

      const impossible = distanceKm >= minDistanceKm && speedKmh > maxSpeedKmh;
      if (!impossible) return;

      const detail = {
        detector: TRAVEL_DETECTOR_ID,
        distanceKm: Math.round(distanceKm),
        speedKmh: Number.isFinite(speedKmh) ? Math.round(speedKmh) : null,
        elapsedHours: Math.round(elapsedHours * 100) / 100,
        fromCountry: prev.country,
        toCountry: current.country,
      };
      // Flag the account so the BEFORE phase challenges the next attempt. The
      // structured detail rides along so the eventual challenge event carries
      // the jump context.
      await ctx.store.set(flagKey(digest), JSON.stringify(detail), ttlSeconds);
    },
  };
}

/**
 * Options for {@link geoBlockDetector}.
 *
 * Exactly one of {@link allow}/{@link deny} expresses the policy: an `allow`
 * list permits only those countries (everything else is blocked); a `deny` list
 * blocks those countries (everything else is allowed). Country codes are
 * ISO-3166 alpha-2 and matched case-insensitively.
 */
export interface GeoBlockOptions {
  /**
   * The {@link GeoLookup} resolving an IP to its country. Required.
   */
  geo: GeoLookup;
  /**
   * Allow-list of ISO-3166 alpha-2 country codes. When set, a request from any
   * country NOT in this list is blocked. Mutually exclusive with {@link deny}.
   */
  allow?: string[];
  /**
   * Deny-list of ISO-3166 alpha-2 country codes. When set, a request from any
   * country IN this list is blocked. Mutually exclusive with {@link allow}.
   */
  deny?: string[];
  /**
   * The action when geo policy rejects a request. Default `block`; set to
   * `challenge` to step-up instead of hard-denying.
   */
  action?: "block" | "challenge";
  /**
   * The request paths this detector applies to. Default: sign-in (email /
   * username / social) and email sign-up.
   */
  paths?: string[];
}

/**
 * A geo allow/deny-list detector.
 *
 * Runs in `detect()` (the BEFORE phase) and decides purely from the request IP's
 * country, before the credential check. With an `allow` list it blocks any
 * country not on the list; with a `deny` list it blocks the listed countries.
 * Emits `security_geo_blocked`.
 *
 * Fails open per the runner's policy: a `null`/country-less lookup (unknown
 * location) abstains rather than blocking — geo policy never denies a request it
 * cannot place. Deployments wanting fail-closed semantics for unplaceable IPs
 * should run sentinel with `failOpen:false` and a `geo` that throws on miss.
 */
export function geoBlockDetector(options: GeoBlockOptions): Detector {
  const geo = options.geo;
  const action = options.action ?? "block";
  const paths = options.paths ?? DEFAULT_GEO_PATHS;
  const allow = options.allow?.map((c) => c.toUpperCase());
  const deny = options.deny?.map((c) => c.toUpperCase());

  return {
    id: GEO_DETECTOR_ID,
    matches: (path) => paths.includes(path),

    async detect(ctx): Promise<DetectorResult | null> {
      const ip = ctx.ipAddress ?? null;
      if (!ip) return null; // Cannot place an absent IP — abstain.
      const here = await geo(ip);
      const country = here?.country ? here.country.toUpperCase() : null;
      if (!country) return null; // Unknown country — abstain (fail-open).

      let blocked = false;
      if (allow) {
        blocked = !allow.includes(country);
      } else if (deny) {
        blocked = deny.includes(country);
      }
      if (!blocked) return null;

      return {
        action,
        event: "security_geo_blocked",
        reason: `geo policy: country ${country} not permitted`,
        score: 80,
        code: action === "challenge" ? "CHALLENGE_REQUIRED" : "GEO_BLOCKED",
        metadata: {
          detector: GEO_DETECTOR_ID,
          country,
          policy: allow ? "allow" : "deny",
        },
      };
    },
  };
}
