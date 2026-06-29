import type { GeoLocation, GeoLookup } from "./geo";

/**
 * The minimal shape of a MaxMind GeoLite2/GeoIP2 City lookup result that
 * {@link mmdbGeoLookup} reads. Mirrors the relevant subset of the objects
 * returned by `maxmind`'s `Reader<CityResponse>.get(ip)` and
 * `@maxmind/geoip2-node`'s `Reader.city(ip)` — both expose `location` (with
 * decimal `latitude`/`longitude`) and `country` (with an ISO-3166 `iso_code` /
 * `isoCode`). Every field is optional so a partial/country-only record degrades
 * gracefully to a country-level {@link GeoLocation}.
 */
export interface MmdbCityResult {
  /** Per-IP coordinates; absent on a country-only database or a partial record. */
  location?: {
    /** Latitude in decimal degrees (WGS-84). */
    latitude?: number | null;
    /** Longitude in decimal degrees (WGS-84). */
    longitude?: number | null;
  } | null;
  /** Country record. `iso_code` is the `maxmind` field; `isoCode` the node SDK's. */
  country?: {
    /** ISO-3166 alpha-2 country code (`maxmind` / node-mmdb naming). */
    iso_code?: string | null;
    /** ISO-3166 alpha-2 country code (`@maxmind/geoip2-node` naming). */
    isoCode?: string | null;
  } | null;
}

/**
 * The minimal reader contract {@link mmdbGeoLookup} adapts. Both popular MaxMind
 * libraries are accepted without naming either as a dependency:
 *
 * - `maxmind` exposes `reader.get(ip)` returning a `CityResponse | null`.
 * - `@maxmind/geoip2-node` exposes `reader.city(ip)` returning a `City` (and
 *   throwing `AddressNotFoundError` on a miss).
 *
 * Provide whichever your reader has; if both are present `get` is preferred (it
 * is the cheaper, throw-free path).
 */
export interface MmdbReaderLike {
  /** `maxmind` style: returns the record or `null` on a miss (does not throw). */
  get?: (ip: string) => MmdbCityResult | null | undefined;
  /** `@maxmind/geoip2-node` style: returns the record, throwing on a miss. */
  city?: (ip: string) => MmdbCityResult;
}

/** Options for {@link mmdbGeoLookup}. */
export interface MmdbGeoLookupOptions {
  /**
   * A lazily-opened MaxMind City (or Country) reader. The multi-megabyte
   * GeoLite2 `.mmdb` is the deployment's concern — open it once at boot
   * (`await maxmind.open(path)` / `Reader.open(buffer)`) and pass the resulting
   * reader here. It is never bundled by this package.
   */
  reader: MmdbReaderLike;
}

/** Pull a finite number off an unknown value, or `null`. */
function readNumber(value: unknown): number | null {
  return typeof value === "number" && Number.isFinite(value) ? value : null;
}

/** Pull a non-empty, uppercased ISO country code off an unknown value, or `null`. */
function readCountry(value: unknown): string | null {
  return typeof value === "string" && value.length > 0
    ? value.toUpperCase()
    : null;
}

/** Project an {@link MmdbCityResult} onto a {@link GeoLocation}. */
function toGeoLocation(record: MmdbCityResult | null | undefined): GeoLocation {
  const country =
    readCountry(record?.country?.iso_code) ??
    readCountry(record?.country?.isoCode);
  const latitude = readNumber(record?.location?.latitude);
  const longitude = readNumber(record?.location?.longitude);
  // A coordinate is only meaningful as a pair; if either is missing, degrade to
  // a country-only location (the geo detectors treat null coordinates as a
  // country-level fallback and abstain from distance math).
  if (latitude === null || longitude === null) {
    return { latitude: null, longitude: null, country };
  }
  return { latitude, longitude, country };
}

/**
 * Adapt a lazily-opened MaxMind GeoLite2/GeoIP2 City (or Country) reader into the
 * {@link GeoLookup} shape consumed by {@link import("./geo").geoBlockDetector} and
 * {@link import("./geo").impossibleTravelDetector}.
 *
 * This is an optional, documented convenience — NOT a dependency. The package
 * never bundles the GeoLite2 database nor the `maxmind`/`@maxmind/geoip2-node`
 * libraries; a deployment opens the reader itself and hands it in:
 *
 * ```ts
 * import maxmind from "maxmind";
 * const reader = await maxmind.open("./GeoLite2-City.mmdb");
 * sentinel({
 *   detectors: [geoBlockDetector({ geo: mmdbGeoLookup({ reader }), deny: ["RU"] })],
 * });
 * ```
 *
 * A City database yields `{ latitude, longitude, country }`; a Country-only
 * database (or a record missing coordinates) yields
 * `{ latitude: null, longitude: null, country }`, which the geo detectors treat
 * as a country-level fallback (impossible-travel abstains, geo-block still
 * enforces). An address not found in the database — `null` from a `get`-style
 * reader, or an `AddressNotFoundError` thrown by a `city`-style reader — resolves
 * to `null`, which the detectors treat as "location unknown" (fail-open). Any
 * other reader error propagates to the runner's fail-open handling.
 */
export function mmdbGeoLookup(options: MmdbGeoLookupOptions): GeoLookup {
  const reader = options.reader;
  const getFn = typeof reader.get === "function" ? reader.get : null;
  const cityFn = typeof reader.city === "function" ? reader.city : null;
  if (!getFn && !cityFn) {
    throw new TypeError(
      "mmdbGeoLookup: reader must expose a `get(ip)` (maxmind) or `city(ip)` (@maxmind/geoip2-node) method",
    );
  }

  return (ip: string): GeoLocation | null => {
    // Prefer the throw-free `get` (maxmind) path; a miss is a plain `null`.
    if (getFn) {
      const record = getFn(ip);
      if (record === null || record === undefined) return null;
      return toGeoLocation(record);
    }
    // Fall back to the `city` (node SDK) path. A not-found address throws an
    // `AddressNotFoundError`; treat that as an abstaining `null` rather than
    // letting a routine miss surface as a detector error. Other errors (a
    // corrupt db, an invalid IP) propagate to the runner's fail-open policy.
    try {
      // `cityFn` is non-null here: `getFn` was null and the constructor check
      // guarantees at least one method exists.
      const record = (cityFn as (ip: string) => MmdbCityResult)(ip);
      return toGeoLocation(record);
    } catch (err) {
      if (isAddressNotFound(err)) return null;
      throw err;
    }
  };
}

/**
 * Whether an error thrown by a `city`-style reader is a routine "address not in
 * the database" miss (which abstains) rather than a real fault. The node SDK
 * names this `AddressNotFoundError`; we match by name to avoid importing the
 * class.
 */
function isAddressNotFound(err: unknown): boolean {
  return (
    typeof err === "object" &&
    err !== null &&
    "name" in err &&
    (err as { name?: unknown }).name === "AddressNotFoundError"
  );
}
