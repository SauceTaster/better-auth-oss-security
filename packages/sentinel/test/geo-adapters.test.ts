import { describe, expect, it, vi } from "vitest";
import type { GeoLocation } from "../src/detectors/geo";
import {
  type MmdbCityResult,
  type MmdbReaderLike,
  mmdbGeoLookup,
} from "../src/detectors/geo-adapters";

/** A City record as the `maxmind` library returns it (`iso_code`). */
const NEW_YORK: MmdbCityResult = {
  location: { latitude: 40.7128, longitude: -74.006 },
  country: { iso_code: "us" },
};

/** The same place as `@maxmind/geoip2-node` returns it (`isoCode`). */
const NEW_YORK_NODE: MmdbCityResult = {
  location: { latitude: 40.7128, longitude: -74.006 },
  country: { isoCode: "US" },
};

/** A country-only database record (no coordinates). */
const COUNTRY_ONLY: MmdbCityResult = {
  country: { iso_code: "DE" },
};

/** Mirror the node SDK's `AddressNotFoundError` by name only. */
class AddressNotFoundError extends Error {
  constructor(message = "not found") {
    super(message);
    this.name = "AddressNotFoundError";
  }
}

describe("mmdbGeoLookup", () => {
  it("throws when the reader exposes neither get nor city", () => {
    expect(() => mmdbGeoLookup({ reader: {} as MmdbReaderLike })).toThrow(
      /get\(ip\).*city\(ip\)/,
    );
  });

  describe("maxmind-style `get` reader", () => {
    it("projects a City record to lat/lon/country (uppercasing the iso code)", () => {
      const reader: MmdbReaderLike = { get: () => NEW_YORK };
      const lookup = mmdbGeoLookup({ reader });
      expect(lookup("8.8.8.8")).toEqual<GeoLocation>({
        latitude: 40.7128,
        longitude: -74.006,
        country: "US",
      });
    });

    it("returns null on a miss (get returns null) — abstain/fail-open", () => {
      const reader: MmdbReaderLike = { get: () => null };
      expect(mmdbGeoLookup({ reader })("203.0.113.1")).toBeNull();
    });

    it("returns null when get returns undefined", () => {
      const reader: MmdbReaderLike = { get: () => undefined };
      expect(mmdbGeoLookup({ reader })("203.0.113.1")).toBeNull();
    });

    it("degrades a country-only record to null coordinates + country", () => {
      const reader: MmdbReaderLike = { get: () => COUNTRY_ONLY };
      expect(mmdbGeoLookup({ reader })("8.8.8.8")).toEqual<GeoLocation>({
        latitude: null,
        longitude: null,
        country: "DE",
      });
    });

    it("degrades to country-only when only one coordinate is present", () => {
      const reader: MmdbReaderLike = {
        get: () => ({
          location: { latitude: 51.5, longitude: null },
          country: { iso_code: "GB" },
        }),
      };
      expect(mmdbGeoLookup({ reader })("8.8.8.8")).toEqual<GeoLocation>({
        latitude: null,
        longitude: null,
        country: "GB",
      });
    });

    it("yields a null country when the record has none", () => {
      const reader: MmdbReaderLike = {
        get: () => ({ location: { latitude: 1, longitude: 2 } }),
      };
      expect(mmdbGeoLookup({ reader })("8.8.8.8")).toEqual<GeoLocation>({
        latitude: 1,
        longitude: 2,
        country: null,
      });
    });

    it("passes the IP through to the reader", () => {
      const get = vi.fn(() => NEW_YORK);
      mmdbGeoLookup({ reader: { get } })("198.51.100.7");
      expect(get).toHaveBeenCalledWith("198.51.100.7");
    });

    it("prefers `get` over `city` when both are present", async () => {
      const get = vi.fn(() => NEW_YORK);
      const city = vi.fn(() => COUNTRY_ONLY);
      const out = await mmdbGeoLookup({ reader: { get, city } })("8.8.8.8");
      expect(get).toHaveBeenCalledOnce();
      expect(city).not.toHaveBeenCalled();
      expect(out?.country).toBe("US");
    });
  });

  describe("node-sdk-style `city` reader", () => {
    it("projects a City record (isoCode field)", () => {
      const reader: MmdbReaderLike = { city: () => NEW_YORK_NODE };
      expect(mmdbGeoLookup({ reader })("8.8.8.8")).toEqual<GeoLocation>({
        latitude: 40.7128,
        longitude: -74.006,
        country: "US",
      });
    });

    it("treats a thrown AddressNotFoundError as an abstaining null", () => {
      const reader: MmdbReaderLike = {
        city: () => {
          throw new AddressNotFoundError();
        },
      };
      expect(mmdbGeoLookup({ reader })("203.0.113.1")).toBeNull();
    });

    it("re-throws any non-AddressNotFound error (e.g. a corrupt db)", () => {
      const reader: MmdbReaderLike = {
        city: () => {
          throw new Error("db corrupt");
        },
      };
      expect(() => mmdbGeoLookup({ reader })("8.8.8.8")).toThrow("db corrupt");
    });
  });
});
