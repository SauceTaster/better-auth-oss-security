import type { GenericEndpointContext } from "better-auth";
import type { Detector, DetectorContext, DetectorResult } from "../types";
import { emailDomain } from "../util/email";
import { DEFAULT_DISPOSABLE_DOMAINS } from "./disposable-domains";

/**
 * The default paths the disposable-email detector watches: account creation and
 * the email-change flow, where letting a throwaway address in enables free-trial
 * abuse / ban evasion. Sign-in is intentionally excluded — by then the address
 * already owns an account.
 */
const DEFAULT_PATHS = ["/sign-up/email", "/change-email"];

/** The detector id, used for logging and the emitted event metadata. */
const DETECTOR_ID = "disposable-email";

/**
 * Options for {@link disposableEmailDetector}.
 *
 * The detector resolves the candidate email's domain (via the shared
 * {@link normalizeEmail}/{@link emailDomain} util, so `googlemail.com` folds to
 * `gmail.com` and casing is irrelevant), then checks it against a deny-set with
 * exact and wildcard (`*.parent`, matched by parent-walk) entries. A match
 * emits `security_free_trial_abuse` and blocks (default) or challenges the
 * request. The check is purely local — no network, no store — so it is
 * deterministic and adds no latency.
 */
export interface DisposableEmailOptions {
  /**
   * Override the bundled disposable-domain deny-set entirely. Supply your own
   * threat-intel feed or the full `disposable-email-domains` corpus here.
   * Entries are lowercase; `*.parent` matches `parent` and any subdomain.
   * Defaults to {@link DEFAULT_DISPOSABLE_DOMAINS}.
   */
  domains?: Iterable<string>;
  /**
   * Extra domains to deny on top of the resolved base set. Convenient when you
   * want the bundled defaults *plus* a few of your own without restating them.
   */
  deny?: Iterable<string>;
  /**
   * Domains to always allow even if they appear in the deny-set (an escape
   * hatch for a partner/QA domain that a broad wildcard would otherwise catch).
   * Allow always wins over deny. Same `*.parent` wildcard semantics.
   */
  allow?: Iterable<string>;
  /**
   * The action when a disposable domain is matched. `block` (default) rejects
   * the sign-up with a 4xx; `challenge` requires a proof-of-work round-trip;
   * `log` observes only (shadow mode).
   */
  action?: "block" | "challenge" | "log";
  /** The request paths this detector applies to. Default: sign-up + change-email. */
  paths?: string[];
  /**
   * Override how the candidate email is extracted from the request. Defaults to
   * reading `body.email`, then `body.newEmail` (the change-email field). Return
   * `null` to skip the check for a request.
   */
  getEmail?: (ctx: GenericEndpointContext) => string | null;
}

/**
 * A compiled deny/allow matcher: an exact-match set plus a wildcard-parent set.
 * Splitting the two lets membership be O(parent-depth) instead of O(entries).
 */
interface DomainMatcher {
  exact: Set<string>;
  /** Parents from `*.parent` entries; a domain matches if it equals or is a subdomain. */
  wildcard: Set<string>;
}

/** Build a {@link DomainMatcher} from an iterable of `domain` / `*.parent` entries. */
function compile(entries: Iterable<string>): DomainMatcher {
  const exact = new Set<string>();
  const wildcard = new Set<string>();
  for (const raw of entries) {
    const entry = raw.trim().toLowerCase();
    if (entry.length === 0) continue;
    if (entry.startsWith("*.")) {
      const parent = entry.slice(2);
      if (parent.length > 0) {
        wildcard.add(parent);
        // `*.parent` also covers `parent` itself (the apex of the wildcard).
        exact.add(parent);
      }
      continue;
    }
    exact.add(entry);
  }
  return { exact, wildcard };
}

/**
 * Does `domain` match the {@link DomainMatcher}? An exact hit wins immediately;
 * otherwise we parent-walk (`a.b.c` → `b.c` → `c`) and report a hit if any
 * suffix is a registered wildcard parent.
 */
function matchesDomain(matcher: DomainMatcher, domain: string): boolean {
  if (matcher.exact.has(domain)) return true;
  if (matcher.wildcard.size === 0) return false;
  let cursor = domain;
  // Strip one label at a time and test each suffix against the wildcard parents.
  let dot = cursor.indexOf(".");
  while (dot !== -1) {
    cursor = cursor.slice(dot + 1);
    if (matcher.wildcard.has(cursor)) return true;
    dot = cursor.indexOf(".");
  }
  return false;
}

/** Default email extraction: `body.email`, then `body.newEmail`. */
function defaultGetEmail(ctx: GenericEndpointContext): string | null {
  const body = (
    ctx as unknown as { body?: { email?: unknown; newEmail?: unknown } }
  ).body;
  const candidate = body?.email ?? body?.newEmail;
  return typeof candidate === "string" && candidate.length > 0
    ? candidate
    : null;
}

/**
 * A disposable / throwaway-email detector.
 *
 * On sign-up (and email change) it resolves the candidate address's domain
 * through the shared email normalizer, then blocks/challenges when that domain
 * is in the disposable deny-set (exact or wildcard parent match) and not in the
 * allow-set. This shuts the front door on the cheapest form of free-trial abuse
 * and ban evasion — a fresh throwaway inbox per account.
 *
 * The check runs entirely in `detect()` (the BEFORE phase), is a pure function
 * of the request body + the compiled matcher, and touches neither the network
 * nor the store, so it is deterministic, allocation-light, and trivially
 * unit-testable. Emits `security_free_trial_abuse` on every match.
 */
export function disposableEmailDetector(
  options: DisposableEmailOptions = {},
): Detector {
  const action = options.action ?? "block";
  const paths = options.paths ?? DEFAULT_PATHS;
  const getEmail = options.getEmail ?? defaultGetEmail;

  // Compile the deny/allow matchers once at init — they never change per request.
  const base = options.domains ?? DEFAULT_DISPOSABLE_DOMAINS;
  const denyEntries = options.deny ? [...base, ...options.deny] : [...base];
  const deny = compile(denyEntries);
  const allow = compile(options.allow ?? []);

  return {
    id: DETECTOR_ID,
    matches: (path) => paths.includes(path),

    detect(ctx: DetectorContext): DetectorResult | null {
      const email = getEmail(ctx.request);
      if (!email) return null;
      const domain = emailDomain(email);
      if (!domain) return null;

      // Allow always wins over deny (explicit escape hatch).
      if (matchesDomain(allow, domain)) return null;
      if (!matchesDomain(deny, domain)) return null;

      return {
        action,
        event: "security_free_trial_abuse",
        reason: `disposable email domain rejected: ${domain}`,
        score: 70,
        code: action === "challenge" ? "CHALLENGE_REQUIRED" : "BLOCKED_BY_RULE",
        metadata: {
          detector: DETECTOR_ID,
          domain,
        },
      };
    },
  };
}
