/**
 * Email normalization utilities shared across sentinel detectors.
 *
 * A single, predictable normalizer is the foundation for any abuse heuristic
 * keyed on "the same person" — disposable-email detection, free-trial-abuse
 * dedup, and per-account credential-stuffing counters all need to collapse the
 * many textual spellings of one mailbox onto one stable key. The transforms
 * applied here are intentionally conservative and well-known (they match what
 * Gmail/Google Workspace actually ignore at delivery time) so the dedup key is
 * correct rather than merely aggressive.
 */

/** A parsed email split into its local-part and (lowercased) domain. */
export interface ParsedEmail {
  /** The part before the `@`, with provider-specific canonicalization applied. */
  local: string;
  /** The domain after the `@`, lowercased and with `googlemail` folded to `gmail`. */
  domain: string;
}

/**
 * Domains that Gmail treats as equivalent to `gmail.com` and that ignore dots
 * and `+tag` suffixes in the local-part. `googlemail.com` is the legacy alias
 * Google still routes to the same mailbox.
 */
const GMAIL_DOMAINS = new Set(["gmail.com", "googlemail.com"]);

/**
 * Split a raw email into a lowercased, trimmed `{ local, domain }` pair without
 * applying any provider-specific local-part rules.
 *
 * Returns `null` when the input is not a single, syntactically plausible email
 * (no `@`, an empty local-part or domain, or more than one `@`). Callers that
 * only need a dedup key should prefer {@link normalizeEmail}.
 */
export function parseEmail(raw: string): ParsedEmail | null {
  const trimmed = raw.trim().toLowerCase();
  const at = trimmed.indexOf("@");
  // Reject: no `@`, leading `@` (empty local), or trailing `@` (empty domain).
  if (at <= 0 || at === trimmed.length - 1) return null;
  // Reject a second `@` — not a single addr-spec we can reason about.
  if (trimmed.indexOf("@", at + 1) !== -1) return null;
  const local = trimmed.slice(0, at);
  let domain = trimmed.slice(at + 1);
  if (domain === "googlemail.com") domain = "gmail.com";
  return { local, domain };
}

/**
 * Canonicalize an email into a stable dedup key.
 *
 * Always applied:
 * - trim surrounding whitespace and lowercase the whole address;
 * - fold `googlemail.com` to `gmail.com`.
 *
 * Applied only for Gmail/Google Workspace–style addresses (the domains in
 * {@link GMAIL_DOMAINS}), because these are the providers that documented they
 * ignore them at delivery:
 * - strip all dots from the local-part (`john.doe` ≡ `johndoe`);
 * - drop everything from the first `+` onward (`john+netflix` ≡ `john`).
 *
 * Non-Gmail providers keep their local-part verbatim (dots and `+tags` can be
 * significant elsewhere), so we never over-collapse distinct mailboxes.
 *
 * Returns the lowercased, trimmed input unchanged when it cannot be parsed as a
 * single email — callers still get a deterministic key, just without canonical
 * folding.
 *
 * @example
 * normalizeEmail("John.Doe+netflix@googlemail.com") // "johndoe@gmail.com"
 * normalizeEmail("user+tag@fastmail.com")           // "user+tag@fastmail.com"
 */
export function normalizeEmail(raw: string): string {
  const parsed = parseEmail(raw);
  if (!parsed) return raw.trim().toLowerCase();
  let { local } = parsed;
  const { domain } = parsed;
  if (GMAIL_DOMAINS.has(domain)) {
    const plus = local.indexOf("+");
    if (plus !== -1) local = local.slice(0, plus);
    local = local.replace(/\./g, "");
  }
  return `${local}@${domain}`;
}

/**
 * Extract just the lowercased domain from an email, or `null` when the input is
 * not parseable. `googlemail.com` is folded to `gmail.com` so domain-keyed
 * lookups (e.g. disposable-domain matching) treat the alias consistently.
 */
export function emailDomain(raw: string): string | null {
  return parseEmail(raw)?.domain ?? null;
}
