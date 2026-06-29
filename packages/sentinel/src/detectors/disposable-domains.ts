/**
 * A curated, dependency-free set of well-known disposable / throwaway email
 * domains, used as the default deny-list for {@link disposableEmailDetector}.
 *
 * This is deliberately a *representative* set, not an exhaustive mirror of the
 * 3,000+-entry community lists: bundling (and forever maintaining) a megabyte of
 * churning domains in a security package is a liability, not an asset. The
 * detector accepts a `domains` override so deployments that want the full
 * `disposable-email-domains` corpus (or their own threat-intel feed) can supply
 * it at init — see {@link DisposableEmailOptions}.
 *
 * Wildcard entries are written `*.<parent>` and match `<parent>` itself plus any
 * subdomain of it (the detector parent-walks the candidate domain). Plain
 * entries match exactly. All entries are lowercase; `googlemail.com` is folded
 * to `gmail.com` upstream so it never appears here.
 */
export const DEFAULT_DISPOSABLE_DOMAINS: readonly string[] = [
  // Mailinator and its many vanity aliases (all route to the same throwaway pool).
  "*.mailinator.com",
  "mailinator.com",
  "mailinator.net",
  "mailinator2.com",
  // 10MinuteMail / temp-mail family.
  "10minutemail.com",
  "10minutemail.net",
  "20minutemail.com",
  "temp-mail.org",
  "tempmail.com",
  "tempmailo.com",
  "tempr.email",
  "tmpmail.org",
  "tmpmail.net",
  // Guerrilla Mail and its rotating domains.
  "guerrillamail.com",
  "guerrillamail.net",
  "guerrillamail.org",
  "guerrillamail.biz",
  "guerrillamailblock.com",
  "sharklasers.com",
  "grr.la",
  "spam4.me",
  // YOPmail.
  "yopmail.com",
  "yopmail.net",
  "yopmail.fr",
  // Throwaway / disposable services.
  "throwawaymail.com",
  "trashmail.com",
  "trashmail.de",
  "getnada.com",
  "nada.email",
  "dispostable.com",
  "fakeinbox.com",
  "mailnesia.com",
  "maildrop.cc",
  "mintemail.com",
  "mohmal.com",
  "moakt.com",
  "emailondeck.com",
  "spambog.com",
  "mailcatch.com",
  "inboxbear.com",
  "maileater.com",
  "discard.email",
  "discardmail.com",
  "33mail.com",
  "*.33mail.com",
];
