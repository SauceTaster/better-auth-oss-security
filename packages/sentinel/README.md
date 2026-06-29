# better-auth-sentinel

Open-source, locally-run abuse and threat protection for
[Better Auth](https://better-auth.com) — a drop-in alternative to the **paid**
`@better-auth/infra` `sentinel()` plugin.

The official plugin ships your security state to Better Auth's hosted
Infrastructure and calls a hosted decision API. This package runs every detector
**in-process** against a **pluggable store** (in-memory, Redis/Valkey, or any
Better Auth `secondaryStorage`) — no hosted KV, no decision API, no API key, no plan
tier. Every verdict is emitted as a `security_*` event so it composes with the
companion [`better-auth-audit`](https://www.npmjs.com/package/better-auth-audit)
pipeline (DB + OpenTelemetry / webhook / console).

## Why

- **Local + private**: detection logic runs on your server; subjects (IP, email)
  are hashed with your server secret before they touch the store, so no raw PII
  is persisted.
- **Pluggable store**: reuse whatever you already run for sessions — in-memory
  for a single instance, Redis/Valkey/Upstash/KV for a fleet.
- **Fail-open by default**: a detector (or a dependency it needs) that throws
  abstains rather than breaking auth. Flip `failOpen: false` to fail closed.
- **Composable**: forward verdicts into `better-auth-audit` and they land in the
  same trail / SIEM export as the rest of your auth events.

## Install

```bash
npm install better-auth-sentinel
```

`better-auth` (>= 1.2.0) and `zod` are peer dependencies — you already have both
if you're running Better Auth.

## Server

A bare `sentinel()` is useful out of the box — it runs `defaultDetectors()`, the
cheap, local, no-outbound-call set (credential-stuffing + velocity, both
answering with a proof-of-work `challenge`):

```ts
import { betterAuth } from "better-auth";
import { sentinel } from "better-auth-sentinel";

export const auth = betterAuth({
  // ...your config
  plugins: [sentinel()],
});
```

Compose the baseline with any opt-in detectors by spreading `defaultDetectors()`
into your own `detectors` array:

```ts
import {
  sentinel,
  defaultDetectors,
  disposableEmailDetector,
  botDetector,
  compromisedPasswordDetector,
} from "better-auth-sentinel";

sentinel({
  detectors: [
    ...defaultDetectors(),          // credential-stuffing + velocity
    disposableEmailDetector(),
    botDetector(),
    compromisedPasswordDetector(),  // checks Have I Been Pwned (outbound call)
  ],
  // Forward verdicts into better-auth-audit (optional):
  // emit: (event) => myAuditEmitter(event),
});
```

The default store is in-memory (correct for a single instance). For a multi-node
deployment, back it with Redis/Valkey or your existing Better Auth
`secondaryStorage` (see [Stores](#stores)).

## Client

The client plugin makes the challenge story drop-in: it attaches an advisory
visitor fingerprint and **transparently solves a proof-of-work challenge**,
retrying the original request once when the server answers `403
CHALLENGE_REQUIRED`.

```ts
import { createAuthClient } from "better-auth/client";
import { sentinelClient } from "better-auth-sentinel/client";

export const authClient = createAuthClient({
  plugins: [sentinelClient()],
});
```

Both behaviours are opt-out:

```ts
sentinelClient({
  fingerprint: true,        // send an opaque X-Visitor-Id header (advisory only)
  autoSolveChallenge: true, // solve + replay on 403 CHALLENGE_REQUIRED
  maxIterations: 2 ** 24,   // safety cap on the PoW brute-force search
});
```

> The `X-Visitor-Id` header is **advisory** — it is client-supplied, carries no
> PII, and is never trusted as a security boundary. Detectors that key on it
> (e.g. velocity with `useVisitorId`) require a server-signed token; see each
> detector's options.

## Detectors

Detectors are pure functions of `(context, store)` with an injectable clock, so
they are deterministically unit-testable. Each returns `log` / `challenge` /
`block`; the plugin aggregates verdicts (`block` > `challenge` > `log`) and maps
the winner onto the HTTP response. Every detector **fails open** — if it (or a
lookup it needs) throws or returns "unknown", it abstains rather than breaking
auth.

⭐ marks the two detectors in the `defaultDetectors()` baseline; the rest are
opt-in.

| Detector | Watches (default) | Catches | Action |
| --- | --- | --- | --- |
| ⭐ `credentialStuffingDetector()` | sign-in (email / username) | Failed-login bursts on two axes — one IP spraying many accounts, and many IPs hammering one account. The account axis keys on the normalized email, so Gmail dot/`+tag` spellings collapse onto one counter. | `challenge` |
| ⭐ `velocityDetector()` | your `rules` | Per-visitor request-rate spikes via ordered fixed-window rules (`{ pathMatcher, window, max }`). | `block` |
| `disposableEmailDetector()` | `/sign-up/email`, `/change-email` | Disposable/throwaway email domains, with `allow`/`deny` overrides and `*.parent` wildcards. | `block` |
| `botDetector()` | sign-up, sign-in, forget-password | Automated traffic, scored 0..100 from purely-local signals (a precise user-agent regex + heuristics) — no network calls. | `block` |
| `compromisedPasswordDetector()` | password set / reset routes | Passwords present in the **Have I Been Pwned** breach corpus, via k-anonymity range queries (the password never leaves your server). Outbound call. | `block` |
| `geoBlockDetector()` | sign-in + sign-up | Country allow/deny policy (ISO-3166 alpha-2). Requires a `geo` lookup. | `block` |
| `impossibleTravelDetector()` | sign-in routes | Geographically impossible jumps between consecutive sign-ins (distance ÷ elapsed time exceeds a jet's cruise speed). Requires a `geo` lookup. | `challenge` |
| `suspiciousIpDetector()` | sign-in + sign-up | Tor / VPN / proxy / datacenter origins, scored from a pluggable IP `reputation` lookup. | `block` |
| `staleAccountDetector()` | sign-in routes | Step-up challenge when a long-dormant account re-activates. | `challenge` |

The `geo*` and `suspiciousIp` detectors take a pluggable lookup (and abstain
without one); `mmdbGeoLookup()` adapts a MaxMind `.mmdb` reader for the `geo`
field. Common options at a glance (see the typed interfaces for the full set):

```ts
credentialStuffingDetector({
  ipThreshold: 20,     // failed logins from one IP before the IP axis trips
  emailThreshold: 10,  // failed logins against one account before the email axis trips
  windowSeconds: 900,  // fixed window (15 min)
  action: "challenge", // "challenge" (default) | "block"
});

disposableEmailDetector({
  deny: ["my-blocked.example"], // add to the bundled deny-set
  allow: ["partner.example"],   // allow always wins over deny
  action: "block",              // "block" (default) | "challenge" | "log"
});

geoBlockDetector({
  geo: mmdbGeoLookup({ reader }), // MaxMind .mmdb reader → country lookup
  allow: ["US", "CA", "GB"],      // or `deny: [...]` (mutually exclusive)
});
```

`velocityRateLimitRules(rules)` adapts the same rule objects onto Better Auth's
native `rateLimit` field if you'd rather let the framework enforce them.

## Stores

`SentinelStore` mirrors Better Auth's `SecondaryStorage` contract 1:1 (all TTLs
in **seconds**), so any backend you already configured for sessions works.

`redisStore()` is wire-protocol based, so it works unchanged against **Redis or
[Valkey](https://valkey.io)** (the BSD-licensed, fully-FOSS Redis fork) via the
same `ioredis` / `node-redis` clients.

```ts
import { memoryStore, redisStore, secondaryStorageStore } from "better-auth-sentinel";

// `redisStore` takes any ioredis/node-redis-compatible client — Redis or Valkey.
sentinel({ store: redisStore(myRedisOrValkeyClient) });
// or reuse the secondaryStorage Better Auth already has:
sentinel({ store: secondaryStorageStore(authContext) });
```

| Store                       | Use                                                            |
| --------------------------- | ------------------------------------------------------------- |
| `memoryStore()`             | Single instance / tests (default).                            |
| `redisStore(client)`        | Multi-node Redis **or Valkey**; native `INCR`/`GETDEL` when available. |
| `secondaryStorageStore(src)`| Reuse your existing Better Auth `secondaryStorage`.           |

## Proof-of-work challenge

A `challenge` verdict is satisfied by a short-lived, HMAC-signed `pow-ok` token.
The plugin mounts two endpoints:

- `GET /sentinel/challenge` — issue a signed Hashcash-style challenge.
- `POST /sentinel/verify` — verify a solution and mint the `pow-ok` token
  (returned in the body and the `X-Sentinel-Pow` header).

The client plugin walks this round-trip automatically; the solver
(`solveChallenge`) and verifier (`verifySolution`) are Web-Crypto-only and
exported for custom widgets.

## Options

```ts
sentinel({
  detectors,             // Detector[]; run in order
  store,                 // SentinelStore; default memoryStore()
  mode: "enforce",       // "enforce" | "log" (dry-run: emit but never block)
  failOpen: true,        // a thrown detector abstains instead of breaking auth
  challengeDifficulty: 18,    // PoW leading-zero bits
  challengeTtlMs: 120_000,    // challenge lifetime (2 min)
  challengeTokenTtlMs: 300_000, // pow-ok token lifetime (5 min)
  emit,                  // SecurityEventEmitter; default logs at warn
  disabled: false,       // kill-switch
});
```

`mode: "log"` is shadow mode: every verdict is still emitted (downgraded to
observe-only) so you can measure a rule's impact before enforcing it.

## Composing with better-auth-audit

Point `emit` at an emitter that forwards into `better-auth-audit` and every
block/challenge lands in the same audit trail and OpenTelemetry → SIEM pipeline
as the rest of your auth events. The `security_*` event names are aligned across
both packages.

## License

Licensed under either of [Apache License 2.0](LICENSE-APACHE) or
[MIT license](LICENSE-MIT), at your option.
