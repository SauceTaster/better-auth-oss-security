# better-auth-audit

Open-source audit logging for [Better Auth](https://better-auth.com) — a drop-in
alternative to the **paid** `@better-auth/infra` `dash()` audit logs.

The official plugin POSTs your auth events to Better Auth's hosted Infrastructure
and you read them back through their API. This package keeps everything in **your
own database** and fans events out to **pluggable sinks** — including a
first-class **OpenTelemetry** export so your auth audit trail flows straight into
Datadog / Splunk / Elastic / Loki / any OTLP collector. No cloud, no API key, no
plan tier.

## Why

- **Durable + queryable**: every event is written to an `auditLog` table via your
  configured Better Auth adapter (Postgres, MySQL, SQLite, Mongo, …). That table
  is the source of truth and powers the query endpoints.
- **Exportable**: best-effort fan-out to OpenTelemetry, a webhook, or stdout —
  the export path the hosted product gates behind its dashboard.
- **Compatible surface**: `authClient.audit.getAuditLogs()` /
  `getAllAuditLogs()` return the same `{ events, total, limit, offset }` shape, so
  migrating off the paid plugin is mechanical.

## Install

```bash
npm install better-auth-audit
# optional, for the OpenTelemetry sink:
npm install @opentelemetry/api-logs @opentelemetry/sdk-logs
```

## Server

```ts
import { betterAuth } from "better-auth";
import { audit, otelSink, databaseSink } from "better-auth-audit";

export const auth = betterAuth({
  // ...your config
  plugins: [
    audit({
      // default is [databaseSink()]; add OTel to export to your collector
      sinks: [databaseSink(), otelSink()],
    }),
  ],
});
```

Run a migration so the `auditLog` table is created:

```bash
npx @better-auth/cli migrate   # or generate, for Prisma/Drizzle
```

## Client

```ts
import { createAuthClient } from "better-auth/client";
import { auditClient } from "better-auth-audit/client";

export const authClient = createAuthClient({
  plugins: [auditClient()],
});

const logs = await authClient.audit.getAuditLogs({ limit: 50, eventType: "user_signed_in" });
logs.data?.events; // [{ eventType, userId, createdAt, ... }]
```

`getAllAuditLogs()` returns events across organizations where the caller is an
`owner`/`admin` (requires the Better Auth `organization` plugin for role checks).

## Tracked events

The same ~45 events the paid plugin tracks — `user_signed_up`, `user_signed_in`,
`session_created`, `password_changed`, `account_linked`, the `organization_*` /
`member_*` / `team_*` set, and the `security_*` events emitted by the companion
`sentinel` plugin. Lifecycle events (sign-up, session creation, social linking)
are captured via `databaseHooks`; endpoint actions via `hooks.after`.

## Sinks

| Sink             | Purpose                                                        |
| ---------------- | -------------------------------------------------------------- |
| `databaseSink()` | Durable source of truth; powers the query endpoints. (default) |
| `otelSink()`     | Emits each event as a named OpenTelemetry **LogRecord**.        |
| `webhookSink()`  | POSTs each event as JSON (optionally HMAC-signed).             |
| `consoleSink()`  | One JSON line per event on stdout.                             |

Write your own by implementing the `AuditSink` interface.

### OpenTelemetry

`otelSink()` emits one named `LogRecord` per event (an OTel "event": a log record
with an `event.name` like `auth.user_signed_in`). It maps to registry attributes
where they fit (`user.id`, `session.id`, `client.address`, `user_agent.original`)
plus an `audit.*` namespace for domain fields, with severity raised for
security/failure events.

```ts
otelSink({
  // bring your own configured logger/provider, or rely on the global one:
  loggerProvider,
  eventNamePrefix: "auth.",
  staticAttributes: { "service.name": "my-api" },
});
```

> **Durability note.** The OTLP logs pipeline is best-effort (the batch processor
> drops records when its queue is full), and the JS logs SDK is pre-1.0. Keep the
> `databaseSink` as your system of record and treat OTel as the export stream.

## Options

```ts
audit({
  sinks,                 // AuditSink[]; default [databaseSink()]
  events,                // allow-list AuditEventName[] or (event) => boolean
  redact: {              // PII handling, applied before any sink
    ipAddress: true,
    identifier: "hash",  // "keep" | "mask" | "hash" | "drop"
  },
  mode: "background",    // "background" | "await-critical" | "await"
  modelName: "auditLog",
});
```

`mode` controls latency vs. durability: `background` never blocks the auth
response (default); `await-critical` lets the durable DB write land before
exporters run. Audit writes never throw into the auth flow — failures are logged.

## License

Licensed under either of [Apache License 2.0](LICENSE-APACHE) or
[MIT license](LICENSE-MIT), at your option.
