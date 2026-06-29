import { createHmac } from "node:crypto";
import type { AuditEvent, AuditSink } from "../types";

export interface WebhookSinkOptions {
  /** Destination URL. */
  url: string;
  /** Extra headers to send. */
  headers?: Record<string, string>;
  /**
   * Optional HMAC signing secret. When set, an `X-Audit-Signature` header is
   * added: `sha256=<hex>` over the raw JSON body, so the receiver can verify
   * authenticity.
   */
  secret?: string;
  /** Request timeout in ms. Default: 5000. */
  timeoutMs?: number;
  /** Custom fetch implementation (defaults to global `fetch`). */
  fetch?: typeof fetch;
}

function serialize(event: AuditEvent): string {
  return JSON.stringify({ ...event, createdAt: event.createdAt.toISOString() });
}

/**
 * Best-effort HTTP export. POSTs each event as JSON to `url`, optionally signed
 * with an HMAC. Non-critical: a failed delivery is logged and swallowed so it
 * never blocks authentication. For high-volume production, prefer the OTel sink
 * + a collector, or wrap this in your own batching queue.
 */
export function webhookSink(options: WebhookSinkOptions): AuditSink {
  const doFetch = options.fetch ?? globalThis.fetch;
  const timeoutMs = options.timeoutMs ?? 5000;
  return {
    id: "webhook",
    critical: false,
    async write(event, ctx) {
      if (!doFetch) {
        ctx.logger.warn(
          "[audit] webhook sink: no fetch implementation available",
        );
        return;
      }
      const body = serialize(event);
      const headers: Record<string, string> = {
        "content-type": "application/json",
        "user-agent": "better-auth-audit/webhook",
        ...options.headers,
      };
      if (options.secret) {
        const sig = createHmac("sha256", options.secret)
          .update(body)
          .digest("hex");
        headers["x-audit-signature"] = `sha256=${sig}`;
      }
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), timeoutMs);
      try {
        const res = await doFetch(options.url, {
          method: "POST",
          headers,
          body,
          signal: controller.signal,
        });
        if (!res.ok) {
          ctx.logger.warn(
            `[audit] webhook sink: ${options.url} responded ${res.status}`,
          );
        }
      } catch (error) {
        ctx.logger.warn("[audit] webhook sink: delivery failed", error);
      } finally {
        clearTimeout(timer);
      }
    },
  };
}
