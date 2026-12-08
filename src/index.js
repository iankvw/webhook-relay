export const KV_KEY = "last_webhook";
export const KV_TTL_SECONDS = 3600;
export const RELAY_LOOP_HEADER = "x-webhook-relayed";

const STRIPPED_HEADERS = new Set([
  "host",
  "content-length",
  "connection",
  "keep-alive",
  "transfer-encoding",
  "te",
  "trailer",
  "upgrade",
  "proxy-authorization",
  "proxy-authenticate",
  "cdn-loop",
  "x-forwarded-for",
  "x-forwarded-proto",
  "x-real-ip",
]);

/**
 * Extracts the target forwarding URL from the `?url=` query parameter.
 * Supports both percent-encoded URLs and unencoded raw URLs that contain their own query params.
 *
 * @param {string} rawRequestUrl
 * @returns {string | null}
 */
export function extractTargetUrl(rawRequestUrl) {
  const { search } = new URL(rawRequestUrl);
  const match = /[?&]url=([^]*)/.exec(search);
  if (!match) {
    return null;
  }

  let candidate = match[1];
  if (!candidate) {
    return null;
  }

  if (/^https?%3A/i.test(candidate)) {
    const ampIndex = candidate.indexOf("&");
    const encodedTarget = ampIndex === -1 ? candidate : candidate.slice(0, ampIndex);
    try {
      candidate = decodeURIComponent(encodedTarget);
    } catch {
      return null;
    }
  }

  const trimmed = candidate.trim();
  return trimmed.length > 0 ? trimmed : null;
}

/**
 * Validates the target forwarding URL and guards against self-forwarding loops.
 *
 * @param {string} targetUrlString
 * @param {string} requestUrlString
 * @returns {{ ok: true, url: string } | { ok: false, reason: string }}
 */
export function validateTargetUrl(targetUrlString, requestUrlString) {
  let target;
  try {
    target = new URL(targetUrlString);
  } catch {
    return { ok: false, reason: "Invalid target URL format" };
  }

  if (target.protocol !== "http:" && target.protocol !== "https:") {
    return { ok: false, reason: "Target URL must use http or https" };
  }

  const requestHost = new URL(requestUrlString).host.toLowerCase();
  if (target.host.toLowerCase() === requestHost) {
    return { ok: false, reason: "Loop detected: target host matches relay host" };
  }

  return { ok: true, url: target.toString() };
}

/**
 * Copies incoming request headers while stripping hop-by-hop and Cloudflare-internal headers,
 * and marks the request with X-Webhook-Relayed to prevent recursive forwarding loops.
 *
 * @param {Headers} incomingHeaders
 * @returns {Headers}
 */
export function buildForwardHeaders(incomingHeaders) {
  const headers = new Headers();
  for (const [name, value] of incomingHeaders.entries()) {
    const lower = name.toLowerCase();
    if (STRIPPED_HEADERS.has(lower) || lower.startsWith("cf-")) {
      continue;
    }
    headers.append(name, value);
  }
  headers.set("X-Webhook-Relayed", "1");
  return headers;
}

/**
 * Pretty-prints valid JSON payloads; returns raw text unchanged otherwise.
 *
 * @param {string} rawText
 * @returns {string}
 */
export function formatPayloadForDisplay(rawText) {
  try {
    const parsed = JSON.parse(rawText);
    return JSON.stringify(parsed, null, 2);
  } catch {
    return rawText;
  }
}

export default {
  /**
   * @param {Request} request
   * @param {{ WEBHOOK_RELAY_KV?: KVNamespace }} env
   * @param {ExecutionContext} ctx
   * @returns {Promise<Response>}
   */
  async fetch(request, env, ctx) {
    const reqUrl = new URL(request.url);

    if (reqUrl.pathname === "/favicon.ico") {
      return new Response(null, { status: 404 });
    }

    if (request.method === "GET") {
      if (!env?.WEBHOOK_RELAY_KV) {
        return new Response("KV binding missing", {
          status: 500,
          headers: { "Content-Type": "text/plain; charset=utf-8" },
        });
      }

      const stored = await env.WEBHOOK_RELAY_KV.get(KV_KEY);
      if (stored === null) {
        return new Response("", {
          status: 404,
          headers: {
            "Content-Type": "text/plain; charset=utf-8",
            "Cache-Control": "no-store",
          },
        });
      }

      return new Response(formatPayloadForDisplay(stored), {
        status: 200,
        headers: {
          "Content-Type": "text/plain; charset=utf-8",
          "Cache-Control": "no-store",
          "X-Content-Type-Options": "nosniff",
        },
      });
    }

    if (request.method === "POST") {
      if (request.headers.get(RELAY_LOOP_HEADER)) {
        return new Response("Loop detected: request already relayed", {
          status: 400,
          headers: { "Content-Type": "text/plain; charset=utf-8" },
        });
      }

      const rawTarget = extractTargetUrl(request.url);
      let targetUrl = null;
      if (rawTarget !== null) {
        const validation = validateTargetUrl(rawTarget, request.url);
        if (!validation.ok) {
          return new Response(validation.reason, {
            status: 400,
            headers: { "Content-Type": "text/plain; charset=utf-8" },
          });
        }
        targetUrl = validation.url;
      } else if (/[?&]url=/.test(reqUrl.search)) {
        // Explicit ?url= was supplied, e.g., empty or malformed percent-encoding
        const hasNonEmptyRaw = /[?&]url=[^&]+/.test(reqUrl.search);
        if (hasNonEmptyRaw) {
          return new Response("Invalid target URL format", {
            status: 400,
            headers: { "Content-Type": "text/plain; charset=utf-8" },
          });
        }
      }

      const rawBodyBuffer = await request.arrayBuffer();
      const bodyText = new TextDecoder("utf-8").decode(rawBodyBuffer);

      if (env?.WEBHOOK_RELAY_KV) {
        try {
          await env.WEBHOOK_RELAY_KV.put(KV_KEY, bodyText, {
            expirationTtl: KV_TTL_SECONDS,
          });
        } catch (err) {
          console.error("Failed to store webhook in KV:", err);
        }
      }

      if (targetUrl) {
        const forwardHeaders = buildForwardHeaders(request.headers);
        const forwardPromise = fetch(targetUrl, {
          method: "POST",
          headers: forwardHeaders,
          body: rawBodyBuffer,
          redirect: "follow",
        }).catch((err) => {
          console.error("Failed to forward webhook:", err);
        });

        if (ctx && typeof ctx.waitUntil === "function") {
          ctx.waitUntil(forwardPromise);
        } else {
          await forwardPromise;
        }
      }

      return new Response("OK", {
        status: 200,
        headers: { "Content-Type": "text/plain; charset=utf-8" },
      });
    }

    return new Response("Method Not Allowed", {
      status: 405,
      headers: {
        Allow: "GET, POST",
        "Content-Type": "text/plain; charset=utf-8",
      },
    });
  },
};
