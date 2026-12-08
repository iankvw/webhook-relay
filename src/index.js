export const KV_KEY = "last_webhook";
export const KV_TTL_SECONDS = 3600;
export const RELAY_LOOP_HEADER = "x-webhook-relayed";
export const MAX_KV_TEXT_BYTES = 24 * 1024 * 1024;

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

const HTML_HEADERS = {
  "Content-Type": "text/html; charset=utf-8",
  "Cache-Control": "no-store",
  "X-Content-Type-Options": "nosniff",
  "Content-Security-Policy":
    "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'",
};

/**
 * Escapes HTML special characters to prevent XSS inside the viewer.
 *
 * @param {string} text
 * @returns {string}
 */
export function escapeHtml(text) {
  return String(text)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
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

/**
 * Renders the GET viewer page in pure dark mode (#000000 background, #ffffff text)
 * with outer padding and responsive word-wrapping.
 *
 * @param {string | null} formattedText
 * @returns {string}
 */
export function renderHtmlPage(formattedText = null) {
  const bodyContent =
    formattedText === null ? "" : `<pre>${escapeHtml(formattedText)}</pre>`;

  return `<!DOCTYPE html>
<html lang="ko">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="dark">
<title>Webhook Relay</title>
<style>
  :root { color-scheme: dark; }
  html, body {
    margin: 0;
    padding: 0;
    background-color: #000000;
    color: #ffffff;
  }
  body {
    padding: 24px 28px;
    box-sizing: border-box;
  }
  pre {
    margin: 0;
    font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", "Courier New", monospace;
    font-size: 14px;
    line-height: 1.6;
    white-space: pre-wrap;
    overflow-wrap: anywhere;
    word-break: break-word;
  }
</style>
</head>
<body>${bodyContent}</body>
</html>`;
}

/**
 * Returns true when a MIME type represents textual or structured text data.
 *
 * @param {string} mime
 * @returns {boolean}
 */
export function isTextualMime(mime) {
  const normalized = String(mime || "").split(";")[0].trim().toLowerCase();
  if (!normalized) {
    return true;
  }
  if (normalized.startsWith("text/")) {
    return true;
  }
  if (
    normalized === "application/json" ||
    normalized.endsWith("+json") ||
    normalized === "application/xml" ||
    normalized.endsWith("+xml") ||
    normalized === "application/x-www-form-urlencoded" ||
    normalized === "application/graphql" ||
    normalized === "application/javascript" ||
    normalized === "application/ecmascript"
  ) {
    return true;
  }
  return false;
}

const utf8Encoder = new TextEncoder();

/**
 * Finds the first index of `needle` inside `haystack` starting at `fromIndex`.
 *
 * @param {Uint8Array} haystack
 * @param {Uint8Array} needle
 * @param {number} [fromIndex]
 * @returns {number}
 */
function indexOfSubarray(haystack, needle, fromIndex = 0) {
  if (needle.length === 0) {
    return fromIndex;
  }
  const limit = haystack.length - needle.length;
  for (let i = fromIndex; i <= limit; i++) {
    let matched = true;
    for (let j = 0; j < needle.length; j++) {
      if (haystack[i + j] !== needle[j]) {
        matched = false;
        break;
      }
    }
    if (matched) {
      return i;
    }
  }
  return -1;
}

/**
 * Concatenates `Uint8Array` chunks into a single `Uint8Array`.
 *
 * @param {Uint8Array[]} chunks
 * @param {number} totalBytes
 * @returns {Uint8Array}
 */
function concatChunks(chunks, totalBytes) {
  if (chunks.length === 0 || totalBytes === 0) {
    return new Uint8Array(0);
  }
  if (chunks.length === 1 && chunks[0].byteLength === totalBytes) {
    return chunks[0];
  }
  const out = new Uint8Array(totalBytes);
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return out;
}

/**
 * Concatenates two `Uint8Array` buffers.
 *
 * @param {Uint8Array} a
 * @param {Uint8Array} b
 * @returns {Uint8Array}
 */
function appendBytes(a, b) {
  if (a.byteLength === 0) {
    return b;
  }
  if (b.byteLength === 0) {
    return a;
  }
  const out = new Uint8Array(a.byteLength + b.byteLength);
  out.set(a, 0);
  out.set(b, a.byteLength);
  return out;
}

/**
 * Trims any incomplete trailing UTF-8 multibyte sequence when a buffer is truncated at a byte cap.
 *
 * @param {Uint8Array} bytes
 * @returns {Uint8Array}
 */
function trimIncompleteUtf8Tail(bytes) {
  if (bytes.length === 0) {
    return bytes;
  }
  const last = bytes[bytes.length - 1];
  if (last < 0x80) {
    return bytes;
  }

  let start = bytes.length - 1;
  const minStart = Math.max(0, bytes.length - 4);
  while (start > minStart && (bytes[start] & 0xc0) === 0x80) {
    start--;
  }

  const lead = bytes[start];
  if ((lead & 0xc0) === 0x80) {
    return bytes.subarray(0, start);
  }

  let expectedLen = 1;
  if ((lead & 0xe0) === 0xc0) {
    expectedLen = 2;
  } else if ((lead & 0xf0) === 0xe0) {
    expectedLen = 3;
  } else if ((lead & 0xf8) === 0xf0) {
    expectedLen = 4;
  }

  if (bytes.length - start < expectedLen) {
    return bytes.subarray(0, start);
  }
  return bytes;
}

/**
 * Decodes bytes as strict UTF-8, returning null if NUL bytes or invalid UTF-8 sequences exist.
 *
 * @param {Uint8Array} bytes
 * @returns {string | null}
 */
function decodeValidUtf8OrNull(bytes) {
  if (bytes.length === 0) {
    return "";
  }
  if (bytes.includes(0)) {
    return null;
  }
  try {
    return new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch {
    return null;
  }
}

/**
 * Consumes a ReadableStream completely without retaining chunks in memory so tee() never backpressures.
 *
 * @param {ReadableStream<Uint8Array>} stream
 * @returns {Promise<void>}
 */
async function drainStream(stream) {
  const reader = stream.getReader();
  try {
    while (true) {
      const { done } = await reader.read();
      if (done) {
        break;
      }
    }
  } finally {
    reader.releaseLock();
  }
}

/**
 * Reads a plain text/JSON stream up to MAX_KV_TEXT_BYTES while discarding binary payloads.
 *
 * @param {ReadableStream<Uint8Array>} stream
 * @returns {Promise<string>}
 */
async function extractPlainTextFromStream(stream) {
  const chunks = [];
  let totalBytes = 0;
  let abortedBinary = false;
  let truncated = false;

  const reader = stream.getReader();
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) {
        break;
      }
      if (!value || value.byteLength === 0 || abortedBinary) {
        continue;
      }
      if (value.includes(0)) {
        abortedBinary = true;
        chunks.length = 0;
        totalBytes = 0;
        continue;
      }
      if (!truncated && totalBytes < MAX_KV_TEXT_BYTES) {
        const remaining = MAX_KV_TEXT_BYTES - totalBytes;
        const slice =
          value.byteLength > remaining ? value.slice(0, remaining) : value.slice();
        if (value.byteLength > remaining) {
          truncated = true;
        }
        chunks.push(slice);
        totalBytes += slice.byteLength;
      }
    }
  } finally {
    reader.releaseLock();
  }

  if (abortedBinary || totalBytes === 0) {
    return "";
  }

  let combined = concatChunks(chunks, totalBytes);
  if (truncated) {
    combined = trimIncompleteUtf8Tail(combined);
  }
  const decoded = decodeValidUtf8OrNull(combined);
  return decoded === null ? "" : decoded;
}

/**
 * Extracts `boundary` from a `multipart/form-data` Content-Type header.
 *
 * @param {string} contentTypeHeader
 * @returns {string | null}
 */
function parseBoundary(contentTypeHeader) {
  const match = /;\s*boundary=(?:"([^"]+)"|([^;\s]+))/i.exec(contentTypeHeader || "");
  if (!match) {
    return null;
  }
  const boundary = (match[1] || match[2] || "").trim();
  return boundary.length > 0 ? boundary : null;
}

/**
 * Parses a multipart part's headers to determine its field name and whether it is a binary/file part.
 *
 * @param {string} headersText
 * @returns {{ name: string | null, skip: boolean }}
 */
function parsePartHeaders(headersText) {
  let name = null;
  let hasFilename = false;
  let partContentType = "";

  for (const line of headersText.split(/\r?\n/)) {
    const colon = line.indexOf(":");
    if (colon === -1) {
      continue;
    }
    const headerName = line.slice(0, colon).trim().toLowerCase();
    const headerValue = line.slice(colon + 1).trim();

    if (headerName === "content-disposition") {
      const quotedName = /;\s*name="([^"]*)"/i.exec(headerValue);
      const unquotedName = /;\s*name=([^;\s]+)/i.exec(headerValue);
      if (quotedName) {
        name = quotedName[1];
      } else if (unquotedName) {
        name = unquotedName[1];
      }
      if (/;\s*filename\*?=/i.test(headerValue)) {
        hasFilename = true;
      }
    } else if (headerName === "content-type") {
      partContentType = headerValue.split(";")[0].trim().toLowerCase();
    }
  }

  const skip = hasFilename || (partContentType !== "" && !isTextualMime(partContentType));
  return { name, skip };
}

/**
 * Formats extracted multipart text fields into a clean text or JSON string without file summaries.
 *
 * @param {Array<{ name: string | null, value: string }>} fields
 * @returns {string}
 */
function formatMultipartFields(fields) {
  if (fields.length === 0) {
    return "";
  }

  if (fields.length === 1) {
    const { name, value } = fields[0];
    if (!name || name === "payload_json" || name === "payload") {
      return value;
    }
    const trimmed = value.trimStart();
    if (trimmed.startsWith("{") || trimmed.startsWith("[")) {
      try {
        JSON.parse(value);
        return value;
      } catch {
        // Treat as regular string field below
      }
    }
    return JSON.stringify({ [name]: value });
  }

  const combined = {};
  for (const { name, value } of fields) {
    if (name === "payload_json" || name === "payload") {
      try {
        const parsed = JSON.parse(value);
        if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
          Object.assign(combined, parsed);
          continue;
        }
      } catch {
        // Fall through to regular key assignment
      }
    }

    const key = name || "value";
    if (Object.hasOwn(combined, key)) {
      if (Array.isArray(combined[key])) {
        combined[key].push(value);
      } else {
        combined[key] = [combined[key], value];
      }
    } else {
      combined[key] = value;
    }
  }

  return JSON.stringify(combined);
}

/**
 * Streams a `multipart/form-data` body, discarding file/binary parts immediately without buffering
 * them in memory and returning only formatted text/JSON fields.
 *
 * @param {ReadableStream<Uint8Array>} stream
 * @param {string} boundary
 * @returns {Promise<string>}
 */
async function extractMultipartTextFromStream(stream, boundary) {
  const SEEK_FIRST_BOUNDARY = 0;
  const READ_HEADERS = 1;
  const READ_PART_BODY = 2;
  const DONE = 3;

  const firstBoundaryBytes = utf8Encoder.encode(`--${boundary}`);
  const crlfBoundaryBytes = utf8Encoder.encode(`\r\n--${boundary}`);
  const headerEndBytes = utf8Encoder.encode("\r\n\r\n");
  const headerDecoder = new TextDecoder("utf-8");

  let state = SEEK_FIRST_BOUNDARY;
  let pending = new Uint8Array(0);

  const fields = [];
  let totalTextBytes = 0;

  let partName = null;
  let skipPart = false;
  let partChunks = [];
  let partBytes = 0;
  let partBinaryAborted = false;
  let partTruncated = false;

  const appendPartBytes = (slice) => {
    if (skipPart || partBinaryAborted || slice.byteLength === 0) {
      return;
    }
    if (slice.includes(0)) {
      partBinaryAborted = true;
      partChunks = [];
      partBytes = 0;
      return;
    }
    const remainingBudget = MAX_KV_TEXT_BYTES - (totalTextBytes + partBytes);
    if (remainingBudget <= 0) {
      partTruncated = true;
      return;
    }
    const take =
      slice.byteLength > remainingBudget
        ? slice.slice(0, remainingBudget)
        : slice.slice();
    if (slice.byteLength > remainingBudget) {
      partTruncated = true;
    }
    partChunks.push(take);
    partBytes += take.byteLength;
  };

  const finalizePart = () => {
    if (!skipPart && !partBinaryAborted && totalTextBytes < MAX_KV_TEXT_BYTES) {
      let raw = concatChunks(partChunks, partBytes);
      if (partTruncated) {
        raw = trimIncompleteUtf8Tail(raw);
      }
      const decoded = decodeValidUtf8OrNull(raw);
      if (decoded !== null) {
        fields.push({ name: partName, value: decoded });
        totalTextBytes += raw.byteLength;
      }
    }
    partChunks = [];
    partBytes = 0;
    partBinaryAborted = false;
    partTruncated = false;
  };

  const reader = stream.getReader();
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) {
        break;
      }
      if (!value || value.byteLength === 0 || state === DONE) {
        continue;
      }

      pending = appendBytes(pending, value);

      while (pending.byteLength > 0 && state !== DONE) {
        if (state === SEEK_FIRST_BOUNDARY) {
          const idx = indexOfSubarray(pending, firstBoundaryBytes);
          if (idx === -1) {
            const keep = firstBoundaryBytes.length + 2;
            if (pending.byteLength > keep) {
              pending = pending.slice(pending.byteLength - keep);
            }
            break;
          }

          const after = idx + firstBoundaryBytes.length;
          if (pending.byteLength < after + 2) {
            if (idx > 0) {
              pending = pending.slice(idx);
            }
            break;
          }

          if (pending[after] === 0x2d && pending[after + 1] === 0x2d) {
            state = DONE;
            pending = new Uint8Array(0);
            break;
          }
          if (pending[after] === 0x0d && pending[after + 1] === 0x0a) {
            pending = pending.slice(after + 2);
            state = READ_HEADERS;
            continue;
          }
          if (pending[after] === 0x0a) {
            pending = pending.slice(after + 1);
            state = READ_HEADERS;
            continue;
          }
          pending = pending.slice(after);
          continue;
        }

        if (state === READ_HEADERS) {
          if (pending.byteLength >= 2 && pending[0] === 0x0d && pending[1] === 0x0a) {
            pending = pending.slice(2);
            partName = null;
            skipPart = false;
            partChunks = [];
            partBytes = 0;
            partBinaryAborted = false;
            partTruncated = false;
            state = READ_PART_BODY;
            continue;
          }

          const hdrEnd = indexOfSubarray(pending, headerEndBytes);
          if (hdrEnd === -1) {
            if (pending.byteLength > 65536) {
              state = DONE;
              pending = new Uint8Array(0);
            }
            break;
          }

          const headersText = headerDecoder.decode(pending.subarray(0, hdrEnd));
          pending = pending.slice(hdrEnd + 4);
          const parsedHeaders = parsePartHeaders(headersText);
          partName = parsedHeaders.name;
          skipPart = parsedHeaders.skip;
          partChunks = [];
          partBytes = 0;
          partBinaryAborted = false;
          partTruncated = false;
          state = READ_PART_BODY;
          continue;
        }

        if (state === READ_PART_BODY) {
          const bIdx = indexOfSubarray(pending, crlfBoundaryBytes);
          if (bIdx === -1) {
            const safeLen = pending.byteLength - (crlfBoundaryBytes.length + 2);
            if (safeLen > 0) {
              appendPartBytes(pending.subarray(0, safeLen));
              pending = pending.slice(safeLen);
            }
            break;
          }

          const after = bIdx + crlfBoundaryBytes.length;
          if (pending.byteLength < after + 2) {
            if (bIdx > 0) {
              appendPartBytes(pending.subarray(0, bIdx));
              pending = pending.slice(bIdx);
            }
            break;
          }

          const isEnd = pending[after] === 0x2d && pending[after + 1] === 0x2d;
          const isNext = pending[after] === 0x0d && pending[after + 1] === 0x0a;
          const isNextLf = pending[after] === 0x0a;

          if (isEnd || isNext || isNextLf) {
            if (bIdx > 0) {
              appendPartBytes(pending.subarray(0, bIdx));
            }
            finalizePart();
            if (isEnd) {
              state = DONE;
              pending = new Uint8Array(0);
              break;
            }
            pending = pending.slice(after + (isNext ? 2 : 1));
            state = READ_HEADERS;
            continue;
          }

          appendPartBytes(pending.subarray(0, after));
          pending = pending.slice(after);
          continue;
        }
      }
    }
  } finally {
    reader.releaseLock();
  }

  return formatMultipartFields(fields);
}

/**
 * Extracts only text/JSON content from an incoming body stream for KV storage,
 * stripping all files, media, and binary data without leaving placeholder summaries.
 *
 * @param {ReadableStream<Uint8Array> | null} stream
 * @param {string} contentTypeHeader
 * @returns {Promise<string>}
 */
export async function extractTextPayloadForKv(stream, contentTypeHeader) {
  if (!stream) {
    return "";
  }

  const mime = String(contentTypeHeader || "").split(";")[0].trim().toLowerCase();
  if (mime === "multipart/form-data") {
    const boundary = parseBoundary(contentTypeHeader);
    if (!boundary) {
      await drainStream(stream);
      return "";
    }
    return extractMultipartTextFromStream(stream, boundary);
  }

  if (!isTextualMime(mime)) {
    await drainStream(stream);
    return "";
  }

  return extractPlainTextFromStream(stream);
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
        return new Response(renderHtmlPage(null), {
          status: 404,
          headers: HTML_HEADERS,
        });
      }

      return new Response(renderHtmlPage(formatPayloadForDisplay(stored)), {
        status: 200,
        headers: HTML_HEADERS,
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

      const contentType = request.headers.get("content-type") || "";
      let bodyText = "";

      if (targetUrl) {
        const forwardHeaders = buildForwardHeaders(request.headers);

        if (!request.body) {
          const forwardPromise = fetch(targetUrl, {
            method: "POST",
            headers: forwardHeaders,
            body: null,
            redirect: "follow",
          }).catch((err) => {
            console.error("Failed to forward webhook:", err);
          });

          if (ctx && typeof ctx.waitUntil === "function") {
            ctx.waitUntil(forwardPromise);
          } else {
            await forwardPromise;
          }
        } else {
          const [forwardStream, inspectStream] = request.body.tee();
          let outboundBody = forwardStream;
          const rawContentLength = request.headers.get("content-length");
          if (
            rawContentLength &&
            /^[1-9]\d*$/.test(rawContentLength.trim()) &&
            typeof globalThis.FixedLengthStream === "function"
          ) {
            outboundBody = forwardStream.pipeThrough(
              new globalThis.FixedLengthStream(Number(rawContentLength.trim())),
            );
          }

          const forwardPromise = fetch(targetUrl, {
            method: "POST",
            headers: forwardHeaders,
            body: outboundBody,
            duplex: "half",
            redirect: "follow",
          }).catch((err) => {
            console.error("Failed to forward webhook:", err);
          });

          if (ctx && typeof ctx.waitUntil === "function") {
            ctx.waitUntil(forwardPromise);
          }

          bodyText = await extractTextPayloadForKv(inspectStream, contentType);

          if (!ctx || typeof ctx.waitUntil !== "function") {
            await forwardPromise;
          }
        }
      } else {
        bodyText = await extractTextPayloadForKv(request.body, contentType);
      }

      if (env?.WEBHOOK_RELAY_KV) {
        try {
          await env.WEBHOOK_RELAY_KV.put(KV_KEY, bodyText, {
            expirationTtl: KV_TTL_SECONDS,
          });
        } catch (err) {
          console.error("Failed to store webhook in KV:", err);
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
