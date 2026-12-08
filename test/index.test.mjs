import test from "node:test";
import assert from "node:assert/strict";
import http from "node:http";

import worker, {
  KV_KEY,
  KV_TTL_SECONDS,
  extractTargetUrl,
  validateTargetUrl,
  buildForwardHeaders,
  escapeHtml,
  formatPayloadForDisplay,
  renderHtmlPage,
} from "../src/index.js";

function createMockKv() {
  const store = new Map();
  const putCalls = [];
  const getCalls = [];
  let nowSeconds = 1_700_000_000;

  return {
    putCalls,
    getCalls,
    advanceTime(seconds) {
      nowSeconds += seconds;
    },
    async get(key) {
      getCalls.push(key);
      const entry = store.get(key);
      if (!entry) {
        return null;
      }
      if (entry.expiresAt !== null && nowSeconds >= entry.expiresAt) {
        store.delete(key);
        return null;
      }
      return entry.value;
    },
    async put(key, value, options = {}) {
      putCalls.push({ key, value, options });
      const ttl = typeof options.expirationTtl === "number" ? options.expirationTtl : null;
      store.set(key, {
        value: String(value),
        expiresAt: ttl !== null ? nowSeconds + ttl : null,
      });
    },
  };
}

function createMockCtx() {
  const waitUntilTasks = [];
  return {
    waitUntilTasks,
    waitUntil(promise) {
      waitUntilTasks.push(Promise.resolve(promise));
    },
  };
}

test("GET returns 404 with empty dark-mode HTML body on any path when KV has no data", async () => {
  const kv = createMockKv();
  const env = { WEBHOOK_RELAY_KV: kv };

  for (const path of ["/", "/webhooks", "/api/test/123"]) {
    const res = await worker.fetch(new Request(`https://bbb.com${path}`), env, createMockCtx());
    assert.equal(res.status, 404);
    assert.equal(res.headers.get("content-type"), "text/html; charset=utf-8");
    const html = await res.text();
    assert.ok(html.includes("background-color: #000000;"));
    assert.ok(html.includes("<body></body>"));
    assert.ok(!html.includes("<pre>"));
  }
});

test("GET /favicon.ico returns 404 immediately without querying KV even when data exists", async () => {
  const kv = createMockKv();
  await kv.put(KV_KEY, '{"hello":"world"}', { expirationTtl: KV_TTL_SECONDS });
  const env = { WEBHOOK_RELAY_KV: kv };

  const res = await worker.fetch(new Request("https://bbb.com/favicon.ico"), env, createMockCtx());
  assert.equal(res.status, 404);
  assert.equal(kv.getCalls.length, 0);
});

test("POST stores payload with 3600s TTL and GET renders dark-mode HTML with pretty-printed JSON and margins", async () => {
  const kv = createMockKv();
  const env = { WEBHOOK_RELAY_KV: kv };
  const ctx = createMockCtx();

  const compactJson = '{"event":"push","nested":{"ok":true}}';
  const postRes = await worker.fetch(
    new Request("https://bbb.com/webhooks", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: compactJson,
    }),
    env,
    ctx,
  );

  assert.equal(postRes.status, 200);
  assert.equal(kv.putCalls.length, 1);
  assert.equal(kv.putCalls[0].key, KV_KEY);
  assert.equal(kv.putCalls[0].value, compactJson);
  assert.equal(kv.putCalls[0].options.expirationTtl, 3600);

  const getRes = await worker.fetch(new Request("https://bbb.com/inspect"), env, createMockCtx());
  assert.equal(getRes.status, 200);
  assert.equal(getRes.headers.get("content-type"), "text/html; charset=utf-8");
  assert.equal(getRes.headers.get("x-content-type-options"), "nosniff");
  assert.equal(getRes.headers.get("cache-control"), "no-store");
  assert.ok(getRes.headers.get("content-security-policy")?.includes("default-src 'none'"));

  const html = await getRes.text();
  assert.ok(html.includes('color-scheme: dark'));
  assert.ok(html.includes("background-color: #000000;"));
  assert.ok(html.includes("color: #ffffff;"));
  assert.ok(html.includes("padding: 24px 28px;"));

  const expectedPretty = escapeHtml(JSON.stringify(JSON.parse(compactJson), null, 2));
  assert.ok(html.includes(`<pre>${expectedPretty}</pre>`));
});

test("Second POST overwrites last_webhook, escapes XSS in HTML output, and expires after 3600 seconds", async () => {
  const kv = createMockKv();
  const env = { WEBHOOK_RELAY_KV: kv };

  await worker.fetch(
    new Request("https://bbb.com/first", {
      method: "POST",
      body: '{"step":1}',
    }),
    env,
    createMockCtx(),
  );

  const xssText = "<script>alert(1)</script> hello";
  await worker.fetch(
    new Request("https://bbb.com/api/hook", {
      method: "POST",
      body: xssText,
    }),
    env,
    createMockCtx(),
  );

  const getRes1 = await worker.fetch(new Request("https://bbb.com/"), env, createMockCtx());
  assert.equal(getRes1.status, 200);
  assert.equal(getRes1.headers.get("content-type"), "text/html; charset=utf-8");
  const html1 = await getRes1.text();
  assert.ok(!html1.includes("<script>"));
  assert.ok(html1.includes("<pre>&lt;script&gt;alert(1)&lt;/script&gt; hello</pre>"));

  kv.advanceTime(3600);
  const getRes2 = await worker.fetch(new Request("https://bbb.com/"), env, createMockCtx());
  assert.equal(getRes2.status, 404);
  assert.equal(getRes2.headers.get("content-type"), "text/html; charset=utf-8");
  const html2 = await getRes2.text();
  assert.ok(html2.includes("<body></body>"));
  assert.ok(!html2.includes("<pre>"));
});

test("POST forwards asynchronously via ctx.waitUntil with raw bytes, unencoded query params, and original headers", async () => {
  let received = null;
  let serverFinishedAt = 0;

  const server = http.createServer((req, res) => {
    const chunks = [];
    req.on("data", (chunk) => chunks.push(chunk));
    req.on("end", () => {
      setTimeout(() => {
        serverFinishedAt = Date.now();
        received = {
          method: req.method,
          url: req.url,
          headers: req.headers,
          body: Buffer.concat(chunks).toString("utf8"),
        };
        res.writeHead(204);
        res.end();
      }, 100);
    });
  });

  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address();

  try {
    const kv = createMockKv();
    const env = { WEBHOOK_RELAY_KV: kv };
    const ctx = createMockCtx();

    // Exact whitespace preserved (e.g. for HMAC signature validation)
    const exactRawPayload = '{"id": 123,  "msg": "hi"}';
    const relayUrl = `https://bbb.com/webhooks?url=http://127.0.0.1:${port}/webhooks/123?token=abc&env=prod`;

    const postRes = await worker.fetch(
      new Request(relayUrl, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-Hub-Signature-256": "sha256=deadbeef",
          "cf-connecting-ip": "203.0.113.10",
          "cf-ray": "12345-ICN",
        },
        body: exactRawPayload,
      }),
      env,
      ctx,
    );
    const workerRespondedAt = Date.now();

    assert.equal(postRes.status, 200);
    assert.equal(ctx.waitUntilTasks.length, 1);
    // Worker returned before the 100ms delayed target server finished
    assert.equal(received, null);

    await Promise.all(ctx.waitUntilTasks);

    assert.ok(received !== null);
    assert.ok(serverFinishedAt >= workerRespondedAt);
    assert.equal(received.method, "POST");
    assert.equal(received.url, "/webhooks/123?token=abc&env=prod");
    assert.equal(received.body, exactRawPayload);
    assert.equal(received.headers["content-type"], "application/json");
    assert.equal(received.headers["x-hub-signature-256"], "sha256=deadbeef");
    assert.equal(received.headers["x-webhook-relayed"], "1");
    assert.equal(received.headers["cf-connecting-ip"], undefined);
    assert.equal(received.headers["cf-ray"], undefined);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

test("extractTargetUrl handles percent-encoded URLs and extra relay query params", () => {
  const encoded = extractTargetUrl(
    "https://bbb.com/webhooks?url=https%3A%2F%2Faaa.com%2Fwebhooks%2F123%3Fa%3D1%26b%3D2&extra=ignore",
  );
  assert.equal(encoded, "https://aaa.com/webhooks/123?a=1&b=2");

  const unencoded = extractTargetUrl(
    "https://bbb.com/webhooks?url=https://aaa.com/webhooks/123?a=1&b=2",
  );
  assert.equal(unencoded, "https://aaa.com/webhooks/123?a=1&b=2");

  assert.equal(extractTargetUrl("https://bbb.com/webhooks"), null);
  assert.equal(extractTargetUrl("https://bbb.com/webhooks?url="), null);
});

test("Loop protection and invalid target URL validation return 400", async () => {
  const kv = createMockKv();
  const env = { WEBHOOK_RELAY_KV: kv };

  const selfHostRes = await worker.fetch(
    new Request("https://bbb.com/webhooks?url=https://bbb.com/other", {
      method: "POST",
      body: "ping",
    }),
    env,
    createMockCtx(),
  );
  assert.equal(selfHostRes.status, 400);

  const loopHeaderRes = await worker.fetch(
    new Request("https://bbb.com/webhooks?url=https://aaa.com/hook", {
      method: "POST",
      headers: { "X-Webhook-Relayed": "1" },
      body: "ping",
    }),
    env,
    createMockCtx(),
  );
  assert.equal(loopHeaderRes.status, 400);

  const ftpRes = await worker.fetch(
    new Request("https://bbb.com/webhooks?url=ftp://aaa.com/file", {
      method: "POST",
      body: "ping",
    }),
    env,
    createMockCtx(),
  );
  assert.equal(ftpRes.status, 400);

  const badUrlRes = await worker.fetch(
    new Request("https://bbb.com/webhooks?url=not-a-valid-url", {
      method: "POST",
      body: "ping",
    }),
    env,
    createMockCtx(),
  );
  assert.equal(badUrlRes.status, 400);
});

test("KV.put failure (e.g. 429 rate limit) does not block 200 OK or target forwarding", async () => {
  let receivedBody = null;
  const server = http.createServer((req, res) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      receivedBody = Buffer.concat(chunks).toString("utf8");
      res.writeHead(200);
      res.end("ok");
    });
  });

  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address();

  try {
    const failingKv = {
      async get() {
        return null;
      },
      async put() {
        throw new Error("KV PUT failed: 429 Too Many Requests");
      },
    };
    const ctx = createMockCtx();

    const originalConsoleError = console.error;
    console.error = () => {};
    let res;
    try {
      res = await worker.fetch(
        new Request(`https://bbb.com/webhooks?url=http://127.0.0.1:${port}/hook`, {
          method: "POST",
          body: '{"ok":true}',
        }),
        { WEBHOOK_RELAY_KV: failingKv },
        ctx,
      );
      await Promise.all(ctx.waitUntilTasks);
    } finally {
      console.error = originalConsoleError;
    }

    assert.equal(res.status, 200);
    assert.equal(receivedBody, '{"ok":true}');
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

test("Unsupported HTTP methods return 405 Method Not Allowed", async () => {
  const env = { WEBHOOK_RELAY_KV: createMockKv() };
  for (const method of ["PUT", "DELETE", "PATCH"]) {
    const res = await worker.fetch(
      new Request("https://bbb.com/webhooks", { method }),
      env,
      createMockCtx(),
    );
    assert.equal(res.status, 405);
    assert.equal(res.headers.get("allow"), "GET, POST");
  }
});

test("Helper functions validate and format correctly", () => {
  assert.deepEqual(validateTargetUrl("https://aaa.com/hook", "https://bbb.com/webhooks"), {
    ok: true,
    url: "https://aaa.com/hook",
  });
  assert.equal(formatPayloadForDisplay("plain text"), "plain text");

  const copied = buildForwardHeaders(
    new Headers({
      Host: "bbb.com",
      "Content-Length": "10",
      "Content-Type": "application/json",
      "CF-IPCountry": "KR",
    }),
  );
  assert.equal(copied.get("host"), null);
  assert.equal(copied.get("content-length"), null);
  assert.equal(copied.get("cf-ipcountry"), null);
  assert.equal(copied.get("content-type"), "application/json");
  assert.equal(copied.get("x-webhook-relayed"), "1");
  assert.equal(escapeHtml(`<&>"'`), "&lt;&amp;&gt;&quot;&#39;");
  assert.ok(renderHtmlPage(null).includes("<body></body>"));
  assert.ok(renderHtmlPage("a & b").includes("<pre>a &amp; b</pre>"));
});
