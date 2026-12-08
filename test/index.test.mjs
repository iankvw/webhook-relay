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
  isTextualMime,
  extractTextPayloadForKv,
} from "../src/index.js";

const MAX_KV_BYTES = 25 * 1024 * 1024;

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
      const strValue = String(value);
      if (Buffer.byteLength(strValue, "utf8") > MAX_KV_BYTES) {
        throw new Error("KV value exceeds 25 MiB limit");
      }
      putCalls.push({ key, value: strValue, options });
      const ttl = typeof options.expirationTtl === "number" ? options.expirationTtl : null;
      store.set(key, {
        value: strValue,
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
  assert.equal(isTextualMime("application/json; charset=utf-8"), true);
  assert.equal(isTextualMime("text/plain"), true);
  assert.equal(isTextualMime("image/png"), false);
  assert.equal(isTextualMime("video/mp4"), false);
  assert.equal(isTextualMime("application/octet-stream"), false);
});

test("multipart/form-data with payload_json and PNG image stores only payload_json in KV while forwarding full multipart", async () => {
  let forwardedContentType = null;
  let forwardedBytes = null;

  const server = http.createServer((req, res) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      forwardedContentType = req.headers["content-type"];
      forwardedBytes = Buffer.concat(chunks);
      res.writeHead(204);
      res.end();
    });
  });

  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address();

  try {
    const boundary = "----WebhookRelayBoundary123";
    const jsonPayload = '{"content":"photo attached","username":"PhotoBot"}';
    const pngBytes = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0xff, 0x11]);

    const part1 = Buffer.from(
      `--${boundary}\r\n` +
        `Content-Disposition: form-data; name="payload_json"\r\n` +
        `Content-Type: application/json\r\n\r\n` +
        `${jsonPayload}\r\n` +
        `--${boundary}\r\n` +
        `Content-Disposition: form-data; name="files[0]"; filename="photo.png"\r\n` +
        `Content-Type: image/png\r\n\r\n`,
      "utf8",
    );
    const partEnd = Buffer.from(`\r\n--${boundary}--\r\n`, "utf8");
    const fullBody = Buffer.concat([part1, pngBytes, partEnd]);

    const kv = createMockKv();
    const env = { WEBHOOK_RELAY_KV: kv };
    const ctx = createMockCtx();

    const postRes = await worker.fetch(
      new Request(`https://bbb.com/webhooks?url=http://127.0.0.1:${port}/hook`, {
        method: "POST",
        headers: {
          "Content-Type": `multipart/form-data; boundary=${boundary}`,
        },
        body: fullBody,
      }),
      env,
      ctx,
    );

    assert.equal(postRes.status, 200);
    await Promise.all(ctx.waitUntilTasks);

    assert.equal(kv.putCalls.length, 1);
    assert.equal(kv.putCalls[0].value, jsonPayload);
    assert.ok(!kv.putCalls[0].value.includes("photo.png"));

    const getRes = await worker.fetch(new Request("https://bbb.com/webhooks"), env, createMockCtx());
    assert.equal(getRes.status, 200);
    const html = await getRes.text();
    const expectedPretty = escapeHtml(JSON.stringify(JSON.parse(jsonPayload), null, 2));
    assert.ok(html.includes(`<pre>${expectedPretty}</pre>`));
    assert.ok(!html.includes("photo.png"));

    assert.equal(forwardedContentType, `multipart/form-data; boundary=${boundary}`);
    assert.deepEqual(forwardedBytes, fullBody);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

test("multipart/form-data with plain fields and multiple files keeps only form text fields", async () => {
  const boundary = "----MultiFileBoundary";
  const body = Buffer.concat([
    Buffer.from(
      `--${boundary}\r\n` +
        `Content-Disposition: form-data; name="username"\r\n\r\n` +
        `RelayTester\r\n` +
        `--${boundary}\r\n` +
        `Content-Disposition: form-data; name="files[0]"; filename="a.jpg"\r\n` +
        `Content-Type: image/jpeg\r\n\r\n`,
      "utf8",
    ),
    Buffer.from([0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10]),
    Buffer.from(
      `\r\n--${boundary}\r\n` +
        `Content-Disposition: form-data; name="content"\r\n\r\n` +
        `두 번째 첨부 테스트\r\n` +
        `--${boundary}\r\n` +
        `Content-Disposition: form-data; name="files[1]"; filename="b.webp"\r\n` +
        `Content-Type: image/webp\r\n\r\n` +
        `RIFF\x00\x00\x00\x00WEBP` +
        `\r\n--${boundary}--\r\n`,
      "utf8",
    ),
  ]);

  const kv = createMockKv();
  const env = { WEBHOOK_RELAY_KV: kv };
  const postRes = await worker.fetch(
    new Request("https://bbb.com/webhooks", {
      method: "POST",
      headers: { "Content-Type": `multipart/form-data; boundary=${boundary}` },
      body,
    }),
    env,
    createMockCtx(),
  );

  assert.equal(postRes.status, 200);
  const storedObj = JSON.parse(kv.putCalls[0].value);
  assert.deepEqual(storedObj, {
    username: "RelayTester",
    content: "두 번째 첨부 테스트",
  });

  const getRes = await worker.fetch(new Request("https://bbb.com/webhooks"), env, createMockCtx());
  const html = await getRes.text();
  assert.ok(!html.includes("a.jpg"));
  assert.ok(!html.includes("b.webp"));
  assert.ok(html.includes(escapeHtml(JSON.stringify(storedObj, null, 2))));
});

test("30 MiB video/mp4 multipart attachment streams to target without hitting KV 25 MiB limit and displays text only", async () => {
  let receivedByteLength = 0;
  let serverError = null;

  const server = http.createServer((req, res) => {
    req.on("data", (c) => {
      receivedByteLength += c.length;
    });
    req.on("end", () => {
      res.writeHead(204);
      res.end();
    });
    req.on("error", (err) => {
      serverError = err;
    });
  });

  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address();

  try {
    const boundary = "----LargeVideoBoundary30MB";
    const jsonPayload = '{"content":"30MB video uploaded"}';
    const prefix = Buffer.from(
      `--${boundary}\r\n` +
        `Content-Disposition: form-data; name="payload_json"\r\n` +
        `Content-Type: application/json\r\n\r\n` +
        `${jsonPayload}\r\n` +
        `--${boundary}\r\n` +
        `Content-Disposition: form-data; name="files[0]"; filename="movie.mp4"\r\n` +
        `Content-Type: video/mp4\r\n\r\n`,
      "utf8",
    );
    const suffix = Buffer.from(`\r\n--${boundary}--\r\n`, "utf8");

    const oneMiB = new Uint8Array(1024 * 1024);
    oneMiB[0] = 0x00;
    oneMiB[1] = 0x00;
    oneMiB[2] = 0x00;
    oneMiB[3] = 0x18;
    const thirtyChunks = 30;
    const expectedTotalBytes = prefix.byteLength + thirtyChunks * oneMiB.byteLength + suffix.byteLength;

    let step = 0;
    const stream = new ReadableStream({
      pull(controller) {
        if (step === 0) {
          controller.enqueue(prefix);
          step++;
          return;
        }
        if (step <= thirtyChunks) {
          controller.enqueue(oneMiB);
          step++;
          return;
        }
        if (step === thirtyChunks + 1) {
          controller.enqueue(suffix);
          step++;
          controller.close();
        }
      },
    });

    const kv = createMockKv();
    const env = { WEBHOOK_RELAY_KV: kv };
    const ctx = createMockCtx();

    const postRes = await worker.fetch(
      new Request(`https://bbb.com/webhooks?url=http://127.0.0.1:${port}/video`, {
        method: "POST",
        headers: {
          "Content-Type": `multipart/form-data; boundary=${boundary}`,
        },
        body: stream,
        duplex: "half",
      }),
      env,
      ctx,
    );

    assert.equal(postRes.status, 200);
    await Promise.all(ctx.waitUntilTasks);

    assert.equal(serverError, null);
    assert.equal(receivedByteLength, expectedTotalBytes);
    assert.equal(kv.putCalls.length, 1);
    assert.equal(kv.putCalls[0].value, jsonPayload);

    const getRes = await worker.fetch(new Request("https://bbb.com/webhooks"), env, createMockCtx());
    assert.equal(getRes.status, 200);
    const html = await getRes.text();
    const expectedPretty = escapeHtml(JSON.stringify(JSON.parse(jsonPayload), null, 2));
    assert.ok(html.includes(`<pre>${expectedPretty}</pre>`));
    assert.ok(!html.includes("movie.mp4"));
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

test("extractTextPayloadForKv handles arbitrary 7-byte chunked multipart boundaries accurately", async () => {
  const boundary = "Bnd7ByteSplit";
  const payload =
    `--${boundary}\r\n` +
    `Content-Disposition: form-data; name="files[0]"; filename="img.bin"\r\n` +
    `Content-Type: application/octet-stream\r\n\r\n` +
    `BINARY\x00DATA\r\n` +
    `--${boundary}\r\n` +
    `Content-Disposition: form-data; name="payload_json"\r\n\r\n` +
    `{"msg":"split boundary ok","prefix":"--${boundary}Fake"}\r\n` +
    `--${boundary}--\r\n`;

  const bytes = Buffer.from(payload, "utf8");
  let offset = 0;
  const chunkedStream = new ReadableStream({
    pull(controller) {
      if (offset >= bytes.length) {
        controller.close();
        return;
      }
      controller.enqueue(bytes.subarray(offset, Math.min(bytes.length, offset + 7)));
      offset += 7;
    },
  });

  const extracted = await extractTextPayloadForKv(
    chunkedStream,
    `multipart/form-data; boundary="${boundary}"`,
  );
  assert.equal(extracted, `{"msg":"split boundary ok","prefix":"--${boundary}Fake"}`);
});

test("Pure binary POST payloads (image/png, video/mp4, or NUL-containing body) store empty string in KV while forwarding raw bytes", async () => {
  const receivedBodies = [];
  const server = http.createServer((req, res) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      receivedBodies.push(Buffer.concat(chunks));
      res.writeHead(200);
      res.end("ok");
    });
  });

  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address();

  try {
    const binaryCases = [
      {
        contentType: "image/png",
        bytes: Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00]),
      },
      {
        contentType: "video/mp4",
        bytes: Buffer.from([0x00, 0x00, 0x00, 0x18, 0x66, 0x74, 0x79, 0x70]),
      },
      {
        contentType: "text/plain",
        bytes: Buffer.from([0x48, 0x69, 0x00, 0x80, 0xff]),
      },
    ];

    for (let i = 0; i < binaryCases.length; i++) {
      const testCase = binaryCases[i];
      const kv = createMockKv();
      const ctx = createMockCtx();
      const res = await worker.fetch(
        new Request(`https://bbb.com/webhooks?url=http://127.0.0.1:${port}/bin${i}`, {
          method: "POST",
          headers: { "Content-Type": testCase.contentType },
          body: testCase.bytes,
        }),
        { WEBHOOK_RELAY_KV: kv },
        ctx,
      );

      assert.equal(res.status, 200);
      await Promise.all(ctx.waitUntilTasks);
      assert.equal(kv.putCalls[0].value, "");
      assert.deepEqual(receivedBodies[i], testCase.bytes);
    }
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});
