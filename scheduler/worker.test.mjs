import assert from "node:assert/strict";
import test from "node:test";
import { gunzipSync } from "node:zlib";
import worker from "./worker.mjs";

test("dispatches a distinct workflow per slot and surfaces failures", async (t) => {
  const env = { GITHUB_DISPATCH_TOKEN: "test-only" };
  const start = Date.parse("2026-12-20T22:37:00Z");
  const event = { scheduledTime: start };
  const request = t.mock.method(globalThis, "fetch", async (url, opts) => {
    if (url.startsWith("https://www.incibe.es/")) {
      assert.equal(opts.headers.Authorization, undefined);
      return new Response("<rss/>");
    }
    return new Response(null, { status: 204 });
  });
  await assert.rejects(worker.scheduled(event, {}), /Missing/);
  assert.equal(request.mock.callCount(), 0);
  for (const scheduledTime of [start, start + 900000]) {
    await worker.scheduled({ scheduledTime }, env);
    const [url, options] = request.mock.calls.at(-1).arguments;
    assert.equal(url, "https://api.github.com/repos/Jesuslikex/cygon-site/actions/workflows/hacks-feed.yml/dispatches");
    assert.equal(options.method, "POST");
    assert.equal(options.redirect, "manual");
    assert.equal(options.headers.Authorization, "Bearer test-only");
    const body = JSON.parse(options.body);
    assert.equal(gunzipSync(Buffer.from(body.inputs.incibe, "base64")).toString(), "<rss/>");
    delete body.inputs.incibe;
    assert.deepEqual(body, {
      ref: "main", inputs: { source: "cloudflare-cron " + new Date(scheduledTime).toISOString() }
    });
  }
  assert.equal(request.mock.callCount(), 4);
  request.mock.mockImplementation(async () => new Response(null, { status: 403 }));
  await assert.rejects(worker.scheduled(event, env), /403/);
  request.mock.mockImplementation(async () => new Response(null, { status: 302 }));
  await assert.rejects(worker.scheduled(event, env), /302/);
});
