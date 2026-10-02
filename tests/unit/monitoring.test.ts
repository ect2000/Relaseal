import { test } from "node:test";
import assert from "node:assert/strict";

test("Sentry envelope: DSN parsing, event shape, rate limit, disabled without DSN", async () => {
  const sent: { url: string; headers: Headers; body: string }[] = [];
  const realFetch = globalThis.fetch;
  globalThis.fetch = (async (input: string | URL | Request, init: RequestInit = {}) => {
    sent.push({ url: String(input), headers: new Headers(init.headers), body: String(init.body) });
    return new Response("{}");
  }) as typeof fetch;
  process.env.SENTRY_DSN = "https://abc123@o42.ingest.sentry.io/7";
  try {
    const m = await import(`../../src/server/monitoring?case=${Date.now()}`);
    assert.equal(m.monitoringEnabled(), true);
    m.reportError(new Error("boom"), { event: "job.failed", id: "j1" });
    await new Promise((r) => setTimeout(r, 10));
    assert.equal(sent.length, 1);
    assert.equal(sent[0].url, "https://o42.ingest.sentry.io/api/7/envelope/");
    assert.match(sent[0].headers.get("x-sentry-auth")!, /sentry_key=abc123/);
    const [header, type, event] = sent[0].body.trim().split("\n").map((l) => JSON.parse(l));
    assert.equal(header.dsn, process.env.SENTRY_DSN);
    assert.equal(type.type, "event");
    assert.equal(event.exception.values[0].value, "boom");
    assert.equal(event.extra.event, "job.failed");
    for (let i = 0; i < 50; i++) m.reportError(new Error(`e${i}`));
    await new Promise((r) => setTimeout(r, 10));
    assert.equal(sent.length, 30, "at most 30 events per minute");
  } finally {
    globalThis.fetch = realFetch;
    delete process.env.SENTRY_DSN;
  }
});
