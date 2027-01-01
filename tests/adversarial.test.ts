import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createCassetteFetch, scrubUrl, withCassette } from '../src/index.js';

test('scrubUrl redacts inline secrets embedded inside URL paths and non-standard query params', () => {
  const gh = 'ghp_1234567890abcdef1234567890abcdef';
  const gkey = 'AIzaSyD1234567890abcdef1234567890abcde1';
  const out = scrubUrl(`https://api.example.com/v1/tokens/${gh}?custom=${gkey}&api_key=secret123`);
  assert.ok(!out.includes(gh));
  assert.ok(!out.includes(gkey));
  assert.ok(!out.includes('secret123'));
  assert.ok(out.includes('[REDACTED_SECRET]'));
});

test('mid-stream upstream read error does not hang controller.save() or withCassette()', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'cf-adv-'));
  const file = join(dir, 'err.json');
  try {
    const failingFetch: typeof globalThis.fetch = async () => {
      const stream = new ReadableStream<Uint8Array>({
        pull() {
          throw new Error('upstream reset');
        },
      });
      return new Response(stream, { status: 200, headers: { 'content-type': 'text/event-stream' } });
    };

    await assert.rejects(async () => {
      await withCassette(file, { mode: 'record', upstreamFetch: failingFetch }, async (f) => {
        const res = await f('https://example.test/stream');
        await res.text();
      });
    }, /upstream reset/);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test('concurrent Promise.all fetch calls do not race on load() and replay cleanly offline', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'cf-conc-'));
  const file = join(dir, 'conc.json');
  const server = http.createServer((req, res) => {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ path: req.url }));
  });
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', () => r()));
  const addr = server.address();
  if (!addr || typeof addr === 'string') throw new Error('bad addr');
  const base = `http://127.0.0.1:${addr.port}`;

  try {
    const rec = createCassetteFetch(file, { mode: 'record' });
    const [r1, r2, r3] = await Promise.all([
      rec.fetch(`${base}/a`).then((r) => r.json()),
      rec.fetch(`${base}/b`).then((r) => r.json()),
      rec.fetch(`${base}/c`).then((r) => r.json()),
    ]);
    await rec.save();
    assert.deepEqual([r1, r2, r3], [{ path: '/a' }, { path: '/b' }, { path: '/c' }]);

    // Shut down live server and verify 100% offline replay
    await new Promise<void>((r) => server.close(() => r()));
    const rep = createCassetteFetch(file, { mode: 'replay' });
    const [o1, o2, o3] = await Promise.all([
      rep.fetch(`${base}/a`).then((r) => r.json()),
      rep.fetch(`${base}/b`).then((r) => r.json()),
      rep.fetch(`${base}/c`).then((r) => r.json()),
    ]);
    assert.deepEqual([o1, o2, o3], [{ path: '/a' }, { path: '/b' }, { path: '/c' }]);

    const raw = await readFile(file, 'utf8');
    assert.equal(JSON.parse(raw).interactions.length, 3);
  } finally {
    server.close();
    await rm(dir, { recursive: true, force: true });
  }
});
