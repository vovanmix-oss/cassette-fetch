import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { CassetteController, createCassetteFetch } from '../src/index.js';

function mulberry32(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a |= 0;
    a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

describe('cassette-fetch hardening & chunk-split fuzzing', () => {
  it('validates mode, replayTiming, and malformed cassette JSON schemas', async () => {
    assert.throws(() => new CassetteController('/tmp/a.json', { mode: 'wrong' as 'auto' }), RangeError);
    assert.throws(() => new CassetteController('/tmp/a.json', { replayTiming: 'wrong' as 'instant' }), RangeError);

    const dir = await mkdtemp(join(tmpdir(), 'cf-schema-'));
    try {
      const badFile = join(dir, 'bad.json');
      await writeFile(badFile, '{"version":2}', 'utf8');
      const rep = createCassetteFetch(badFile, { mode: 'replay' });
      await assert.rejects(() => rep.fetch('https://example.com/x'), /Invalid cassette document/);
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });

  it('preserves live stateful headers in-flight during recording while redacting them on disk', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'cf-mcp-'));
    try {
      const file = join(dir, 'mcp.json');
      const rec = createCassetteFetch(file, {
        mode: 'record',
        upstreamFetch: async () =>
          new Response('{"jsonrpc":"2.0","id":1,"result":{}}', {
            status: 200,
            headers: { 'content-type': 'application/json', 'mcp-session-id': 'secret-live-session' },
          }),
      });
      const res = await rec.fetch('https://mcp.test/rpc');
      assert.equal(res.headers.get('mcp-session-id'), 'secret-live-session');
      await res.text();
      await rec.save();

      const disk = await readFile(file, 'utf8');
      assert.equal(disk.includes('secret-live-session'), false);
      assert.equal(disk.includes('[REDACTED]'), true);
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });

  it('never leaks secrets across 80 seeded random multi-chunk TCP/SSE byte splits', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'cf-fuzz-'));
    const rng = mulberry32(0xca55e77e);
    const secret = 'sk-proj-' + 'abcdefghijklmnopqrstuvwxyz0123456789';
    try {
      for (let trial = 0; trial < 80; trial += 1) {
        const file = join(dir, `t-${trial}.json`);
        const full = new TextEncoder().encode(`event: delta\ndata: {"tok":"${secret}","i":${trial}}\n\n`);
        const s1 = 1 + Math.floor(rng() * (full.byteLength - 2));
        const s2 = s1 + 1 + Math.floor(rng() * Math.max(1, full.byteLength - s1 - 1));
        const parts = [full.subarray(0, s1), full.subarray(s1, s2), full.subarray(s2)].filter((p) => p.byteLength > 0);

        const rec = createCassetteFetch(file, {
          mode: 'record',
          upstreamFetch: async () =>
            new Response(
              new ReadableStream<Uint8Array>({
                start(c) {
                  for (const p of parts) c.enqueue(p);
                  c.close();
                },
              }),
              { status: 200, headers: { 'content-type': 'text/event-stream' } },
            ),
        });
        const r = await rec.fetch('https://example.test/sse');
        await r.text();
        await rec.save();

        const saved = await readFile(file, 'utf8');
        assert.equal(saved.includes(secret), false, `Secret leaked on trial ${trial}`);
        assert.equal(saved.includes('[REDACTED_SECRET]'), true);
      }
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });

  it('handles early reader.cancel() cleanly without hanging save()', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'cf-cancel-'));
    try {
      const file = join(dir, 'cancel.json');
      const rec = createCassetteFetch(file, {
        mode: 'record',
        upstreamFetch: async () =>
          new Response(
            new ReadableStream<Uint8Array>({
              pull(c) {
                c.enqueue(new TextEncoder().encode('data: tick\n\n'));
              },
            }),
            { status: 200, headers: { 'content-type': 'text/event-stream' } },
          ),
      });
      const res = await rec.fetch('https://example.test/inf');
      const reader = res.body!.getReader();
      await reader.read();
      await reader.cancel('done');
      await rec.save();
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });
});
