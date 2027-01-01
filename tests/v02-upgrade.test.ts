
import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createCassetteFetch } from '../src/index.js';

test('redacts secrets split across arbitrary streaming TCP/SSE chunk boundaries', async () => {
  const dirTmp = await mkdtemp(join(tmpdir(), 'cassette-split-'));
  try {
    const file = join(dirTmp, 'split.json');
    const partA = 'data: {"key":"sk-proj-1234567890';
    const partB = 'abcdefghijklmnopqrstuvwx"}\n\n';
    const { fetch: cFetch, save } = createCassetteFetch(file, {
      mode: 'record',
      upstreamFetch: async () => {
        const stream = new ReadableStream<Uint8Array>({
          start(c) {
            c.enqueue(new TextEncoder().encode(partA));
            c.enqueue(new TextEncoder().encode(partB));
            c.close();
          },
        });
        return new Response(stream, { status: 200, headers: { 'content-type': 'text/event-stream' } });
      },
    });
    const res = await cFetch('http://localhost/stream');
    await res.text();
    await save();
    const rawSaved = await readFile(file, 'utf8');
    assert.equal(rawSaved.includes('sk-proj-1234567890'), false, 'split secret must never leak to disk');
    assert.equal(rawSaved.includes('[REDACTED'), true);
  } finally {
    await rm(dirTmp, { recursive: true, force: true });
  }
});
