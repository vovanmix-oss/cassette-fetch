import { createCassetteFetch } from '../src/index.js';
import assert from 'node:assert/strict';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { withCassette } from '../src/index.js';

test('records multi-chunk SSE stream, scrubs secrets before writing disk cassette, and replays offline deterministically', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'cassette-test-'));
  const cassettePath = join(dir, 'llm-stream.cassette.json');
  let upstreamCalls = 0;

  const fakeUpstream: typeof globalThis.fetch = async () => {
    upstreamCalls++;
    const enc = new TextEncoder();
    const frames = [
      'event: message_start\ndata: {"key":"sk-ant-api03-secretsecretsecretsecret1234"}\n\n',
      'event: content_block_delta\ndata: {"delta":"Hello "}\n\n',
      'event: content_block_delta\ndata: {"delta":"world!"}\n\n',
    ];
    let i = 0;
    const body = new ReadableStream<Uint8Array>({
      pull(ctrl) {
        if (i < frames.length) ctrl.enqueue(enc.encode(frames[i++]!));
        else ctrl.close();
      },
    });
    return new Response(body, {
      status: 200,
      headers: {
        'content-type': 'text/event-stream',
        'set-cookie': 'session=super-secret-cookie',
      },
    });
  };

  try {
    // 1. Record pass
    const liveChunks: string[] = [];
    await withCassette(
      cassettePath,
      { mode: 'record', upstreamFetch: fakeUpstream },
      async () => {
        const res = await fetch('https://api.anthropic.com/v1/messages?api_key=leak123', {
          method: 'POST',
          headers: {
            Authorization: 'Bearer sk-ant-api03-topsecretvalue999999999999',
            'content-type': 'application/json',
          },
          body: JSON.stringify({ model: 'claude', stream: true }),
        });
        const dec = new TextDecoder();
        const reader = res.body!.getReader();
        while (true) {
          const { done, value } = await reader.read();
          if (done) break;
          liveChunks.push(dec.decode(value, { stream: true }));
        }
      },
    );
    assert.equal(upstreamCalls, 1);
    assert.equal(liveChunks.length, 3);

    // 2. Verify disk cassette contains ZERO leaked secrets!
    const rawDisk = await readFile(cassettePath, 'utf8');
    assert.equal(rawDisk.includes('leak123'), false);
    assert.equal(rawDisk.includes('super-secret-cookie'), false);
    assert.equal(rawDisk.includes('sk-ant-api03-'), false);
    assert.equal(rawDisk.includes('[REDACTED]'), true);

    // 3. Offline strict replay pass (upstream throws if touched!)
    const replayChunks: string[] = [];
    await withCassette(
      cassettePath,
      {
        mode: 'replay',
        upstreamFetch: async () => {
          throw new Error('Network disabled in CI replay!');
        },
      },
      async () => {
        const res = await fetch('https://api.anthropic.com/v1/messages?api_key=different_ci_dummy', {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ model: 'claude', stream: true }),
        });
        const dec = new TextDecoder();
        const reader = res.body!.getReader();
        while (true) {
          const { done, value } = await reader.read();
          if (done) break;
          replayChunks.push(dec.decode(value, { stream: true }));
        }

        // Unrecorded URL in strict replay mode must throw clear miss error
        await assert.rejects(() => fetch('https://api.anthropic.com/v1/unrecorded'));
      },
    );
    assert.equal(replayChunks.length, 3);
    assert.ok(replayChunks.join('').includes('Hello '));
    assert.ok(replayChunks.join('').includes('world!'));
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test('CassetteController records and replays HTTP 204 null-body responses and ArrayBuffer request bodies without TypeError', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'cassette-204-'));
  try {
    const file = join(dir, 'null-body.json');
    const upstream: typeof globalThis.fetch = async () => new Response(null, { status: 204, statusText: 'No Content' });

    const rec = createCassetteFetch(file, { mode: 'record', upstreamFetch: upstream });
    const buf = new TextEncoder().encode(JSON.stringify({ action: 'delete' })).buffer;
    const r1 = await rec.fetch('http://localhost:9999/items/1', { method: 'DELETE', body: buf });
    assert.equal(r1.status, 204);
    await rec.save();

    const rep = createCassetteFetch(file, { mode: 'replay' });
    const r2 = await rep.fetch('http://localhost:9999/items/1', { method: 'DELETE', body: buf });
    assert.equal(r2.status, 204);
    assert.equal(r2.body, null);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});
