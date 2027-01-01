import assert from 'node:assert/strict';
import http from 'node:http';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { performance } from 'node:perf_hooks';
import { withCassette } from '../dist/index.js';

const FAKE_ANTHROPIC = 'sk-ant-api03-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA';
const FAKE_GH = 'ghp_1234567890abcdef1234567890abcdef';
const dir = await mkdtemp(join(tmpdir(), 'cf-real-'));
const cassettePath = join(dir, 'live-sse.json');

const server = http.createServer((req, res) => {
  if (req.url?.startsWith('/v1/messages')) {
    res.writeHead(200, {
      'Content-Type': 'text/event-stream',
      'Mcp-Session-Id': 'sess-secret-999',
    });
    res.write(`data: {"token":"hello","leak":"${FAKE_ANTHROPIC.slice(0, 20)}`);
    setTimeout(() => {
      res.write(`${FAKE_ANTHROPIC.slice(20)}"}\n\n`);
      res.write('data: [DONE]\n\n');
      res.end();
    }, 5);
    return;
  }
  res.writeHead(200, { 'Content-Type': 'application/json' });
  res.end(JSON.stringify({ ok: true, echo: FAKE_GH }));
});

await new Promise((r) => server.listen(0, '127.0.0.1', r));
const base = `http://127.0.0.1:${server.address().port}`;

try {
  const t0 = performance.now();
  await withCassette(cassettePath, { mode: 'record' }, async () => {
    const r1 = await fetch(`${base}/v1/messages?api_key=supersecret`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${FAKE_ANTHROPIC}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ model: 'claude', stream: true }),
    });
    await r1.text();
    const r2 = await fetch(`${base}/v1/check/${FAKE_GH}`);
    await r2.json();
  });

  // Kill live server completely
  await new Promise((r) => server.close(() => r()));

  // Verify zero secret leaks on disk
  const disk = await readFile(cassettePath, 'utf8');
  assert.ok(!disk.includes(FAKE_ANTHROPIC), 'Anthropic key leaked to cassette!');
  assert.ok(!disk.includes(FAKE_GH), 'GitHub token leaked to cassette!');
  assert.ok(!disk.includes('supersecret'), 'Query api_key leaked to cassette!');
  assert.ok(!disk.includes('sess-secret-999'), 'Mcp-Session-Id leaked to cassette!');

  // Verify 100% offline replay
  await withCassette(cassettePath, { mode: 'replay' }, async () => {
    const r1 = await fetch(`${base}/v1/messages?api_key=different-key`, {
      method: 'POST',
      headers: { Authorization: 'Bearer redacted', 'Content-Type': 'application/json' },
      body: JSON.stringify({ model: 'claude', stream: true }),
    });
    const sseText = await r1.text();
    assert.ok(sseText.includes('[REDACTED_SECRET]'));
    assert.ok(sseText.includes('[DONE]'));

    const r2 = await fetch(`${base}/v1/check/${FAKE_GH}`);
    const j2 = await r2.json();
    assert.equal(j2.echo, '[REDACTED_SECRET]');
  });

  console.log(`cassette-fetch verify:real OK — live HTTP+SSE recorded, 4/4 secrets scrubbed (0 leaks), offline replayed in ${(performance.now() - t0).toFixed(2)} ms`);
} finally {
  server.close();
  await rm(dir, { recursive: true, force: true });
}
