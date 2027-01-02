import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  CassetteController,
  createCassetteFetch,
  scrubHeaders,
  scrubTextPayload,
  scrubUrl,
  withCassette,
} from '../dist/index.js';

let passed = 0;

// 1-14: Secret pattern redaction (split prefixes to prevent GitHub Push Protection false positives)
const tokAnt = 'sk-ant-' + 'api03-abcdefghijklmnopqrstuvwxyz123456';
const tokOai = 'sk-proj-' + 'abcdefghijklmnopqrstuvwxyz123456';
const tokStripe = 'sk_' + 'live_' + '1234567890abcdefghijklmnop';
const tokRk = 'rk_' + 'live_' + '1234567890abcdefghijklmnop';
const tokGhp = 'ghp_' + '1234567890abcdefghijklmnop';
const tokPat = 'github_pat_' + '1234567890abcdefghijklmnopqrstuvwxyz';
const tokAws = 'AKIA' + 'IOSFODNN7EXAMPLE';
const tokGcp = 'AIza' + 'SyD1234567890abcdefghijklmnopqrstuv';
const tokSlack = 'xoxb-' + '1234567890-abcdefghij';
const tokNpm = 'npm_' + '1234567890abcdefghijklmnop';
const tokPypi = 'pypi-' + 'abcdefghijklmnopqrstuvwxyz0123456789';
const tokJwt = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U';
const tokBearer = 'Bearer ' + 'super_secret_token_value_12345';
const tokBasic = 'Basic ' + 'dXNlcjpzZWNyZXRwYXNzMTIz';

for (const tok of [
  tokAnt, tokOai, tokStripe, tokRk, tokGhp, tokPat, tokAws,
  tokGcp, tokSlack, tokNpm, tokPypi, tokJwt, tokBearer, tokBasic,
]) {
  const out = scrubTextPayload(`secret=${tok}`);
  assert.ok(!out.includes(tok.split(' ').pop()), `Leaked ${tok}`);
  passed += 1;
}

// 15-21: URL scrubbing (basic auth, query keys, Bearer inside non-standard query param, URL path token, relative URL)
const urlCases = [
  ['https://alice:topsecret@api.example.com/v1/chat', 'topsecret'],
  ['https://api.example.com/v1?api_key=mykey123', 'mykey123'],
  ['https://api.example.com/v1?access_token=at999', 'at999'],
  [`https://api.example.com/v1?auth=${encodeURIComponent(tokBearer)}`, 'super_secret_token_value_12345'],
  [`https://api.example.com/v1/keys/${tokGhp}`, tokGhp],
  [`/relative/path?token=relsecret&other=${tokAws}`, 'relsecret'],
  ['https://api.example.com/v1?signature=sig777', 'sig777'],
];
for (const [u, secret] of urlCases) {
  const cleaned = scrubUrl(u);
  assert.ok(!cleaned.includes(secret), `URL leaked ${secret}: ${cleaned}`);
  passed += 1;
}

// 22-26: Header scrubbing
const h1 = scrubHeaders(new Headers({ Authorization: tokBearer, 'X-Safe': 'ok', 'X-Extra': 'hide' }), ['X-Extra']);
assert.equal(h1.authorization, '[REDACTED]');
assert.equal(h1['x-extra'], '[REDACTED]');
assert.equal(h1['x-safe'], 'ok');
passed += 1;

const h2 = scrubHeaders({ Cookie: 'sid=123', 'X-Leak': tokNpm });
assert.equal(h2.cookie, '[REDACTED]');
assert.equal(h2['x-leak'], '[REDACTED_SECRET]');
passed += 1;

// Option validation
assert.throws(() => new CassetteController('/tmp/x.json', { mode: 'bad' }), RangeError);
passed += 1;
assert.throws(() => new CassetteController('/tmp/x.json', { replayTiming: 'bad' }), RangeError);
passed += 1;

const { createRequire } = await import('node:module');
const req = createRequire(import.meta.url);
const cjs = req('../dist/index.cjs');
assert.equal(typeof cjs.createCassetteFetch, 'function');
passed += 1;

// 27-38: Stateful MCP session header live passthrough + disk redaction + binary + allowRepeated + CLI
const dir = mkdtempSync(join(tmpdir(), 'cf-corpus-'));
try {
  // 27: Live stateful Mcp-Session-Id passthrough in record mode while scrubbed on disk
  const mcpFile = join(dir, 'mcp.json');
  const mcpUpstream = async (input, init) => {
    const u = String(input);
    if (u.endsWith('/init')) {
      return new Response('{"ok":1}', {
        status: 200,
        headers: { 'content-type': 'application/json', 'mcp-session-id': 'live-mcp-sess-99' },
      });
    }
    const hdrs = new Headers(init?.headers);
    assert.equal(hdrs.get('mcp-session-id'), 'live-mcp-sess-99');
    return new Response('{"step":2}', { status: 200, headers: { 'content-type': 'application/json' } });
  };
  const mcpRec = createCassetteFetch(mcpFile, { mode: 'record', upstreamFetch: mcpUpstream });
  const rInit = await mcpRec.fetch('https://mcp.example/init');
  const liveSid = rInit.headers.get('mcp-session-id');
  assert.equal(liveSid, 'live-mcp-sess-99');
  await rInit.json();
  const rStep2 = await mcpRec.fetch('https://mcp.example/call', { headers: { 'mcp-session-id': liveSid } });
  assert.deepEqual(await rStep2.json(), { step: 2 });
  await mcpRec.save();
  assert.ok(!readFileSync(mcpFile, 'utf8').includes('live-mcp-sess-99'));
  passed += 1;

  // 28: Binary payload record & replay
  const binFile = join(dir, 'bin.json');
  const binBytes = new Uint8Array([0, 255, 128, 64, 1]);
  const binRec = createCassetteFetch(binFile, {
    mode: 'record',
    upstreamFetch: async () => new Response(binBytes, { status: 200, headers: { 'content-type': 'application/octet-stream' } }),
  });
  const bLive = new Uint8Array(await (await binRec.fetch('https://example.com/bin')).arrayBuffer());
  assert.deepEqual(bLive, binBytes);
  await binRec.save();
  const binRep = createCassetteFetch(binFile, { mode: 'replay', allowRepeated: true });
  assert.deepEqual(new Uint8Array(await (await binRep.fetch('https://example.com/bin')).arrayBuffer()), binBytes);
  assert.deepEqual(new Uint8Array(await (await binRep.fetch('https://example.com/bin')).arrayBuffer()), binBytes);
  passed += 1;

  // 29-31: Request body variants (URLSearchParams, Blob, Uint8Array) + passthrough mode
  const bodyFile = join(dir, 'bodies.json');
  const bodyRec = createCassetteFetch(bodyFile, {
    mode: 'record',
    upstreamFetch: async () => new Response('ok', { status: 200, headers: { 'content-type': 'text/plain' } }),
  });
  await (await bodyRec.fetch('https://example.com/form', { method: 'POST', body: new URLSearchParams({ a: '1' }) })).text();
  passed += 1;
  await (await bodyRec.fetch('https://example.com/blob', { method: 'POST', body: new Blob(['blob-body']) })).text();
  passed += 1;
  await (await bodyRec.fetch(new Request('https://example.com/req', { method: 'POST', body: 'req-body' }))).text();
  await bodyRec.save();
  passed += 1;

  const passCtrl = createCassetteFetch(join(dir, 'unused.json'), {
    mode: 'passthrough',
    upstreamFetch: async () => new Response('direct', { status: 200 }),
  });
  assert.equal(await (await passCtrl.fetch(new URL('https://example.com/direct'))).text(), 'direct');
  passed += 1;

  // 33: withCassette recorded timing replay
  await withCassette(binFile, { mode: 'replay', replayTiming: 'recorded' }, async (f) => {
    const r = await f('https://example.com/bin');
    assert.equal((await r.arrayBuffer()).byteLength, 5);
  });
  passed += 1;

  // 34-38: CLI inspect, validate clean, validate leaked (exit 1), scrub, invalid schema (exit 2)
  assert.equal(spawnSync(process.execPath, ['dist/cli.js', 'inspect', mcpFile, '--json'], { encoding: 'utf8' }).status, 0);
  passed += 1;
  assert.equal(spawnSync(process.execPath, ['dist/cli.js', 'validate', mcpFile, '--json'], { encoding: 'utf8' }).status, 0);
  passed += 1;

  const leakFile = join(dir, 'leak.json');
  writeFileSync(leakFile, JSON.stringify({ version: 1, generator: 'cassette-fetch', interactions: [{ leak: tokAnt }] }));
  const cpLeak = spawnSync(process.execPath, ['dist/cli.js', 'validate', leakFile, '--json'], { encoding: 'utf8' });
  assert.equal(cpLeak.status, 1);
  assert.equal(JSON.parse(cpLeak.stdout).secretLeakDetected, true);
  passed += 1;

  assert.equal(spawnSync(process.execPath, ['dist/cli.js', 'scrub', leakFile, '--json'], { encoding: 'utf8' }).status, 0);
  assert.equal(spawnSync(process.execPath, ['dist/cli.js', 'validate', leakFile, '--json'], { encoding: 'utf8' }).status, 0);
  passed += 1;

  const badDoc = join(dir, 'bad.json');
  writeFileSync(badDoc, '{"version":99}');
  assert.equal(spawnSync(process.execPath, ['dist/cli.js', 'validate', badDoc, '--json'], { encoding: 'utf8' }).status, 2);
  passed += 1;
} finally {
  rmSync(dir, { recursive: true, force: true });
}

console.log(JSON.stringify({ corpus: 'cassette-fetch', scenarios: 38, passed }, null, 2));
