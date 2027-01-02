#!/usr/bin/env node
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { type CassetteDocument, scrubTextPayload } from './index.js';

function printHelp(): void {
  process.stdout.write(
    [
      'cassette-fetch — Inspect, validate, and scrub fetch VCR cassette JSON files',
      '',
      'Usage:',
      '  cassette-fetch inspect <file...> [--json]',
      '  cassette-fetch validate <file...> [--json]   (exits 1 if secret leaks detected)',
      '  cassette-fetch scrub <file...> [--json]',
      '',
      'Exit codes: 0 = ok, 1 = secret leak detected (validate), 2 = usage or schema/file error.',
    ].join('\n') + '\n',
  );
}

function emitError(msg: string, jsonMode: boolean, exitCode = 2): never {
  if (jsonMode) {
    process.stdout.write(JSON.stringify({ error: msg, exitCode }, null, 2) + '\n');
  } else {
    process.stderr.write(`cassette-fetch error: ${msg}\n`);
  }
  process.exit(exitCode);
}

function main(): void {
  const rawArgs = process.argv.slice(2);
  if (rawArgs.length === 0 || rawArgs.includes('-h') || rawArgs.includes('--help')) {
    printHelp();
    process.exit(0);
  }
  const jsonMode = rawArgs.includes('--json');
  const args = rawArgs.filter((a) => a !== '--json');
  const cmd = args[0];
  const files = args.slice(1);

  if (cmd !== 'inspect' && cmd !== 'validate' && cmd !== 'scrub') {
    emitError(`unknown command '${cmd ?? ''}'`, jsonMode, 2);
  }
  if (files.length === 0) {
    emitError(`missing cassette file path(s) for '${cmd}'`, jsonMode, 2);
  }

  if (cmd === 'scrub') {
    for (const f of files) {
      if (!existsSync(f)) emitError(`file not found: ${f}`, jsonMode, 2);
      const raw = readFileSync(f, 'utf8');
      const cleaned = scrubTextPayload(raw);
      if (cleaned !== raw) writeFileSync(f, cleaned, 'utf8');
    }
    if (jsonMode) process.stdout.write(JSON.stringify({ scrubbed: files, count: files.length }, null, 2) + '\n');
    else process.stdout.write(`Scrubbed ${files.length} cassette file(s)\n`);
    return;
  }

  const reports = [];
  let hasLeak = false;
  for (const f of files) {
    if (!existsSync(f)) emitError(`file not found: ${f}`, jsonMode, 2);
    let raw: string;
    let doc: CassetteDocument;
    try {
      raw = readFileSync(f, 'utf8');
      doc = JSON.parse(raw) as CassetteDocument;
    } catch (err) {
      emitError(`${f}: ${err instanceof Error ? err.message : String(err)}`, jsonMode, 2);
    }
    if (!doc || doc.version !== 1 || !Array.isArray(doc.interactions)) {
      emitError(`${f}: invalid cassette schema (expected version=1 and interactions array)`, jsonMode, 2);
    }
    const leaked = scrubTextPayload(raw) !== raw;
    if (leaked) hasLeak = true;
    const streamCount = doc.interactions.filter((it) => it.response?.isStream).length;
    const totalChunks = doc.interactions.reduce((acc, it) => acc + (it.response?.chunks?.length ?? 0), 0);
    reports.push({
      file: f,
      valid: !leaked,
      secretLeakDetected: leaked,
      interactions: doc.interactions.length,
      streamInteractions: streamCount,
      totalChunks,
    });
  }

  if (jsonMode) {
    const out = reports.length === 1 ? reports[0] : { files: reports, valid: !hasLeak };
    process.stdout.write(JSON.stringify(out, null, 2) + '\n');
  } else {
    for (const r of reports) {
      process.stdout.write(
        `${r.file}: ${r.secretLeakDetected ? 'LEAK_DETECTED' : 'OK'} (${r.interactions} interactions, ${r.streamInteractions} streams, ${r.totalChunks} chunks)\n`,
      );
    }
  }

  if (cmd === 'validate' && hasLeak) {
    process.exit(1);
  }
}

try {
  main();
} catch (err) {
  emitError(err instanceof Error ? err.message : String(err), process.argv.includes('--json'), 2);
}
