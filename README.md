# cassette-fetch

Zero-dependency **`globalThis.fetch` HTTP + chunked streaming SSE / NDJSON VCR cassette recorder, OPSEC secret redactor, and deterministic offline CI replayer** — replacing unmaintained 9-dependency `@pollyjs/core` for modern Node 18–24 (`undici`), Bun, Deno, and Vitest test suites.

## Why `cassette-fetch`?

- **True Multi-Chunk Streaming `ReadableStream` Cassettes**: Records `text/event-stream` (OpenAI, Anthropic, Gemini, MCP Streamable-HTTP) and `application/x-ndjson` responses chunk-by-chunk with relative `delayMs` timings, replaying them back as real multi-chunk `ReadableStream<Uint8Array>` streams in CI.
- **Automatic Pre-Disk OPSEC Secret Scrubbing**: Scrubs `Authorization`, `Cookie`, `Set-Cookie`, `X-Api-Key`, `Anthropic-Api-Key`, `Mcp-Session-Id`, URL query credentials (`api_key`, `token`, `key`, `secret`, `sig`), and inline token payloads (`sk-ant-...`, `sk-proj-...`, `ghp_...`, `AKIA...`, JWTs) *before* writing JSON cassettes to disk.
- **Zero Monkey-Patch Fragility**: Wraps any `fetch` implementation (`createCassetteFetch`) or scopes `globalThis.fetch` safely inside `withCassette(filePath, options, async () => { ... })`.

## Real-World Verification

Run `npm run verify:real` to record live loopback HTTP + chunked SSE responses containing split-chunk API keys, verify zero secret bytes written to disk, shut down the server, and replay 100% offline.

## License

MIT
