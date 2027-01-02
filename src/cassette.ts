import { createHash } from 'node:crypto';
import { existsSync } from 'node:fs';
import { mkdir, readFile, rename, writeFile } from 'node:fs/promises';
import { dirname } from 'node:path';
import { scrubHeaders, scrubTextPayload, scrubUrl } from './redact.js';

export type RecordMode = 'auto' | 'replay' | 'record' | 'passthrough';

export interface RecordedChunk {
  delayMs: number;
  encoding: 'utf8' | 'base64';
  data: string;
}

export interface CassetteInteraction {
  signature: string;
  request: {
    method: string;
    url: string;
    headers: Record<string, string>;
    body?: string;
  };
  response: {
    status: number;
    statusText: string;
    headers: Record<string, string>;
    isStream: boolean;
    chunks: RecordedChunk[];
  };
}

export interface CassetteDocument {
  version: 1;
  generator: 'cassette-fetch';
  interactions: CassetteInteraction[];
}

export interface CassetteOptions {
  mode?: RecordMode;
  replayTiming?: 'instant' | 'recorded';
  matchBody?: boolean;
  allowRepeated?: boolean;
  redactHeaders?: string[];
  upstreamFetch?: typeof globalThis.fetch;
}

function isTextualContentType(ct: string): boolean {
  const l = ct.toLowerCase();
  return (
    l.includes('text/') ||
    l.includes('json') ||
    l.includes('xml') ||
    l.includes('javascript') ||
    l.includes('urlencoded')
  );
}

function isStreamingContentType(ct: string): boolean {
  const l = ct.toLowerCase();
  return l.includes('text/event-stream') || l.includes('ndjson') || l.includes('jsonl');
}

function computeSignature(method: string, scrubbedUrl: string, scrubbedBody: string | undefined, matchBody: boolean): string {
  const h = createHash('sha256');
  h.update(`${method.toUpperCase()} ${scrubbedUrl}`);
  if (matchBody && scrubbedBody) {
    h.update('\n');
    h.update(scrubbedBody);
  }
  return h.digest('hex').slice(0, 24);
}

const NULL_BODY_STATUSES = new Set([101, 204, 205, 304]);

async function extractRequestBodyText(input: RequestInfo | URL, init?: RequestInit): Promise<string | undefined> {
  const b = init?.body;
  if (typeof b === 'string') return b;
  if (b instanceof Uint8Array) return Buffer.from(b).toString('utf8');
  if (b instanceof ArrayBuffer) return Buffer.from(b).toString('utf8');
  if (b && ArrayBuffer.isView(b)) return Buffer.from(b.buffer, b.byteOffset, b.byteLength).toString('utf8');
  if (b instanceof URLSearchParams) return b.toString();
  if (typeof Blob !== 'undefined' && b instanceof Blob) return await b.text();
  if (input instanceof Request && input.body) {
    const cloned = input.clone();
    return await cloned.text();
  }
  return undefined;
}

export class CassetteController {
  private readonly filePath: string;
  private readonly opts: Required<Omit<CassetteOptions, 'redactHeaders' | 'upstreamFetch'>> & {
    redactHeaders: string[];
    upstreamFetch: typeof globalThis.fetch;
  };
  private doc: CassetteDocument = { version: 1, generator: 'cassette-fetch', interactions: [] };
  private loaded = false;
  private loadPromise: Promise<void> | null = null;
  private dirty = false;
  private readonly consumedIndices = new Set<number>();
  private readonly pendingStreams = new Set<Promise<void>>();

  constructor(filePath: string, options: CassetteOptions = {}) {
    const mode = options.mode ?? 'auto';
    if (mode !== 'auto' && mode !== 'replay' && mode !== 'record' && mode !== 'passthrough') {
      throw new RangeError(`Unsupported record mode '${String(mode)}'`);
    }
    const replayTiming = options.replayTiming ?? 'instant';
    if (replayTiming !== 'instant' && replayTiming !== 'recorded') {
      throw new RangeError(`Unsupported replayTiming '${String(replayTiming)}'`);
    }
    this.filePath = filePath;
    this.opts = {
      mode,
      replayTiming,
      matchBody: options.matchBody ?? true,
      allowRepeated: options.allowRepeated ?? false,
      redactHeaders: options.redactHeaders ?? [],
      upstreamFetch: options.upstreamFetch ?? globalThis.fetch,
    };
  }

  async load(): Promise<void> {
    if (this.loaded) return;
    if (this.loadPromise) return this.loadPromise;
    this.loadPromise = (async () => {
      if (this.opts.mode !== 'record' && existsSync(this.filePath)) {
        const raw = await readFile(this.filePath, 'utf8');
        const parsed = JSON.parse(raw) as CassetteDocument;
        if (!parsed || parsed.version !== 1 || !Array.isArray(parsed.interactions)) {
          throw new Error(`Invalid cassette document in '${this.filePath}'`);
        }
        this.doc = parsed;
      } else {
        this.doc = { version: 1, generator: 'cassette-fetch', interactions: [] };
      }
      this.loaded = true;
    })().finally(() => {
      this.loadPromise = null;
    });
    return this.loadPromise;
  }

  async save(): Promise<void> {
    if (this.pendingStreams.size > 0) {
      await Promise.allSettled(Array.from(this.pendingStreams));
    }
    if (!this.dirty) return;
    await mkdir(dirname(this.filePath), { recursive: true });
    const tmpPath = `${this.filePath}.${process.pid}.${Date.now()}.tmp`;
    await writeFile(tmpPath, JSON.stringify(this.doc, null, 2) + '\n', 'utf8');
    await rename(tmpPath, this.filePath);
    this.dirty = false;
  }

  readonly fetch: typeof globalThis.fetch = async (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
    if (this.opts.mode === 'passthrough') {
      return await this.opts.upstreamFetch(input, init);
    }
    await this.load();

    const rawUrl = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
    const method = (init?.method ?? (input instanceof Request ? input.method : 'GET')).toUpperCase();
    const rawHeaders = new Headers(input instanceof Request ? input.headers : undefined);
    if (init?.headers) {
      new Headers(init.headers).forEach((v, k) => rawHeaders.set(k, v));
    }

    const reqBodyRaw = await extractRequestBodyText(input, init);
    const cleanUrl = scrubUrl(rawUrl);
    const cleanReqHeaders = scrubHeaders(rawHeaders, this.opts.redactHeaders);
    const cleanReqBody = reqBodyRaw !== undefined ? scrubTextPayload(reqBodyRaw) : undefined;
    const sig = computeSignature(method, cleanUrl, cleanReqBody, this.opts.matchBody);

    if (this.opts.mode === 'replay' || this.opts.mode === 'auto') {
      const matchIdx = this.doc.interactions.findIndex(
        (it, idx) => (this.opts.allowRepeated || !this.consumedIndices.has(idx)) && it.signature === sig,
      );
      if (matchIdx !== -1) {
        this.consumedIndices.add(matchIdx);
        return this.buildReplayResponse(this.doc.interactions[matchIdx]!);
      }
      if (this.opts.mode === 'replay') {
        throw new Error(
          `Cassette replay miss for ${method} ${cleanUrl} (signature=${sig}) in '${this.filePath}'. Run in 'record' or 'auto' mode to capture.`,
        );
      }
    }

    // Record live upstream response (streaming chunks transparently while teeing redacted chunks!)
    const liveRes = await this.opts.upstreamFetch(input, init);
    const ct = liveRes.headers.get('content-type') ?? '';
    const textual = isTextualContentType(ct);
    const streamFlag = isStreamingContentType(ct);
    const cleanResHeaders = scrubHeaders(liveRes.headers, this.opts.redactHeaders);
    // Drop content-encoding / content-length because fetch already decompresses body bytes
    delete cleanResHeaders['content-encoding'];
    delete cleanResHeaders['content-length'];
    delete cleanResHeaders['transfer-encoding'];

    if (!liveRes.body || NULL_BODY_STATUSES.has(liveRes.status)) {
      this.doc.interactions.push({
        signature: sig,
        request: {
          method,
          url: cleanUrl,
          headers: cleanReqHeaders,
          ...(cleanReqBody !== undefined ? { body: cleanReqBody } : {}),
        },
        response: {
          status: liveRes.status,
          statusText: liveRes.statusText,
          headers: cleanResHeaders,
          isStream: false,
          chunks: [],
        },
      });
      this.dirty = true;
      return liveRes;
    }

    const recordedChunks: RecordedChunk[] = [];
    const reader = liveRes.body.getReader();
    let lastTick = Date.now();
    const decoder = new TextDecoder('utf-8');
    let resolveDone!: () => void;
    const donePromise = new Promise<void>((res) => { resolveDone = res; });
    this.pendingStreams.add(donePromise);
    const finishPending = (): void => {
      this.pendingStreams.delete(donePromise);
      resolveDone();
    };

    const passthroughStream = new ReadableStream<Uint8Array>({
      pull: async (controller) => {
        let done: boolean;
        let value: Uint8Array | undefined;
        try {
          const res = await reader.read();
          done = res.done;
          value = res.value;
        } catch (err) {
          finishPending();
          throw err;
        }
        if (done) {
          const tail = textual ? decoder.decode() : '';
          if (tail) {
            recordedChunks.push({ delayMs: 0, encoding: 'utf8', data: scrubTextPayload(tail) });
          }
          const originalChunkCount = recordedChunks.length;
          if (textual && recordedChunks.length > 1) {
            const joined = recordedChunks.map((c) => c.data).join('');
            const fullyScrubbed = scrubTextPayload(joined);
            if (fullyScrubbed !== joined) {
              recordedChunks.splice(0, recordedChunks.length, {
                delayMs: recordedChunks.reduce((acc, c) => acc + c.delayMs, 0),
                encoding: 'utf8',
                data: fullyScrubbed,
              });
            }
          }
          this.doc.interactions.push({
            signature: sig,
            request: {
              method,
              url: cleanUrl,
              headers: cleanReqHeaders,
              ...(cleanReqBody !== undefined ? { body: cleanReqBody } : {}),
            },
            response: {
              status: liveRes.status,
              statusText: liveRes.statusText,
              headers: cleanResHeaders,
              isStream: streamFlag || originalChunkCount > 1,
              chunks: recordedChunks,
            },
          });
          this.dirty = true;
          finishPending();
          controller.close();
          return;
        }
        const now = Date.now();
        const delayMs = Math.max(0, now - lastTick);
        lastTick = now;
        if (value) {
          if (textual) {
            const textChunk = decoder.decode(value, { stream: true });
            if (textChunk) {
              recordedChunks.push({
                delayMs,
                encoding: 'utf8',
                data: scrubTextPayload(textChunk),
              });
            }
          } else {
            recordedChunks.push({
              delayMs,
              encoding: 'base64',
              data: Buffer.from(value).toString('base64'),
            });
          }
          controller.enqueue(value);
        }
      },
      cancel: async (reason) => {
        finishPending();
        await reader.cancel(reason);
      },
    });

    const liveHeaders = new Headers(liveRes.headers);
    liveHeaders.delete('content-encoding');
    liveHeaders.delete('content-length');
    liveHeaders.delete('transfer-encoding');
    return new Response(passthroughStream, {
      status: liveRes.status,
      statusText: liveRes.statusText,
      headers: liveHeaders,
    });
  };

  private buildReplayResponse(interaction: CassetteInteraction): Response {
    const enc = new TextEncoder();
    const chunks = interaction.response.chunks;
    const timing = this.opts.replayTiming;
    let idx = 0;

    const stream = new ReadableStream<Uint8Array>({
      async pull(controller) {
        if (idx >= chunks.length) {
          controller.close();
          return;
        }
        const c = chunks[idx++]!;
        if (timing === 'recorded' && c.delayMs > 0) {
          await new Promise((r) => setTimeout(r, c.delayMs));
        }
        const bytes = c.encoding === 'base64' ? new Uint8Array(Buffer.from(c.data, 'base64')) : enc.encode(c.data);
        controller.enqueue(bytes);
      },
    });

    if (NULL_BODY_STATUSES.has(interaction.response.status)) {
      return new Response(null, {
        status: interaction.response.status,
        statusText: interaction.response.statusText,
        headers: interaction.response.headers,
      });
    }
    return new Response(stream, {
      status: interaction.response.status,
      statusText: interaction.response.statusText,
      headers: interaction.response.headers,
    });
  }
}

export function createCassetteFetch(
  filePath: string,
  options: CassetteOptions = {},
): { fetch: typeof globalThis.fetch; save: () => Promise<void>; controller: CassetteController } {
  const controller = new CassetteController(filePath, options);
  return {
    fetch: controller.fetch,
    save: () => controller.save(),
    controller,
  };
}

/**
 * Scopes `globalThis.fetch` to a deterministic VCR cassette file for the duration of `fn`,
 * saving any newly recorded interactions automatically on exit.
 */
export async function withCassette<T>(
  filePath: string,
  options: CassetteOptions,
  fn: (cassetteFetch: typeof globalThis.fetch) => Promise<T>,
): Promise<T> {
  const originalFetch = globalThis.fetch;
  const controller = new CassetteController(filePath, {
    ...options,
    upstreamFetch: options.upstreamFetch ?? originalFetch,
  });
  globalThis.fetch = controller.fetch;
  try {
    return await fn(controller.fetch);
  } finally {
    globalThis.fetch = originalFetch;
    await controller.save();
  }
}
