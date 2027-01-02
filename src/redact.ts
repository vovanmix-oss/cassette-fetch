const SENSITIVE_HEADERS = new Set([
  'authorization',
  'proxy-authorization',
  'cookie',
  'set-cookie',
  'x-api-key',
  'api-key',
  'anthropic-api-key',
  'openai-api-key',
  'x-goog-api-key',
  'x-auth-token',
  'mcp-session-id',
]);

const SENSITIVE_QUERY_KEYS = new Set([
  'api_key',
  'apikey',
  'key',
  'token',
  'access_token',
  'refresh_token',
  'client_secret',
  'secret',
  'password',
  'sig',
  'signature',
]);

const INLINE_SECRET_RE =
  /\b(?:sk-ant-[A-Za-z0-9_-]{20,}|sk-proj-[A-Za-z0-9_-]{20,}|sk-[A-Za-z0-9]{32,}|sk_live_[A-Za-z0-9]{20,}|rk_live_[A-Za-z0-9]{20,}|gh[pousr]_[A-Za-z0-9]{24,}|github_pat_[A-Za-z0-9_]{30,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{35}|xox[baprs]-[A-Za-z0-9-]{10,}|npm_[A-Za-z0-9]{24,}|pypi-[A-Za-z0-9_-]{32,}|eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{16,})\b/g;

const INLINE_AUTH_SCHEME_RE = /\b(?:Bearer\s+[A-Za-z0-9._~+/=-]{16,}|Basic\s+[A-Za-z0-9+/=]{12,})\b/gi;

const INLINE_QUERY_SECRET_RE =
  /([?&](?:api_key|apikey|key|token|access_token|refresh_token|client_secret|secret|password|sig|signature)=)([^&#"'\s]+)/gi;

export function scrubTextPayload(text: string): string {
  if (!text) return text;
  return text
    .replace(INLINE_QUERY_SECRET_RE, '$1[REDACTED]')
    .replace(INLINE_SECRET_RE, '[REDACTED_SECRET]')
    .replace(INLINE_AUTH_SCHEME_RE, '[REDACTED_SECRET]');
}

export function scrubUrl(rawUrl: string): string {
  try {
    const u = new URL(rawUrl);
    if (u.username) u.username = 'REDACTED';
    if (u.password) u.password = 'REDACTED';
    for (const [key, val] of Array.from(u.searchParams.entries())) {
      if (SENSITIVE_QUERY_KEYS.has(key.toLowerCase())) {
        u.searchParams.set(key, '[REDACTED]');
      } else {
        const cleaned = scrubTextPayload(val);
        if (cleaned !== val) {
          u.searchParams.set(key, cleaned);
        }
      }
    }
    return scrubTextPayload(u.toString());
  } catch {
    return scrubTextPayload(rawUrl);
  }
}

export function scrubHeaders(
  headers: Headers | Record<string, string>,
  extraSensitive: readonly string[] = [],
): Record<string, string> {
  const deny = new Set([...SENSITIVE_HEADERS, ...extraSensitive.map((h) => h.toLowerCase())]);
  const out: Record<string, string> = {};
  const entries: Array<[string, string]> = [];
  if (headers instanceof Headers) {
    headers.forEach((v, k) => entries.push([k, v]));
  } else {
    for (const [k, v] of Object.entries(headers)) entries.push([k, v]);
  }
  for (const [k, v] of entries) {
    const lower = k.toLowerCase();
    out[lower] = deny.has(lower) ? '[REDACTED]' : scrubTextPayload(v);
  }
  return out;
}
