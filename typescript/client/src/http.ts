import {
  NexusProtocolError,
  NexusRequestError,
  NexusUnavailableError,
} from './errors.ts';

export type FetchLike = (
  input: string | URL,
  init?: RequestInit,
) => Promise<Response>;

export const PROTOCOL_HEADER = 'Nexus-Protocol';
export const PROTOCOL_VERSION = 1;

export interface RequestOptions {
  method?: 'GET' | 'POST';
  headers?: Record<string, string>;
  body?: string;
  signal?: AbortSignal;
  /** Total time for the request including the body (ms). Ignored when `idleTimeoutMs` is set. */
  timeoutMs?: number;
  /**
   * Redirect policy. `same-origin` (API and metadata) follows redirects only
   * within the original origin. `verified-content` (downloads whose bytes are
   * verified against a signed hash) may follow redirects to other origins
   * (CDN/S3) but never from https to http, and never forwards credentials.
   */
  redirects?: 'same-origin' | 'verified-content' | 'none';
}

const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);
const MAX_REDIRECTS = 5;

function isAbort(signal: AbortSignal | undefined): boolean {
  return signal?.aborted === true;
}

/**
 * Thin wrapper around an injectable `fetch` that adds timeouts, a strict
 * redirect policy and typed error mapping. It never follows redirects
 * implicitly.
 */
export class HttpTransport {
  readonly #fetch: FetchLike;
  readonly #timeoutMs: number;
  readonly #userAgent: string;

  constructor(
    options: { fetch?: FetchLike; timeoutMs?: number; userAgent?: string } = {},
  ) {
    this.#fetch =
      options.fetch ?? ((input, init) => globalThis.fetch(input, init));
    this.#timeoutMs = options.timeoutMs ?? 30_000;
    this.#userAgent = options.userAgent ?? 'nexus-client/0.1';
  }

  get defaultTimeoutMs() {
    return this.#timeoutMs;
  }

  /**
   * Performs a request and returns the final response (after permitted
   * redirects). The returned response body has not been read. `signal`
   * should cover the body read as well; use `timeoutSignal` for that.
   */
  async send(
    url: URL,
    options: RequestOptions & { signal: AbortSignal },
  ): Promise<Response> {
    const policy = options.redirects ?? 'same-origin';
    const original = url;
    let current = url;
    let method = options.method ?? 'GET';
    let body = options.body;
    let headers: Record<string, string> = {
      'User-Agent': this.#userAgent,
      ...options.headers,
    };
    for (let hop = 0; ; hop++) {
      if (current.protocol !== 'https:' && current.protocol !== 'http:')
        throw new NexusProtocolError(
          'invalid_url',
          'Only http and https URLs are supported.',
        );
      let response: Response;
      try {
        response = await this.#fetch(current, {
          method,
          headers,
          body,
          redirect: 'manual',
          signal: options.signal,
        });
      } catch (cause) {
        if (
          isAbort(options.signal) &&
          !(
            options.signal.reason instanceof DOMException &&
            options.signal.reason.name === 'TimeoutError'
          )
        )
          throw options.signal.reason ?? cause;
        throw new NexusUnavailableError(
          isAbort(options.signal)
            ? 'Nexus did not respond in time.'
            : 'Nexus could not be reached.',
          { cause },
        );
      }
      if (!REDIRECT_STATUSES.has(response.status) || policy === 'none')
        return response;
      const location = response.headers.get('location');
      await response.body?.cancel().catch(() => {});
      if (!location || hop >= MAX_REDIRECTS)
        throw new NexusProtocolError(
          'invalid_redirect',
          'Nexus returned an invalid or excessive redirect.',
        );
      let next: URL;
      try {
        next = new URL(location, current);
      } catch {
        throw new NexusProtocolError(
          'invalid_redirect',
          'Nexus returned an invalid redirect.',
        );
      }
      if (next.origin !== original.origin) {
        if (policy !== 'verified-content')
          throw new NexusProtocolError(
            'cross_origin_redirect',
            'Nexus redirected to another origin; refusing to follow.',
          );
        if (original.protocol === 'https:' && next.protocol !== 'https:')
          throw new NexusProtocolError(
            'insecure_redirect',
            'Refusing to follow a redirect from https to http.',
          );
        // Never forward credentials to another origin.
        const { Authorization: _a, authorization: _b, ...rest } = headers;
        headers = rest;
      }
      if (
        response.status === 303 ||
        ((response.status === 301 || response.status === 302) &&
          method === 'POST')
      ) {
        method = 'GET';
        body = undefined;
        const { 'Content-Type': _c, ...rest } = headers;
        headers = rest;
      }
      current = next;
    }
  }

  timeoutSignal(
    timeoutMs: number | undefined,
    signal?: AbortSignal,
  ): AbortSignal {
    const timeout = AbortSignal.timeout(timeoutMs ?? this.#timeoutMs);
    return signal ? AbortSignal.any([timeout, signal]) : timeout;
  }

  /** GET/POST returning the full body, bounded by `maxBytes`. */
  async fetchBytes(
    url: URL,
    maxBytes: number,
    options: RequestOptions = {},
  ): Promise<{ status: number; headers: Headers; body: Buffer }> {
    const signal = this.timeoutSignal(options.timeoutMs, options.signal);
    const response = await this.send(url, { ...options, signal });
    const body = await readLimited(response, maxBytes, signal);
    return { status: response.status, headers: response.headers, body };
  }
}

export class BodyTooLargeError extends NexusProtocolError {
  constructor() {
    super('response_too_large', 'Nexus returned more data than allowed.');
  }
}

export async function readLimited(
  response: Response,
  maxBytes: number,
  signal?: AbortSignal,
): Promise<Buffer> {
  const declared = Number(response.headers.get('content-length'));
  if (Number.isFinite(declared) && declared > maxBytes) {
    await response.body?.cancel().catch(() => {});
    throw new BodyTooLargeError();
  }
  if (!response.body) return Buffer.alloc(0);
  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let length = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      length += value.length;
      if (length > maxBytes) throw new BodyTooLargeError();
      chunks.push(value);
    }
  } catch (cause) {
    if (cause instanceof BodyTooLargeError) throw cause;
    if (
      signal?.aborted &&
      !(
        signal.reason instanceof DOMException &&
        signal.reason.name === 'TimeoutError'
      )
    )
      throw signal.reason ?? cause;
    throw new NexusUnavailableError(
      'The response from Nexus was interrupted.',
      { cause },
    );
  } finally {
    await reader.cancel().catch(() => {});
  }
  return Buffer.concat(chunks);
}

interface ErrorBody {
  error?: {
    code?: unknown;
    message?: unknown;
    requestId?: unknown;
    supported?: unknown;
    details?: { supported?: unknown } | null;
  };
  supported?: unknown;
}

/** Maps a non-2xx response to a typed error. */
export function errorForStatus(
  status: number,
  headers: Headers,
  body: Buffer,
): Error {
  let parsed: ErrorBody | null;
  try {
    parsed = JSON.parse(body.toString('utf8')) as ErrorBody;
  } catch {
    parsed = null;
  }
  const code =
    typeof parsed?.error?.code === 'string'
      ? parsed.error.code.slice(0, 64)
      : null;
  const message =
    typeof parsed?.error?.message === 'string'
      ? parsed.error.message.slice(0, 500)
      : null;
  const requestId =
    (typeof parsed?.error?.requestId === 'string'
      ? parsed.error.requestId
      : null) ?? headers.get('x-request-id');
  if (status === 429 || status >= 500)
    return new NexusUnavailableError(
      `Nexus is temporarily unavailable (HTTP ${status}).`,
      { status },
    );
  if (code === 'unsupported_protocol') {
    // Nexus puts it in error.details.supported; accept the other documented spellings too.
    const raw = [
      parsed?.error?.details?.supported,
      parsed?.supported,
      parsed?.error?.supported,
    ].find(Array.isArray);
    const supported = Array.isArray(raw)
      ? raw.filter((v): v is number => Number.isInteger(v))
      : null;
    return new NexusProtocolError(
      'unsupported_protocol',
      message ?? 'Nexus does not support this client protocol.',
      {
        supported,
      },
    );
  }
  if (status >= 400 && status < 500)
    return new NexusRequestError(
      code ?? `http_${status}`,
      message ?? `Nexus refused the request (HTTP ${status}).`,
      status,
      requestId,
    );
  return new NexusProtocolError(
    'unexpected_status',
    `Unexpected HTTP status ${status} from Nexus.`,
  );
}

/** Joins a base URL and relative path segments without losing the base path. */
export function joinUrl(base: URL, ...segments: string[]): URL {
  const url = new URL(base.href.endsWith('/') ? base.href : `${base.href}/`);
  const path = segments
    .map((s) => s.split('/').map(encodeURIComponent).join('/'))
    .join('/');
  return new URL(path, url);
}
