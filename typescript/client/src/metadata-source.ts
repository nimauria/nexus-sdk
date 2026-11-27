import {
  TufError,
  metadataLimits,
  type MetadataSource,
  type TopLevelRole,
} from '@nimauria/nexus-tuf';
import { NexusError } from './errors.ts';
import {
  PROTOCOL_HEADER,
  PROTOCOL_VERSION,
  errorForStatus,
  joinUrl,
  type HttpTransport,
} from './http.ts';

/**
 * Fetches a product's TUF metadata from
 * `{baseUrl}/api/distribution/v1/products/{product}/tuf/{name}` using
 * consistent-snapshot names. Responses are size-limited per role, time-limited
 * and never follow redirects to another origin.
 */
export class HttpMetadataSource implements MetadataSource {
  readonly #transport: HttpTransport;
  readonly #base: URL;
  readonly #timeoutMs: number | undefined;
  readonly #headers: (url: URL) => Record<string, string>;

  constructor(options: {
    transport: HttpTransport;
    baseUrl: URL;
    product: string;
    timeoutMs?: number;
    /** Extra headers per request (installation auth; signed per URL for licensed installations). */
    headers?: (url: URL) => Record<string, string>;
  }) {
    this.#transport = options.transport;
    this.#base = joinUrl(
      options.baseUrl,
      'api/distribution/v1/products',
      options.product,
      'tuf/',
    );
    this.#timeoutMs = options.timeoutMs;
    this.#headers = options.headers ?? (() => ({}));
  }

  get metadataUrl(): URL {
    return this.#base;
  }

  async #get(
    name: string,
    role: TopLevelRole,
    allowMissing: boolean,
  ): Promise<Uint8Array | null> {
    let result;
    const url = new URL(name, this.#base);
    try {
      result = await this.#transport.fetchBytes(url, metadataLimits[role], {
        timeoutMs: this.#timeoutMs,
        headers: {
          [PROTOCOL_HEADER]: String(PROTOCOL_VERSION),
          Accept: 'application/json',
          ...this.#headers(url),
        },
        redirects: 'same-origin',
      });
    } catch (error) {
      if (error instanceof NexusError && error.code === 'response_too_large')
        throw new TufError('too_large', `${role} metadata is too large.`);
      throw error;
    }
    if (result.status === 404) {
      if (allowMissing) return null;
      throw new TufError(
        'not_found',
        `${name} was not found on the repository.`,
      );
    }
    if (result.status !== 200)
      throw errorForStatus(result.status, result.headers, result.body);
    return result.body;
  }

  async fetchRoot(version: number) {
    return this.#get(`${version}.root.json`, 'root', true);
  }

  async fetchTimestamp() {
    return (await this.#get('timestamp.json', 'timestamp', false))!;
  }

  async fetchSnapshot(version: number) {
    return (await this.#get(`${version}.snapshot.json`, 'snapshot', false))!;
  }

  async fetchTargets(version: number) {
    return (await this.#get(`${version}.targets.json`, 'targets', false))!;
  }
}
