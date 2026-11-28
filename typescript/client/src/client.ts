import {
  createHash,
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  sign,
  type KeyObject,
} from 'node:crypto';
import { open, rename, rm, stat, readFile } from 'node:fs/promises';
import { dirname } from 'node:path';
import {
  TufClient,
  TufError,
  keyId,
  rawPublicKey,
  verifyTarget,
  type Envelope,
  type TargetFile,
  type TargetsMetadata,
  type TufKey,
} from '@nimauria/nexus-tuf';
import {
  NexusError,
  NexusProtocolError,
  NexusRequestError,
  NexusUnavailableError,
  NexusVerificationError,
} from './errors.ts';
import { hashFile, sha256File } from './files.ts';
import {
  HttpTransport,
  PROTOCOL_HEADER,
  PROTOCOL_VERSION,
  errorForStatus,
  joinUrl,
  readLimited,
  type FetchLike,
} from './http.ts';
import {
  LICENSING_KEYS_TARGET,
  deviceKeyIds,
  evaluateLease,
  parseLicensingKeys,
  type LeaseDocument,
  type LeaseVerification,
} from './lease.ts';
import { HttpMetadataSource } from './metadata-source.ts';
import {
  API_KEYS_TARGET,
  CLOCK_ROLLBACK_TOLERANCE_MS,
  ENDPOINTS_TARGET,
  InstallationKey,
  REQUEST_NONCE_HEADER,
  REQUEST_SIGNATURE_HEADER,
  RESPONSE_SIGNATURE_HEADER,
  REVOCATIONS_TARGET,
  checkResponseSignature,
  endpointKey,
  newNonce,
  parseApiKeys,
  parseEndpoints,
  parseRevocations,
  type EndpointsDocument,
  type RevocationsDocument,
} from './lockdown.ts';
import {
  SLUG,
  UUID,
  activationChallenge,
  parseRegisterResponse,
  parseUpdateCheckResponse,
  readObject,
  type InstallationCredentials,
  type InstallationRegisterRequest,
  type InstallationStatusRequest,
  type ReleaseOffer,
  type UpdateCheckRequest,
  type UpdateCheckResponse,
  type UpdatePolicy,
  type UpdateReport,
} from './protocol.ts';
import { sanitizeErrorCode, sanitizeErrorMessage } from './sanitize.ts';
import {
  syncDirectory,
  writeFileAtomic,
  type NexusStateStore,
} from './store.ts';
import { compareVersions, isValidVersion } from './versions.ts';
import {
  evaluateInstallation,
  installedTree,
  revocationLookups,
  type EvaluationInput,
  type InstallationVerification,
  type RevokedHash,
  type VerifyInstallationOptions,
} from './verify.ts';

export interface NexusClientOptions {
  /** Distribution service root, e.g. `https://updates.example.org`. */
  baseUrl: string | URL;
  /** Where `/downloads/v1/...` is served when not the distribution service itself. */
  downloadsBaseUrl?: string | URL;
  /** Further origins artifact URLs in offers may point at (e.g. a CDN). */
  allowedDownloadOrigins?: string[];
  /** Product slug, e.g. `studio-lite`. */
  product: string;
  /** The product's shipped TUF root (`1.root.json` or later): the trust anchor. */
  bootstrapRoot: Uint8Array;
  /** Persistent state: TUF metadata, cached licensing keys, lease, device key, credentials. */
  trustStore: NexusStateStore;
  /** Installation credentials; otherwise loaded from the store after `register()`. */
  installation?: InstallationCredentials | null;
  fetch?: FetchLike;
  /** API request timeout (ms, default 30 s). */
  timeoutMs?: number;
  /** Timeout per metadata file (ms, default 60 s). */
  metadataTimeoutMs?: number;
  /** Abort a download that receives no data for this long (ms, default 60 s). */
  downloadIdleTimeoutMs?: number;
  userAgent?: string;
  now?: () => Date;
  /** Also require the requested channel to be listed in the signed target's `custom.nexus.channels`. */
  requireSignedChannel?: boolean;
  /**
   * The product is licensed (`licensingMode` optional/required): enables the
   * lockdown (installation key, signed requests, signed responses, endpoint
   * allowlist) before signed metadata has been fetched. Lockdown is also
   * enabled automatically, and cannot be turned off, once verified metadata
   * lists `nexus/api-keys.json`. Free products never enable it.
   */
  licensed?: boolean;
  /**
   * Maximum age (ms, default 1 hour, at most 7 days) of the signed key sets
   * this client relies on: the API response keys (`nexus/api-keys.json`) and
   * the licensing keys (`nexus/licensing-keys.json`). Once the last metadata
   * refresh is older, the client refreshes the metadata before it trusts a
   * response signature again, and `verifyLease` refreshes it when the network
   * is allowed, so a revoked key stops being trusted within this bound even
   * without an update offer. Measured on the A8 trusted clock. Has no effect
   * on free products.
   */
  metadataMaxAgeMs?: number;
}

const DEFAULT_METADATA_MAX_AGE_MS = 3600_000;
const MAX_METADATA_MAX_AGE_MS = 7 * 86_400_000;

/** A release whose artifact has been matched against freshly verified, signed TUF targets. */
export interface VerifiedRelease {
  release: ReleaseOffer;
  targetPath: string;
  /** The signed target entry. Downloads are verified against this, not against the API offer. */
  target: TargetFile;
  verifiedAt: Date;
}

interface CheckCommon {
  product: string;
  component: string;
  channel: string;
  checkedAt: string;
  installedRevoked: boolean;
  eligibilityExpired: boolean;
  policy: UpdatePolicy;
  response: UpdateCheckResponse;
}

export type UpdateCheckResult =
  | (CheckCommon & { status: 'up_to_date' })
  | (CheckCommon & {
      status: 'blocked';
      blocked: NonNullable<UpdateCheckResponse['blocked']>;
    })
  | (CheckCommon & {
      status: 'update_available';
      offer: VerifiedRelease;
      /** Releases that must be installed first, in order, each verified like `offer`. */
      requires: VerifiedRelease[];
      mandatory: boolean;
      stepping: boolean;
    });

export interface DownloadProgress {
  receivedBytes: number;
  totalBytes: number;
  resumed: boolean;
}

export interface DownloadResult {
  path: string;
  length: number;
  sha256: string;
  resumed: boolean;
}

export interface ActivationResult {
  verification: LeaseVerification;
  lease: Envelope<LeaseDocument>;
  licence: Record<string, unknown>;
}

const STATE = {
  installation: 'installation.json',
  installationKey: 'installation-key.pk8',
  lease: 'lease.json',
  deviceKey: 'device-key.pk8',
  licensingKeys: 'licensing-keys.json',
  apiKeys: 'api-keys.json',
  endpoints: 'endpoints.json',
  revocations: 'revocations.json',
  time: 'time.json',
  /** When the signed key sets were last brought in step with verified targets. */
  keySync: 'key-sync.json',
  /** Licensing key ids that a later signed key set no longer lists (revoked). */
  droppedLicensingKeys: 'licensing-keys-dropped.json',
} as const;

/** How many dropped licensing key ids are remembered (only used for the reason code). */
const DROPPED_KEYS_LIMIT = 64;

const DOCUMENT_LIMIT = 256 * 1024;

const API_LIMIT = 2 * 1024 * 1024;

function toUrl(value: string | URL, what: string): URL {
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    throw new TypeError(`${what} is not a valid URL.`);
  }
  if (url.protocol !== 'https:' && url.protocol !== 'http:')
    throw new TypeError(`${what} must be http(s).`);
  if (url.username || url.password)
    throw new TypeError(`${what} must not contain credentials.`);
  url.search = '';
  url.hash = '';
  return url;
}

function tufToNexus(error: unknown): unknown {
  if (error instanceof NexusError) return error;
  if (error instanceof TufError) {
    switch (error.code) {
      case 'expired':
        return new NexusVerificationError(
          'metadata_expired',
          `Update metadata has expired: ${error.message}`,
          { cause: error },
        );
      case 'rollback':
        return new NexusVerificationError('metadata_rollback', error.message, {
          cause: error,
        });
      case 'unavailable':
      case 'not_found':
        return new NexusUnavailableError(
          `Update metadata is unavailable: ${error.message}`,
          { cause: error },
        );
      default:
        return new NexusVerificationError(
          'metadata_invalid',
          `Update metadata failed verification: ${error.message}`,
          {
            cause: error,
          },
        );
    }
  }
  return error;
}

/** The server's lease/deactivate body is `{ licenceId?: uuid | null }`. */
function licenceIdOf(lease: Envelope<LeaseDocument> | null): string | null {
  const id = lease?.signed?.licenceId;
  return typeof id === 'string' && UUID.test(id) ? id : null;
}

function nexusCustom(target: TargetFile): Record<string, unknown> | null {
  const nexus = target.custom?.nexus;
  return nexus && typeof nexus === 'object' && !Array.isArray(nexus)
    ? (nexus as Record<string, unknown>)
    : null;
}

/** How far a download's network reads may run ahead of its disk writes. */
const DOWNLOAD_READ_AHEAD = 8 * 1024 * 1024;

interface BodyDrain {
  /**
   * The next chunk, or `null` at the end of the body. A stream error is
   * thrown only after every chunk that arrived before it has been returned.
   */
  next(): Promise<Uint8Array | null>;
  cancel(): Promise<void>;
}

/**
 * Starts reading `body` immediately and keeps reading while the caller is busy
 * with the disk (sidecar fsync, file writes). An errored ReadableStream drops
 * the chunks still queued in it, so bytes that had already arrived would be
 * lost if the connection broke before they were read, and the next resume
 * would start from an earlier offset (or from zero) than it could.
 */
function drainEagerly(
  body: ReadableStream<Uint8Array> | null,
  onChunk: () => void,
): BodyDrain {
  const reader = body?.getReader();
  const queue: Uint8Array[] = [];
  let queued = 0;
  let finished = !reader;
  let cancelled = false;
  let failure: { cause: unknown } | null = null;
  let wakeReader: (() => void) | null = null;
  let wakePump: (() => void) | null = null;
  const wake = () => {
    wakeReader?.();
    wakeReader = null;
  };
  const makeRoom = () => {
    wakePump?.();
    wakePump = null;
  };
  if (reader)
    void (async () => {
      try {
        while (!cancelled) {
          if (queued >= DOWNLOAD_READ_AHEAD) {
            await new Promise<void>((resolve) => (wakePump = resolve));
            continue;
          }
          const chunk = await reader.read();
          if (chunk.done) break;
          onChunk();
          queue.push(chunk.value);
          queued += chunk.value.length;
          wake();
        }
      } catch (cause) {
        failure = { cause };
      } finally {
        finished = true;
        wake();
      }
    })();
  return {
    async next() {
      while (queue.length === 0 && !finished)
        await new Promise<void>((resolve) => (wakeReader = resolve));
      const chunk = queue.shift();
      if (chunk) {
        queued -= chunk.length;
        makeRoom();
        return chunk;
      }
      if (failure) throw failure.cause;
      return null;
    },
    async cancel() {
      cancelled = true;
      queue.length = 0;
      queued = 0;
      makeRoom();
      await reader?.cancel().catch(() => {});
    },
  };
}

/**
 * Nexus client for Node-based products. Every offer from the API is treated
 * as a hint: it is accepted only after it matches freshly verified, signed
 * TUF targets, and every download is verified against the signed target
 * before it appears at its final path.
 */
export class NexusClient {
  readonly product: string;
  readonly #base: URL;
  readonly #downloadsBase: URL;
  readonly #allowedOrigins: Set<string>;
  readonly #transport: HttpTransport;
  readonly #store: NexusStateStore;
  readonly #tuf: TufClient;
  readonly #now: () => Date;
  readonly #timeoutMs: number;
  readonly #idleMs: number;
  readonly #requireSignedChannel: boolean;
  readonly #licensedOption: boolean;
  #credentials: InstallationCredentials | null;
  #credentialsLoaded = false;
  #installationKey: InstallationKey | null = null;
  #loaded: Promise<void> | null = null;
  #queue: Promise<unknown> = Promise.resolve();
  /** A8: highest trusted time seen (ms): local clock, signed response time, signed lease issue time. */
  #highWaterMs = 0;
  #highWaterSavedMs = 0;
  #highWaterLoaded = false;
  readonly #metadataMaxAgeMs: number;
  /** Trusted time (ms) of the last refresh that synced the signed key sets; null = never. */
  #keySyncMs: number | null = null;
  #keySyncLoaded = false;
  /** Cached leases (by sha256) already renewed once because their signing key was revoked. */
  readonly #renewalAttempts = new Set<string>();

  constructor(options: NexusClientOptions) {
    if (!SLUG.test(options.product))
      throw new TypeError('product must be a Nexus slug.');
    const maxAge = options.metadataMaxAgeMs ?? DEFAULT_METADATA_MAX_AGE_MS;
    if (
      typeof maxAge !== 'number' ||
      !Number.isFinite(maxAge) ||
      maxAge < 0 ||
      maxAge > MAX_METADATA_MAX_AGE_MS
    )
      throw new TypeError(
        'metadataMaxAgeMs must be between 0 and 7 days (in milliseconds).',
      );
    this.#metadataMaxAgeMs = maxAge;
    this.product = options.product;
    this.#base = toUrl(options.baseUrl, 'baseUrl');
    this.#downloadsBase = options.downloadsBaseUrl
      ? toUrl(options.downloadsBaseUrl, 'downloadsBaseUrl')
      : this.#base;
    this.#allowedOrigins = new Set([
      this.#base.origin,
      this.#downloadsBase.origin,
      ...(options.allowedDownloadOrigins ?? []).map(
        (o) => toUrl(o, 'allowedDownloadOrigins').origin,
      ),
    ]);
    this.#timeoutMs = options.timeoutMs ?? 30_000;
    this.#idleMs = options.downloadIdleTimeoutMs ?? 60_000;
    this.#transport = new HttpTransport({
      fetch: options.fetch,
      timeoutMs: this.#timeoutMs,
      userAgent: options.userAgent ?? `nexus-client/0.1 (${options.product})`,
    });
    this.#store = options.trustStore;
    this.#now = options.now ?? (() => new Date());
    this.#requireSignedChannel = options.requireSignedChannel ?? false;
    this.#licensedOption = options.licensed === true;
    this.#credentials = options.installation ?? null;
    this.#credentialsLoaded =
      options.installation !== undefined && options.installation !== null;
    this.#tuf = new TufClient({
      source: new HttpMetadataSource({
        transport: this.#transport,
        baseUrl: this.#base,
        product: this.product,
        timeoutMs: options.metadataTimeoutMs ?? 60_000,
        // Restricted products need the installation token; licensed installations sign every request.
        headers: (url) => this.#authHeaders('GET', url, new Uint8Array(0)),
      }),
      store: this.#store,
      bootstrapRoot: options.bootstrapRoot,
      now: () => this.#trustedNow(),
    });
  }

  // ---------------------------------------------------------------- internals

  #exclusive<T>(task: () => Promise<T>): Promise<T> {
    const run = this.#queue.then(task, task);
    this.#queue = run.catch(() => {});
    return run;
  }

  /**
   * Authorization (and, for installations with a key, `Nexus-Signature`) for
   * a request. `nonce` is shared with `Nexus-Request-Nonce` when given.
   */
  #authHeaders(
    method: string,
    url: URL,
    body: Uint8Array,
    nonce: string = newNonce(),
  ): Record<string, string> {
    const credentials = this.#credentials;
    if (!credentials) return {};
    const headers: Record<string, string> = {
      Authorization: `Bearer ${credentials.token}`,
    };
    if (credentials.keyId) {
      const key = this.#installationKey;
      if (!key || key.keyId !== credentials.keyId)
        throw new NexusError(
          'installation_key_missing',
          'The installation key is missing or does not match the registration; register this installation again.',
        );
      headers[REQUEST_SIGNATURE_HEADER] = key.signatureHeader(
        method,
        url,
        body,
        Math.floor(this.#now().getTime() / 1000),
        nonce,
      );
    }
    return headers;
  }

  async #ensureLoaded() {
    // Restricted products require the installation token on metadata
    // requests: make sure stored credentials are loaded before any fetch.
    await this.loadInstallation();
    await this.#loadHighWater();
    this.#loaded ??= this.#tuf.load().catch((error) => {
      this.#loaded = null;
      throw tufToNexus(error);
    });
    await this.#loaded;
  }

  // ------------------------------------------------------- time (A8)

  /** The local clock, never earlier than the time high-water mark. */
  #trustedNow(): Date {
    const local = this.#now().getTime();
    return new Date(Math.max(local, this.#highWaterMs));
  }

  /** True when the local clock is more than 24 h behind the high-water mark. */
  #clockBehind(): boolean {
    return (
      this.#now().getTime() < this.#highWaterMs - CLOCK_ROLLBACK_TOLERANCE_MS
    );
  }

  async #loadHighWater() {
    if (this.#highWaterLoaded) return;
    this.#highWaterLoaded = true;
    const bytes = await this.#store.loadState(STATE.time);
    if (!bytes) return;
    try {
      const saved = JSON.parse(Buffer.from(bytes).toString('utf8')) as {
        highWater?: unknown;
      };
      const value =
        typeof saved.highWater === 'string' ? Date.parse(saved.highWater) : NaN;
      if (Number.isFinite(value)) {
        this.#highWaterMs = Math.max(this.#highWaterMs, value);
        this.#highWaterSavedMs = value;
      }
    } catch {
      /* unreadable: start from the local clock */
    }
  }

  /** Raises the high-water mark with a trusted (signed) time or the local clock. */
  async #observeTime(ms: number) {
    await this.#loadHighWater();
    const candidate = Math.max(ms, this.#now().getTime());
    if (candidate <= this.#highWaterMs) return;
    this.#highWaterMs = candidate;
    // Persist when it moved meaningfully, so the mark survives restarts.
    if (candidate - this.#highWaterSavedMs >= 60_000) {
      this.#highWaterSavedMs = candidate;
      await this.#store.saveState(
        STATE.time,
        Buffer.from(
          JSON.stringify({ highWater: new Date(candidate).toISOString() }),
        ),
      );
    }
  }

  // ------------------------------------------------------- key-set freshness

  async #loadKeySync() {
    if (this.#keySyncLoaded) return;
    this.#keySyncLoaded = true;
    const bytes = await this.#store.loadState(STATE.keySync);
    if (!bytes) return;
    try {
      const saved = JSON.parse(Buffer.from(bytes).toString('utf8')) as {
        syncedAt?: unknown;
      };
      const value =
        typeof saved.syncedAt === 'string' ? Date.parse(saved.syncedAt) : NaN;
      if (Number.isFinite(value))
        this.#keySyncMs = Math.max(this.#keySyncMs ?? value, value);
    } catch {
      /* unreadable: treated as never synced */
    }
  }

  /**
   * True when the signed key sets (API response keys, licensing keys) are
   * older than `metadataMaxAgeMs` on the trusted clock, or were never synced.
   * A sync time ahead of the trusted clock counts as stale too.
   */
  async #keysStale(): Promise<boolean> {
    await this.#loadHighWater();
    await this.#loadKeySync();
    if (this.#keySyncMs === null) return true;
    const age = this.#trustedNow().getTime() - this.#keySyncMs;
    return age < 0 || age >= this.#metadataMaxAgeMs;
  }

  async #recordKeySync() {
    const now = this.#trustedNow().getTime();
    this.#keySyncMs = now;
    this.#keySyncLoaded = true;
    await this.#store.saveState(
      STATE.keySync,
      Buffer.from(JSON.stringify({ syncedAt: new Date(now).toISOString() })),
    );
  }

  // ------------------------------------------------------- lockdown

  /**
   * Whether this product is locked down (licensed), from local knowledge
   * only: the `licensed` option, a registered installation key or the last
   * verified targets. `null` when not known yet (no verified metadata).
   * Never true for free products.
   */
  async #lockdownKnown(): Promise<boolean | null> {
    if (this.#licensedOption) return true;
    await this.loadInstallation();
    if (this.#credentials?.keyId) return true;
    try {
      await this.#ensureLoaded();
    } catch {
      return null;
    }
    const offline = this.#tuf.offlineTargets();
    return offline
      ? Object.hasOwn(offline.targets.targets, API_KEYS_TARGET)
      : null;
  }

  /** Like `#lockdownKnown`, learning it from freshly verified metadata when unknown. */
  async #lockdown(): Promise<boolean> {
    const known = await this.#lockdownKnown();
    if (known !== null) return known;
    try {
      const targets = await this.refreshMetadata();
      return Object.hasOwn(targets.targets, API_KEYS_TARGET);
    } catch {
      return false;
    }
  }

  async #api(
    method: 'GET' | 'POST',
    path: string,
    body: unknown,
    options: {
      auth: 'required' | 'optional' | 'none';
      signal?: AbortSignal;
      query?: Record<string, string>;
    },
  ): Promise<unknown> {
    const result = await this.#apiRaw(method, path, body, options);
    return this.#parseApi(result);
  }

  #parseApi(result: { status: number; headers: Headers; body: Buffer }) {
    if (result.status < 200 || result.status >= 300)
      throw errorForStatus(result.status, result.headers, result.body);
    if (result.status === 204 || result.body.length === 0) return null;
    try {
      return JSON.parse(result.body.toString('utf8')) as unknown;
    } catch (cause) {
      throw new NexusProtocolError(
        'invalid_response',
        'Nexus returned a response that is not JSON.',
        { cause },
      );
    }
  }

  /**
   * Sends an API request. In lockdown every request carries
   * `Nexus-Request-Nonce` and every successful response must carry a valid
   * `Nexus-Response-Signature` over that nonce (A5); installations with a
   * key sign the request (A6). `verify: 'deferred'` returns the unverified
   * response with its nonce (registration, verified once keys are reachable).
   */
  async #apiRaw(
    method: 'GET' | 'POST',
    path: string,
    body: unknown,
    options: {
      auth: 'required' | 'optional' | 'none';
      signal?: AbortSignal;
      verify?: 'now' | 'deferred';
      /** Query parameters (the path itself is percent-encoded segment by segment). */
      query?: Record<string, string>;
    },
  ): Promise<{
    status: number;
    headers: Headers;
    body: Buffer;
    nonce: string | null;
  }> {
    if (options.auth !== 'none') await this.loadInstallation();
    if (options.auth === 'required' && !this.#credentials)
      throw new NexusError(
        'not_registered',
        'This installation is not registered with Nexus.',
      );
    let lockdown = await this.#lockdownKnown();
    if (lockdown) await this.#assertEndpointAllowed();
    const url = joinUrl(this.#base, path);
    for (const [k, v] of Object.entries(options.query ?? {}))
      url.searchParams.set(k, v);
    const bytes =
      body === undefined
        ? new Uint8Array(0)
        : Buffer.from(JSON.stringify(body), 'utf8');
    const nonce = newNonce();
    const result = await this.#transport.fetchBytes(url, API_LIMIT, {
      method,
      body:
        body === undefined ? undefined : Buffer.from(bytes).toString('utf8'),
      headers: {
        [PROTOCOL_HEADER]: String(PROTOCOL_VERSION),
        Accept: 'application/json',
        ...(body === undefined ? {} : { 'Content-Type': 'application/json' }),
        // Until the product's status is known the nonce is sent anyway (harmless for free products).
        ...(lockdown !== false ? { [REQUEST_NONCE_HEADER]: nonce } : {}),
        ...(options.auth === 'none'
          ? {}
          : this.#authHeaders(method, url, bytes, nonce)),
      },
      signal: options.signal,
      redirects: 'same-origin',
    });
    if (
      lockdown === null &&
      options.verify !== 'deferred' &&
      result.status >= 200 &&
      result.status < 300
    ) {
      // First contact: learn from verified metadata whether responses must be signed.
      try {
        const targets = await this.refreshMetadata();
        lockdown = Object.hasOwn(targets.targets, API_KEYS_TARGET);
      } catch (error) {
        if (error instanceof NexusVerificationError) throw error;
        // Metadata unreachable: a signed response still has to verify; nothing is
        // installed without verified metadata anyway.
        lockdown = result.headers.has(RESPONSE_SIGNATURE_HEADER);
      }
    }
    if (lockdown && options.verify !== 'deferred')
      await this.#verifyResponse(result, nonce);
    return { ...result, nonce: lockdown !== false ? nonce : null };
  }

  /**
   * A5: verifies a response signature with the API keys from the signed
   * target `nexus/api-keys.json`. Successful responses must be signed; error
   * responses are checked when signed (they never authorise anything).
   * Before a successful response is trusted, a key set older than
   * `metadataMaxAgeMs` is re-synced (a revoked key leaves the signed set);
   * when that refresh fails the response is discarded, never verified
   * against the stale set.
   */
  async #verifyResponse(
    result: { status: number; headers: Headers; body: Buffer },
    nonce: string,
  ) {
    const header = result.headers.get(RESPONSE_SIGNATURE_HEADER);
    const success = result.status >= 200 && result.status < 300;
    if (!header && !success) return;
    const stale = success && (await this.#keysStale());
    let keys = await this.#apiKeys(stale);
    let check = checkResponseSignature(
      header,
      result.status,
      nonce,
      result.body,
      keys ?? [],
    );
    if (!check.ok && !stale && (check.reason === 'unknown_key' || !keys)) {
      keys = await this.#apiKeys(true);
      check = checkResponseSignature(
        header,
        result.status,
        nonce,
        result.body,
        keys ?? [],
      );
    }
    if (!check.ok)
      throw new NexusVerificationError(
        'response_signature_invalid',
        `The Nexus response is not signed for this request (${check.reason}); it was ignored.`,
      );
    await this.#observeTime(check.ts * 1000);
  }

  /** API response keys (cached and verified against signed targets, or fetched). */
  async #apiKeys(refresh: boolean) {
    if (!refresh) {
      const cached = await this.#cachedDocument(API_KEYS_TARGET, STATE.apiKeys);
      if (cached) {
        try {
          return parseApiKeys(cached, this.product).keys;
        } catch {
          /* fall through to a refresh */
        }
      }
    }
    await this.refreshMetadata();
    const bytes = await this.#cachedDocument(API_KEYS_TARGET, STATE.apiKeys);
    if (!bytes)
      throw new NexusVerificationError(
        'api_keys_unavailable',
        'The signed targets do not include API response keys.',
      );
    try {
      return parseApiKeys(bytes, this.product).keys;
    } catch (cause) {
      throw new NexusVerificationError(
        'api_keys_unavailable',
        'The signed API keys document is malformed.',
        { cause },
      );
    }
  }

  /** A cached document whose bytes match the last verified targets (no network). */
  async #cachedDocument(
    targetPath: string,
    state: string,
  ): Promise<Uint8Array | null> {
    try {
      await this.#ensureLoaded();
    } catch {
      return null;
    }
    const targets = this.#tuf.offlineTargets()?.targets.targets;
    if (!targets || !Object.hasOwn(targets, targetPath)) return null;
    const bytes = await this.#store.loadState(state);
    if (!bytes) return null;
    try {
      verifyTarget(targets[targetPath]!, {
        length: bytes.length,
        sha256: createHash('sha256').update(bytes).digest('hex'),
      });
      return bytes;
    } catch {
      return null;
    }
  }

  /**
   * Downloads a signed document target when the cached copy does not match
   * the verified targets, verifies length and sha256 and refuses an older
   * document version than the cached one.
   */
  async #syncDocument(
    targets: TargetsMetadata,
    targetPath: string,
    state: string,
    version: (bytes: Uint8Array) => number,
  ): Promise<void> {
    if (!Object.hasOwn(targets.targets, targetPath)) return;
    const target = targets.targets[targetPath]!;
    const cached = await this.#store.loadState(state);
    const digest = (b: Uint8Array) =>
      createHash('sha256').update(b).digest('hex');
    if (
      cached &&
      cached.length === target.length &&
      digest(cached) === target.hashes.sha256
    )
      return;
    if (target.length > DOCUMENT_LIMIT)
      throw new NexusVerificationError(
        'metadata_invalid',
        `${targetPath} is too large.`,
      );
    const filename = targetPath.split('/').pop()!;
    const url = joinUrl(
      this.#downloadsBase,
      'downloads/v1',
      this.product,
      target.hashes.sha256,
      filename,
    );
    const result = await this.#transport.fetchBytes(url, target.length, {
      redirects: 'verified-content',
    });
    if (result.status !== 200)
      throw errorForStatus(result.status, result.headers, result.body);
    try {
      verifyTarget(target, {
        length: result.body.length,
        sha256: digest(result.body),
      });
    } catch (cause) {
      throw new NexusVerificationError(
        'hash_mismatch',
        `${targetPath} does not match its signed target.`,
        { cause },
      );
    }
    let next: number;
    try {
      next = version(result.body);
    } catch (cause) {
      throw new NexusVerificationError(
        'metadata_invalid',
        `${targetPath} is malformed.`,
        { cause },
      );
    }
    if (cached) {
      try {
        if (next < version(cached))
          throw new NexusVerificationError(
            'metadata_rollback',
            `${targetPath} is older than the cached version.`,
          );
      } catch (error) {
        if (error instanceof NexusVerificationError) throw error;
        /* unreadable cache: replace it */
      }
    }
    await this.#store.saveState(state, result.body);
  }

  /** Signed endpoint configuration (A2), when the product publishes one. */
  async #endpoints(): Promise<EndpointsDocument | null> {
    const bytes = await this.#cachedDocument(ENDPOINTS_TARGET, STATE.endpoints);
    if (!bytes) return null;
    try {
      return parseEndpoints(bytes, this.product);
    } catch {
      return null;
    }
  }

  /** A2: the configured API base must be listed in the signed `nexus/endpoints.json`. */
  async #assertEndpointAllowed() {
    const endpoints = await this.#endpoints();
    if (!endpoints) return;
    const base = endpointKey(this.#base);
    if (!endpoints.api.some((u) => endpointKey(u) === base))
      throw new NexusVerificationError(
        'endpoint_not_allowed',
        `${this.#base.origin} is not an allowed Nexus API endpoint for ${this.product}.`,
      );
  }

  /** The signed revocation list (C), when the product publishes one. */
  async revocations(): Promise<RevocationsDocument | null> {
    const bytes = await this.#cachedDocument(
      REVOCATIONS_TARGET,
      STATE.revocations,
    );
    if (!bytes) return null;
    try {
      return parseRevocations(bytes, this.product);
    } catch {
      return null;
    }
  }

  /** The verified endpoint allowlist and TLS pins (A2/A3), when published. */
  async endpoints(): Promise<EndpointsDocument | null> {
    return this.#endpoints();
  }

  /**
   * Refreshes TUF metadata (root rotation, timestamp, snapshot, targets) and
   * returns verified targets. Licensed products also bring the signed
   * protection documents (`api-keys`, `endpoints`, `revocations`) in step
   * with the new targets, and a client that uses licensing (cached licensing
   * keys or lease) its `nexus/licensing-keys.json`: a key revoked on the
   * server stops being trusted with this refresh. Every document is compared
   * by hash with its signed target, so any change of the targets is picked up.
   */
  refreshMetadata(): Promise<TargetsMetadata> {
    return this.#refreshMetadata(false);
  }

  #refreshMetadata(licensingKeys: boolean): Promise<TargetsMetadata> {
    return this.#exclusive(async () => {
      let targets: TargetsMetadata;
      let previous: TargetsMetadata | null;
      try {
        await this.#ensureLoaded();
        await this.#observeTime(this.#now().getTime());
        previous = this.#tuf.offlineTargets()?.targets ?? null;
        targets = await this.#tuf.refresh();
      } catch (error) {
        throw tufToNexus(error);
      }
      const lockdown =
        Object.hasOwn(targets.targets, API_KEYS_TARGET) || this.#licensedOption;
      const licensing =
        licensingKeys ||
        lockdown ||
        (await this.#store.loadState(STATE.licensingKeys)) !== null ||
        (await this.#store.loadState(STATE.lease)) !== null;
      // Licensed products: keep the signed protection documents in step with the targets.
      if (lockdown) {
        await this.#syncDocument(
          targets,
          API_KEYS_TARGET,
          STATE.apiKeys,
          (b) => parseApiKeys(b, this.product).version,
        );
        await this.#syncDocument(
          targets,
          ENDPOINTS_TARGET,
          STATE.endpoints,
          (b) => parseEndpoints(b, this.product).version,
        );
        await this.#syncDocument(
          targets,
          REVOCATIONS_TARGET,
          STATE.revocations,
          (b) => parseRevocations(b, this.product).version,
        );
        await this.#assertEndpointAllowed();
      }
      if (licensing) await this.#syncLicensingKeys(previous, targets);
      // Free products that do not use licensing hold no key sets to keep fresh.
      if (lockdown || licensing) await this.#recordKeySync();
      return targets;
    });
  }

  /**
   * Brings the cached `nexus/licensing-keys.json` in step with the verified
   * targets. Key ids the new set no longer lists are remembered, so a lease
   * signed by such a (revoked) key reports `signing_key_revoked`.
   */
  async #syncLicensingKeys(
    previous: TargetsMetadata | null,
    targets: TargetsMetadata,
  ) {
    // Only a cached set that matched the previously verified targets counts.
    let before = await this.#store.loadState(STATE.licensingKeys);
    const was =
      previous && Object.hasOwn(previous.targets, LICENSING_KEYS_TARGET)
        ? previous.targets[LICENSING_KEYS_TARGET]!
        : null;
    try {
      if (!before || !was) throw new Error('not verified');
      verifyTarget(was, {
        length: before.length,
        sha256: createHash('sha256').update(before).digest('hex'),
      });
    } catch {
      before = null;
    }
    await this.#syncDocument(
      targets,
      LICENSING_KEYS_TARGET,
      STATE.licensingKeys,
      (b) => {
        parseLicensingKeys(b);
        return 0; // no document version: the targets version protects against rollback
      },
    );
    const after = await this.#store.loadState(STATE.licensingKeys);
    if (!before || !after || Buffer.from(before).equals(after)) return;
    const ids = (bytes: Uint8Array) => {
      try {
        return parseLicensingKeys(bytes).map((k) => keyId(k));
      } catch {
        return [];
      }
    };
    const current = new Set(ids(after));
    const dropped = ids(before).filter((id) => !current.has(id));
    const known = (await this.#droppedLicensingKeys()).filter(
      (id) => !current.has(id), // a key listed again is trusted again
    );
    const merged = [...new Set([...known, ...dropped])].slice(
      -DROPPED_KEYS_LIMIT,
    );
    await this.#store.saveState(
      STATE.droppedLicensingKeys,
      Buffer.from(JSON.stringify({ keyids: merged })),
    );
  }

  async #droppedLicensingKeys(): Promise<string[]> {
    const bytes = await this.#store.loadState(STATE.droppedLicensingKeys);
    if (!bytes) return [];
    try {
      const value = JSON.parse(Buffer.from(bytes).toString('utf8')) as {
        keyids?: unknown;
      };
      return Array.isArray(value.keyids)
        ? value.keyids.filter(
            (id): id is string =>
              typeof id === 'string' && /^[0-9a-f]{64}$/.test(id),
          )
        : [];
    } catch {
      return [];
    }
  }

  #verifyRelease(
    release: ReleaseOffer,
    channel: string,
    verifiedAt: Date,
  ): VerifiedRelease {
    const path = release.artifact.targetPath;
    const target = this.#tuf.getTarget(path);
    if (!target)
      throw new NexusVerificationError(
        'offer_not_signed',
        `The offered artifact for ${release.component} ${release.version} is not in the signed targets metadata.`,
      );
    const mismatch = (what: string) =>
      new NexusVerificationError(
        'offer_mismatch',
        `The offered ${what} does not match the signed target ${path}.`,
      );
    if (target.length !== release.artifact.length) throw mismatch('length');
    if (
      typeof target.hashes?.sha256 !== 'string' ||
      target.hashes.sha256.toLowerCase() !== release.artifact.sha256
    )
      throw mismatch('sha256');
    const nexus = nexusCustom(target);
    if (!nexus) throw mismatch('release (no custom.nexus)');
    if (nexus.version !== release.version) throw mismatch('version');
    if (nexus.component !== release.component) throw mismatch('component');
    if (nexus.releaseId !== undefined && nexus.releaseId !== release.releaseId)
      throw mismatch('releaseId');
    if (
      path !==
      `${release.component}/${release.version}/${release.artifact.filename}`
    )
      throw mismatch('target path');
    if (
      this.#requireSignedChannel &&
      !(Array.isArray(nexus.channels) && nexus.channels.includes(channel))
    )
      throw mismatch('channel');
    if (!isValidVersion(release.version)) throw mismatch('version format');
    return { release, targetPath: path, target, verifiedAt };
  }

  // ---------------------------------------------------------------- updates

  /**
   * Asks Nexus for an update, then verifies the offer (and every `requires`
   * entry) against freshly refreshed signed metadata. Rejects downgrades.
   *
   * Throws `NexusUnavailableError` when Nexus cannot be reached: keep running
   * the installed version. Throws `NexusVerificationError` when the offer or
   * metadata cannot be trusted: never install in that case.
   */
  async checkForUpdate(
    request: UpdateCheckRequest,
    options: { signal?: AbortSignal } = {},
  ): Promise<UpdateCheckResult> {
    if (!SLUG.test(request.component) || !SLUG.test(request.channel))
      throw new TypeError('component and channel must be Nexus slugs.');
    if (
      request.installedVersion !== null &&
      !isValidVersion(request.installedVersion)
    )
      throw new TypeError('installedVersion is not a valid version.');
    const raw = await this.#api(
      'POST',
      `api/distribution/v1/products/${this.product}/updates/check`,
      { protocol: PROTOCOL_VERSION, ...request },
      { auth: 'optional', signal: options.signal },
    );
    const response = parseUpdateCheckResponse(raw);
    if (
      response.product !== this.product ||
      response.component !== request.component
    )
      throw new NexusProtocolError(
        'invalid_response',
        'Nexus answered for a different product or component.',
      );
    const common: CheckCommon = {
      product: response.product,
      component: response.component,
      channel: response.channel,
      checkedAt: response.checkedAt,
      installedRevoked: response.installedRevoked,
      eligibilityExpired: response.eligibilityExpired,
      policy: response.policy,
      response,
    };
    if (response.status === 'up_to_date')
      return { ...common, status: 'up_to_date' };
    if (response.status === 'blocked')
      return { ...common, status: 'blocked', blocked: response.blocked! };

    const update = response.update!;
    if (update.release.component !== request.component)
      throw new NexusVerificationError(
        'offer_mismatch',
        'The offered release is for a different component.',
      );
    await this.refreshMetadata();
    const verifiedAt = this.#now();
    const installedFor = (component: string) =>
      component === request.component
        ? request.installedVersion
        : (request.installedComponents?.[component] ?? null);
    const verify = (release: ReleaseOffer) => {
      const verified = this.#verifyRelease(
        release,
        request.channel,
        verifiedAt,
      );
      const installed = installedFor(release.component);
      if (
        installed !== null &&
        compareVersions(release.version, installed) <= 0
      )
        throw new NexusVerificationError(
          'downgrade',
          `Refusing ${release.component} ${release.version}: it is not newer than the installed ${installed}.`,
        );
      return verified;
    };
    const offer = verify(update.release);
    const requires = update.requires.map(verify);
    for (const step of requires)
      if (
        step.release.component === offer.release.component &&
        compareVersions(step.release.version, offer.release.version) >= 0
      )
        throw new NexusVerificationError(
          'offer_mismatch',
          'A required intermediate release is not older than the offer.',
        );
    return {
      ...common,
      status: 'update_available',
      offer,
      requires,
      mandatory: update.mandatory,
      stepping: update.stepping,
    };
  }

  #artifactUrl(offer: VerifiedRelease): URL {
    let url: URL;
    try {
      url = new URL(offer.release.artifact.url, this.#downloadsBase);
    } catch {
      throw new NexusVerificationError(
        'untrusted_url',
        'The artifact URL is invalid.',
      );
    }
    if (
      (url.protocol !== 'https:' && url.protocol !== 'http:') ||
      !this.#allowedOrigins.has(url.origin) ||
      url.username
    )
      throw new NexusVerificationError(
        'untrusted_url',
        'The artifact URL points to an origin this client does not trust.',
      );
    return url;
  }

  /**
   * Downloads a verified offer to `destinationPath`. Data is written to
   * `<destination>.partial` and resumed with HTTP Range after an interruption
   * (restarting when the server ignores Range or the ETag changed). The file
   * is renamed into place only after its length and SHA-256 match the signed
   * target; on mismatch the partial file is deleted.
   */
  async downloadArtifact(
    offer: VerifiedRelease,
    destinationPath: string,
    options: {
      onProgress?: (progress: DownloadProgress) => void;
      signal?: AbortSignal;
    } = {},
  ): Promise<DownloadResult> {
    const url = this.#artifactUrl(offer);
    // A2: licensed products download only from origins in the signed endpoint list.
    const endpoints = await this.#endpoints();
    if (
      endpoints &&
      !endpoints.downloads.some((d) => new URL(d).origin === url.origin)
    )
      throw new NexusVerificationError(
        'endpoint_not_allowed',
        'The artifact URL is not on an allowed Nexus download endpoint.',
      );
    return this.#download(url, offer.target, destinationPath, options);
  }

  async #download(
    url: URL,
    target: TargetFile,
    destinationPath: string,
    options: {
      onProgress?: (progress: DownloadProgress) => void;
      signal?: AbortSignal;
    },
  ): Promise<DownloadResult> {
    const partial = `${destinationPath}.partial`;
    const sidecar = `${destinationPath}.partial.json`;
    const expected = target.hashes.sha256.toLowerCase();

    let etag: string | null = null;
    let offset = 0;
    try {
      const saved = JSON.parse(await readFile(sidecar, 'utf8')) as {
        sha256?: unknown;
        length?: unknown;
        etag?: unknown;
      };
      const size = (await stat(partial)).size;
      if (
        saved.sha256 === expected &&
        saved.length === target.length &&
        size <= target.length
      ) {
        offset = size;
        etag = typeof saved.etag === 'string' ? saved.etag : null;
      }
    } catch {
      offset = 0;
    }
    const resumed = offset > 0;
    if (!resumed) await rm(partial, { force: true });

    const discard = async () => {
      await rm(partial, { force: true });
      await rm(sidecar, { force: true });
      offset = 0;
      etag = null;
    };

    for (let attempt = 0; offset < target.length; attempt++) {
      if (attempt >= 3)
        throw new NexusUnavailableError('The download could not be completed.');
      const idle = new AbortController();
      const signal = options.signal
        ? AbortSignal.any([idle.signal, options.signal])
        : idle.signal;
      let timer = setTimeout(
        () => idle.abort(new DOMException('Download stalled.', 'TimeoutError')),
        this.#idleMs,
      );
      const touch = () => {
        clearTimeout(timer);
        timer = setTimeout(
          () =>
            idle.abort(new DOMException('Download stalled.', 'TimeoutError')),
          this.#idleMs,
        );
      };
      try {
        const headers: Record<string, string> = {
          Accept: 'application/octet-stream',
        };
        if (offset > 0) {
          headers.Range = `bytes=${offset}-`;
          if (etag) headers['If-Range'] = etag;
        }
        const response = await this.#transport.send(url, {
          headers,
          signal,
          redirects: 'verified-content',
        });
        touch();
        const responseEtag = response.headers.get('etag');
        if (offset > 0 && response.status === 416) {
          await response.body?.cancel().catch(() => {});
          await discard();
          continue;
        }
        if (response.status === 206) {
          const range = /^bytes (\d+)-(\d+)\/(\d+|\*)$/.exec(
            response.headers.get('content-range') ?? '',
          );
          const changed =
            etag !== null && responseEtag !== null && responseEtag !== etag;
          if (
            !range ||
            Number(range[1]) !== offset ||
            (range[3] !== '*' && Number(range[3]) !== target.length) ||
            changed
          ) {
            await response.body?.cancel().catch(() => {});
            await discard();
            continue;
          }
        } else if (response.status === 200) {
          if (offset > 0) {
            // Range ignored (or If-Range failed): the body is the whole file.
            await rm(partial, { force: true });
            offset = 0;
          }
          const declared = Number(
            response.headers.get('content-length') ?? NaN,
          );
          if (Number.isFinite(declared) && declared !== target.length) {
            await response.body?.cancel().catch(() => {});
            await discard();
            throw new NexusVerificationError(
              'length_mismatch',
              'The server announced a size that differs from the signed target.',
            );
          }
        } else {
          const body = await readLimited(response, 64 * 1024, signal).catch(
            () => Buffer.alloc(0),
          );
          throw errorForStatus(response.status, response.headers, body);
        }
        etag = responseEtag ?? etag;
        // Read the body from now on, so bytes that arrive while the sidecar
        // is synced to disk survive a connection that drops in the meantime.
        const body = drainEagerly(response.body, touch);
        try {
          await writeFileAtomic(
            sidecar,
            Buffer.from(
              JSON.stringify({ sha256: expected, length: target.length, etag }),
            ),
          );
          offset = await this.#appendBody(
            body,
            partial,
            offset,
            target.length,
            options.onProgress,
            resumed,
          );
        } finally {
          await body.cancel();
        }
      } finally {
        clearTimeout(timer);
      }
    }

    const { length, hash } = await hashFile(partial);
    const sha256 = hash.digest('hex');
    try {
      verifyTarget(target, { length, sha256 });
    } catch (cause) {
      await discard();
      const code =
        cause instanceof TufError && cause.code === 'length_mismatch'
          ? 'length_mismatch'
          : 'hash_mismatch';
      throw new NexusVerificationError(
        code,
        'The downloaded file does not match its signed hash; it was deleted.',
        { cause },
      );
    }
    await rename(partial, destinationPath);
    await syncDirectory(dirname(destinationPath));
    await rm(sidecar, { force: true });
    return { path: destinationPath, length, sha256, resumed };
  }

  async #appendBody(
    body: BodyDrain,
    partial: string,
    offset: number,
    total: number,
    onProgress: ((progress: DownloadProgress) => void) | undefined,
    resumed: boolean,
  ): Promise<number> {
    const handle = await open(partial, offset === 0 ? 'w' : 'a', 0o600);
    let written = offset;
    try {
      for (;;) {
        let chunk: Uint8Array | null;
        try {
          chunk = await body.next();
        } catch (cause) {
          // Keep the partial file: the next call resumes from here.
          throw new NexusUnavailableError(
            'The download was interrupted; it can be resumed.',
            { cause },
          );
        }
        if (chunk === null) break;
        if (written + chunk.length > total) {
          await handle.close().catch(() => {});
          await rm(partial, { force: true });
          throw new NexusVerificationError(
            'length_mismatch',
            'The server sent more data than the signed target length.',
          );
        }
        await handle.write(chunk);
        written += chunk.length;
        onProgress?.({ receivedBytes: written, totalBytes: total, resumed });
      }
      await handle.sync();
    } finally {
      await handle.close().catch(() => {});
    }
    if (written < total)
      throw new NexusUnavailableError(
        'The download ended early; it can be resumed.',
      );
    return written;
  }

  /** Re-verifies a file on disk against a verified offer's signed target. */
  async verifyFile(
    offer: VerifiedRelease,
    path: string,
  ): Promise<{ length: number; sha256: string }> {
    const actual = await sha256File(path);
    try {
      verifyTarget(offer.target, actual);
    } catch (cause) {
      const code =
        cause instanceof TufError && cause.code === 'length_mismatch'
          ? 'length_mismatch'
          : 'hash_mismatch';
      throw new NexusVerificationError(
        code,
        'The file does not match its signed target.',
        { cause },
      );
    }
    return actual;
  }

  // ------------------------------------------------- official build verification

  /**
   * Checks installed files (or a given file) against the signed TUF targets
   * this client trusts: `official` (identical to a signed target, or the
   * installed tree of a tar.gz package matches its signed tree digest),
   * `modified` (the expected release's target exists but the bytes differ),
   * `revoked` (Nexus reports the release as revoked or withdrawn) or
   * `unknown`. Works for free products; needs no registration or licence.
   *
   * Online (default) the metadata is refreshed first; `offline: true` uses
   * the last verified metadata (an expired copy never yields `official`).
   *
   * Not DRM: a modified binary can skip or fake this check. It detects
   * corruption and third-party repackaging, and lets an unmodified client
   * show that it is genuine.
   */
  async verifyInstallation(
    options: VerifyInstallationOptions,
  ): Promise<InstallationVerification> {
    const paths = options.files ?? [];
    if (!options.directory && paths.length === 0)
      throw new TypeError('Pass files and/or a directory to verify.');
    for (const [name, value] of [
      ['component', options.component],
      ['version', options.version],
    ] as const)
      if (value !== undefined && (typeof value !== 'string' || !value))
        throw new TypeError(`${name} must be a non-empty string.`);
    let targets: TargetsMetadata;
    if (options.offline) {
      await this.#exclusive(() => this.#ensureLoaded());
      const stored = this.#tuf.offlineTargets();
      if (!stored)
        throw new NexusUnavailableError(
          'No verified metadata is stored yet: verify online once first.',
        );
      targets = stored.targets;
    } else targets = await this.refreshMetadata();

    const input: EvaluationInput = { files: [], tree: null };
    for (const path of paths)
      input.files.push({ path, ...(await sha256File(path)) });
    if (options.directory)
      input.tree = {
        directory: options.directory,
        ...(await installedTree(options.directory, {
          pathPrefix: options.pathPrefix,
        })),
      };
    const context = { now: this.#trustedNow(), refreshed: !options.offline };
    const result = evaluateInstallation(targets, input, options, context);
    const lookups = revocationLookups(result);
    if (options.offline || options.checkRevocation === false || !lookups.length)
      return result;

    // Nexus is asked only about hashes that are not in the signed targets; its
    // answer can turn them into `revoked`, never into `official`.
    const revoked = new Map<string, RevokedHash>();
    let revocation: InstallationVerification['revocation'] = 'checked';
    for (const hash of lookups.slice(0, 20)) {
      let answer: Record<string, unknown>;
      try {
        answer = readObject(
          'verify',
          await this.#api(
            'GET',
            `/api/distribution/v1/verify/${hash}`,
            undefined,
            { auth: 'none', query: { product: this.product } },
          ),
        );
      } catch (error) {
        if (error instanceof NexusVerificationError) throw error;
        revocation = 'unavailable';
        continue;
      }
      const match = Array.isArray(answer.matches)
        ? (answer.matches as Record<string, unknown>[]).find(
            (m) => m && m.product === this.product,
          )
        : undefined;
      if (answer.status === 'revoked' && match)
        revoked.set(hash, {
          component: String(match.component),
          version: String(match.version),
          targetPath:
            typeof match.targetPath === 'string' ? match.targetPath : null,
          releaseStatus:
            match.releaseStatus === 'withdrawn' ? 'withdrawn' : 'revoked',
        });
    }
    return evaluateInstallation(targets, input, options, {
      ...context,
      revoked,
      revocation,
    });
  }

  // ---------------------------------------------------------------- installations

  /** Credentials in use (from options, `register()` or the store). */
  async loadInstallation(): Promise<InstallationCredentials | null> {
    if (this.#credentialsLoaded) return this.#credentials;
    const bytes = await this.#store.loadState(STATE.installation);
    if (bytes) {
      try {
        this.#credentials = parseRegisterResponse(
          JSON.parse(Buffer.from(bytes).toString('utf8')),
        );
      } catch {
        this.#credentials = null;
      }
    }
    this.#credentialsLoaded = true;
    await this.#loadInstallationKey();
    return this.#credentials;
  }

  async #loadInstallationKey() {
    if (
      !this.#credentials?.keyId ||
      this.#installationKey?.keyId === this.#credentials.keyId
    )
      return;
    const bytes = await this.#store.loadState(STATE.installationKey);
    if (!bytes) return;
    try {
      this.#installationKey = InstallationKey.fromPkcs8(bytes);
    } catch {
      this.#installationKey = null;
    }
  }

  /**
   * Registers this installation and persists the credentials (owner-only)
   * unless `persist: false`. Licensed products (A6) generate an Ed25519
   * installation key in software, prove possession over a single-use
   * challenge and sign every later request with it; the registration
   * response is verified against the signed API keys before it is accepted.
   * Free products register without a key.
   */
  async register(
    request: InstallationRegisterRequest,
    options: { persist?: boolean } = {},
  ): Promise<InstallationCredentials> {
    await this.loadInstallation();
    let withKey = await this.#lockdown();
    for (let attempt = 0; ; attempt++) {
      try {
        return await this.#register(request, options, withKey);
      } catch (error) {
        // The product turned out to be licensed (e.g. restricted metadata was not readable yet).
        if (
          !withKey &&
          attempt === 0 &&
          error instanceof NexusRequestError &&
          error.code === 'installation_key_required'
        ) {
          withKey = true;
          continue;
        }
        throw error;
      }
    }
  }

  async #register(
    request: InstallationRegisterRequest,
    options: { persist?: boolean },
    withKey: boolean,
  ): Promise<InstallationCredentials> {
    let key: InstallationKey | null = null;
    let proof: Record<string, string> = {};
    if (withKey) {
      const challenge = readObject(
        'challenge',
        this.#parseApi(
          await this.#apiRaw(
            'GET',
            'api/installations/v1/challenge',
            undefined,
            { auth: 'none', verify: 'deferred' },
          ),
        ),
      ).challenge;
      if (
        typeof challenge !== 'string' ||
        !/^[A-Za-z0-9_-]{43}$/.test(challenge)
      )
        throw new NexusProtocolError(
          'invalid_response',
          'Nexus returned an invalid registration challenge.',
        );
      key = InstallationKey.generate();
      proof = {
        publicKey: key.publicKey,
        challenge,
        proof: key.proof(this.product, challenge),
      };
    }
    const response = await this.#apiRaw(
      'POST',
      'api/installations/v1/register',
      {
        protocol: PROTOCOL_VERSION,
        product: this.product,
        ...request,
        ...proof,
      },
      { auth: 'none', verify: 'deferred' },
    );
    const credentials = parseRegisterResponse(this.#parseApi(response));
    if (key && credentials.keyId !== key.keyId)
      throw new NexusProtocolError(
        'invalid_response',
        'Nexus registered a different installation key.',
      );
    if (!key && credentials.keyId)
      throw new NexusProtocolError(
        'invalid_response',
        'Nexus expects an installation key this client did not send.',
      );
    const previous = {
      credentials: this.#credentials,
      key: this.#installationKey,
    };
    this.#credentials = credentials;
    this.#credentialsLoaded = true;
    this.#installationKey = key;
    if (
      response.nonce &&
      (key || response.headers.has(RESPONSE_SIGNATURE_HEADER))
    ) {
      // The API keys may only be readable once registered (restricted products): verify now.
      try {
        await this.#verifyResponse(response, response.nonce);
      } catch (error) {
        this.#credentials = previous.credentials;
        this.#installationKey = previous.key;
        throw error;
      }
    }
    if (options.persist !== false) {
      if (key)
        await this.#store.saveState(STATE.installationKey, key.pkcs8(), {
          secret: true,
        });
      await this.#store.saveState(
        STATE.installation,
        Buffer.from(JSON.stringify(credentials)),
        { secret: true },
      );
    }
    return credentials;
  }

  async reportStatus(
    request: InstallationStatusRequest,
  ): Promise<{ integrity?: unknown }> {
    const raw = await this.#api(
      'POST',
      'api/installations/v1/status',
      request,
      {
        auth: 'required',
      },
    );
    return raw && typeof raw === 'object'
      ? (raw as { integrity?: unknown })
      : {};
  }

  /**
   * Reports an update outcome. Error messages are stripped of paths, URLs and
   * e-mail addresses and bounded to 500 characters before leaving the machine.
   */
  async reportUpdate(report: UpdateReport): Promise<void> {
    await this.#api(
      'POST',
      'api/installations/v1/reports',
      {
        product: this.product,
        releaseId: report.releaseId,
        fromVersion: report.fromVersion,
        toVersion: report.toVersion,
        status: report.status,
        errorCode: sanitizeErrorCode(report.errorCode),
        errorMessage: sanitizeErrorMessage(report.errorMessage),
        durationMs:
          report.durationMs === null || report.durationMs === undefined
            ? null
            : Math.max(0, Math.min(86_400_000, Math.round(report.durationMs))),
        cohortKey: report.cohortKey ?? this.#credentials?.cohortKey ?? null,
      },
      { auth: 'optional' },
    );
  }

  // ---------------------------------------------------------------- licensing

  async #deviceKey(
    create: boolean,
    provided?: KeyObject,
  ): Promise<KeyObject | null> {
    if (provided) {
      if (
        provided.asymmetricKeyType !== 'ed25519' ||
        provided.type !== 'private'
      )
        throw new TypeError('deviceKey must be an Ed25519 private key.');
      await this.#store.saveState(
        STATE.deviceKey,
        provided.export({ format: 'der', type: 'pkcs8' }),
        { secret: true },
      );
      return provided;
    }
    const bytes = await this.#store.loadState(STATE.deviceKey);
    if (bytes) {
      try {
        return createPrivateKey({
          key: Buffer.from(bytes),
          format: 'der',
          type: 'pkcs8',
        });
      } catch {
        /* unreadable: regenerate below if allowed */
      }
    }
    if (!create) return null;
    const { privateKey } = generateKeyPairSync('ed25519');
    await this.#store.saveState(
      STATE.deviceKey,
      privateKey.export({ format: 'der', type: 'pkcs8' }),
      { secret: true },
    );
    return privateKey;
  }

  /** Licensing keys from cache, verified against the stored signed targets (no network). */
  async #cachedLicensingKeys(): Promise<TufKey[] | null> {
    const bytes = await this.#store.loadState(STATE.licensingKeys);
    if (!bytes) return null;
    try {
      await this.#ensureLoaded();
    } catch {
      return null;
    }
    const offline = this.#tuf.offlineTargets();
    const targets = offline?.targets.targets;
    if (!targets || !Object.hasOwn(targets, LICENSING_KEYS_TARGET)) return null;
    try {
      verifyTarget(targets[LICENSING_KEYS_TARGET]!, {
        length: bytes.length,
        sha256: createHash('sha256').update(bytes).digest('hex'),
      });
      return parseLicensingKeys(bytes);
    } catch {
      return null;
    }
  }

  /**
   * Refreshes TUF metadata, downloads `nexus/licensing-keys.json` when the
   * cached copy does not match its signed target, and returns the verified
   * keys. `refreshMetadata()` does the same for clients that use licensing.
   */
  async refreshLicensingKeys(): Promise<TufKey[]> {
    const targets = await this.#refreshMetadata(true);
    const target = Object.hasOwn(targets.targets, LICENSING_KEYS_TARGET)
      ? targets.targets[LICENSING_KEYS_TARGET]!
      : null;
    if (!target)
      throw new NexusVerificationError(
        'licensing_keys_unavailable',
        'The signed targets do not include licensing keys.',
      );
    const bytes = await this.#store.loadState(STATE.licensingKeys);
    try {
      if (!bytes) throw new Error('The licensing keys were not stored.');
      verifyTarget(target, {
        length: bytes.length,
        sha256: createHash('sha256').update(bytes).digest('hex'),
      });
      return parseLicensingKeys(bytes);
    } catch (cause) {
      // A concurrent refresh moved the targets on: the next call syncs again.
      throw new NexusVerificationError(
        'licensing_keys_unavailable',
        'The licensing keys do not match their signed target.',
        { cause },
      );
    }
  }

  /** The cached lease envelope, if any. */
  async cachedLease(): Promise<Envelope<LeaseDocument> | null> {
    const bytes = await this.#store.loadState(STATE.lease);
    if (!bytes) return null;
    try {
      return JSON.parse(
        Buffer.from(bytes).toString('utf8'),
      ) as Envelope<LeaseDocument>;
    } catch {
      return null;
    }
  }

  /**
   * Verifies a lease (default: the cached one). Licensing keys are trusted
   * only through the signed TUF target `nexus/licensing-keys.json`, as of the
   * last metadata refresh. Works fully offline from cached keys and the
   * cached lease; with `allowNetwork` (default true) it refreshes the
   * metadata when the key set is older than `metadataMaxAgeMs` (best effort:
   * offline, the last verified set applies) and fetches keys when none are
   * cached or the lease is signed by a key not in the cache.
   *
   * A lease signed only by a key that the signed set no longer lists
   * (revoked) is `invalid` with reason `signing_key_revoked`: its contents
   * cannot be trusted any more. For the cached lease, when the network is
   * allowed, the client renews it once online (`refreshLease`) and reports
   * the renewed lease; if that fails the lease stays `invalid`.
   */
  async verifyLease(
    lease?: unknown,
    at?: Date,
    options: { allowNetwork?: boolean } = {},
  ): Promise<LeaseVerification> {
    let result = await this.#verifyLease(lease, at, options);
    if (
      lease === undefined &&
      result.reason === 'signing_key_revoked' &&
      options.allowNetwork !== false &&
      (await this.#renewRevokedLease())
    )
      result = await this.#verifyLease(undefined, at, { allowNetwork: false });
    if (!result.lease || result.state === 'invalid') return result;
    // C: the signed revocation list reaches the app with its next metadata refresh.
    const revocations = await this.revocations();
    if (revocations?.licences.includes(result.lease.licenceId))
      return {
        state: 'invalid',
        reason: 'licence_revoked',
        lease: result.lease,
      };
    // A8: a clock set back more than 24 h makes cached trust stale: re-check online.
    if (result.state === 'valid' && this.#clockBehind())
      return {
        state: 'refresh_due',
        reason: 'clock_behind',
        lease: result.lease,
      };
    return result;
  }

  async #verifyLease(
    lease: unknown,
    at: Date | undefined,
    options: { allowNetwork?: boolean },
  ): Promise<LeaseVerification> {
    await this.#loadHighWater();
    const trusted = this.#trustedNow();
    const now = at && at > trusted ? at : trusted;
    const envelope = lease ?? (await this.cachedLease());
    if (!envelope) return { state: 'invalid', reason: 'no_lease', lease: null };
    const credentials = await this.loadInstallation();
    if (!credentials)
      return { state: 'invalid', reason: 'not_registered', lease: null };
    const device = await this.#deviceKey(false);
    const expectation = {
      product: this.product,
      installationId: credentials.installationId,
      deviceKeyIds: device
        ? deviceKeyIds(rawPublicKey(createPublicKey(device)))
        : null,
      now,
    };
    let fresh = false;
    if (options.allowNetwork !== false && (await this.#keysStale())) {
      try {
        await this.#refreshMetadata(true);
        fresh = true;
      } catch {
        /* offline or failing: the last verified key set applies */
      }
    }
    let keys = await this.#cachedLicensingKeys();
    let result = keys
      ? evaluateLease(envelope, { ...expectation, keys })
      : null;
    const needsKeys = !result || result.reason === 'bad_signature';
    if (needsKeys && options.allowNetwork !== false && !(fresh && result)) {
      try {
        keys = await this.refreshLicensingKeys();
        result = evaluateLease(envelope, { ...expectation, keys });
      } catch (error) {
        if (!result) {
          if (
            error instanceof NexusVerificationError &&
            error.code !== 'licensing_keys_unavailable'
          )
            throw error;
          return {
            state: 'invalid',
            reason: 'licensing_keys_unavailable',
            lease: null,
          };
        }
      }
    }
    if (!result)
      return {
        state: 'invalid',
        reason: 'licensing_keys_unavailable',
        lease: null,
      };
    if (result.reason === 'bad_signature' && keys)
      return this.#revokedSigner(envelope, keys, result);
    return result;
  }

  /**
   * Classifies a lease that fails signature verification: when every key id
   * it is signed with has left the signed licensing key set (and was listed
   * in it before), the reason is `signing_key_revoked`. Either way the lease
   * stays `invalid`; the reason only tells the app to renew it online.
   */
  async #revokedSigner(
    envelope: unknown,
    keys: readonly TufKey[],
    result: LeaseVerification,
  ): Promise<LeaseVerification> {
    const signatures = (envelope as { signatures?: unknown }).signatures;
    if (!Array.isArray(signatures) || signatures.length === 0) return result;
    const ids = signatures.map((s) =>
      s && typeof (s as { keyid?: unknown }).keyid === 'string'
        ? (s as { keyid: string }).keyid
        : '',
    );
    const current = new Set(keys.map((k) => keyId(k)));
    const dropped = new Set(await this.#droppedLicensingKeys());
    if (ids.some((id) => current.has(id)) || !ids.some((id) => dropped.has(id)))
      return result;
    return { state: 'invalid', reason: 'signing_key_revoked', lease: null };
  }

  /**
   * Renews the cached lease online because its signing key was revoked: at
   * most once per cached lease and client instance. True when a renewed
   * lease was verified and stored.
   */
  async #renewRevokedLease(): Promise<boolean> {
    const bytes = await this.#store.loadState(STATE.lease);
    if (!bytes) return false;
    const id = createHash('sha256').update(bytes).digest('hex');
    if (this.#renewalAttempts.has(id)) return false;
    this.#renewalAttempts.add(id);
    try {
      await this.refreshLease();
      return true;
    } catch {
      return false; // unavailable, refused or not verifiable: the lease stays invalid
    }
  }

  async #acceptLease(raw: unknown): Promise<{
    verification: LeaseVerification;
    lease: Envelope<LeaseDocument>;
  }> {
    const verification = await this.verifyLease(raw, undefined, {
      allowNetwork: true,
    });
    if (verification.lease) {
      const issued = Date.parse(verification.lease.issuedAt);
      if (Number.isFinite(issued)) await this.#observeTime(issued);
    }
    if (verification.state === 'invalid')
      throw new NexusVerificationError(
        'lease_invalid',
        `Nexus returned a lease that failed verification (${verification.reason}).`,
      );
    await this.#store.saveState(STATE.lease, Buffer.from(JSON.stringify(raw)), {
      secret: true,
    });
    return { verification, lease: raw as Envelope<LeaseDocument> };
  }

  /**
   * Activates a licence for this installation. Unless `deviceKey: null`, the
   * lease is bound to an Ed25519 device key (generated and stored on first
   * use, or the given key) with a proof of possession over
   * `nexus-activation:v1:<installationId>:<KEY-UPPERCASE>`.
   */
  async activate(
    licenceKey: string,
    options: { deviceKey?: KeyObject | null } = {},
  ): Promise<ActivationResult> {
    const key = licenceKey.trim();
    if (key.length < 10 || key.length > 64)
      throw new TypeError('The licence key has an invalid length.');
    const credentials = await this.loadInstallation();
    if (!credentials)
      throw new NexusError(
        'not_registered',
        'Register this installation before activating a licence.',
      );
    let devicePublicKey: string | null = null;
    let deviceProof: string | null = null;
    if (options.deviceKey !== null) {
      const device = (await this.#deviceKey(true, options.deviceKey))!;
      devicePublicKey = rawPublicKey(createPublicKey(device)).toString(
        'base64url',
      );
      deviceProof = sign(
        null,
        Buffer.from(
          activationChallenge(credentials.installationId, key),
          'utf8',
        ),
        device,
      ).toString('base64url');
    }
    const raw = readObject(
      'activation',
      await this.#api(
        'POST',
        'api/licensing/v1/activate',
        { licenceKey: key, devicePublicKey, deviceProof },
        { auth: 'required' },
      ),
    );
    const accepted = await this.#acceptLease(raw.lease);
    return {
      ...accepted,
      licence: readObject('activation.licence', raw.licence),
    };
  }

  /** Refreshes the lease online, verifies and caches it. */
  async refreshLease(
    options: { integrity?: InstallationStatusRequest['integrity'] } = {},
  ): Promise<LeaseVerification> {
    const current = await this.cachedLease();
    // Clone detection: Nexus compares the sequence of the lease this copy holds with its own.
    const sequence = (current?.signed as { sequence?: unknown } | undefined)
      ?.sequence;
    const raw = readObject(
      'lease',
      await this.#api(
        'POST',
        'api/licensing/v1/lease',
        {
          licenceId: licenceIdOf(current),
          ...(Number.isInteger(sequence) ? { leaseSequence: sequence } : {}),
          ...(options.integrity ? { integrity: options.integrity } : {}),
        },
        { auth: 'required' },
      ),
    );
    return (await this.#acceptLease(raw.lease)).verification;
  }

  /** Releases the seat and forgets the cached lease. */
  async deactivate(): Promise<void> {
    const current = await this.cachedLease();
    try {
      await this.#api(
        'POST',
        'api/licensing/v1/deactivate',
        { licenceId: licenceIdOf(current) },
        { auth: 'required' },
      );
    } catch (error) {
      // Already released server-side: still forget it locally.
      if (!(error instanceof NexusRequestError && error.status === 404))
        throw error;
    }
    await this.#store.removeState(STATE.lease);
  }
}
