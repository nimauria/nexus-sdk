import {
  createPrivateKey,
  randomBytes,
  randomUUID,
  sign,
  verify,
} from 'node:crypto';
import {
  createServer,
  type IncomingMessage,
  type Server,
  type ServerResponse,
} from 'node:http';
import type { AddressInfo } from 'node:net';
import {
  InMemorySigner,
  keyId,
  publicKeyObject,
  signDocument,
  tufKeyFromRaw,
  type Envelope,
  type TufKey,
} from '@nimauria/nexus-tuf';
import { compareVersions } from '../../src/versions.ts';
import type { LeaseDocument } from '../../src/lease.ts';
import { responseSigningMessage } from '../../src/lockdown.ts';
import {
  DAY,
  TestRepository,
  sha256,
} from '../../../tuf/test/helpers/repository.ts';

export { DAY, sha256 };

export interface PublishOptions {
  component: string;
  version: string;
  content: Buffer;
  filename?: string;
  channels?: string[];
  platform?: { os: string; arch: string };
  security?: boolean;
  mandatory?: boolean;
  title?: string;
  notes?: string;
  releaseId?: string;
  /** Publish the target but do not offer it via the API (e.g. withdrawn). */
  hidden?: boolean;
  /** Signed tree digest of the installed package (tar.gz packages). */
  treeDigest?: string;
}

export interface FakeRelease {
  releaseId: string;
  component: string;
  version: string;
  filename: string;
  targetPath: string;
  sha256: string;
  length: number;
  channels: string[];
  platform: { os: string; arch: string };
  security: boolean;
  mandatory: boolean;
  title: string;
  notes: string;
  hidden: boolean;
}

interface Installation {
  installationId: string;
  token: string;
  cohortKey: string;
  product: string;
}

interface Activation {
  licenceId: string;
  licenceKey: string;
  deviceKeyId: string | null;
}

export interface Licence {
  licenceId: string;
  product: string;
  type: string;
  status: 'active' | 'suspended' | 'revoked' | 'expired';
}

export interface RecordedRequest {
  method: string;
  path: string;
  headers: IncomingMessage['headers'];
  body: unknown;
}

/**
 * A fake Nexus distribution service over real HTTP. Metadata is produced by
 * the production `@nimauria/nexus-tuf` builders; artifacts are served with
 * Range/ETag support; fault injection simulates outages, interrupted
 * transfers, tampering and a compromised API.
 */
export class FakeNexus {
  readonly product: string;
  readonly repo: TestRepository;
  readonly now: () => Date;
  readonly licensingSigner = InMemorySigner.generate();
  readonly releases: FakeRelease[] = [];
  readonly requests: RecordedRequest[] = [];
  readonly installations = new Map<string, Installation>();
  readonly reports: Record<string, unknown>[] = [];
  readonly statuses: Record<string, unknown>[] = [];
  readonly licences = new Map<string, Licence>();
  readonly activations = new Map<string, Activation>();
  /** Releases revoked/withdrawn (revokeRelease) and signed tree digests, for the verify endpoint. */
  readonly revoked = new Map<string, 'revoked' | 'withdrawn'>();
  readonly treeDigests = new Map<string, string>();
  /** GET /api/distribution/v1/verify answers only when true (the product's public verification switch). */
  publicVerification = true;
  /** The verify endpoint answers 503 (other routes unaffected). */
  verifyUnavailable = false;
  leaseTiming = { refreshMs: 7 * DAY, offlineMs: 30 * DAY };
  /** 'up', 'http503' (every request), 'reset' (destroy connections). */
  mode: 'up' | 'http503' | 'reset' = 'up';
  supportedProtocols = [1];
  /** Rewrites update-check responses (simulates a compromised or buggy API). */
  mutateCheck:
    ((response: Record<string, unknown>) => Record<string, unknown>) | null =
    null;
  /**
   * Signs API responses to requests carrying `Nexus-Request-Nonce` with this
   * key (A5), like a licensed product. Null: responses are unsigned.
   */
  apiSigner: InMemorySigner | null = null;
  readonly #nonces = new WeakMap<ServerResponse, string>();
  /** Redirect API requests to this absolute URL prefix (cross-origin redirect tests). */
  redirectApiTo: string | null = null;
  readonly download = {
    /** Cut the next `failures` downloads after this many body bytes. */
    cutAfterBytes: null as number | null,
    failures: 0,
    ignoreRange: false,
    /** Serve these bytes instead of the stored artifact (tampering). */
    overrideBody: null as Buffer | null,
    etag: null as string | null,
    log: [] as {
      range: string | undefined;
      ifRange: string | undefined;
      status: number;
    }[],
  };
  server!: Server;
  baseUrl = '';

  private constructor(product: string, repo: TestRepository, now: () => Date) {
    this.product = product;
    this.repo = repo;
    this.now = now;
  }

  static async start(
    options: { product?: string; now?: () => Date } = {},
  ): Promise<FakeNexus> {
    const now = options.now ?? (() => new Date());
    const repo = await TestRepository.create({ now, snapshotHashes: true });
    const fake = new FakeNexus(options.product ?? 'studio-lite', repo, now);
    fake.server = createServer((req, res) => {
      fake.#handle(req, res).catch((error: unknown) => {
        if (!res.headersSent)
          fake.#json(res, 500, {
            error: { code: 'internal', message: String(error) },
          });
        else res.destroy();
      });
    });
    await new Promise<void>((resolve) =>
      fake.server.listen(0, '127.0.0.1', resolve),
    );
    fake.baseUrl = `http://127.0.0.1:${(fake.server.address() as AddressInfo).port}`;
    return fake;
  }

  async close() {
    this.server.closeAllConnections();
    await new Promise<void>((resolve) => this.server.close(() => resolve()));
  }

  bootstrapRoot(): Buffer {
    return this.repo.bootstrapRoot();
  }

  async publishRelease(options: PublishOptions): Promise<FakeRelease> {
    const filename =
      options.filename ?? `${this.product}-${options.version}.tar.gz`;
    const release: FakeRelease = {
      releaseId: options.releaseId ?? randomUUID(),
      component: options.component,
      version: options.version,
      filename,
      targetPath: `${options.component}/${options.version}/${filename}`,
      sha256: sha256(options.content),
      length: options.content.length,
      channels: options.channels ?? ['stable'],
      platform: options.platform ?? { os: 'linux', arch: 'x64' },
      security: options.security ?? false,
      mandatory: options.mandatory ?? false,
      title: options.title ?? `${options.component} ${options.version}`,
      notes:
        options.notes ??
        `Release notes for ${options.version}.\n- Fixes\n- Improvements`,
      hidden: options.hidden ?? false,
    };
    this.repo.addTarget(release.targetPath, options.content, {
      nexus: {
        releaseId: release.releaseId,
        component: release.component,
        version: release.version,
        channels: release.channels,
        platform: release.platform,
        kind: 'package',
        security: release.security,
        ...(options.treeDigest ? { treeDigest: options.treeDigest } : {}),
      },
    });
    await this.repo.publish();
    this.releases.push(release);
    if (options.treeDigest)
      this.treeDigests.set(release.releaseId, options.treeDigest);
    return release;
  }

  /**
   * Revokes or withdraws a release the way the server does: its target leaves
   * the signed metadata, and the verify endpoint (when public verification is
   * on) reports its hashes as revoked.
   */
  async revokeRelease(
    release: FakeRelease,
    status: 'revoked' | 'withdrawn' = 'revoked',
  ) {
    delete this.repo.targets[release.targetPath];
    await this.repo.publish();
    this.revoked.set(release.releaseId, status);
  }

  async publishLicensingKeys(
    keys: TufKey[] = [this.licensingSigner.publicKey],
  ) {
    this.repo.addTarget('nexus/licensing-keys.json', JSON.stringify({ keys }));
    await this.repo.publish();
  }

  /** Publishes the signed protection document `nexus/api-keys.json` (lockdown). */
  async publishApiKeys(keys: TufKey[], version: number) {
    this.repo.addTarget(
      'nexus/api-keys.json',
      JSON.stringify({
        _type: 'nexus-api-keys',
        version,
        product: this.product,
        keys,
      }),
      { nexus: { kind: 'protection', document: 'api-keys', version } },
    );
    await this.repo.publish();
  }

  addLicence(licenceKey: string, licence: Partial<Licence> = {}): Licence {
    const record: Licence = {
      licenceId: randomUUID(),
      product: this.product,
      type: 'perpetual',
      status: 'active',
      ...licence,
    };
    this.licences.set(licenceKey.toUpperCase(), record);
    return record;
  }

  /** Issues a lease directly (for verification tests). */
  async issueLease(
    installationId: string,
    overrides: Partial<LeaseDocument> = {},
    signer: InMemorySigner = this.licensingSigner,
  ): Promise<Envelope<LeaseDocument>> {
    const now = this.now().getTime();
    const lease: LeaseDocument = {
      _type: 'nexus-licence-lease',
      spec: 1,
      leaseId: randomUUID(),
      licenceId: randomUUID(),
      product: this.product,
      installationId,
      deviceKeyId: null,
      licenceType: 'perpetual',
      status: 'active',
      features: [],
      channels: null,
      issuedAt: new Date(now).toISOString(),
      refreshAfter: new Date(now + this.leaseTiming.refreshMs).toISOString(),
      validUntil: new Date(now + this.leaseTiming.offlineMs).toISOString(),
      licenceExpiresAt: null,
      updateEligibleUntil: null,
      supportUntil: null,
      ...overrides,
    };
    return signDocument(
      lease as unknown as LeaseDocument & {
        _type: string;
        [key: string]: unknown;
      },
      signer,
    ) as Promise<Envelope<LeaseDocument>>;
  }

  #json(res: ServerResponse, status: number, body: unknown) {
    const data = Buffer.from(JSON.stringify(body));
    const headers: Record<string, string | number> = {
      'Content-Type': 'application/json',
      'Content-Length': data.length,
      'X-Request-Id': randomUUID(),
    };
    const nonce = this.#nonces.get(res);
    if (this.apiSigner && nonce) {
      const ts = Math.floor(this.now().getTime() / 1000);
      const key = createPrivateKey({
        key: this.apiSigner.exportPkcs8(),
        format: 'der',
        type: 'pkcs8',
      });
      const sig = sign(
        null,
        Buffer.from(responseSigningMessage(status, nonce, ts, data), 'utf8'),
        key,
      ).toString('base64url');
      headers['Nexus-Response-Signature'] =
        `keyid=${this.apiSigner.keyid},ts=${ts},sig=${sig}`;
    }
    res.writeHead(status, headers);
    res.end(data);
  }

  #error(
    res: ServerResponse,
    status: number,
    code: string,
    message = code,
    details?: Record<string, unknown>,
  ) {
    // Same envelope as the real server: { error: { code, message, requestId, details? } }.
    this.#json(res, status, {
      error: {
        code,
        message,
        requestId: randomUUID(),
        ...(details ? { details } : {}),
      },
    });
  }

  #auth(req: IncomingMessage): Installation | null {
    const match = /^Bearer (nxi_([0-9a-f-]{36})\.[A-Za-z0-9_-]+)$/.exec(
      req.headers.authorization ?? '',
    );
    if (!match) return null;
    const installation = this.installations.get(match[2]!);
    return installation && installation.token === match[1]
      ? installation
      : null;
  }

  async #body(req: IncomingMessage): Promise<Record<string, unknown>> {
    const chunks: Buffer[] = [];
    for await (const chunk of req) chunks.push(chunk as Buffer);
    if (chunks.length === 0) return {};
    return JSON.parse(Buffer.concat(chunks).toString('utf8')) as Record<
      string,
      unknown
    >;
  }

  #offer(release: FakeRelease) {
    return {
      releaseId: release.releaseId,
      component: release.component,
      version: release.version,
      publishedAt: this.now().toISOString(),
      security: release.security,
      mandatory: release.mandatory,
      title: release.title,
      notes: release.notes,
      knownIssues: '',
      installNotes: 'Back up first.',
      rollbackNotes: 'The previous version is kept.',
      artifact: {
        targetPath: release.targetPath,
        filename: release.filename,
        length: release.length,
        sha256: release.sha256,
        url: `/downloads/v1/${this.product}/${release.sha256}/${release.filename}`,
        platform: release.platform,
        mediaType: 'application/gzip',
      },
    };
  }

  /** The offer JSON for a published release (useful for crafting compromised responses). */
  offerFor(release: FakeRelease) {
    return this.#offer(release);
  }

  async #lease(installation: Installation, activation: Activation) {
    const licence = [...this.licences.values()].find(
      (l) => l.licenceId === activation.licenceId,
    )!;
    return this.issueLease(installation.installationId, {
      licenceId: licence.licenceId,
      deviceKeyId: activation.deviceKeyId,
      licenceType: licence.type,
      status: licence.status,
    });
  }

  async #handle(req: IncomingMessage, res: ServerResponse) {
    const url = new URL(req.url ?? '/', 'http://fake');
    const path = url.pathname;
    const body = req.method === 'POST' ? await this.#body(req) : null;
    const nonce = req.headers['nexus-request-nonce'];
    if (typeof nonce === 'string') this.#nonces.set(res, nonce);
    this.requests.push({
      method: req.method ?? 'GET',
      path,
      headers: req.headers,
      body,
    });
    if (this.mode === 'reset') {
      req.socket.destroy();
      return;
    }
    if (this.mode === 'http503')
      return this.#error(res, 503, 'unavailable', 'Maintenance');

    if (path.startsWith('/api/')) {
      if (this.redirectApiTo) {
        res.writeHead(307, { Location: `${this.redirectApiTo}${path}` }).end();
        return;
      }
      const protocol = Number(req.headers['nexus-protocol']);
      if (!this.supportedProtocols.includes(protocol))
        return this.#error(
          res,
          400,
          'unsupported_protocol',
          'Unsupported protocol.',
          { supported: this.supportedProtocols },
        );
    }

    let match =
      /^\/api\/distribution\/v1\/products\/([a-z0-9-]+)\/tuf\/([^/]+)$/.exec(
        path,
      );
    if (match && req.method === 'GET') {
      if (match[1] !== this.product) return this.#error(res, 404, 'not_found');
      const file = this.repo.metadataFile(match[2]!);
      if (!file) return this.#error(res, 404, 'not_found');
      res
        .writeHead(200, {
          'Content-Type': 'application/json',
          'Content-Length': file.length,
        })
        .end(file);
      return;
    }

    match = /^\/api\/distribution\/v1\/verify\/([a-f0-9]{64})$/.exec(path);
    if (match && req.method === 'GET') {
      if (this.verifyUnavailable)
        return this.#error(res, 503, 'unavailable', 'Maintenance');
      const hash = match[1]!;
      const scoped = url.searchParams.get('product');
      const enabled =
        this.publicVerification && (!scoped || scoped === this.product);
      const describe = (r: FakeRelease, releaseStatus: string) => ({
        product: this.product,
        productName: this.product,
        component: r.component,
        version: r.version,
        channels: r.channels,
        platform: r.platform,
        filename: r.filename,
        targetPath: r.targetPath,
        kind: 'package',
        matchedBy: r.sha256 === hash ? 'sha256' : 'treeDigest',
        releaseStatus,
      });
      const hits = enabled
        ? this.releases.filter(
            (r) =>
              r.sha256 === hash || this.treeDigests.get(r.releaseId) === hash,
          )
        : [];
      const live = hits.filter((r) => !this.revoked.has(r.releaseId));
      const gone = hits.filter((r) => this.revoked.has(r.releaseId));
      return this.#json(res, 200, {
        sha256: hash,
        status: live.length ? 'official' : gone.length ? 'revoked' : 'unknown',
        checkedAt: this.now().toISOString(),
        matches: live.length
          ? live.map((r) => describe(r, 'published'))
          : gone.map((r) => describe(r, this.revoked.get(r.releaseId)!)),
        metadata: [],
      });
    }

    match =
      /^\/api\/distribution\/v1\/products\/([a-z0-9-]+)\/updates\/check$/.exec(
        path,
      );
    if (match && req.method === 'POST') {
      if (match[1] !== this.product)
        return this.#error(res, 404, 'product_not_found');
      const request = body as {
        component: string;
        channel: string;
        installedVersion: string | null;
        platform: { os: string; arch: string };
      };
      const candidates = this.releases
        .filter(
          (r) =>
            !r.hidden &&
            r.component === request.component &&
            r.channels.includes(request.channel) &&
            (r.platform.os === 'any' ||
              r.platform.os === request.platform.os) &&
            (r.platform.arch === 'any' ||
              r.platform.arch === request.platform.arch),
        )
        .sort((a, b) => compareVersions(b.version, a.version));
      const best = candidates[0];
      const available =
        best &&
        (request.installedVersion === null ||
          compareVersions(best.version, request.installedVersion) > 0);
      let response: Record<string, unknown> = {
        protocol: 1,
        product: this.product,
        component: request.component,
        channel: request.channel,
        checkedAt: this.now().toISOString(),
        status: available ? 'update_available' : 'up_to_date',
        installedRevoked: false,
        eligibilityExpired: false,
        update: available
          ? {
              release: this.#offer(best),
              stepping: false,
              mandatory: best.mandatory,
              requires: [],
            }
          : null,
        blocked: null,
        policy: {
          mode: 'approval',
          checkIntervalSeconds: 21600,
          maintenanceWindows: [],
          maxDeferralDays: 30,
          securityBypassesEligibility: true,
        },
        metadata: {
          baseUrl: `${this.baseUrl}/api/distribution/v1/products/${this.product}/tuf/`,
          rootVersion: this.repo.version.root,
        },
      };
      if (this.mutateCheck) response = this.mutateCheck(response);
      return this.#json(res, 200, response);
    }

    match =
      /^\/downloads\/v1\/([a-z0-9-]+)\/([0-9a-f]{64})\/([A-Za-z0-9][A-Za-z0-9._-]*)$/.exec(
        path,
      );
    if (match && req.method === 'GET') {
      const stored = this.repo.blobs.get(match[2]!);
      if (match[1] !== this.product || !stored)
        return this.#error(res, 404, 'not_found');
      const blob = this.download.overrideBody ?? stored;
      const etag = this.download.etag ?? `"${match[2]}"`;
      const range = req.headers.range;
      const ifRange = req.headers['if-range'] as string | undefined;
      let start = 0;
      let status = 200;
      const rangeMatch = /^bytes=(\d+)-$/.exec(range ?? '');
      if (
        rangeMatch &&
        !this.download.ignoreRange &&
        (ifRange === undefined || ifRange === etag)
      ) {
        start = Number(rangeMatch[1]);
        if (start >= blob.length) {
          this.download.log.push({ range, ifRange, status: 416 });
          res
            .writeHead(416, { 'Content-Range': `bytes */${blob.length}` })
            .end();
          return;
        }
        status = 206;
      }
      this.download.log.push({ range, ifRange, status });
      const slice = blob.subarray(start);
      const headers: Record<string, string | number> = {
        'Content-Type': 'application/octet-stream',
        'Content-Length': slice.length,
        ETag: etag,
        'Accept-Ranges': 'bytes',
      };
      if (status === 206)
        headers['Content-Range'] =
          `bytes ${start}-${blob.length - 1}/${blob.length}`;
      res.writeHead(status, headers);
      if (this.download.cutAfterBytes !== null && this.download.failures > 0) {
        this.download.failures--;
        res.write(slice.subarray(0, this.download.cutAfterBytes), () => {
          setTimeout(() => res.socket?.destroy(), 20);
        });
        return;
      }
      res.end(slice);
      return;
    }

    if (path === '/api/installations/v1/register' && req.method === 'POST') {
      const installationId = randomUUID();
      const installation: Installation = {
        installationId,
        token: `nxi_${installationId}.${randomBytes(24).toString('base64url')}`,
        cohortKey: randomUUID(),
        product: String(body?.product),
      };
      this.installations.set(installationId, installation);
      return this.#json(res, 200, {
        installationId,
        token: installation.token,
        cohortKey: installation.cohortKey,
      });
    }

    if (path === '/api/installations/v1/status' && req.method === 'POST') {
      const installation = this.#auth(req);
      if (!installation) return this.#error(res, 401, 'unauthorized');
      this.statuses.push({
        installationId: installation.installationId,
        ...body,
      });
      return this.#json(res, 200, { ok: true });
    }

    if (path === '/api/installations/v1/reports' && req.method === 'POST') {
      this.reports.push({
        installationId: this.#auth(req)?.installationId ?? null,
        ...body,
      });
      return this.#json(res, 202, { accepted: true });
    }

    if (path.startsWith('/api/licensing/v1/') && req.method === 'POST') {
      const installation = this.#auth(req);
      if (!installation) return this.#error(res, 401, 'unauthorized');
      if (path === '/api/licensing/v1/activate') {
        const key = String(body?.licenceKey ?? '')
          .trim()
          .toUpperCase();
        const licence = this.licences.get(key);
        if (!licence || licence.product !== this.product)
          return this.#error(res, 404, 'licence_not_found');
        let deviceKeyId: string | null = null;
        if (body?.devicePublicKey) {
          const raw = Buffer.from(String(body.devicePublicKey), 'base64url');
          const proof = Buffer.from(
            String(body.deviceProof ?? ''),
            'base64url',
          );
          const key32: TufKey = tufKeyFromRaw(raw);
          const challenge = Buffer.from(
            `nexus-activation:v1:${installation.installationId}:${key}`,
            'utf8',
          );
          if (
            proof.length !== 64 ||
            !verify(null, challenge, publicKeyObject(key32), proof)
          )
            return this.#error(res, 400, 'invalid_device_proof');
          deviceKeyId = keyId(key32);
        }
        const activation = {
          licenceId: licence.licenceId,
          licenceKey: key,
          deviceKeyId,
        };
        this.activations.set(installation.installationId, activation);
        return this.#json(res, 200, {
          lease: await this.#lease(installation, activation),
          licence: {
            licenceId: licence.licenceId,
            type: licence.type,
            status: licence.status,
          },
        });
      }
      const activation = this.activations.get(installation.installationId);
      if (!activation) return this.#error(res, 404, 'not_activated');
      if (path === '/api/licensing/v1/lease')
        return this.#json(res, 200, {
          lease: await this.#lease(installation, activation),
        });
      if (path === '/api/licensing/v1/deactivate') {
        this.activations.delete(installation.installationId);
        return this.#json(res, 200, { ok: true });
      }
    }
    return this.#error(res, 404, 'not_found');
  }
}
