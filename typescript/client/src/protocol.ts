import { NexusProtocolError } from './errors.ts';

/**
 * Protocol v1 shapes, mirrored from docs/PROTOCOL.md. This SDK deliberately
 * does not depend on the server's schema library: it validates responses by
 * hand, exactly as an independent third-party client would.
 */
export interface Platform {
  os: string;
  arch: string;
}

export interface UpdateCheckRequest {
  component: string;
  installedVersion: string | null;
  channel: string;
  platform: Platform;
  updaterVersion?: string | null;
  installedComponents?: Record<string, string>;
  cohortKey?: string | null;
}

export interface ArtifactOffer {
  targetPath: string;
  filename: string;
  length: number;
  sha256: string;
  url: string;
  platform: Platform;
  mediaType: string;
}

export interface ReleaseOffer {
  releaseId: string;
  component: string;
  version: string;
  publishedAt: string;
  security: boolean;
  mandatory: boolean;
  title: string;
  notes: string;
  knownIssues: string;
  installNotes: string;
  rollbackNotes: string;
  artifact: ArtifactOffer;
}

export interface MaintenanceWindow {
  days: number[];
  start: string;
  end: string;
  timezone: string;
}

export interface UpdatePolicy {
  mode: string;
  checkIntervalSeconds: number;
  maintenanceWindows: MaintenanceWindow[];
  maxDeferralDays: number;
  securityBypassesEligibility: boolean;
}

export interface UpdateCheckResponse {
  protocol: 1;
  product: string;
  component: string;
  channel: string;
  checkedAt: string;
  status: 'up_to_date' | 'update_available' | 'blocked';
  installedRevoked: boolean;
  eligibilityExpired: boolean;
  update: {
    release: ReleaseOffer;
    stepping: boolean;
    mandatory: boolean;
    requires: ReleaseOffer[];
  } | null;
  blocked: {
    reason: string;
    detail: string;
    minimumUpdaterVersion?: string;
  } | null;
  policy: UpdatePolicy;
  metadata: { baseUrl: string; rootVersion: number };
}

export interface InstallationRegisterRequest {
  channel: string;
  platform: Platform;
  version: string | null;
  components?: Record<string, string>;
  updaterVersion?: string | null;
}

export interface InstallationCredentials {
  installationId: string;
  token: string;
  cohortKey?: string | null;
  /** Key id of the installation key (licensed products); requests are then signed. */
  keyId?: string | null;
}

/** A7: tree digest of one installed component (see `treeDigest`). */
export interface IntegrityComponent {
  component: string;
  version: string;
  targetPath: string;
  treeDigest: string;
}

export interface InstallationStatusRequest {
  version: string | null;
  channel: string;
  platform: Platform;
  components?: Record<string, string>;
  updaterVersion?: string | null;
  health?: 'healthy' | 'degraded' | 'failing' | 'unknown' | 'tampered';
  /** Integrity attestation (licensed products): component names and digests, never paths. */
  integrity?: { components: IntegrityComponent[] };
}

export type UpdateReportStatus =
  'started' | 'succeeded' | 'failed' | 'rolled_back';

export interface UpdateReport {
  releaseId: string;
  fromVersion: string | null;
  toVersion: string;
  status: UpdateReportStatus;
  errorCode?: string | null;
  errorMessage?: string | null;
  durationMs?: number | null;
  cohortKey?: string | null;
}

export const SLUG = /^[a-z][a-z0-9-]*[a-z0-9]$/;
export const UUID =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const SHA256 = /^[a-f0-9]{64}$/;

/** Activation challenge signed by the device key (must match the server). */
export function activationChallenge(
  installationId: string,
  licenceKey: string,
): string {
  return `nexus-activation:v1:${installationId}:${licenceKey.trim().toUpperCase()}`;
}

class Reader {
  readonly path: string;
  constructor(path: string) {
    this.path = path;
  }
  fail(detail: string): never {
    throw new NexusProtocolError(
      'invalid_response',
      `Invalid Nexus response: ${this.path} ${detail}.`,
    );
  }
  object(value: unknown): Record<string, unknown> {
    if (!value || typeof value !== 'object' || Array.isArray(value))
      this.fail('must be an object');
    return value as Record<string, unknown>;
  }
  at(key: string) {
    return new Reader(`${this.path}.${key}`);
  }
  string(value: unknown, max = 100_000): string {
    if (typeof value !== 'string' || value.length > max)
      this.fail('must be a string');
    return value;
  }
  match(value: unknown, pattern: RegExp, what: string): string {
    const text = this.string(value, 512);
    if (!pattern.test(text)) this.fail(`must be ${what}`);
    return text;
  }
  boolean(value: unknown): boolean {
    if (typeof value !== 'boolean') this.fail('must be a boolean');
    return value;
  }
  integer(value: unknown, min = 0): number {
    if (!Number.isSafeInteger(value) || (value as number) < min)
      this.fail('must be an integer');
    return value as number;
  }
  array<T>(
    value: unknown,
    item: (r: Reader, v: unknown) => T,
    max = 1000,
  ): T[] {
    if (!Array.isArray(value) || value.length > max)
      this.fail('must be an array');
    return value.map((v, i) => item(new Reader(`${this.path}[${i}]`), v));
  }
}

function platform(r: Reader, value: unknown): Platform {
  const o = r.object(value);
  return {
    os: r.at('os').string(o.os, 32),
    arch: r.at('arch').string(o.arch, 32),
  };
}

function artifact(r: Reader, value: unknown): ArtifactOffer {
  const o = r.object(value);
  return {
    targetPath: r.at('targetPath').string(o.targetPath, 512),
    filename: r
      .at('filename')
      .match(
        o.filename,
        /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/,
        'a safe filename',
      ),
    length: r.at('length').integer(o.length),
    sha256: r.at('sha256').match(o.sha256, SHA256, 'a lowercase sha256'),
    url: r.at('url').string(o.url, 4096),
    platform: platform(r.at('platform'), o.platform),
    mediaType: r.at('mediaType').string(o.mediaType, 256),
  };
}

export function parseReleaseOffer(r: Reader, value: unknown): ReleaseOffer {
  const o = r.object(value);
  return {
    releaseId: r.at('releaseId').match(o.releaseId, UUID, 'a UUID'),
    component: r.at('component').match(o.component, SLUG, 'a slug'),
    version: r.at('version').string(o.version, 128),
    publishedAt: r.at('publishedAt').string(o.publishedAt, 64),
    security: r.at('security').boolean(o.security),
    mandatory: r.at('mandatory').boolean(o.mandatory),
    title: r.at('title').string(o.title, 1000),
    notes: r.at('notes').string(o.notes),
    knownIssues: r.at('knownIssues').string(o.knownIssues),
    installNotes: r.at('installNotes').string(o.installNotes),
    rollbackNotes: r.at('rollbackNotes').string(o.rollbackNotes),
    artifact: artifact(r.at('artifact'), o.artifact),
  };
}

function policy(r: Reader, value: unknown): UpdatePolicy {
  const o = r.object(value);
  return {
    mode: r.at('mode').string(o.mode, 64),
    checkIntervalSeconds: r
      .at('checkIntervalSeconds')
      .integer(o.checkIntervalSeconds),
    maintenanceWindows: r.at('maintenanceWindows').array(
      o.maintenanceWindows,
      (w, v) => {
        const m = w.object(v);
        return {
          days: w.at('days').array(m.days, (d, x) => d.integer(x), 7),
          start: w.at('start').string(m.start, 5),
          end: w.at('end').string(m.end, 5),
          timezone: w.at('timezone').string(m.timezone, 64),
        };
      },
      14,
    ),
    maxDeferralDays: r.at('maxDeferralDays').integer(o.maxDeferralDays),
    securityBypassesEligibility: r
      .at('securityBypassesEligibility')
      .boolean(o.securityBypassesEligibility),
  };
}

export function parseUpdateCheckResponse(value: unknown): UpdateCheckResponse {
  const r = new Reader('response');
  const o = r.object(value);
  if (o.protocol !== 1) r.at('protocol').fail('must be 1');
  const status = o.status as UpdateCheckResponse['status'];
  if (
    status !== 'up_to_date' &&
    status !== 'update_available' &&
    status !== 'blocked'
  )
    r.at('status').fail('is not a known status');
  let update: UpdateCheckResponse['update'] = null;
  if (o.update !== null && o.update !== undefined) {
    const u = r.at('update');
    const uo = u.object(o.update);
    update = {
      release: parseReleaseOffer(u.at('release'), uo.release),
      stepping: u.at('stepping').boolean(uo.stepping),
      mandatory: u.at('mandatory').boolean(uo.mandatory),
      requires: u.at('requires').array(uo.requires, parseReleaseOffer, 64),
    };
  }
  let blocked: UpdateCheckResponse['blocked'] = null;
  if (o.blocked !== null && o.blocked !== undefined) {
    const b = r.at('blocked');
    const bo = b.object(o.blocked);
    blocked = {
      reason: b.at('reason').string(bo.reason, 200),
      detail: b.at('detail').string(bo.detail, 2000),
    };
    if (bo.minimumUpdaterVersion !== undefined)
      blocked.minimumUpdaterVersion = b
        .at('minimumUpdaterVersion')
        .string(bo.minimumUpdaterVersion, 128);
  }
  if (status === 'update_available' && !update)
    r.at('update').fail('is required when an update is available');
  if (status === 'blocked' && !blocked)
    r.at('blocked').fail('is required when blocked');
  const metadata = r.at('metadata').object(o.metadata);
  return {
    protocol: 1,
    product: r.at('product').match(o.product, SLUG, 'a slug'),
    component: r.at('component').match(o.component, SLUG, 'a slug'),
    channel: r.at('channel').match(o.channel, SLUG, 'a slug'),
    checkedAt: r.at('checkedAt').string(o.checkedAt, 64),
    status,
    installedRevoked: r.at('installedRevoked').boolean(o.installedRevoked),
    eligibilityExpired: r
      .at('eligibilityExpired')
      .boolean(o.eligibilityExpired),
    update,
    blocked,
    policy: policy(r.at('policy'), o.policy),
    metadata: {
      baseUrl: r.at('metadata.baseUrl').string(metadata.baseUrl, 4096),
      rootVersion: r
        .at('metadata.rootVersion')
        .integer(metadata.rootVersion, 1),
    },
  };
}

export function parseRegisterResponse(value: unknown): InstallationCredentials {
  const r = new Reader('register');
  const o = r.object(value);
  return {
    installationId: r
      .at('installationId')
      .match(o.installationId, UUID, 'a UUID'),
    token: r
      .at('token')
      .match(o.token, /^nxi_[A-Za-z0-9._~-]{8,512}$/, 'an installation token'),
    cohortKey:
      o.cohortKey === null || o.cohortKey === undefined
        ? null
        : r.at('cohortKey').match(o.cohortKey, UUID, 'a UUID'),
    keyId:
      o.keyId === null || o.keyId === undefined
        ? null
        : r.at('keyId').match(o.keyId, SHA256, 'a key id'),
  };
}

export function readObject(
  path: string,
  value: unknown,
): Record<string, unknown> {
  return new Reader(path).object(value);
}
