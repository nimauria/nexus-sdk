import { lstat, readdir } from 'node:fs/promises';
import { join } from 'node:path';
import type { TargetFile, TargetsMetadata } from '@nimauria/nexus-tuf';
import { sha256File } from './files.ts';
import { treeDigest } from './lockdown.ts';
import type { Platform } from './protocol.ts';

/**
 * Official build verification on the client (`NexusClient.verifyInstallation`).
 *
 * Installed files (or a given file) are hashed and compared with the signed
 * TUF targets this client has verified: `official` means the bytes, or the
 * installed tree of a tar.gz package, are exactly those of a target in the
 * current signed metadata. No new trust path: the targets come from the same
 * TUF workflow that gates updates. `evaluateInstallation` is the pure core;
 * the C++ SDK implements the same rules (interop vectors:
 * fixtures/interop/verification/cases.json).
 *
 * This is NOT DRM and not tamper-proofing. A modified binary can skip or fake
 * this check; it detects accidental corruption and third-party repackaging,
 * and lets a genuine, unmodified client show that it is genuine.
 */
export type InstallationVerificationStatus =
  'official' | 'modified' | 'unknown' | 'revoked';

export type FileVerificationStatus =
  | InstallationVerificationStatus
  /** In the authenticated baseline but not on disk (directory checks). */
  | 'missing'
  /** On disk but not in the authenticated baseline (directory checks). */
  | 'added';

export interface FileVerification {
  /** `file`: one of `files`; `tree`: a file under `directory`. */
  source: 'file' | 'tree';
  /** The path given (files) or the path relative to the directory, with pathPrefix (tree). */
  path: string;
  length: number | null;
  sha256: string | null;
  status: FileVerificationStatus;
  /** The signed target it matched (or was expected to match). */
  targetPath: string | null;
  reason: string;
}

export interface TreeVerification {
  directory: string;
  status: InstallationVerificationStatus;
  /** Signed tree digest of the expected (or matched) package target; null when none. */
  expected: string | null;
  actual: string;
  files: number;
  /** `authenticated`: the baseline's tree digest equals the signed one, so per-file detail is trustworthy. */
  baseline: 'authenticated' | 'rejected' | 'none';
}

export interface InstallationVerification {
  status: InstallationVerificationStatus;
  reason: string;
  checkedAt: string;
  metadata: {
    targetsVersion: number;
    expires: string;
    /** Refreshed from Nexus for this check (false: last verified metadata, offline). */
    refreshed: boolean;
    expired: boolean;
  };
  /** The release the files matched, or the expected one. */
  release: {
    component: string;
    version: string;
    targetPath: string;
    platform: Platform | null;
  } | null;
  tree: TreeVerification | null;
  files: FileVerification[];
  /**
   * Revocation lookup for hashes that are not in the current targets
   * (`GET /api/distribution/v1/verify/{sha256}`): `checked` (Nexus answered;
   * it reports revocations only for products with public verification on),
   * `unavailable` (Nexus did not answer), `skipped` (offline, disabled, or
   * nothing to look up).
   */
  revocation: 'checked' | 'unavailable' | 'skipped';
}

export interface VerifyInstallationOptions {
  /** Individual files (installers, single-file binaries): each is compared with the signed targets by length and SHA-256. */
  files?: string[];
  /** An installed tar.gz package (the program directory): compared with the package target's signed `treeDigest`. */
  directory?: string;
  /**
   * Prefix added to every path under `directory`, so paths match the archive
   * members (e.g. `studio-1.2.0/` when installed with `stripComponents: 1`).
   */
  pathPrefix?: string;
  /**
   * For `directory`: a file list (`installedTree().files`, e.g. recorded right
   * after a verified install). It is used only if its tree digest equals the
   * signed one; then a modified tree reports which files changed.
   */
  baseline?: { path: string; sha256: string }[];
  /** Expected release. Narrows matching and lets a mismatch be reported as `modified` instead of `unknown`. */
  component?: string;
  version?: string;
  platform?: Platform;
  /** Use the last verified metadata without contacting Nexus: no refresh, no revocation lookup. */
  offline?: boolean;
  /**
   * Ask Nexus whether hashes that are not in the current targets belong to a
   * revoked or withdrawn release (default true when online). Needs public
   * verification enabled for the product. The answer can only turn a result
   * into `revoked`; it never makes anything `official`.
   */
  checkRevocation?: boolean;
}

export interface InstalledTree {
  files: { path: string; sha256: string; length: number }[];
  treeDigest: string;
}

const MAX_TREE_FILES = 200_000;

/**
 * Hashes every regular file under `directory` (symbolic links and special
 * files are not followed and not included), paths relative to it with `/`
 * separators and `pathPrefix` prepended: the input of `treeDigest()`.
 */
export async function installedTree(
  directory: string,
  options: { pathPrefix?: string } = {},
): Promise<InstalledTree> {
  const prefix = options.pathPrefix ?? '';
  const files: InstalledTree['files'] = [];
  const walk = async (dir: string, rel: string) => {
    const entries = await readdir(dir, { withFileTypes: true });
    entries.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
    for (const entry of entries) {
      const path = join(dir, entry.name);
      const relative = rel ? `${rel}/${entry.name}` : entry.name;
      if (entry.isDirectory()) await walk(path, relative);
      else if (entry.isFile()) {
        if (files.length >= MAX_TREE_FILES)
          throw new RangeError(
            `More than ${MAX_TREE_FILES} files under ${directory}.`,
          );
        const { length, sha256 } = await sha256File(path);
        files.push({ path: prefix + relative, sha256, length });
      }
    }
  };
  if (!(await lstat(directory)).isDirectory())
    throw new TypeError(`${directory} is not a directory.`);
  await walk(directory, '');
  files.sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));
  return { files, treeDigest: treeDigest(files) };
}

// ---------------------------------------------------------------- evaluation

interface ReleaseTarget {
  path: string;
  filename: string;
  target: TargetFile;
  component: string;
  version: string;
  platform: Platform | null;
  treeDigest: string | null;
}

/** Release targets of verified targets metadata (reserved nexus/* documents excluded). */
function releaseTargets(targets: TargetsMetadata): ReleaseTarget[] {
  const out: ReleaseTarget[] = [];
  for (const [path, target] of Object.entries(targets.targets)) {
    const nexus = (
      target.custom as { nexus?: Record<string, unknown> } | undefined
    )?.nexus;
    if (!nexus || typeof nexus.releaseId !== 'string') continue;
    out.push({
      path,
      filename: path.slice(path.lastIndexOf('/') + 1),
      target,
      component: String(nexus.component),
      version: String(nexus.version),
      platform: (nexus.platform as Platform | undefined) ?? null,
      treeDigest:
        typeof nexus.treeDigest === 'string' ? nexus.treeDigest : null,
    });
  }
  return out.sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));
}

const RANK: Record<InstallationVerificationStatus, number> = {
  official: 0,
  unknown: 1,
  modified: 2,
  revoked: 3,
};

function worst(
  statuses: InstallationVerificationStatus[],
): InstallationVerificationStatus {
  return statuses.reduce<InstallationVerificationStatus>(
    (a, b) => (RANK[b] > RANK[a] ? b : a),
    'official',
  );
}

function matchesExpected(
  t: ReleaseTarget,
  o: VerifyInstallationOptions,
): boolean {
  if (o.component && t.component !== o.component) return false;
  if (o.version && t.version !== o.version) return false;
  if (
    o.platform &&
    t.platform &&
    (t.platform.os !== o.platform.os || t.platform.arch !== o.platform.arch)
  )
    return false;
  return true;
}

/** Last path segment, for `/` and `\` alike (the same on every OS). */
const fileName = (path: string) =>
  path.slice(Math.max(path.lastIndexOf('/'), path.lastIndexOf('\\')) + 1);

/** A release Nexus reported as revoked or withdrawn, by the hash that was looked up. */
export interface RevokedHash {
  component: string;
  version: string;
  targetPath: string | null;
  releaseStatus: 'revoked' | 'withdrawn';
}

export interface EvaluationInput {
  /** Hashed `files` (in order). */
  files: { path: string; length: number; sha256: string }[];
  /** The hashed installed tree of `directory`. */
  tree: (InstalledTree & { directory: string }) | null;
}

export interface EvaluationContext {
  now: Date;
  refreshed: boolean;
  /** Answers of the revocation lookup, by hash. */
  revoked?: ReadonlyMap<string, RevokedHash>;
  revocation?: InstallationVerification['revocation'];
}

const revokedReason = (r: RevokedHash) =>
  `Nexus reports ${r.component} ${r.version} as ${r.releaseStatus}.`;

/**
 * The verification rules (pure). Files: `official` when length and sha256
 * equal a release target's (restricted to the expected component/version/
 * platform when given); `modified` when a component and version are given
 * and a target of that release has the same file name; `revoked` when the
 * revocation lookup reported the hash; otherwise `unknown`. Tree: `official`
 * when the tree digest equals a package target's signed `treeDigest`;
 * `modified` when an expected release's package exists; per-file detail from
 * an authenticated baseline. The overall status is the worst of all
 * (revoked > modified > unknown > official); expired metadata never yields
 * `official`.
 */
export function evaluateInstallation(
  targets: TargetsMetadata,
  input: EvaluationInput,
  options: VerifyInstallationOptions,
  context: EvaluationContext,
): InstallationVerification {
  const signed = releaseTargets(targets);
  const candidates = signed.filter((t) => matchesExpected(t, options));
  const revoked = context.revoked ?? new Map<string, RevokedHash>();
  const expectRelease = !!(options.component && options.version);

  const files: FileVerification[] = input.files.map((file) => {
    const base = { source: 'file' as const, ...file };
    const hit = candidates.find(
      (t) =>
        t.target.length === file.length &&
        t.target.hashes.sha256 === file.sha256,
    );
    if (hit)
      return {
        ...base,
        status: 'official',
        targetPath: hit.path,
        reason: `Identical to the signed target ${hit.path}.`,
      };
    const gone = revoked.get(file.sha256);
    if (gone)
      return {
        ...base,
        status: 'revoked',
        targetPath: gone.targetPath,
        reason: revokedReason(gone),
      };
    const expected = expectRelease
      ? candidates.find((t) => t.filename === fileName(file.path))
      : undefined;
    if (expected)
      return {
        ...base,
        status: 'modified',
        targetPath: expected.path,
        reason: `Differs from the signed target ${expected.path} (${expected.target.length} bytes, sha256 ${expected.target.hashes.sha256}).`,
      };
    return {
      ...base,
      status: 'unknown',
      targetPath: null,
      reason: 'Not a file of any release in the signed metadata.',
    };
  });

  let tree: TreeVerification | null = null;
  let treeTarget: ReleaseTarget | undefined;
  if (input.tree) {
    const installed = input.tree;
    const packages = candidates.filter((t) => t.treeDigest);
    const hit = packages.find((t) => t.treeDigest === installed.treeDigest);
    treeTarget = hit ?? (expectRelease ? packages[0] : undefined);
    const baseline = !options.baseline
      ? 'none'
      : treeTarget && treeDigest(options.baseline) === treeTarget.treeDigest
        ? 'authenticated'
        : 'rejected';
    const gone = hit ? undefined : revoked.get(installed.treeDigest);
    const status: InstallationVerificationStatus = hit
      ? 'official'
      : gone
        ? 'revoked'
        : treeTarget
          ? 'modified'
          : 'unknown';
    tree = {
      directory: installed.directory,
      status,
      expected: treeTarget?.treeDigest ?? null,
      actual: installed.treeDigest,
      files: installed.files.length,
      baseline,
    };
    if (status === 'modified' && baseline === 'authenticated')
      files.push(...diffTree(installed.files, options.baseline!));
    else
      for (const f of installed.files)
        files.push({
          source: 'tree',
          ...f,
          status: status === 'modified' ? 'unknown' : status,
          targetPath: hit?.path ?? gone?.targetPath ?? null,
          reason:
            status === 'official'
              ? `Part of the signed package ${hit!.path}.`
              : status === 'revoked'
                ? revokedReason(gone!)
                : status === 'modified'
                  ? 'The installed tree differs from the signed tree digest; without an authenticated baseline the changed files cannot be identified.'
                  : 'No signed package has this installed tree.',
        });
  }

  const statuses = files
    .filter((f) => f.source === 'file')
    .map((f) => f.status as InstallationVerificationStatus);
  if (tree) statuses.push(tree.status);
  let status = worst(statuses);
  const expired = context.now.getTime() >= Date.parse(targets.expires);
  let reason =
    status === 'official'
      ? 'Every file matches the signed metadata.'
      : status === 'revoked'
        ? 'The files belong to a release Nexus has revoked or withdrawn.'
        : status === 'modified'
          ? 'The files differ from the signed release.'
          : 'The files do not match any release in the signed metadata.';
  if (expired && status === 'official') {
    status = 'unknown';
    reason =
      'The files match the last verified metadata, but it has expired: verify online to confirm.';
  }
  const matched =
    treeTarget ??
    signed.find((t) => files.some((f) => f.targetPath === t.path));
  return {
    status,
    reason,
    checkedAt: context.now.toISOString(),
    metadata: {
      targetsVersion: targets.version,
      expires: targets.expires,
      refreshed: context.refreshed,
      expired,
    },
    release: matched
      ? {
          component: matched.component,
          version: matched.version,
          targetPath: matched.path,
          platform: matched.platform,
        }
      : null,
    tree,
    files,
    revocation: context.revocation ?? 'skipped',
  };
}

/** Hashes worth a revocation lookup: non-official files, and the tree digest of a non-official tree. */
export function revocationLookups(result: InstallationVerification): string[] {
  const hashes = new Set<string>();
  if (result.tree && result.tree.status !== 'official')
    hashes.add(result.tree.actual);
  for (const f of result.files)
    if (f.source === 'file' && f.status !== 'official' && f.sha256)
      hashes.add(f.sha256);
  return [...hashes];
}

/** Per-file detail of a modified tree from an authenticated baseline. */
function diffTree(
  actual: InstalledTree['files'],
  baseline: { path: string; sha256: string }[],
): FileVerification[] {
  const expected = new Map(
    baseline.map((f) => [f.path, f.sha256.toLowerCase()]),
  );
  const seen = new Set<string>();
  const out: FileVerification[] = [];
  for (const f of actual) {
    seen.add(f.path);
    const want = expected.get(f.path);
    out.push({
      source: 'tree',
      path: f.path,
      length: f.length,
      sha256: f.sha256,
      targetPath: null,
      ...(want === undefined
        ? {
            status: 'added' as const,
            reason: 'Not part of the signed package.',
          }
        : want === f.sha256
          ? {
              status: 'official' as const,
              reason: 'Matches the signed package.',
            }
          : {
              status: 'modified' as const,
              reason: `Differs from the signed package (expected sha256 ${want}).`,
            }),
    });
  }
  for (const [path] of [...expected].sort(([a], [b]) =>
    a < b ? -1 : a > b ? 1 : 0,
  ))
    if (!seen.has(path))
      out.push({
        source: 'tree',
        path,
        length: null,
        sha256: null,
        status: 'missing',
        targetPath: null,
        reason: 'Part of the signed package but missing.',
      });
  return out;
}
