import { randomBytes } from 'node:crypto';
import {
  copyFile,
  lstat,
  mkdir,
  open,
  readdir,
  readFile,
  rename,
  rm,
} from 'node:fs/promises';
import { basename, dirname, join } from 'node:path';
import { TufError, verifyTarget } from '@nimauria/nexus-tuf';
import type { VerifiedRelease } from './client.ts';
import { NexusError, NexusVerificationError } from './errors.ts';
import { sha256File } from './files.ts';
import type { UpdateReport } from './protocol.ts';
import { syncDirectory, writeFileAtomic } from './store.ts';
import {
  UnsafeArchiveError,
  defaultExtractLimits,
  detectPackageFormat,
  extractTarGz,
  safeSegments,
  type ExtractLimits,
} from './tar.ts';

export type InstallStage =
  | 'verifying'
  | 'backing-up'
  | 'staging'
  | 'migrating'
  | 'installing'
  | 'activating'
  | 'health-checking'
  | 'rolling-back'
  | 'succeeded'
  | 'failed'
  | 'rolled_back';

export interface InstallContext {
  installDir: string;
  fromVersion: string | null;
  toVersion: string;
  releaseId: string;
}

/**
 * Product-specific steps. The installer only manages the program directory;
 * user data (content, media, databases, configuration outside the program
 * directory) is the product's responsibility through `backup`/`restore`/`migrate`.
 */
export interface InstallerHooks<B = unknown> {
  /** Back up user data before anything changes. The returned handle is passed to `restore`/`migrate`. */
  backup?(context: InstallContext): Promise<B>;
  /** Restore the backup after a failure that may have changed data (migration or a failed new version). */
  restore?(context: InstallContext & { backup: B }): Promise<void>;
  /** Migrate data for the new version. Runs against the staged (not yet active) program directory. */
  migrate?(
    context: InstallContext & { stagingDir: string; backup: B | undefined },
  ): Promise<void>;
  /** Start/restart the program from `installDir` (after the swap, and again after a rollback). */
  activate?(context: {
    installDir: string;
    version: string | null;
    rollback: boolean;
  }): Promise<void>;
  /** Confirm the new version works. Return false or throw to roll back. */
  healthCheck(context: {
    installDir: string;
    version: string;
  }): Promise<boolean | void>;
}

export interface UpdateInstallerOptions<B = unknown> {
  /** The program directory that is replaced as a whole, e.g. `/opt/product/app`. */
  installDir: string;
  hooks: InstallerHooks<B>;
  /** Leading path components to drop from archive entries (e.g. 1 for `product-1.2.3/...`). */
  stripComponents?: number;
  limits?: Partial<ExtractLimits>;
  /** Relative paths copied from the current program directory into the new one (e.g. local config). */
  preservePaths?: string[];
  /** Receives started/succeeded/failed/rolled_back reports, e.g. a `NexusClient`. Failures are ignored. */
  reporter?: { reportUpdate(report: UpdateReport): Promise<void> } | null;
  onStage?: (stage: InstallStage, message: string) => void;
}

export interface InstallRequest {
  offer: VerifiedRelease;
  /** A downloaded package (tar.gz). It is verified again before use. */
  archivePath: string;
  fromVersion: string | null;
}

export interface InstallResult {
  status: 'succeeded' | 'failed' | 'rolled_back';
  failedStage: InstallStage | null;
  errorCode: string | null;
  error: Error | null;
  /** Directory holding the previous version after success (kept for manual rollback). */
  previousDir: string | null;
  durationMs: number;
}

interface Journal {
  state: 'swapping' | 'swapped';
  installDir: string;
  previousDir: string;
  displacedPrevious: string | null;
  hadCurrent: boolean;
  fromVersion: string | null;
  toVersion: string;
}

class HealthCheckFailed extends NexusError {
  constructor() {
    super(
      'health_check_failed',
      'The new version did not pass its health check.',
    );
  }
}

const STAGE_CODES: Partial<Record<InstallStage, string>> = {
  verifying: 'verify_failed',
  'backing-up': 'backup_failed',
  staging: 'extract_failed',
  migrating: 'migration_failed',
  installing: 'install_failed',
  activating: 'activation_failed',
  'health-checking': 'health_check_failed',
};

async function exists(path: string): Promise<boolean> {
  try {
    await lstat(path);
    return true;
  } catch {
    return false;
  }
}

async function copyTree(source: string, destination: string): Promise<void> {
  const info = await lstat(source);
  if (info.isSymbolicLink())
    throw new NexusError(
      'unsafe_preserve',
      'Preserved paths must not contain symbolic links.',
    );
  if (info.isDirectory()) {
    await mkdir(destination, { recursive: true });
    for (const entry of await readdir(source))
      await copyTree(join(source, entry), join(destination, entry));
    return;
  }
  if (!info.isFile())
    throw new NexusError(
      'unsafe_preserve',
      'Preserved paths may contain only files and directories.',
    );
  await mkdir(dirname(destination), { recursive: true });
  await copyFile(source, destination);
}

/**
 * Generic safe-update procedure for file-based products:
 * verify → backup → extract into a fresh staging directory → migrate →
 * swap directories (keeping the previous version) → activate → health check,
 * with automatic rollback (previous program directory and data backup) on any
 * failure. Package contents are never executed by the installer.
 */
export class UpdateInstaller<B = unknown> {
  readonly installDir: string;
  readonly previousDir: string;
  readonly #options: UpdateInstallerOptions<B>;
  readonly #journal: string;
  readonly #lock: string;

  constructor(options: UpdateInstallerOptions<B>) {
    if (!options.hooks?.healthCheck)
      throw new TypeError('A healthCheck hook is required.');
    this.#options = options;
    this.installDir = options.installDir.replace(/[\\/]+$/, '');
    this.previousDir = `${this.installDir}.previous`;
    this.#journal = `${this.installDir}.nexus-journal.json`;
    this.#lock = `${this.installDir}.nexus-lock`;
    for (const path of options.preservePaths ?? [])
      if (
        !safeSegments(path, 0, { ...defaultExtractLimits, ...options.limits })
      )
        throw new TypeError(`Invalid preserve path "${path}".`);
  }

  #stage(stage: InstallStage, message: string) {
    try {
      this.#options.onStage?.(stage, message);
    } catch {
      /* observers must not break the update */
    }
  }

  async #report(
    request: InstallRequest,
    status: UpdateReport['status'],
    extra: Partial<UpdateReport> = {},
  ) {
    try {
      await this.#options.reporter?.reportUpdate({
        releaseId: request.offer.release.releaseId,
        fromVersion: request.fromVersion,
        toVersion: request.offer.release.version,
        status,
        ...extra,
      });
    } catch {
      /* reporting is best effort; the update outcome does not depend on it */
    }
  }

  async #acquire() {
    await mkdir(dirname(this.installDir), { recursive: true });
    try {
      const handle = await open(this.#lock, 'wx', 0o600);
      await handle.writeFile(
        JSON.stringify({ pid: process.pid, started: new Date().toISOString() }),
      );
      await handle.close();
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === 'EEXIST')
        throw new NexusError(
          'update_in_progress',
          'Another update is in progress (or was interrupted: run recover()).',
        );
      throw error;
    }
  }

  async #verify(request: InstallRequest) {
    const actual = await sha256File(request.archivePath);
    try {
      verifyTarget(request.offer.target, actual);
    } catch (cause) {
      const code =
        cause instanceof TufError && cause.code === 'length_mismatch'
          ? 'length_mismatch'
          : 'hash_mismatch';
      throw new NexusVerificationError(
        code,
        'The package does not match its signed target.',
        { cause },
      );
    }
    const format = await detectPackageFormat(request.archivePath);
    if (format !== 'tar.gz')
      throw new UnsafeArchiveError(
        format === 'zip'
          ? 'zip packages are not supported by this installer; publish a tar.gz.'
          : 'Unknown package format.',
      );
  }

  async #writeJournal(journal: Journal) {
    await writeFileAtomic(this.#journal, Buffer.from(JSON.stringify(journal)));
  }

  async install(request: InstallRequest): Promise<InstallResult> {
    const started = Date.now();
    const hooks = this.#options.hooks;
    const context: InstallContext = {
      installDir: this.installDir,
      fromVersion: request.fromVersion,
      toVersion: request.offer.release.version,
      releaseId: request.offer.release.releaseId,
    };
    await this.#acquire();
    const parent = dirname(this.installDir);
    const id = randomBytes(6).toString('hex');
    const stagingDir = join(
      parent,
      `${basename(this.installDir)}.staging-${id}`,
    );
    const failedDir = join(parent, `${basename(this.installDir)}.failed-${id}`);
    let stage: InstallStage = 'verifying';
    let backup: B | undefined;
    let backupTaken = false;
    let dataTouched = false;
    let journal: Journal | null = null;
    let swapped = false;
    await this.#report(request, 'started');
    try {
      this.#stage(
        'verifying',
        'Verifying the package against its signed hash.',
      );
      await this.#verify(request);

      stage = 'backing-up';
      this.#stage(stage, 'Backing up user data.');
      if (hooks.backup) {
        backup = await hooks.backup(context);
        backupTaken = true;
      }

      stage = 'staging';
      this.#stage(
        stage,
        'Extracting the package into a fresh staging directory.',
      );
      await mkdir(stagingDir, { recursive: false, mode: 0o755 });
      await extractTarGz(request.archivePath, stagingDir, {
        limits: this.#options.limits,
        stripComponents: this.#options.stripComponents,
      });
      for (const path of this.#options.preservePaths ?? []) {
        const source = join(this.installDir, path);
        if (!(await exists(source))) continue;
        const destination = join(stagingDir, path);
        await rm(destination, { recursive: true, force: true });
        await copyTree(source, destination);
      }

      stage = 'migrating';
      this.#stage(stage, 'Migrating data for the new version.');
      if (hooks.migrate) {
        dataTouched = true;
        await hooks.migrate({ ...context, stagingDir, backup });
      }

      stage = 'installing';
      this.#stage(
        stage,
        'Switching to the new version (the previous version is kept).',
      );
      const hadCurrent = await exists(this.installDir);
      let displacedPrevious: string | null = null;
      if (await exists(this.previousDir)) {
        displacedPrevious = join(
          parent,
          `${basename(this.installDir)}.previous-old-${id}`,
        );
      }
      journal = {
        state: 'swapping',
        installDir: this.installDir,
        previousDir: this.previousDir,
        displacedPrevious,
        hadCurrent,
        fromVersion: request.fromVersion,
        toVersion: context.toVersion,
      };
      await this.#writeJournal(journal);
      if (displacedPrevious) await rename(this.previousDir, displacedPrevious);
      if (hadCurrent) await rename(this.installDir, this.previousDir);
      await rename(stagingDir, this.installDir);
      swapped = true;
      dataTouched = true; // the new version may write data from now on
      journal = { ...journal, state: 'swapped' };
      await this.#writeJournal(journal);
      await syncDirectory(parent);

      stage = 'activating';
      this.#stage(stage, 'Starting the new version.');
      await hooks.activate?.({
        installDir: this.installDir,
        version: context.toVersion,
        rollback: false,
      });

      stage = 'health-checking';
      this.#stage(stage, 'Checking the new version.');
      if (
        (await hooks.healthCheck({
          installDir: this.installDir,
          version: context.toVersion,
        })) === false
      )
        throw new HealthCheckFailed();

      if (journal.displacedPrevious)
        await rm(journal.displacedPrevious, { recursive: true, force: true });
      await rm(this.#journal, { force: true });
      this.#stage(
        'succeeded',
        'Update installed; the previous version is kept.',
      );
      const durationMs = Date.now() - started;
      await this.#report(request, 'succeeded', { durationMs });
      return {
        status: 'succeeded',
        failedStage: null,
        errorCode: null,
        error: null,
        previousDir: hadCurrent ? this.previousDir : null,
        durationMs,
      };
    } catch (cause) {
      const error = cause instanceof Error ? cause : new Error(String(cause));
      const failedStage = stage;
      let errorCode =
        error instanceof UnsafeArchiveError
          ? 'unsafe_archive'
          : error instanceof NexusVerificationError
            ? 'verify_failed'
            : (STAGE_CODES[stage] ?? 'install_failed');
      let status: InstallResult['status'] = 'failed';
      await rm(stagingDir, { recursive: true, force: true }).catch(() => {});
      if (swapped || dataTouched) {
        this.#stage('rolling-back', 'Restoring the previous version.');
        try {
          if (swapped && journal) {
            await rename(this.installDir, failedDir);
            if (journal.hadCurrent)
              await rename(this.previousDir, this.installDir);
            if (journal.displacedPrevious)
              await rename(journal.displacedPrevious, this.previousDir);
            swapped = false;
          }
          if (dataTouched && backupTaken && hooks.restore)
            await hooks.restore({ ...context, backup: backup as B });
          if (journal?.hadCurrent !== false)
            await hooks.activate?.({
              installDir: this.installDir,
              version: request.fromVersion,
              rollback: true,
            });
          await rm(failedDir, { recursive: true, force: true });
          await rm(this.#journal, { force: true });
          status = 'rolled_back';
        } catch {
          // Leave the journal in place so recover() can finish the job.
          status = 'failed';
          errorCode = 'rollback_failed';
        }
      } else {
        await rm(this.#journal, { force: true }).catch(() => {});
      }
      this.#stage(
        status,
        status === 'rolled_back'
          ? 'The update failed and was rolled back.'
          : 'The update failed.',
      );
      const durationMs = Date.now() - started;
      await this.#report(request, status, {
        errorCode,
        errorMessage: error.message,
        durationMs,
      });
      return {
        status,
        failedStage,
        errorCode,
        error,
        previousDir: null,
        durationMs,
      };
    } finally {
      await rm(this.#lock, { force: true }).catch(() => {});
    }
  }

  /**
   * Repairs the program directory after a crash during an update: if a swap
   * was in progress or an unconfirmed new version is active, the previous
   * version is put back. Data restoration is left to the caller (`needsDataRestore`).
   */
  async recover(): Promise<{
    action: 'none' | 'restored_previous';
    needsDataRestore: boolean;
  }> {
    let journal: Journal | null;
    try {
      journal = JSON.parse(await readFile(this.#journal, 'utf8')) as Journal;
    } catch {
      journal = null;
    }
    const parent = dirname(this.installDir);
    const prefix = `${basename(this.installDir)}.staging-`;
    for (const entry of await readdir(parent).catch(() => [] as string[]))
      if (entry.startsWith(prefix))
        await rm(join(parent, entry), { recursive: true, force: true });
    let action: 'none' | 'restored_previous' = 'none';
    if (journal && journal.installDir === this.installDir) {
      // The swap is three renames: (1) old `.previous` → displaced (only if
      // one existed), (2) current → `.previous` (only if a version was
      // installed), (3) staging → current. Determine how far it got from what
      // exists on disk, then undo in reverse order.
      const displaced = journal.displacedPrevious;
      const step1 = displaced ? await exists(displaced) : true;
      const step2 = journal.hadCurrent
        ? step1 && (await exists(this.previousDir))
        : step1;
      const step3 = step2 && (await exists(this.installDir));
      if (step3) {
        await rename(
          this.installDir,
          `${this.installDir}.failed-${randomBytes(6).toString('hex')}`,
        );
        action = 'restored_previous';
      }
      if (step2 && journal.hadCurrent) {
        await rename(this.previousDir, this.installDir);
        action = 'restored_previous';
      }
      if (displaced && step1) {
        await rename(displaced, this.previousDir);
        action = 'restored_previous';
      }
      await rm(this.#journal, { force: true });
    }
    await rm(this.#lock, { force: true });
    return { action, needsDataRestore: action === 'restored_previous' };
  }
}
