import { randomBytes } from 'node:crypto';
import { mkdir, open, readFile, rename, rm } from 'node:fs/promises';
import { dirname, join } from 'node:path';
import {
  MemoryTrustStore,
  type TopLevelRole,
  type TrustStore,
} from '@nimauria/nexus-tuf';

/**
 * Persistent client state: TUF metadata (rollback protection across restarts)
 * plus small named documents (cached licensing keys, the current lease, the
 * device key, installation credentials).
 */
export interface NexusStateStore extends TrustStore {
  loadState(name: string): Promise<Uint8Array | null>;
  /** `secret` documents are written owner-only (0600) where the OS supports it. */
  saveState(
    name: string,
    bytes: Uint8Array,
    options?: { secret?: boolean },
  ): Promise<void>;
  removeState(name: string): Promise<void>;
}

const STATE_NAME = /^[a-z0-9][a-z0-9._-]{0,63}$/;
const ROLES = new Set<TopLevelRole>([
  'root',
  'timestamp',
  'snapshot',
  'targets',
]);

function checkName(name: string) {
  if (!STATE_NAME.test(name) || name.includes('..'))
    throw new Error(`Invalid state name "${name}".`);
}

function checkRole(role: TopLevelRole) {
  if (!ROLES.has(role)) throw new Error(`Invalid TUF role "${String(role)}".`);
}

/**
 * Writes a file atomically: temporary file in the same directory, fsync,
 * rename over the destination, then fsync the directory (POSIX). A crash
 * leaves either the old or the new content, never a torn file.
 */
export async function writeFileAtomic(
  path: string,
  bytes: Uint8Array,
  mode = 0o600,
): Promise<void> {
  const directory = dirname(path);
  await mkdir(directory, { recursive: true, mode: 0o700 });
  const temporary = join(directory, `.${randomBytes(8).toString('hex')}.tmp`);
  const handle = await open(temporary, 'wx', mode);
  try {
    await handle.writeFile(bytes);
    await handle.sync();
  } finally {
    await handle.close();
  }
  try {
    await rename(temporary, path);
  } catch (error) {
    await rm(temporary, { force: true });
    throw error;
  }
  await syncDirectory(directory);
}

export async function syncDirectory(directory: string): Promise<void> {
  if (process.platform === 'win32') return; // directories cannot be opened for fsync on Windows
  let handle;
  try {
    handle = await open(directory, 'r');
    await handle.sync();
  } catch {
    /* best effort: some filesystems do not support directory fsync */
  } finally {
    await handle?.close();
  }
}

async function readOptional(path: string): Promise<Uint8Array | null> {
  try {
    return await readFile(path);
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === 'ENOENT') return null;
    throw error;
  }
}

/**
 * File-backed store under one directory:
 * `<dir>/tuf/<role>.json` and `<dir>/state/<name>`. All writes are atomic and
 * owner-only. Use a directory that only the product's service account can
 * write, otherwise local users could tamper with rollback protection.
 */
export class FileTrustStore implements NexusStateStore {
  readonly directory: string;

  constructor(directory: string) {
    this.directory = directory;
  }

  #role(role: TopLevelRole) {
    checkRole(role);
    return join(this.directory, 'tuf', `${role}.json`);
  }

  #state(name: string) {
    checkName(name);
    return join(this.directory, 'state', name);
  }

  async load(role: TopLevelRole) {
    return readOptional(this.#role(role));
  }

  async save(role: TopLevelRole, bytes: Uint8Array) {
    return writeFileAtomic(this.#role(role), bytes, 0o600);
  }

  async remove(role: TopLevelRole) {
    await rm(this.#role(role), { force: true });
  }

  async loadState(name: string) {
    return readOptional(this.#state(name));
  }

  async saveState(
    name: string,
    bytes: Uint8Array,
    options: { secret?: boolean } = {},
  ) {
    return writeFileAtomic(
      this.#state(name),
      bytes,
      options.secret ? 0o600 : 0o644,
    );
  }

  async removeState(name: string) {
    await rm(this.#state(name), { force: true });
  }
}

/** In-memory store for tests and ephemeral tooling. */
export class MemoryStateStore
  extends MemoryTrustStore
  implements NexusStateStore
{
  readonly state = new Map<string, Uint8Array>();
  override async load(role: TopLevelRole) {
    checkRole(role);
    return super.load(role);
  }
  override async save(role: TopLevelRole, bytes: Uint8Array) {
    checkRole(role);
    return super.save(role, bytes);
  }
  override async remove(role: TopLevelRole) {
    checkRole(role);
    return super.remove(role);
  }
  async loadState(name: string) {
    checkName(name);
    return this.state.get(name) ?? null;
  }
  async saveState(name: string, bytes: Uint8Array) {
    checkName(name);
    this.state.set(name, Uint8Array.from(bytes));
  }
  async removeState(name: string) {
    checkName(name);
    this.state.delete(name);
  }
}
