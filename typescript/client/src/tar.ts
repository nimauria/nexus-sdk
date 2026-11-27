import { createReadStream } from 'node:fs';
import { mkdir, open, type FileHandle } from 'node:fs/promises';
import { join, resolve, sep } from 'node:path';
import { createGunzip } from 'node:zlib';
import { NexusError } from './errors.ts';

export class UnsafeArchiveError extends NexusError {
  constructor(message: string) {
    super('unsafe_archive', message);
  }
}

export interface ExtractLimits {
  /** Maximum number of entries (files + directories + headers). */
  maxEntries: number;
  /** Maximum total size of all file contents. */
  maxTotalBytes: number;
  /** Maximum size of one file. */
  maxFileBytes: number;
  /** Maximum length of a path inside the archive. */
  maxPathLength: number;
  /** Maximum directory depth. */
  maxDepth: number;
}

export const defaultExtractLimits: ExtractLimits = {
  maxEntries: 100_000,
  maxTotalBytes: 8 * 1024 ** 3,
  maxFileBytes: 4 * 1024 ** 3,
  maxPathLength: 1024,
  maxDepth: 64,
};

export interface ExtractResult {
  files: number;
  directories: number;
  bytes: number;
}

const BLOCK = 512;
const META_LIMIT = 64 * 1024;
const WINDOWS_RESERVED = /^(con|prn|aux|nul|com[0-9¹²³]|lpt[0-9¹²³])(\..*)?$/i;
// eslint-disable-next-line no-control-regex
const FORBIDDEN_CHARS = /[<>:"|?*\u0000-\u001f\\]/;

function text(block: Buffer, start: number, length: number): string {
  const slice = block.subarray(start, start + length);
  const end = slice.indexOf(0);
  return slice.subarray(0, end === -1 ? slice.length : end).toString('utf8');
}

function numeric(block: Buffer, start: number, length: number): number {
  const field = block.subarray(start, start + length);
  if (field[0]! & 0x80) {
    // GNU base-256 encoding (big files). Negative values are rejected.
    if (field[0]! & 0x40)
      throw new UnsafeArchiveError('Negative numeric field in archive header.');
    let value = field[0]! & 0x3f;
    for (let i = 1; i < field.length; i++) {
      value = value * 256 + field[i]!;
      if (!Number.isSafeInteger(value))
        throw new UnsafeArchiveError('Numeric field too large.');
    }
    return value;
  }
  const raw = text(block, start, length).trim();
  if (raw === '') return 0;
  if (!/^[0-7]+$/.test(raw))
    throw new UnsafeArchiveError('Malformed numeric field in archive header.');
  return parseInt(raw, 8);
}

function checksumOk(block: Buffer): boolean {
  const stored = numeric(block, 148, 8);
  let sum = 0;
  for (let i = 0; i < BLOCK; i++) sum += i >= 148 && i < 156 ? 0x20 : block[i]!;
  return sum === stored;
}

function parsePax(data: Buffer): Record<string, string> {
  const records: Record<string, string> = {};
  let position = 0;
  while (position < data.length) {
    const space = data.indexOf(0x20, position);
    if (space === -1) break;
    const length = Number(data.subarray(position, space).toString('ascii'));
    if (
      !Number.isSafeInteger(length) ||
      length <= 0 ||
      position + length > data.length
    )
      throw new UnsafeArchiveError('Malformed PAX header.');
    const record = data
      .subarray(space + 1, position + length - 1)
      .toString('utf8');
    const equals = record.indexOf('=');
    if (equals > 0) records[record.slice(0, equals)] = record.slice(equals + 1);
    position += length;
  }
  return records;
}

/**
 * Validates an archive member name and returns its safe path segments, or
 * null for entries that disappear after `stripComponents`.
 */
export function safeSegments(
  name: string,
  stripComponents: number,
  limits: ExtractLimits,
): string[] | null {
  if (name.length > limits.maxPathLength)
    throw new UnsafeArchiveError('Archive path is too long.');
  if (name.includes('\0'))
    throw new UnsafeArchiveError('Archive path contains NUL.');
  if (name.includes('\\'))
    throw new UnsafeArchiveError(
      `Archive path uses backslashes: ${JSON.stringify(name)}.`,
    );
  if (name.startsWith('/') || /^[A-Za-z]:/.test(name))
    throw new UnsafeArchiveError(
      `Archive contains an absolute path: ${JSON.stringify(name)}.`,
    );
  const segments = name.split('/').filter((s) => s !== '' && s !== '.');
  for (const segment of segments) {
    if (segment === '..')
      throw new UnsafeArchiveError(
        `Archive path escapes the target: ${JSON.stringify(name)}.`,
      );
    if (
      FORBIDDEN_CHARS.test(segment) ||
      /[. ]$/.test(segment) ||
      WINDOWS_RESERVED.test(segment) ||
      segment.length > 255
    )
      throw new UnsafeArchiveError(
        `Archive path is not portable: ${JSON.stringify(name)}.`,
      );
  }
  const kept = segments.slice(stripComponents);
  if (kept.length === 0) return null;
  if (kept.length > limits.maxDepth)
    throw new UnsafeArchiveError('Archive nesting is too deep.');
  return kept;
}

interface Pending {
  kind: 'file' | 'pax' | 'longname' | 'skip';
  remaining: number;
  padding: number;
  handle: FileHandle | null;
  chunks: Buffer[];
}

/**
 * Extracts a .tar.gz into an existing, empty directory using only Node
 * built-ins. Accepts regular files and directories only; rejects symlinks,
 * hard links, devices, FIFOs, absolute paths, `..`, non-portable names,
 * duplicate or case-colliding entries and anything beyond the limits. Files
 * are created exclusively (`wx`), so nothing outside the destination can be
 * written. File modes are reduced to rwx bits (no setuid/setgid/sticky).
 * Nothing from the archive is ever executed.
 */
export async function extractTarGz(
  archivePath: string,
  destination: string,
  options: { limits?: Partial<ExtractLimits>; stripComponents?: number } = {},
): Promise<ExtractResult> {
  const limits = { ...defaultExtractLimits, ...options.limits };
  const strip = options.stripComponents ?? 0;
  const root = resolve(destination);
  const kinds = new Map<string, 'file' | 'dir'>();
  const result: ExtractResult = { files: 0, directories: 0, bytes: 0 };
  let entries = 0;
  let buffer: Buffer = Buffer.alloc(0);
  let pending: Pending | null = null;
  let pax: Record<string, string> = {};
  let longName: string | null = null;
  let zeroBlocks = 0;
  let ended = false;
  let decompressed = 0;
  const decompressedLimit =
    limits.maxTotalBytes + (limits.maxEntries + 4) * BLOCK * 3 + META_LIMIT * 2;

  const claim = (segments: string[], kind: 'file' | 'dir') => {
    for (let i = 1; i < segments.length; i++) {
      const key = segments.slice(0, i).join('/').normalize('NFC').toLowerCase();
      const existing = kinds.get(key);
      if (existing === 'file')
        throw new UnsafeArchiveError('Archive places an entry beneath a file.');
      kinds.set(key, 'dir');
    }
    const key = segments.join('/').normalize('NFC').toLowerCase();
    const existing = kinds.get(key);
    if (existing && (existing === 'file' || kind === 'file'))
      throw new UnsafeArchiveError(
        `Archive contains a duplicate or colliding entry: ${JSON.stringify(segments.join('/'))}.`,
      );
    kinds.set(key, kind);
  };

  const target = (segments: string[]) => {
    const path = join(root, ...segments);
    if (!resolve(path).startsWith(root + sep))
      throw new UnsafeArchiveError('Archive path escapes the target.');
    return path;
  };

  const header = async (block: Buffer) => {
    if (block.every((b) => b === 0)) {
      zeroBlocks++;
      if (zeroBlocks >= 2) ended = true;
      return;
    }
    if (zeroBlocks > 0)
      throw new UnsafeArchiveError(
        'Unexpected data after an end-of-archive block.',
      );
    if (!checksumOk(block))
      throw new UnsafeArchiveError('Archive header checksum mismatch.');
    if (++entries > limits.maxEntries)
      throw new UnsafeArchiveError('Archive has too many entries.');
    const type = String.fromCharCode(block[156]!);
    let size = numeric(block, 124, 12);
    const mode = numeric(block, 100, 8);
    const magic = block.subarray(257, 262).toString('ascii');
    let name = text(block, 0, 100);
    if (magic === 'ustar') {
      const prefix = text(block, 345, 155);
      if (prefix) name = `${prefix}/${name}`;
    }
    if (longName !== null) name = longName;
    if (pax.path !== undefined) name = pax.path;
    if (pax.size !== undefined) {
      if (!/^\d+$/.test(pax.size))
        throw new UnsafeArchiveError('Malformed PAX size.');
      size = Number(pax.size);
    }
    const metaEntry = type === 'x' || type === 'g' || type === 'L';
    if (!metaEntry) {
      longName = null;
      pax = {};
    }
    const padding = (BLOCK - (size % BLOCK)) % BLOCK;
    switch (type) {
      case 'x':
      case 'g':
      case 'L':
        if (size > META_LIMIT)
          throw new UnsafeArchiveError('Archive metadata entry is too large.');
        pending = {
          kind: type === 'L' ? 'longname' : type === 'x' ? 'pax' : 'skip',
          remaining: size,
          padding,
          handle: null,
          chunks: [],
        };
        return;
      case '0':
      case '\0':
      case '7': {
        if (size > limits.maxFileBytes)
          throw new UnsafeArchiveError(
            'A file in the archive exceeds the size limit.',
          );
        result.bytes += size;
        if (result.bytes > limits.maxTotalBytes)
          throw new UnsafeArchiveError(
            'Archive contents exceed the size limit.',
          );
        const segments = safeSegments(name, strip, limits);
        if (!segments) {
          if (size > 0)
            throw new UnsafeArchiveError(
              'Archive root entry must be a directory.',
            );
          return;
        }
        claim(segments, 'file');
        const path = target(segments);
        await mkdir(join(path, '..'), { recursive: true, mode: 0o755 });
        const handle = await open(path, 'wx', (mode & 0o755) | 0o600);
        result.files++;
        pending = {
          kind: 'file',
          remaining: size,
          padding,
          handle,
          chunks: [],
        };
        if (size === 0) await finishPending();
        return;
      }
      case '5': {
        if (size !== 0)
          throw new UnsafeArchiveError('Directory entry with data.');
        const segments = safeSegments(name, strip, limits);
        if (!segments) return;
        claim(segments, 'dir');
        await mkdir(target(segments), {
          recursive: true,
          mode: (mode & 0o755) | 0o700,
        });
        result.directories++;
        return;
      }
      case '1':
      case '2':
        throw new UnsafeArchiveError(
          `Archive contains a link (${JSON.stringify(name)}); links are not allowed.`,
        );
      default:
        throw new UnsafeArchiveError(
          `Archive contains an unsupported entry type ${JSON.stringify(type)}.`,
        );
    }
  };

  const finishPending = async () => {
    const done = pending!;
    pending = null;
    if (done.kind === 'file') await done.handle!.close();
    else if (done.kind === 'pax') pax = parsePax(Buffer.concat(done.chunks));
    else if (done.kind === 'longname')
      longName = text(Buffer.concat(done.chunks), 0, META_LIMIT);
  };

  const consume = async () => {
    for (;;) {
      if (ended) return;
      if (pending) {
        const p: Pending = pending;
        if (p.remaining > 0) {
          if (buffer.length === 0) return;
          const take = Math.min(p.remaining, buffer.length);
          const slice = buffer.subarray(0, take);
          if (p.kind === 'file') await p.handle!.write(slice);
          else if (p.kind !== 'skip') p.chunks.push(Buffer.from(slice));
          p.remaining -= take;
          buffer = buffer.subarray(take);
          continue;
        }
        if (buffer.length < p.padding) return;
        buffer = buffer.subarray(p.padding);
        await finishPending();
        continue;
      }
      if (buffer.length < BLOCK) return;
      const block = Buffer.from(buffer.subarray(0, BLOCK));
      buffer = buffer.subarray(BLOCK);
      await header(block);
    }
  };

  const source = createReadStream(archivePath).pipe(createGunzip());
  try {
    for await (const chunk of source) {
      decompressed += (chunk as Buffer).length;
      if (decompressed > decompressedLimit)
        throw new UnsafeArchiveError(
          'Archive decompresses beyond the size limit.',
        );
      buffer =
        buffer.length === 0
          ? (chunk as Buffer)
          : Buffer.concat([buffer, chunk as Buffer]);
      await consume();
      if (ended) break;
    }
  } catch (error) {
    if (error instanceof NexusError) throw error;
    throw new UnsafeArchiveError(
      `The archive could not be read (${(error as Error).message}).`,
    );
  } finally {
    source.destroy();
    const leftover = pending as Pending | null;
    if (leftover?.handle) await leftover.handle.close().catch(() => {});
  }
  if (
    !(ended as boolean) &&
    !(zeroBlocks === 1 && !(pending as Pending | null))
  )
    throw new UnsafeArchiveError('The archive is truncated.');
  if (result.files + result.directories === 0)
    throw new UnsafeArchiveError('The archive is empty.');
  return result;
}

/** Detects the package format from its first bytes. */
export async function detectPackageFormat(
  path: string,
): Promise<'tar.gz' | 'zip' | 'unknown'> {
  const handle = await open(path, 'r');
  try {
    const head = Buffer.alloc(4);
    await handle.read(head, 0, 4, 0);
    if (head[0] === 0x1f && head[1] === 0x8b) return 'tar.gz';
    if (
      head[0] === 0x50 &&
      head[1] === 0x4b &&
      head[2] === 0x03 &&
      head[3] === 0x04
    )
      return 'zip';
    return 'unknown';
  } finally {
    await handle.close();
  }
}
