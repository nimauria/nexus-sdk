import { gzipSync } from 'node:zlib';

export interface TarEntry {
  name: string;
  /** '0' file (default), '5' directory, '1' hard link, '2' symlink, '3' char device, '6' FIFO. */
  type?: '0' | '5' | '1' | '2' | '3' | '6';
  content?: string | Buffer;
  linkname?: string;
  mode?: number;
  /** Use a PAX header to carry the name (long or unusual names). */
  pax?: boolean;
}

function header(
  name: string,
  size: number,
  type: string,
  mode: number,
  linkname = '',
): Buffer {
  const block = Buffer.alloc(512, 0);
  block.write(name.slice(0, 100), 0, 'utf8');
  block.write(mode.toString(8).padStart(7, '0') + '\0', 100, 'ascii');
  block.write('0000000\0', 108, 'ascii');
  block.write('0000000\0', 116, 'ascii');
  block.write(size.toString(8).padStart(11, '0') + '\0', 124, 'ascii');
  block.write('00000000000\0', 136, 'ascii');
  block.write('        ', 148, 'ascii');
  block.write(type, 156, 'ascii');
  block.write(linkname.slice(0, 100), 157, 'utf8');
  block.write('ustar\0', 257, 'ascii');
  block.write('00', 263, 'ascii');
  let sum = 0;
  for (const byte of block) sum += byte;
  block.write(sum.toString(8).padStart(6, '0') + '\0 ', 148, 'ascii');
  return block;
}

function pad(data: Buffer): Buffer {
  const rest = data.length % 512;
  return rest === 0 ? data : Buffer.concat([data, Buffer.alloc(512 - rest)]);
}

function paxRecord(key: string, value: string): string {
  const body = ` ${key}=${value}\n`;
  let length = body.length + 1;
  while (`${length}${body}`.length !== length)
    length = `${length}${body}`.length;
  return `${length}${body}`;
}

/** Builds an uncompressed tar archive (POSIX ustar, optional PAX names). */
export function buildTar(
  entries: TarEntry[],
  options: { endBlocks?: number } = {},
): Buffer {
  const parts: Buffer[] = [];
  for (const entry of entries) {
    const type = entry.type ?? '0';
    const content =
      entry.content === undefined
        ? Buffer.alloc(0)
        : Buffer.from(entry.content);
    const size = type === '0' ? content.length : 0;
    let name = entry.name;
    if (entry.pax || Buffer.byteLength(name) > 100) {
      const pax = Buffer.from(paxRecord('path', name));
      parts.push(header('PaxHeader', pax.length, 'x', 0o644), pad(pax));
      name = 'pax-placeholder';
    }
    parts.push(
      header(
        name,
        size,
        type,
        entry.mode ?? (type === '5' ? 0o755 : 0o644),
        entry.linkname,
      ),
    );
    if (size > 0) parts.push(pad(content));
  }
  parts.push(Buffer.alloc(512 * (options.endBlocks ?? 2)));
  return Buffer.concat(parts);
}

export function buildTarGz(
  entries: TarEntry[],
  options: { endBlocks?: number } = {},
): Buffer {
  return gzipSync(buildTar(entries, options));
}
