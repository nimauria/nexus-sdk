import { createHash, type Hash } from 'node:crypto';
import { createReadStream } from 'node:fs';

/** Streams a file through SHA-256 (optionally continuing an existing hash). */
export async function hashFile(
  path: string,
  hash: Hash = createHash('sha256'),
): Promise<{ length: number; hash: Hash }> {
  let length = 0;
  for await (const chunk of createReadStream(path)) {
    length += (chunk as Buffer).length;
    hash.update(chunk as Buffer);
  }
  return { length, hash };
}

export async function sha256File(
  path: string,
): Promise<{ length: number; sha256: string }> {
  const { length, hash } = await hashFile(path);
  return { length, sha256: hash.digest('hex') };
}
