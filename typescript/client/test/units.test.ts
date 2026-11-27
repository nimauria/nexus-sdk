import { mkdtemp, readdir, readFile, rm, stat } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import {
  FileTrustStore,
  MemoryStateStore,
  activationChallenge,
  compareVersions,
  isValidVersion,
  sanitizeErrorCode,
  sanitizeErrorMessage,
} from '../src/index.ts';

describe('compareVersions', () => {
  it('orders dotted (Studio) versions', () => {
    expect(compareVersions('1.6.1.5', '1.6.1.4')).toBe(1);
    expect(compareVersions('1.6.1.5', '1.6.1.5')).toBe(0);
    expect(compareVersions('1.6.1', '1.6.1.0')).toBe(0);
    expect(compareVersions('1.6.10.0', '1.6.9.9')).toBe(1);
    expect(compareVersions('2026.11.3', '2026.2.30')).toBe(1);
  });

  it('orders semver including prereleases', () => {
    const sorted = [
      '1.0.0-alpha',
      '1.0.0-alpha.1',
      '1.0.0-alpha.beta',
      '1.0.0-beta',
      '1.0.0-beta.2',
      '1.0.0-beta.11',
      '1.0.0-rc.1',
      '1.0.0',
    ];
    for (let i = 1; i < sorted.length; i++)
      expect(compareVersions(sorted[i]!, sorted[i - 1]!)).toBe(1);
  });

  it('validates input', () => {
    for (const bad of [
      '',
      'v1.0',
      '1.0.0+build',
      '1..0',
      '1.0.0-',
      '01.2'.repeat(40),
    ])
      expect(isValidVersion(bad)).toBe(false);
    expect(() => compareVersions('1.0', 'latest')).toThrow();
  });
});

describe('sanitizeErrorMessage', () => {
  it('removes paths, URLs, e-mail addresses and control characters', () => {
    const cases: [string, string][] = [
      [
        "ENOENT: no such file, open '/srv/site/.env'",
        "ENOENT: no such file, open '[path]'",
      ],
      ['failed at C:\\Users\\alice\\AppData\\x.db', 'failed at [path]'],
      ['share \\\\server\\share\\file', 'share [path]'],
      ['see ~/secrets/key.pem now', 'see [path] now'],
      ['GET https://cdn.example/a?token=secret failed', 'GET [url] failed'],
      ['file:///etc/passwd', '[url]'],
      ['contact alice@example.com', 'contact [email]'],
      ['line1\nline2\ttab\u0000', 'line1 line2 tab'],
      ['relative ../../etc/passwd', 'relative [path]'],
      ['ratio 3/4 kept', 'ratio 3/4 kept'],
    ];
    for (const [input, expected] of cases)
      expect(sanitizeErrorMessage(input)).toBe(expected);
    expect(sanitizeErrorMessage(null)).toBeNull();
    expect(Array.from(sanitizeErrorMessage('😀'.repeat(600))!).length).toBe(
      500,
    );
  });

  it('normalises error codes', () => {
    expect(sanitizeErrorCode('migration_failed')).toBe('migration_failed');
    expect(sanitizeErrorCode('Health_Check_Failed')).toBe(
      'health_check_failed',
    );
    expect(sanitizeErrorCode('bad code!')).toBe('unknown');
    expect(sanitizeErrorCode(undefined)).toBeNull();
  });
});

describe('activationChallenge', () => {
  it('matches the protocol format', () => {
    expect(
      activationChallenge(
        '5d0f4b8e-9a4c-4b6f-8d77-0c6a1f2e3b4c',
        '  ab12-cd34 ',
      ),
    ).toBe(
      'nexus-activation:v1:5d0f4b8e-9a4c-4b6f-8d77-0c6a1f2e3b4c:AB12-CD34',
    );
  });
});

describe('state stores', () => {
  let dir: string;
  beforeEach(async () => {
    dir = await mkdtemp(join(tmpdir(), 'nexus-store-'));
  });
  afterEach(async () => {
    await rm(dir, { recursive: true, force: true });
  });

  it('persists TUF roles and state atomically under one directory', async () => {
    const store = new FileTrustStore(dir);
    expect(await store.load('timestamp')).toBeNull();
    await store.save('timestamp', Buffer.from('one'));
    await store.save('timestamp', Buffer.from('two'));
    await store.saveState('lease.json', Buffer.from('{}'), { secret: true });
    const reopened = new FileTrustStore(dir);
    expect(Buffer.from((await reopened.load('timestamp'))!).toString()).toBe(
      'two',
    );
    expect(
      Buffer.from((await reopened.loadState('lease.json'))!).toString(),
    ).toBe('{}');
    expect(await readdir(join(dir, 'tuf'))).toEqual(['timestamp.json']); // no temporary files left behind
    if (process.platform !== 'win32')
      expect((await stat(join(dir, 'state', 'lease.json'))).mode & 0o777).toBe(
        0o600,
      );
    await reopened.remove('timestamp');
    await reopened.removeState('lease.json');
    expect(await reopened.load('timestamp')).toBeNull();
    expect(
      await readFile(join(dir, 'state', 'lease.json')).catch(() => null),
    ).toBeNull();
  });

  it('rejects path-like state names', async () => {
    const stores = [new FileTrustStore(dir), new MemoryStateStore()];
    for (const store of stores) {
      for (const name of [
        '../escape',
        'a/b',
        '',
        '.hidden',
        'A'.repeat(70),
        '..',
      ])
        await expect(store.saveState(name, Buffer.from('x'))).rejects.toThrow();
      await expect(store.load('../../x' as never)).rejects.toThrow();
    }
  });
});
