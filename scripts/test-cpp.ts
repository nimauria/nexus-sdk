/**
 * Builds and runs the C++ SDK tests (cpp/) against the interop fixtures
 * (fixtures/interop).
 *
 *   node scripts/test-cpp.ts [--release] [--filter <name>]
 *
 * - Windows: locates MSVC (vswhere / known Build Tools paths), runs CMake +
 *   Ninja inside a vcvars64 environment through a generated .bat file. If no
 *   CMake is available it falls back to compiling directly with cl.exe.
 * - Linux/macOS: uses cmake (+ ninja when present) from PATH.
 * Build output goes to cpp/out/ (gitignored).
 */
import { spawnSync, type SpawnSyncOptions } from 'node:child_process';
import { existsSync, mkdirSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const repo = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const sdk = join(repo, 'cpp');
const out = join(sdk, 'out');
const fixtures = join(repo, 'fixtures', 'interop');
const args = process.argv.slice(2);
const release = args.includes('--release');
const filterIndex = args.indexOf('--filter');
const filter = filterIndex >= 0 ? (args[filterIndex + 1] ?? '') : '';
const buildType = release ? 'Release' : 'Debug';
const buildDir = join(out, release ? 'build-release' : 'build-debug');

function run(
  command: string,
  commandArgs: string[],
  options: SpawnSyncOptions = {},
): number {
  const result = spawnSync(command, commandArgs, {
    stdio: 'inherit',
    ...options,
  });
  if (result.error) throw result.error;
  return result.status ?? 1;
}

function capture(command: string, commandArgs: string[]): string | null {
  const result = spawnSync(command, commandArgs, { encoding: 'utf8' });
  return result.status === 0 ? result.stdout.trim() : null;
}

function onPath(name: string): string | null {
  const found = capture(process.platform === 'win32' ? 'where' : 'which', [
    name,
  ]);
  return found ? (found.split(/\r?\n/)[0] ?? null) : null;
}

// --- Fixtures -----------------------------------------------------------------
if (!existsSync(join(fixtures, 'manifest.json'))) {
  console.error(`Interop fixtures not found in ${fixtures}.`);
  process.exit(1);
}
mkdirSync(out, { recursive: true });

const testArgs = [fixtures, ...(filter ? [filter] : [])];

// --- Windows (MSVC) -------------------------------------------------------------
function findVisualStudio(): string | null {
  const vswhere = join(
    process.env['ProgramFiles(x86)'] ?? 'C:\\Program Files (x86)',
    'Microsoft Visual Studio',
    'Installer',
    'vswhere.exe',
  );
  if (existsSync(vswhere)) {
    const path = capture(vswhere, [
      '-latest',
      '-products',
      '*',
      '-requires',
      'Microsoft.VisualStudio.Component.VC.Tools.x86.x64',
      '-property',
      'installationPath',
    ]);
    if (
      path &&
      existsSync(join(path, 'VC', 'Auxiliary', 'Build', 'vcvars64.bat'))
    )
      return path;
  }
  for (const version of ['18', '2022', '2019'])
    for (const edition of [
      'BuildTools',
      'Community',
      'Professional',
      'Enterprise',
    ]) {
      const path = join(
        'C:\\Program Files (x86)',
        'Microsoft Visual Studio',
        version,
        edition,
      );
      if (existsSync(join(path, 'VC', 'Auxiliary', 'Build', 'vcvars64.bat')))
        return path;
      const x64 = join(
        'C:\\Program Files',
        'Microsoft Visual Studio',
        version,
        edition,
      );
      if (existsSync(join(x64, 'VC', 'Auxiliary', 'Build', 'vcvars64.bat')))
        return x64;
    }
  return null;
}

function windows(): number {
  const vs = findVisualStudio();
  if (!vs) {
    console.error(
      'MSVC not found (install Visual Studio Build Tools with the C++ workload).',
    );
    return 1;
  }
  const vcvars = join(vs, 'VC', 'Auxiliary', 'Build', 'vcvars64.bat');
  const bundled = join(
    vs,
    'Common7',
    'IDE',
    'CommonExtensions',
    'Microsoft',
    'CMake',
  );
  const cmake =
    onPath('cmake') ??
    (existsSync(join(bundled, 'CMake', 'bin', 'cmake.exe'))
      ? join(bundled, 'CMake', 'bin', 'cmake.exe')
      : null);
  const ninjaCandidates = [
    onPath('ninja'),
    join(bundled, 'Ninja', 'ninja.exe'),
    join(process.env['LOCALAPPDATA'] ?? '', 'Programs', 'Ninja', 'ninja.exe'),
  ];
  const ninja =
    ninjaCandidates.find((p): p is string => !!p && existsSync(p)) ?? null;
  const q = (s: string) => `"${s}"`;
  const lines = [
    '@echo off',
    'setlocal',
    // vcvars64 looks for vswhere.exe on PATH; the installer keeps it here.
    'set "PATH=%ProgramFiles(x86)%\\Microsoft Visual Studio\\Installer;%PATH%"',
    `call ${q(vcvars)} >nul || exit /b 1`,
  ];
  if (cmake && ninja) {
    lines.push(
      `${q(cmake)} -S ${q(sdk)} -B ${q(buildDir)} -G Ninja -DCMAKE_MAKE_PROGRAM=${q(ninja)} ` +
        `-DCMAKE_BUILD_TYPE=${buildType} -DNEXUS_CLIENT_FIXTURES_DIR=${q(fixtures)} || exit /b 1`,
      `${q(cmake)} --build ${q(buildDir)} || exit /b 1`,
      `${q(join(buildDir, 'nexus_client_tests.exe'))} ${testArgs.map(q).join(' ')}`,
      'exit /b %ERRORLEVEL%',
    );
  } else {
    // Fallback: plain cl.exe build (no CMake/Ninja available).
    console.log('CMake/Ninja not found; compiling directly with cl.exe.');
    const obj = join(buildDir, 'obj');
    mkdirSync(obj, { recursive: true });
    const flags = release ? '/O2 /MD' : '/Od /Zi /MDd /RTC1';
    lines.push(
      `cd /d ${q(sdk)}`,
      `cl /nologo /c ${flags} /W3 /Fo${q(obj + '\\')} third_party\\monocypher\\monocypher.c third_party\\monocypher\\monocypher-ed25519.c || exit /b 1`,
      `cl /nologo ${flags} /std:c++17 /W4 /WX /permissive- /EHsc /utf-8 /Zc:__cplusplus /Iinclude /Isrc /Itests ` +
        `/external:W0 /external:I third_party /DNEXUS_CLIENT_FIXTURES_DIR=\\"${fixtures.replace(/\\/g, '/')}\\" ` +
        `/Fo${q(obj + '\\')} /Fe${q(join(buildDir, 'nexus_client_tests.exe'))} src\\*.cpp tests\\*.cpp ` +
        `${q(join(obj, 'monocypher.obj'))} ${q(join(obj, 'monocypher-ed25519.obj'))} || exit /b 1`,
      `${q(join(buildDir, 'nexus_client_tests.exe'))} ${testArgs.map(q).join(' ')}`,
      'exit /b %ERRORLEVEL%',
    );
  }
  const bat = join(out, 'test-cpp.bat');
  writeFileSync(bat, lines.join('\r\n') + '\r\n');
  return run('cmd.exe', ['/d', '/s', '/c', `"${q(bat)}"`], {
    windowsVerbatimArguments: true,
  });
}

// --- POSIX ------------------------------------------------------------------------
function posix(): number {
  const cmake = onPath('cmake');
  if (!cmake) {
    console.error('cmake not found on PATH.');
    return 1;
  }
  const generator = onPath('ninja') ? ['-G', 'Ninja'] : [];
  let status = run(cmake, [
    '-S',
    sdk,
    '-B',
    buildDir,
    ...generator,
    `-DCMAKE_BUILD_TYPE=${buildType}`,
    `-DNEXUS_CLIENT_FIXTURES_DIR=${fixtures}`,
  ]);
  if (status !== 0) return status;
  status = run(cmake, ['--build', buildDir, '--parallel']);
  if (status !== 0) return status;
  return run(join(buildDir, 'nexus_client_tests'), testArgs);
}

process.exit(process.platform === 'win32' ? windows() : posix());
