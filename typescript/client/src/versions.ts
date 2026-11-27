/**
 * Version ordering for both Nexus version schemes. Semantic Versioning 2.0
 * (without build metadata, which Nexus rejects) and the `dotted` scheme
 * (`1.6.1.5`, `2026.11.3-rc.1`) share one precedence rule: numeric
 * components compared left to right (missing trailing components are zero),
 * then a version without a prerelease ranks above one with a prerelease, and
 * prerelease identifiers compare numerically or lexically per semver §11.
 */
const VERSION = /^(\d{1,9})(\.\d{1,9}){0,7}(-[0-9A-Za-z][0-9A-Za-z.-]{0,63})?$/;

export function isValidVersion(value: unknown): value is string {
  return (
    typeof value === 'string' && value.length <= 128 && VERSION.test(value)
  );
}

function parse(value: string) {
  if (!isValidVersion(value))
    throw new Error(`Invalid version "${String(value).slice(0, 64)}".`);
  const dash = value.indexOf('-');
  const core = dash === -1 ? value : value.slice(0, dash);
  return {
    numbers: core.split('.').map(Number),
    pre: dash === -1 ? [] : value.slice(dash + 1).split('.'),
  };
}

function comparePre(a: string[], b: string[]): number {
  if (a.length === 0 && b.length === 0) return 0;
  if (a.length === 0) return 1;
  if (b.length === 0) return -1;
  for (let i = 0; i < Math.max(a.length, b.length); i++) {
    const x = a[i];
    const y = b[i];
    if (x === undefined) return -1;
    if (y === undefined) return 1;
    const xn = /^\d+$/.test(x);
    const yn = /^\d+$/.test(y);
    if (xn && yn) {
      const d = Number(x) - Number(y);
      if (d !== 0) return Math.sign(d);
    } else if (xn) return -1;
    else if (yn) return 1;
    else if (x !== y) return x < y ? -1 : 1;
  }
  return 0;
}

/** Returns -1, 0 or 1. Throws on invalid input. */
export function compareVersions(a: string, b: string): number {
  const x = parse(a);
  const y = parse(b);
  for (let i = 0; i < Math.max(x.numbers.length, y.numbers.length); i++) {
    const d = (x.numbers[i] ?? 0) - (y.numbers[i] ?? 0);
    if (d !== 0) return Math.sign(d);
  }
  return comparePre(x.pre, y.pre);
}
