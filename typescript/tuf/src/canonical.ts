/**
 * OLPC canonical JSON, as used by TUF (securesystemslib, python-tuf, go-tuf,
 * tuf-js): object keys sorted, no insignificant whitespace, integers only,
 * and only `"` and `\` escaped inside strings.
 *
 * Nexus additionally restricts object keys to printable ASCII so that every
 * implementation (including the C++ SDK, which sorts by byte value) produces
 * identical bytes. Values may contain any Unicode text and are emitted as
 * raw UTF-8.
 */
export class CanonicalJsonError extends Error {}

const ASCII_KEY = /^[\x20-\x7e]*$/;

export function canonicalize(value: unknown): string {
  return encode(value, quote);
}

/**
 * Serialises a document for publication as a *file*: identical to canonical
 * JSON except that U+0000–U+001F inside strings are written as `\u00XX`
 * escapes. OLPC canonical JSON leaves control characters raw, which makes the
 * text invalid JSON (RFC 8259 §7) whenever a string contains e.g. a newline
 * (release notes). Parsers decode both forms to the same value, so signatures
 * computed over `canonicalize(signed)` verify unchanged; for documents without
 * control characters the bytes are identical to `canonicalize`.
 */
export function canonicalJsonText(value: unknown): string {
  return encode(value, quoteEscapingControls);
}

function encode(value: unknown, quoteString: (text: string) => string): string {
  if (value === null) return 'null';
  switch (typeof value) {
    case 'boolean':
      return value ? 'true' : 'false';
    case 'number':
      if (!Number.isSafeInteger(value))
        throw new CanonicalJsonError(
          'Canonical JSON permits only safe integers.',
        );
      return String(value);
    case 'string':
      return quoteString(value);
    case 'object': {
      if (Array.isArray(value))
        return `[${value.map((item) => encode(item, quoteString)).join(',')}]`;
      const entries = Object.keys(value as Record<string, unknown>).sort();
      const parts: string[] = [];
      for (const key of entries) {
        const item = (value as Record<string, unknown>)[key];
        if (item === undefined)
          throw new CanonicalJsonError(
            `Undefined value for "${key}" cannot be canonicalized.`,
          );
        if (!ASCII_KEY.test(key))
          throw new CanonicalJsonError(`Object key "${key}" is not ASCII.`);
        parts.push(`${quoteString(key)}:${encode(item, quoteString)}`);
      }
      return `{${parts.join(',')}}`;
    }
    default:
      throw new CanonicalJsonError(`Cannot canonicalize a ${typeof value}.`);
  }
}

function quote(text: string): string {
  return `"${text.replace(/\\/g, '\\\\').replace(/"/g, '\\"')}"`;
}

// eslint-disable-next-line no-control-regex
const CONTROL = /[\u0000-\u001f]/g;

function quoteEscapingControls(text: string): string {
  return quote(text).replace(
    CONTROL,
    (c) => `\\u${c.charCodeAt(0).toString(16).padStart(4, '0')}`,
  );
}

export function canonicalBytes(value: unknown): Buffer {
  return Buffer.from(canonicalize(value), 'utf8');
}
