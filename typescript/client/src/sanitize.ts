/**
 * Makes an error message safe to send to Nexus: no file paths, URLs (which
 * may carry download tokens), e-mail addresses or control characters, and at
 * most 500 characters.
 */
export function sanitizeErrorMessage(
  message: unknown,
  max = 500,
): string | null {
  if (message === null || message === undefined) return null;
  let text = String(message);
  text = text
    // URLs of any scheme, including file:// (may contain tokens or local paths).
    .replace(/\b[a-zA-Z][a-zA-Z0-9+.-]*:\/\/[^\s'"<>()]*/g, '[url]')
    // UNC paths and Windows drive paths.
    .replace(/\\\\[^\s'"<>|]+/g, '[path]')
    .replace(/\b[A-Za-z]:[\\/][^\s'"<>|]*/g, '[path]')
    // Home-relative and absolute POSIX paths (at start or after a delimiter).
    .replace(/(^|[\s'"(=:,[])~?\/[^\s'"<>()]*/g, '$1[path]')
    // Relative paths with directory traversal.
    .replace(/(^|[\s'"(=:,[])\.{1,2}[\\/][^\s'"<>()]*/g, '$1[path]')
    .replace(/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g, '[email]')
    // eslint-disable-next-line no-control-regex
    .replace(/[\u0000-\u001f\u007f]+/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
  const chars = Array.from(text);
  if (chars.length > max) text = chars.slice(0, max - 1).join('') + '…';
  return text;
}

const ERROR_CODE = /^[a-z0-9_.-]{1,64}$/;

export function sanitizeErrorCode(code: unknown): string | null {
  if (code === null || code === undefined) return null;
  const text = String(code).toLowerCase();
  return ERROR_CODE.test(text) ? text : 'unknown';
}
