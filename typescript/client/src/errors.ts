/**
 * Typed errors. Callers branch on the class (or `code`):
 *
 * - `NexusUnavailableError`: Nexus could not be reached or answered 5xx/429.
 *   Keep running the installed version and retry later.
 * - `NexusProtocolError`: the server does not speak this protocol version, or
 *   answered with something that is not a valid protocol response.
 * - `NexusRequestError`: the server refused the request (4xx) with a code.
 * - `NexusVerificationError`: a security check failed (TUF metadata, offer not
 *   in signed targets, hash mismatch, downgrade, expired metadata, invalid
 *   lease). Never install anything after this error.
 */
export class NexusError extends Error {
  readonly code: string;
  constructor(code: string, message: string, options?: { cause?: unknown }) {
    super(message, options);
    this.code = code;
    this.name = new.target.name;
  }
}

export class NexusUnavailableError extends NexusError {
  readonly status: number | null;
  constructor(
    message: string,
    options: { status?: number | null; cause?: unknown } = {},
  ) {
    super('unavailable', message, { cause: options.cause });
    this.status = options.status ?? null;
  }
}

export class NexusProtocolError extends NexusError {
  readonly supported: number[] | null;
  constructor(
    code: string,
    message: string,
    options: { supported?: number[] | null; cause?: unknown } = {},
  ) {
    super(code, message, { cause: options.cause });
    this.supported = options.supported ?? null;
  }
}

export class NexusRequestError extends NexusError {
  readonly status: number;
  readonly requestId: string | null;
  constructor(
    code: string,
    message: string,
    status: number,
    requestId: string | null,
  ) {
    super(code, message);
    this.status = status;
    this.requestId = requestId;
  }
}

export type VerificationCode =
  | 'metadata_expired'
  | 'metadata_invalid'
  | 'metadata_rollback'
  | 'offer_not_signed'
  | 'offer_mismatch'
  | 'downgrade'
  | 'hash_mismatch'
  | 'length_mismatch'
  | 'untrusted_url'
  | 'lease_invalid'
  | 'licensing_keys_unavailable'
  | 'api_keys_unavailable'
  | 'response_signature_invalid'
  | 'endpoint_not_allowed';

export class NexusVerificationError extends NexusError {
  declare readonly code: VerificationCode;
  constructor(
    code: VerificationCode,
    message: string,
    options?: { cause?: unknown },
  ) {
    super(code, message, options);
  }
}
