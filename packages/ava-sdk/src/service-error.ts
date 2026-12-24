export type AvaServiceErrorKind = 'http' | 'transport' | 'malformed_response' | 'cancelled';

/** Safe error metadata; response bodies, signed bytes and credentials are never retained. */
export class AvaServiceError extends Error {
  declare readonly kind: AvaServiceErrorKind;
  declare readonly code: string;
  declare readonly status?: number;
  constructor(kind: AvaServiceErrorKind, code: string, status?: number) {
    super(status === undefined ? `AVA service ${kind}: ${code}` : `AVA service ${status}: ${code}`);
    this.name = 'AvaServiceError';
    this.kind = kind;
    this.code = code;
    this.status = status;
  }
}
