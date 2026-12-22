/**
 * Errors that mean "no verdict". The CLI maps both to exit code 2, so CI never
 * mistakes a broken run for a pass or for a finding.
 */

/** Bad input: a lockfile, cache or config that cannot be read. */
export class InputError extends Error {
  override name = 'InputError';
}

/** An external service (OSV, registry, KEV, EPSS) failed or answered with nonsense. */
export class ServiceError extends Error {
  override name = 'ServiceError';
  /** HTTP status when the service answered with an error status. */
  readonly status: number | undefined;

  constructor(message: string, status?: number) {
    super(message);
    this.status = status;
  }
}

/** A service answered, but not with JSON. */
export class NotJsonError extends ServiceError {
  override name = 'NotJsonError';
}
