import type { Role } from '@voirdev/cloak-crypto';
import * as z from 'zod';

import type { CloakErrorKind } from './CloakErrorKind.ts';

/** Error codes of the Cloak API; unknown future codes stay representable. */
export type CloakApiErrorCode =
  | 'validation_failed'
  | 'bad_signature'
  | 'log_rejected'
  | 'unauthenticated'
  | 'role_required'
  | 'not_accepted'
  | 'not_found'
  | 'identity_required'
  | 'method_not_allowed'
  | 'already_exists'
  | 'vault_changed'
  | 'credentials_version_conflict'
  | 'identity_version_conflict'
  | 'identity_in_vaults'
  | 'too_many_vaults'
  | 'identity_deleted'
  | 'node_ended'
  | 'payload_too_large'
  | 'unsupported_media_type'
  | 'rate_limited'
  | 'busy'
  | 'internal_error'
  | 'network_error'
  | 'unexpected_response'
  | (string & {});

/** One violated rule of a `validation_failed` problem. */
export interface CloakFieldError {
  /** JSON Pointer of the value. */
  readonly pointer: string;
  /** Violated rule. */
  readonly code: string;
  /** Explanation for developers. */
  readonly message: string;
}

/** RFC 9457 body the server sends; validated because error bodies are not trusted as typed. */
const problemSchema = z.object({
  /** Stable code. */
  code: z.string(),
  /** Explanation of this occurrence. */
  detail: z.string().optional(),
  /** Current version for the version-conflict codes. */
  currentVersion: z.number().optional(),
  /** Role a `role_required` problem asks for. */
  role: z.enum(['viewer', 'editor', 'admin', 'owner']).optional(),
  /** The log rule a `log_rejected` problem names. */
  reason: z.string().optional(),
  /** Correlation id for the server logs. */
  traceId: z.string().optional(),
  /** The vault the request was refused for. */
  vaultId: z.string().optional(),
  /** The vaults an account deletion waits for. */
  vaultIds: z.array(z.string()).optional(),
  /** Which change of the request it is about, from 0. */
  change: z.number().optional(),
  /** What a refused rotation's checkpoint lacked; checked where it is used. */
  changes: z.unknown().optional(),
  /** The person the problem is about, by Cloak id. */
  userId: z.string().optional(),
  /** Members a rotation has the wrong envelopes for, by Cloak id. */
  userIds: z.array(z.string()).optional(),
  /** Field-level violations. */
  errors: z
    .array(z.object({ pointer: z.string(), code: z.string(), message: z.string() }))
    .optional(),
});

/** A problem the server stated. */
type Problem = z.output<typeof problemSchema>;

/** What an application does with each code; `app` for the rest (`docs/client.md`). */
const KINDS: Readonly<Partial<Record<string, CloakErrorKind>>> = {
  network_error: 'wait',
  internal_error: 'wait',
  busy: 'wait',
  rate_limited: 'wait',
  vault_changed: 'wait',
  role_required: 'access_ended',
  node_ended: 'access_ended',
  identity_deleted: 'access_ended',
  not_found: 'user',
  not_accepted: 'user',
  unauthenticated: 'user',
  identity_required: 'user',
  identity_in_vaults: 'user',
  credentials_version_conflict: 'user',
  identity_version_conflict: 'user',
  too_many_vaults: 'user',
  payload_too_large: 'user',
};

/** What an application does with a problem. */
function kindOf(problem: Problem, status: number): CloakErrorKind {
  // Something in front of the server answered for it, such as a proxy while it restarts.
  if (problem.code === 'unexpected_response' && status >= 500) return 'wait';
  // Content past the size limit is a limit too; any other `size` is a mistake in what was sent.
  const isLimit = ({ code, pointer }: CloakFieldError): boolean =>
    code.startsWith('max_') || (code === 'size' && pointer.endsWith('/ciphertext'));
  if (problem.code === 'validation_failed' && problem.errors?.some(isLimit) === true) return 'user';
  return Object.hasOwn(KINDS, problem.code) ? (KINDS[problem.code] ?? 'app') : 'app';
}

/** Failure of a request to the Cloak API. */
export class CloakApiError extends Error {
  /** What an application does with it. */
  readonly kind: CloakErrorKind;
  /** HTTP status. */
  readonly status: number;
  /**
   * Stable code; `network_error` with status 0 when no response arrived (the cause is kept), and
   * `unexpected_response` when the answer was not one Cloak gives. The outcome of a change is
   * unknown after either.
   */
  readonly code: CloakApiErrorCode;
  /** The current version, for a version conflict. */
  readonly currentVersion: number | undefined;
  /** Role a `role_required` problem asks for. */
  readonly role: Role | undefined;
  /** The log rule a `log_rejected` problem names. */
  readonly reason: string | undefined;
  /** Field-level violations of a `validation_failed` problem. */
  readonly fieldErrors: readonly CloakFieldError[];
  /** Correlation id for the server logs. */
  readonly traceId: string | undefined;
  /** The vault the request was refused for. */
  readonly vaultId: string | undefined;
  /** The vaults an account deletion waits for. */
  readonly vaultIds: readonly string[];
  /**
   * Host user id of the person the problem is about, when it is not the signed-in user; their Cloak
   * id when this device does not know them.
   */
  readonly userId: string | undefined;
  /** Host user ids of members a rotation had the wrong envelopes for. */
  readonly userIds: readonly string[];
  /** Which change of the request the problem is about, from 0. */
  readonly change: number | undefined;
  /** What was written meanwhile, as a refused rotation says it; not checked. */
  readonly changes: unknown;
  /** The problem as the server stated it. */
  readonly #problem: unknown;

  /**
   * @param status HTTP status.
   * @param body Response body, parsed as JSON when possible.
   * @param options Standard error options, to keep the underlying `cause`.
   */
  constructor(status: number, body: unknown, options?: ErrorOptions) {
    const parsed = problemSchema.safeParse(body);
    const problem: Problem = parsed.success ? parsed.data : { code: 'unexpected_response' };
    super(
      parsed.success ? (problem.detail ?? problem.code) : `Unexpected ${String(status)} response`,
      options,
    );
    this.name = 'CloakApiError';
    this.kind = kindOf(problem, status);
    this.status = status;
    this.code = problem.code;
    this.currentVersion = problem.currentVersion;
    this.role = problem.role;
    this.reason = problem.reason;
    this.fieldErrors = problem.errors ?? [];
    this.traceId = problem.traceId;
    this.vaultId = problem.vaultId;
    this.vaultIds = problem.vaultIds ?? [];
    this.userId = problem.userId;
    this.userIds = problem.userIds ?? [];
    this.change = problem.change;
    this.changes = problem.changes;
    this.#problem = body;
  }

  /**
   * The same error with people named by host user id.
   *
   * @param hostIdOf A person's host user id, when this device knows it.
   * @returns The error to hand to the application.
   */
  named(hostIdOf: (userId: string) => string | undefined): CloakApiError {
    if (this.userId === undefined && this.userIds.length === 0) return this;
    const name = (userId: string): string => hostIdOf(userId) ?? userId;
    return new CloakApiError(
      this.status,
      {
        ...(this.#problem as Problem),
        ...(this.userId === undefined ? {} : { userId: name(this.userId) }),
        userIds: this.userIds.map(name),
      },
      { cause: this },
    );
  }
}

/**
 * Tells whether a value is a {@link CloakApiError}, optionally with a given code.
 *
 * @param error Caught value.
 * @param code Code to match.
 * @returns Whether it matches.
 */
export function isCloakApiError(error: unknown, code?: CloakApiErrorCode): error is CloakApiError {
  return error instanceof CloakApiError && (code === undefined || error.code === code);
}
