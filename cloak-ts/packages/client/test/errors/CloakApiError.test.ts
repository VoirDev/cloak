import { describe, expect, expectTypeOf, it } from 'vitest';

import type { Schemas } from '../../src/api/transport.ts';
import {
  CloakApiError,
  isCloakApiError,
  type CloakApiErrorCode,
} from '../../src/errors/CloakApiError.ts';

/** The codes {@link CloakApiErrorCode} names, without the open end that keeps unknown ones. */
type NamedCode<Code = CloakApiErrorCode> = Code extends unknown
  ? string extends Code
    ? never
    : Code
  : never;

describe('CloakApiError', () => {
  it('reads code, version and field errors from a problem body', () => {
    const error = new CloakApiError(409, {
      type: 'urn:cloak:problem:credentials_version_conflict',
      code: 'credentials_version_conflict',
      detail: 'Someone wrote first.',
      currentVersion: 8,
      errors: [{ pointer: '/a', code: 'size', message: 'Too big.' }],
    });

    expect(error).toMatchObject({
      status: 409,
      code: 'credentials_version_conflict',
      currentVersion: 8,
      message: 'Someone wrote first.',
    });
    expect(error.fieldErrors).toHaveLength(1);
    expect(isCloakApiError(error, 'credentials_version_conflict')).toBe(true);
  });

  it('names the role a role_required problem asks for', () => {
    const error = new CloakApiError(403, { code: 'role_required', role: 'admin' });

    expect(error).toMatchObject({ code: 'role_required', role: 'admin' });
  });

  it('marks a body that is not a problem as unexpected', () => {
    const error = new CloakApiError(502, '<html>Bad gateway</html>');

    expect(error.code).toBe('unexpected_response');
    expect(isCloakApiError(error, 'not_found')).toBe(false);
  });

  it('names people by host user id once the client knows them', () => {
    const error = new CloakApiError(409, {
      code: 'vault_changed',
      userId: 'cloak-bob',
      userIds: ['cloak-bob', 'cloak-eve'],
      detail: 'Held.',
    });
    const named = error.named((userId) => (userId === 'cloak-bob' ? 'bob' : undefined));
    expect(named).toMatchObject({
      status: 409,
      code: 'vault_changed',
      userId: 'bob',
      userIds: ['bob', 'cloak-eve'],
      message: 'Held.',
    });
  });

  it('tells an application what to do', () => {
    const kindOf = (body: unknown): string => new CloakApiError(400, body).kind;
    expect(kindOf({ code: 'busy' })).toBe('wait');
    expect(new CloakApiError(502, '<html>').kind).toBe('wait');
    expect(new CloakApiError(200, '<html>').kind).toBe('app');
    expect(kindOf({ code: 'vault_changed' })).toBe('wait');
    expect(kindOf({ code: 'not_found' })).toBe('user');
    expect(kindOf({ code: 'node_ended' })).toBe('access_ended');
    expect(kindOf({ code: 'not_accepted' })).toBe('user');
    expect(kindOf({ code: 'identity_version_conflict' })).toBe('user');
    expect(kindOf({ code: 'identity_version_conflict', userId: 'bob' })).toBe('user');
    expect(kindOf({ code: 'validation_failed' })).toBe('app');
    const size = (pointer: string) => ({
      code: 'validation_failed',
      errors: [{ pointer, code: 'size', message: 'Too large.' }],
    });
    expect(kindOf(size('/changes/0/ciphertext'))).toBe('user');
    expect(kindOf(size('/changes/0/signature'))).toBe('app');
    const limit = { pointer: '/changes', code: 'max_members', message: 'Too many.' };
    expect(kindOf({ code: 'validation_failed', errors: [limit] })).toBe('user');
    expect(kindOf({ code: 'constructor' })).toBe('app');
    expect(kindOf('<html>')).toBe('app');
  });

  it('names every error code the API has', () => {
    expectTypeOf<Exclude<Schemas['ErrorCode'], NamedCode>>().toEqualTypeOf<never>();
  });
});
