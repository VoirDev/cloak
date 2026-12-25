import { describe, expect, it } from 'vitest';

import { cloakUserId } from '../../src/index.ts';
import { USER_NAMESPACE } from '../../src/identity/userIds.ts';
import { errorCode } from '../support/fixtures.ts';
import { objects, text, texts, vectors } from '../support/vectors.ts';

const IDENTITY = vectors('identity.json');

describe('user ids', () => {
  it('use the namespace of the vectors', () => {
    expect(USER_NAMESPACE).toBe(text(IDENTITY, 'userNamespace'));
  });

  it.each(objects(IDENTITY, 'userIds').map((json) => [text(json, 'hostUserId'), json] as const))(
    'derive from %j',
    (hostUserId, json) => {
      expect(cloakUserId(hostUserId)).toBe(text(json, 'userId'));
    },
  );

  it.each(texts(IDENTITY, 'refusedHostUserIds'))('refuse %j', (hostUserId) => {
    expect(errorCode(() => cloakUserId(hostUserId))).toBe('invalid_format');
  });
});
