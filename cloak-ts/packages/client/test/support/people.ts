import {
  cloakUserId,
  createIdentity,
  randomBytes,
  replaceIdentityKeys,
  toBase64Url,
  type NewKeyVersion,
} from '@voirdev/cloak-crypto';

import type { Schemas } from '../../src/api/transport.ts';

/** Skips Argon2id, which these tests do not need. */
const passwordHasher = (): Promise<Uint8Array> => Promise.resolve(randomBytes(32));

/** A person made up for a test, with their key versions. */
export interface MadePerson {
  /** Host user id. */
  readonly hostUserId: string;
  /** Cloak id. */
  readonly userId: string;
  /** Key versions, from the first. */
  readonly versions: readonly [NewKeyVersion, ...NewKeyVersion[]];
}

/** Makes a person who replaced their keys as often as asked. */
export async function madePerson(hostUserId: string, replacements = 0): Promise<MadePerson> {
  const userId = cloakUserId(hostUserId);
  const versions: [NewKeyVersion, ...NewKeyVersion[]] = [
    await createIdentity(userId, 'password', passwordHasher),
  ];
  for (let index = 0; index < replacements; index += 1) {
    const current = versions.at(-1) ?? versions[0];
    versions.push(
      await replaceIdentityKeys({
        current: current.keys,
        currentSecrets: current.secrets,
        currentRecoveryKey: current.recoveryKey,
        password: 'password',
        passwordHasher,
      }),
    );
  }
  return { hostUserId, userId, versions };
}

/** What a server says of a person's keys, up to a version. */
export function servedKeys(
  { hostUserId, userId, versions }: MadePerson,
  upTo = versions.length,
): Schemas['BatchGetUserKeysResponse']['items'][number] {
  return {
    userId,
    hostUserId,
    deleted: false,
    versions: versions.slice(0, upTo).map(({ statement }) => ({
      keys: {
        userId,
        keyVersion: statement.keys.keyVersion,
        cryptoSuite: 1,
        encryptionPublicKey: toBase64Url(statement.keys.encryptionPublicKey),
        signingPublicKey: toBase64Url(statement.keys.signingPublicKey),
        recoverySigningPublicKey: toBase64Url(statement.keys.recoverySigningPublicKey),
      },
      signature: toBase64Url(statement.signature),
      ...(statement.recoverySignature === undefined
        ? {}
        : { recoverySignature: toBase64Url(statement.recoverySignature) }),
    })),
  };
}
