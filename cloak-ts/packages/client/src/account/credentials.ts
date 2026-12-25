import {
  credentialsMessage,
  DEFAULT_KDF_COST,
  deriveMasterKey,
  equalBytes,
  randomBytes,
  sealPrivateKeyBundle,
  sign,
  toBase64Url,
  type IdentitySecrets,
  type KdfParams,
} from '@voirdev/cloak-crypto';

import { settled } from '../api/outcome.ts';
import { identity as identityShape, type Identity } from '../api/shapes.ts';
import { answer, type CloakApi, type Schemas } from '../api/transport.ts';
import { CloakApiError } from '../errors/CloakApiError.ts';
import type { UnlockSecrets } from './openBundles.ts';
import { readIdentity } from './ownIdentity.ts';

/** New credentials, sealed and signed, not sent yet. */
export interface NewCredentials {
  /** The bundle they open. */
  readonly privateKeyBundle: Uint8Array;
  /** The request that stores them, the same bytes however often it is sent. */
  readonly request: Schemas['UpdateCredentialsRequest'];
}

/**
 * KDF parameters as the API takes them.
 *
 * @param kdf The parameters.
 * @returns Their JSON.
 */
export function kdfBody(kdf: KdfParams): Schemas['KdfParams'] {
  return {
    algorithm: 'argon2id',
    salt: toBase64Url(kdf.salt),
    memoryKib: kdf.memoryKib,
    iterations: kdf.iterations,
    parallelism: 1,
  };
}

/**
 * Seals the user's private keys under a new password or secret key, signed with their current key
 * so that the host's session alone cannot replace a bundle (`PROTOCOL.md` §5.5).
 *
 * @param identity The identity they replace the credentials of.
 * @param secrets Its opened private keys.
 * @param unlock The new password and secret key.
 * @returns What to send.
 */
export async function newCredentials(
  identity: Identity,
  secrets: IdentitySecrets,
  unlock: UnlockSecrets,
): Promise<NewCredentials> {
  const { userId, keyVersion } = identity.keys;
  const kdf: KdfParams = { salt: randomBytes(16), ...DEFAULT_KDF_COST, parallelism: 1 };
  const masterKey = await deriveMasterKey({ ...unlock, userId, kdf });
  let privateKeyBundle: Uint8Array;
  try {
    privateKeyBundle = sealPrivateKeyBundle(masterKey, identity.keys, secrets);
  } finally {
    masterKey.fill(0);
  }
  const statement = credentialsMessage({
    userId,
    keyVersion,
    credentialsVersion: identity.credentialsVersion + 1,
    privateKeyBundle,
    kdf,
  });
  const request = {
    keyVersion,
    expectedCredentialsVersion: identity.credentialsVersion,
    kdf: kdfBody(kdf),
    privateKeyBundle: toBase64Url(privateKeyBundle),
    signature: toBase64Url(sign(secrets.signingSeed, statement)),
  };
  return { privateKeyBundle, request };
}

/**
 * Stores new credentials. They are there when the server holds exactly their bundle.
 *
 * @param api HTTP client.
 * @param credentials What to store.
 * @throws {CloakApiError} the request's error when the server holds another bundle.
 */
export async function storeCredentials(api: CloakApi, credentials: NewCredentials): Promise<void> {
  const isStored = (identity: Identity): true | undefined =>
    equalBytes(identity.privateKeyBundle, credentials.privateKeyBundle) || undefined;
  await settled<true>({
    send: async () => {
      const stored = await answer(
        api.PUT('/identity/credentials', { body: credentials.request }),
        identityShape,
      );
      if (isStored(stored) === undefined) throw new CloakApiError(200, undefined);
      return true;
    },
    look: async () => isStored(await readIdentity(api)),
    refusedWhenDone: ['credentials_version_conflict'],
  });
}
