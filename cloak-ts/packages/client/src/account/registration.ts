import { sameKeys, toBase64Url, type NewKeyVersion } from '@voirdev/cloak-crypto';

import { settled } from '../api/outcome.ts';
import { identity as identityShape, type Identity } from '../api/shapes.ts';
import { answer, type CloakApi, type Schemas } from '../api/transport.ts';
import { CloakApiError, isCloakApiError } from '../errors/CloakApiError.ts';
import { kdfBody } from './credentials.ts';
import { readIdentity } from './ownIdentity.ts';

/**
 * Registers a new identity (`PROTOCOL.md` §12.1). It is there when the server holds exactly its
 * keys.
 *
 * @param api HTTP client.
 * @param created The identity.
 * @throws {CloakApiError} the request's error when the server holds another identity, or none.
 */
export async function register(api: CloakApi, created: NewKeyVersion): Promise<void> {
  const { keys, statement } = created;
  const body: Schemas['RegisterIdentityRequest'] = {
    cryptoSuite: 1,
    encryptionPublicKey: toBase64Url(keys.encryptionPublicKey),
    signingPublicKey: toBase64Url(keys.signingPublicKey),
    recoverySigningPublicKey: toBase64Url(keys.recoverySigningPublicKey),
    signature: toBase64Url(statement.signature),
    kdf: kdfBody(created.kdf),
    privateKeyBundle: toBase64Url(created.privateKeyBundle),
    recoveryKeyBundle: toBase64Url(created.recoveryKeyBundle),
  };
  const isStored = (identity: Identity): true | undefined =>
    sameKeys(identity.keys, keys) || undefined;
  await settled<true>({
    send: async () => {
      const stored = await answer(api.POST('/identity', { body }), identityShape);
      if (isStored(stored) === undefined) throw new CloakApiError(201, undefined);
      return true;
    },
    look: async () => {
      try {
        return isStored(await readIdentity(api));
      } catch (error: unknown) {
        if (isCloakApiError(error, 'identity_required')) return undefined;
        throw error;
      }
    },
    refusedWhenDone: ['already_exists'],
  });
}
