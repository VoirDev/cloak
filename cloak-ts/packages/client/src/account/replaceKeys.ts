import {
  keyReplacementMessage,
  sameKeys,
  sign,
  toBase64Url,
  type NewKeyVersion,
} from '@voirdev/cloak-crypto';

import { settled } from '../api/outcome.ts';
import { sentInTime } from '../api/ServerInfo.ts';
import { identity as identityShape } from '../api/shapes.ts';
import { answer, type Schemas } from '../api/transport.ts';
import { CloakApiError } from '../errors/CloakApiError.ts';
import type { SessionContext } from '../SessionContext.ts';
import { kdfBody } from './credentials.ts';
import { readIdentity } from './ownIdentity.ts';

/**
 * Replaces the user's keys (`PROTOCOL.md` §5.6 step 1): one request that names no vault, so nobody in
 * one can hold it up. The vaults follow one by one, in a session of the new keys.
 *
 * @param context Works with the keys to replace.
 * @param created The new keys.
 * @throws {CloakApiError} the request's error when the server does not hold the new keys. While the
 *   outcome is open, the request may still arrive until its `notAfter`.
 */
export async function replaceKeys(
  { api, self, server }: SessionContext,
  created: NewKeyVersion,
): Promise<void> {
  const { keys } = created;
  const isApplied = async (): Promise<true | undefined> =>
    sameKeys((await readIdentity(api)).keys, keys) || undefined;
  // An earlier attempt may have been applied, and another tab may have settled it since.
  if (await isApplied()) return;
  await sentInTime(server, (notAfter) => {
    const body = requestOf(self.keyVersion, created, notAfter);
    return settled<true>({
      send: async () => {
        const stored = await answer(api.POST('/identity/keys', { body }), identityShape);
        if (!sameKeys(stored.keys, keys)) throw new CloakApiError(200, undefined);
        return true;
      },
      look: isApplied,
      refusedWhenDone: ['identity_version_conflict'],
    });
  });
}

/** The new keys as the API takes them. */
function requestOf(
  expectedKeyVersion: number,
  { keys, secrets, statement, kdf, privateKeyBundle, recoveryKeyBundle }: NewKeyVersion,
  notAfter: number,
): Schemas['ReplaceKeysRequest'] {
  const { recoverySignature } = statement;
  if (recoverySignature === undefined)
    throw new RangeError('A next key version is signed by the recovery key before it');
  const message = keyReplacementMessage({ keys, notAfter });
  return {
    expectedKeyVersion,
    encryptionPublicKey: toBase64Url(keys.encryptionPublicKey),
    signingPublicKey: toBase64Url(keys.signingPublicKey),
    recoverySigningPublicKey: toBase64Url(keys.recoverySigningPublicKey),
    signature: toBase64Url(statement.signature),
    recoverySignature: toBase64Url(recoverySignature),
    notAfter,
    replacementSignature: toBase64Url(sign(secrets.signingSeed, message)),
    kdf: kdfBody(kdf),
    privateKeyBundle: toBase64Url(privateKeyBundle),
    recoveryKeyBundle: toBase64Url(recoveryKeyBundle),
  };
}
