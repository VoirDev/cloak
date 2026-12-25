import {
  deriveRecoverySigningKey,
  equalBytes,
  fingerprint,
  fromRecoveryKeyCode,
  sameKeys,
  type PublicKeys,
} from '@voirdev/cloak-crypto';

import { identity as identityShape, type Identity } from '../api/shapes.ts';
import { answer, type CloakApi } from '../api/transport.ts';
import { CloakApiError } from '../errors/CloakApiError.ts';
import { CloakKeyChangedError } from '../errors/CloakKeyChangedError.ts';
import { CloakSessionOutdatedError } from '../errors/CloakSessionOutdatedError.ts';
import { CloakUnlockError } from '../errors/CloakUnlockError.ts';
import { askForKeys, derives, verifiedChain } from '../trust/servedKeys.ts';

/**
 * Reads the signed-in user's identity. The host user id the server names must derive its Cloak id
 * (`PROTOCOL.md` §5.0).
 *
 * @param api HTTP client.
 * @param signal Aborts the request.
 * @returns The identity as the server states it.
 */
export async function readIdentity(api: CloakApi, signal?: AbortSignal): Promise<Identity> {
  const init = signal === undefined ? {} : { signal };
  const identity = await answer(api.GET('/identity', init), identityShape);
  if (!derives(identity.hostUserId, identity.keys.userId)) throw new CloakApiError(200, undefined);
  return identity;
}

/**
 * Verifies the user's own key statements, which must lead to the keys of the opened bundle
 * (`PROTOCOL.md` §12.2).
 *
 * @param api HTTP client.
 * @param identity The identity whose bundle was opened.
 * @returns Every key version, from the first to the opened bundle's.
 * @throws {CloakKeyChangedError} when the statements lead elsewhere.
 * @throws {CloakSessionOutdatedError} when they go on past the bundle: another device replaced the
 *   keys in between.
 */
export async function verifyOwnKeys(
  api: CloakApi,
  { hostUserId, keys: own }: Identity,
): Promise<readonly [PublicKeys, ...PublicKeys[]]> {
  const served = (await askForKeys(api, [own.userId])).get(own.userId);
  const result = served && verifiedChain(served);
  const chain = result?.ok === true ? result.chain : [];
  const [first] = chain;
  const mine = chain[own.keyVersion - 1];
  if (first === undefined || mine === undefined || !sameKeys(mine, own))
    throw new CloakKeyChangedError(hostUserId, {
      trusted: fingerprint(own),
      served: mine && fingerprint(mine),
      confirmed: false,
    });
  if (chain.length > own.keyVersion) throw new CloakSessionOutdatedError();
  return [first, ...chain.slice(1)];
}

/**
 * Derives the recovery signing key of a typed code, once it proved to be the user's
 * (`PROTOCOL.md` §5.5).
 *
 * @param recoveryKeyCode The code, as typed.
 * @param own The keys whose recovery key it must be.
 * @returns The signing seed; the caller overwrites it once the action has ended.
 * @throws {CloakCryptoError} `bad_code` for a mistyped code.
 * @throws {CloakUnlockError} `wrong_recovery_key` for another code.
 */
export function recoverySeed(recoveryKeyCode: string, own: PublicKeys): Uint8Array {
  const recoveryKey = fromRecoveryKeyCode(recoveryKeyCode);
  const { seed, publicKey } = deriveRecoverySigningKey(recoveryKey, own.userId);
  recoveryKey.fill(0);
  if (equalBytes(publicKey, own.recoverySigningPublicKey)) return seed;
  seed.fill(0);
  throw new CloakUnlockError('wrong_recovery_key');
}

/**
 * Checks a typed recovery code on the device.
 *
 * @param recoveryKeyCode The code, as typed.
 * @param own The keys whose recovery key it must be.
 * @throws as {@link recoverySeed}.
 */
export function requireRecoveryKey(recoveryKeyCode: string, own: PublicKeys): void {
  recoverySeed(recoveryKeyCode, own).fill(0);
}
