// The people and keys all vectors share.

import { fixture } from '../reference/bytes.mjs';
import { ed25519PublicFromSeed, x25519PublicFromPrivate } from '../reference/curves.mjs';
import { recoverySigningSeedOf, userIdOf } from '../reference/messages.mjs';

/** One key version of a person, whose host user id is their name. */
function identity(name, keyVersion) {
  const label = `${name}-v${keyVersion}`;
  const userId = userIdOf(name);
  const encryptionPrivateKey = fixture(`${label}-x25519`, 32);
  const signingSeed = fixture(`${label}-ed25519`, 32);
  const recoveryKey = fixture(`${label}-recovery-key`, 32);
  const recoverySigningSeed = recoverySigningSeedOf(recoveryKey, userId);
  return {
    name: label,
    hostUserId: name,
    userId,
    keyVersion,
    encryptionPrivateKey,
    signingSeed,
    recoveryKey,
    recoverySigningSeed,
    encryptionPublicKey: x25519PublicFromPrivate(encryptionPrivateKey),
    signingPublicKey: ed25519PublicFromSeed(signingSeed),
    recoverySigningPublicKey: ed25519PublicFromSeed(recoverySigningSeed),
  };
}

export const alice = identity('alice', 1);
export const alice2 = identity('alice', 2);
export const bob = identity('bob', 1);
export const bob2 = identity('bob', 2);
export const bob3 = identity('bob', 3);
export const carol = identity('carol', 1);
export const dave = identity('dave', 1);
export const erin = identity('erin', 1);

/** Keys that call themselves Dave's second version and that no key statement makes his. */
export const daveUnchained = identity('dave', 2);

/** Every key version with a key statement, as every reader of the vectors trusts them. */
export const published = [alice, alice2, bob, bob2, bob3, carol, dave, erin];

export const directory = (userId, keyVersion) =>
  published.find((id) => id.userId === userId && id.keyVersion === keyVersion);

export const PERSONAL_VAULT_ID = '0192f5a3-0000-7aaa-8bbb-0123456789ab';
export const SHARED_VAULT_ID = '0192f5a3-0000-7aaa-8bbb-0123456789cd';

export const vaultKeyOf = (vaultId, version) => fixture(`vault-key-${vaultId}-v${version}`, 32);
