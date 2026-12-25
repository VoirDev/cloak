// kdf.json: every derived key (PROTOCOL.md §5.3–§5.5, §6.1, §15).

import { fixture, utf8 } from '../reference/bytes.mjs';
import { argon2id } from '../reference/ciphers.mjs';
import {
  contentKeyOf, keyCommitmentOf, localRecordKeyOf, privateKeyBundleKeyOf, recoveryKeyBundleKeyOf, secretKeyMaterialOf, wrapKeyOf,
} from '../reference/messages.mjs';
import { encoded } from './json.mjs';
import { PERSONAL_VAULT_ID, SHARED_VAULT_ID, alice, alice2, vaultKeyOf } from './people.mjs';

export const localStateKeys = [fixture('alice-local-state-key-1', 32), fixture('alice-local-state-key-2', 32)];

const master = (() => {
  const password = 'correct horse battery staple ✓ ﬁ';
  const passwordUtf8 = utf8(password.normalize('NFKC'));
  const kdf = { salt: fixture('alice-kdf-salt', 16), memoryKib: 65_536, iterations: 3, parallelism: 1 };
  const secretKey = fixture('alice-secret-key', 16);
  const passwordKey = argon2id(passwordUtf8, kdf.salt, kdf.memoryKib, kdf.iterations);
  const secretKeyMaterial = secretKeyMaterialOf(secretKey, alice.userId);
  const masterKey = Buffer.from(passwordKey.map((b, i) => b ^ secretKeyMaterial[i]));
  return {
    userId: alice.userId, password, passwordUtf8, kdf, secretKey, passwordKey, secretKeyMaterial, masterKey,
    privateKeyBundleKey: privateKeyBundleKeyOf(masterKey),
  };
})();

export const privateKeyBundleKey = master.privateKeyBundleKey;

const kdfParameters = ([memoryKib, iterations, parallelism = 1, saltBytes = 16]) =>
  ({ salt: fixture('kdf-limits-salt', saltBytes), memoryKib, iterations, parallelism });

export const kdfVectors = () => encoded({
  description: 'Key derivation (PROTOCOL.md §5.3–§5.5, §6.1, §15). `passwordUtf8` is the password after NFKC.',
  masterKey: master,
  kdfLimits: {
    accept: [[65_536, 2], [1_048_576, 10]].map(kdfParameters),
    refuse: [
      [65_535, 2], [65_536, 1], [1_048_577, 2], [65_536, 11], [65_536, 3, 0], [65_536, 3, 2], [65_536, 3, 1, 15], [65_536, 3, 1, 17],
    ].map(kdfParameters),
  },
  recoveryKeys: [alice, alice2].map((id) => ({
    userId: id.userId,
    keyVersion: id.keyVersion,
    recoveryKey: id.recoveryKey,
    recoveryKeyBundleKey: recoveryKeyBundleKeyOf(id.recoveryKey, id.userId),
    recoverySigningSeed: id.recoverySigningSeed,
    recoverySigningPublicKey: id.recoverySigningPublicKey,
  })),
  vaultKeys: [PERSONAL_VAULT_ID, SHARED_VAULT_ID].flatMap((vaultId) => [1, 2, 3, 4, 5].map((keyVersion) => {
    const vaultKey = vaultKeyOf(vaultId, keyVersion);
    return {
      vaultId, keyVersion, vaultKey,
      contentKey: contentKeyOf(vaultKey, vaultId),
      wrapKey: wrapKeyOf(vaultKey, vaultId),
      keyCommitment: keyCommitmentOf(vaultKey, vaultId, keyVersion),
    };
  })),
  localState: localStateKeys.map((localStateKey) => ({
    userId: alice.userId, localStateKey, recordKey: localRecordKeyOf(localStateKey, alice.userId),
  })),
});
