import { describe, expect, it } from 'vitest';

import {
  credentialsMessage,
  identityDeletionMessage,
  keyReplacementMessage,
  sign,
  vaultAcceptanceMessage,
} from '../../src/index.ts';
import { identityOf } from '../support/fixtures.ts';
import { child, hex, num, text, toHex, vectors } from '../support/vectors.ts';

const REQUESTS = child(vectors('identity.json'), 'requests');
const signer = child(REQUESTS, 'signer');
const userId = text(signer, 'userId');
const keyVersion = num(signer, 'keyVersion');
const alice = identityOf(userId, keyVersion);

describe('signed requests', () => {
  it('change the credentials', () => {
    const json = child(REQUESTS, 'credentials');
    const kdf = child(json, 'kdf');
    const message = credentialsMessage({
      userId,
      keyVersion,
      credentialsVersion: num(json, 'credentialsVersion'),
      privateKeyBundle: hex(json, 'privateKeyBundle'),
      kdf: {
        salt: hex(kdf, 'salt'),
        memoryKib: num(kdf, 'memoryKib'),
        iterations: num(kdf, 'iterations'),
        parallelism: 1,
      },
    });
    expect(toHex(message)).toBe(text(json, 'message'));
    expect(sign(alice.signingSeed, message)).toEqual(hex(json, 'signature'));
  });

  it('delete the identity, with the recovery key too', () => {
    const json = child(REQUESTS, 'identityDeletion');
    const message = identityDeletionMessage({
      userId,
      keyVersion,
      credentialsVersion: num(json, 'credentialsVersion'),
      notAfter: num(json, 'notAfter'),
    });
    expect(toHex(message)).toBe(text(json, 'message'));
    expect(sign(alice.signingSeed, message)).toEqual(hex(json, 'signature'));
    expect(sign(alice.recoverySigningSeed, message)).toEqual(hex(json, 'recoverySignature'));
  });

  it('accept a vault at a head', () => {
    const json = child(REQUESTS, 'vaultAcceptance');
    const message = vaultAcceptanceMessage({
      userId,
      keyVersion,
      vaultId: text(json, 'vaultId'),
      logSeq: num(json, 'logSeq'),
      logHeadHash: hex(json, 'logHeadHash'),
    });
    expect(toHex(message)).toBe(text(json, 'message'));
    expect(sign(alice.signingSeed, message)).toEqual(hex(json, 'signature'));
  });

  it('replace the keys', () => {
    const json = child(REQUESTS, 'keyReplacement');
    const message = keyReplacementMessage({
      keys: alice.keys,
      notAfter: num(json, 'notAfter'),
    });
    expect(toHex(message)).toBe(text(json, 'message'));
    expect(sign(alice.signingSeed, message)).toEqual(hex(json, 'signature'));
  });
});
