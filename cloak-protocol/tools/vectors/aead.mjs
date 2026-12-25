// aead.json: encrypted blobs and padding (PROTOCOL.md §4, §5.4, §5.5, §6.2, §8.1, §15).

import { EMPTY, assert, fixture, utf8 } from '../reference/bytes.mjs';
import { decryptBlob, encryptBlob, pad, unpad } from '../reference/ciphers.mjs';
import {
  bundlePlaintext, contentKeyOf, localRecordAd, localRecordKeyOf, previousWrappedKeyAd, privateKeyBundleAd, recoveryKeyBundleAd,
  recoveryKeyBundleKeyOf, sectionContentAd, wrapKeyOf,
} from '../reference/messages.mjs';
import { encoded } from './json.mjs';
import { localStateKeys, privateKeyBundleKey } from './kdf.mjs';
import { SHARED_VAULT_ID, alice, alice2, vaultKeyOf } from './people.mjs';
import { teamServer } from './scenarios.mjs';

const refusal = (attempt) => {
  try {
    attempt();
    return null;
  } catch (error) {
    return error.message;
  }
};

export function aeadVectors() {
  const { userId } = alice;
  const [key1, key2, key3] = [1, 2, 3].map((version) => vaultKeyOf(SHARED_VAULT_ID, version));
  const bundle1 = bundlePlaintext(alice, localStateKeys[0]);
  const bundle2 = bundlePlaintext(alice2, localStateKeys[1], [alice.encryptionPrivateKey]);
  const sectionAd = (keyVersion) => sectionContentAd(SHARED_VAULT_ID, teamServer, 'general', keyVersion);
  const cases = [
    ['private-key-bundle-v1', privateKeyBundleKey, privateKeyBundleAd(userId, 1), bundle1],
    ['private-key-bundle-v2', privateKeyBundleKey, privateKeyBundleAd(userId, 2), bundle2, 'carries the version-1 X25519 private key'],
    ['recovery-key-bundle-v1', recoveryKeyBundleKeyOf(alice.recoveryKey, userId), recoveryKeyBundleAd(userId, 1), bundle1],
    ['section-content', contentKeyOf(key1, SHARED_VAULT_ID), sectionAd(1), pad(utf8('{"name":"db-1"}'))],
    ['previous-wrapped-key', wrapKeyOf(key2, SHARED_VAULT_ID), previousWrappedKeyAd(SHARED_VAULT_ID, 2, 1), key1],
    ['previous-wrapped-key-over-a-spoiled-version', wrapKeyOf(key3, SHARED_VAULT_ID), previousWrappedKeyAd(SHARED_VAULT_ID, 3, 1), key1],
    ['local-record', localRecordKeyOf(localStateKeys[0], userId), localRecordAd(`cloak/v1/${userId}/pins`), utf8('{"pins":[]}')],
  ].map(([name, key, ad, plaintext, note]) => {
    const nonce = fixture(`nonce-${name}`, 24);
    const blob = encryptBlob(key, nonce, ad.bytes(), plaintext);
    assert(decryptBlob(key, ad.bytes(), blob).equals(plaintext), `${name} round trip`);
    return { name, key, nonce, ad: ad.bytes(), plaintext, blob, note };
  });

  const section = cases.find((c) => c.name === 'section-content');
  const flipped = Buffer.from(section.blob);
  flipped[flipped.length - 1] ^= 1;
  const negatives = [
    { name: 'ad-of-another-key-version', ad: sectionAd(2).bytes(), blob: section.blob },
    { name: 'tag-changed', ad: section.ad, blob: flipped },
    { name: 'unknown-format', ad: section.ad, blob: Buffer.concat([Buffer.from([2]), section.blob.subarray(1)]) },
    { name: 'shorter-than-nonce-and-tag', ad: section.ad, blob: section.blob.subarray(0, 40) },
  ].map((n) => {
    assert(refusal(() => decryptBlob(section.key, n.ad, n.blob)) !== null, `aead ${n.name}`);
    return { ...n, key: section.key, reason: 'decryption_failed' };
  });

  const paddingNegatives = [
    ['two-blocks-of-padding', Buffer.concat([utf8('x'), Buffer.from([0x80]), Buffer.alloc(510)])],
    ['no-marker', Buffer.alloc(256)],
    ['byte-after-marker', Buffer.concat([utf8('x'), Buffer.from([0x80, 0x01]), Buffer.alloc(253)])],
    ['not-whole-blocks', Buffer.concat([utf8('x'), Buffer.from([0x80]), Buffer.alloc(10)])],
    ['empty', EMPTY],
  ].map(([name, input]) => {
    assert(refusal(() => unpad(input)) === 'bad_padding', `padding ${name}`);
    return { name, input, reason: 'bad_padding' };
  });

  return encoded({
    description:
      'Encrypted blobs, XChaCha20-Poly1305 (PROTOCOL.md §4): blob = 0x01 || nonce || ciphertext || tag. Padding as in §8.1.',
    hchacha20: {
      source: 'draft-irtf-cfrg-xchacha-03 §2.2.1',
      key: '000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f',
      nonce: '000000090000004a0000000031415927',
      subkey: '82413b4227b27bfed30e42508a877d73a0f9e4d58a74a853c12ec41326d3ecdc',
    },
    cases,
    negatives,
    padding: [0, 1, 255, 256, 300].map((length) => {
      const input = fixture(`pad-${length}`, length);
      assert(unpad(pad(input)).equals(input), `padding ${length}`);
      return { input, padded: pad(input) };
    }),
    paddingNegatives,
  });
}
