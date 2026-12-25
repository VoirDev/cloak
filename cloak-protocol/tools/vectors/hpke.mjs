// hpke.json: vault keys sealed to members (PROTOCOL.md §4, §6.3).

import { assert, fixture } from '../reference/bytes.mjs';
import { hpkeSeal, openBlob } from '../reference/hpke.mjs';
import { ENVELOPE_INFO, envelopeContext } from '../reference/messages.mjs';
import { encoded } from './json.mjs';
import { PERSONAL_VAULT_ID, SHARED_VAULT_ID, alice, alice2, bob, vaultKeyOf } from './people.mjs';

export function hpkeVectors() {
  const cases = [
    ['personal-v1-to-alice-v1', PERSONAL_VAULT_ID, 1, alice],
    ['shared-v1-to-bob', SHARED_VAULT_ID, 1, bob],
    ['shared-v2-to-alice-v2', SHARED_VAULT_ID, 2, alice2],
  ].map(([name, vaultId, vaultKeyVersion, recipient]) => {
    const aad = envelopeContext(vaultId, vaultKeyVersion, recipient.userId, recipient.keyVersion).bytes();
    const plaintext = vaultKeyOf(vaultId, vaultKeyVersion);
    const ikmE = fixture(`ikmE-${name}`, 32);
    const { enc, ciphertext, skE } = hpkeSeal(recipient.encryptionPublicKey, ENVELOPE_INFO, aad, plaintext, ikmE);
    const blob = Buffer.concat([Buffer.from([1]), enc, ciphertext]);
    assert(blob.length === 81 && openBlob(recipient.encryptionPrivateKey, ENVELOPE_INFO, aad, blob).equals(plaintext), `${name} round trip`);
    return {
      name, vaultId, vaultKeyVersion, recipient: recipient.name, skR: recipient.encryptionPrivateKey, pkR: recipient.encryptionPublicKey,
      ikmE, skE, enc, info: ENVELOPE_INFO, aad, plaintext, blob,
    };
  });

  const sealed = cases.at(-1);
  const negatives = [
    ['user-key-version-of-another-time', envelopeContext(SHARED_VAULT_ID, 2, alice.userId, 1).bytes(), sealed.blob],
    ['envelope-of-another-vault', envelopeContext(PERSONAL_VAULT_ID, 2, alice.userId, 2).bytes(), sealed.blob],
    ['unknown-format', sealed.aad, Buffer.concat([Buffer.from([2]), sealed.blob.subarray(1)])],
    ['shorter-than-its-layout', sealed.aad, sealed.blob.subarray(0, 48)],
  ].map(([name, aad, blob]) => {
    let refused = false;
    try {
      openBlob(sealed.skR, ENVELOPE_INFO, aad, blob);
    } catch {
      refused = true;
    }
    assert(refused, `envelope ${name}`);
    return { name, skR: sealed.skR, info: ENVELOPE_INFO, aad, blob, reason: 'decryption_failed' };
  });

  return encoded({
    description:
      'Envelopes: HPKE RFC 9180 mode_base, DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, ChaCha20-Poly1305 (PROTOCOL.md §4, §6.3). ' +
      'blob = 0x01 || enc || ciphertext || tag. ikmE and skE make the blobs reproducible; every implementation opens each with skR.',
    suite: { kemId: '0x0020', kdfId: '0x0001', aeadId: '0x0003' },
    cases,
    negatives,
  });
}
