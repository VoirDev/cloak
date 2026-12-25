// encoding.json: canonical messages (PROTOCOL.md §3).

import { fixture, hex } from '../reference/bytes.mjs';
import { Canonical } from '../reference/canonical.mjs';
import {
  NIL_UUID, ZERO32, credentialsMessage, envelopeContext, fingerprintMessage, identityDeletionMessage, keyReplacementMessage, keyStatementMessage,
  keysDigest, localRecordAd, logMessage, nodeDeletionMessage, previousWrappedKeyAd, privateKeyBundleAd, recoveryKeyBundleAd, sectionContentAd,
  sectionWriteMessage, vaultAcceptanceMessage,
} from '../reference/messages.mjs';
import { SHARED_VAULT_ID, alice, alice2, bob } from './people.mjs';
import { teamServer } from './scenarios.mjs';

export function encodingVectors() {
  const userId = alice.userId;
  const messages = {
    'private-key-bundle-ad': privateKeyBundleAd(userId, 2),
    'recovery-key-bundle-ad': recoveryKeyBundleAd(userId, 1),
    'fingerprint-message': fingerprintMessage(alice),
    'key-statement-v1': keyStatementMessage(alice),
    'key-statement-v2': keyStatementMessage(alice2, keysDigest(alice)),
    'key-replacement-message': keyReplacementMessage({
      userId, keyVersion: 2, keysDigest: keysDigest(alice2), notAfter: 1_793_000_000,
    }),
    'credentials-message': credentialsMessage({
      userId, keyVersion: 2, credentialsVersion: 3, privateKeyBundle: fixture('encoding-bundle', 170), salt: fixture('encoding-salt', 16),
      memoryKib: 65_536, iterations: 3,
    }),
    'identity-deletion-message': identityDeletionMessage({ userId, keyVersion: 2, credentialsVersion: 3, notAfter: 1_793_000_000 }),
    'envelope-context': envelopeContext(SHARED_VAULT_ID, 2, bob.userId, 1),
    'vault-previous-ad': previousWrappedKeyAd(SHARED_VAULT_ID, 4, 2),
    'vault-log-message': logMessage({
      vaultId: SHARED_VAULT_ID, seq: 5, previousHash: fixture('encoding-previous-hash', 32), kind: 'member_keys_replaced', vaultKind: 'shared',
      subjectUserId: bob.userId, role: 'admin', keyVersion: 2, subjectKeys: keysDigest(bob), subjectKeyVersion: 7,
      keyCommitment: fixture('encoding-commitment', 32), checkpoint: fixture('encoding-checkpoint', 32),
      authorUserId: userId, authorKeyVersion: 3,
    }),
    'vault-log-message-absent-fields': logMessage({
      vaultId: SHARED_VAULT_ID, seq: 2, previousHash: fixture('encoding-previous-hash', 32), kind: 'vault_deleted', keyVersion: 1,
      authorUserId: userId, authorKeyVersion: 1,
    }),
    'vault-acceptance': vaultAcceptanceMessage({
      userId, keyVersion: 2, vaultId: SHARED_VAULT_ID, logSeq: 9, logHeadHash: fixture('encoding-head', 32),
    }),
    'section-content-ad': sectionContentAd(SHARED_VAULT_ID, teamServer, 'billing', 3),
    'section-write-message': sectionWriteMessage({
      vaultId: SHARED_VAULT_ID, nodeId: teamServer, sectionName: 'general', vaultKeyVersion: 2, dataVersion: 7, deleted: 0,
      logSeq: 9, logHeadHash: fixture('encoding-head', 32), previousWriteHash: fixture('encoding-previous-write', 32),
      writerUserId: bob.userId, writerKeyVersion: 1, ciphertextHash: fixture('encoding-ciphertext-hash', 32),
    }),
    'node-deletion-message': nodeDeletionMessage({
      vaultId: SHARED_VAULT_ID, nodeId: teamServer, logSeq: 9, logHeadHash: fixture('encoding-head', 32),
      sectionsDigest: fixture('encoding-sections', 32), writerUserId: bob.userId, writerKeyVersion: 1,
    }),
    'local-record-ad': localRecordAd(`cloak/v1/${userId}/pins`),
    'nil-and-zero': new Canonical().label('cloak/v1/test').uuid(NIL_UUID).digest32(ZERO32).flag(0),
    'unicode-string': new Canonical().label('cloak/v1/test').text('Привет, 世界'),
    'u64-large': new Canonical().label('cloak/v1/test').u64('18446744073709551615'),
  };
  return {
    description: 'Canonical encoding (PROTOCOL.md §3). Encode `fields` in order and compare with `expected`. A string in `notWellFormed` must be refused.',
    cases: Object.entries(messages).map(([name, message]) => ({ name, fields: message.fields, expected: hex(message.bytes()) })),
    notWellFormed: ['\ud800', 'a\udc00b'],
  };
}
