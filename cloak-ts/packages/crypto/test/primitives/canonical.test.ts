import { describe, expect, it } from 'vitest';

import {
  identityDeletionMessage,
  keyReplacementMessage,
  vaultAcceptanceMessage,
} from '../../src/index.ts';
import { bundleAd } from '../../src/identity/keyBundles.ts';
import { keyStatementMessage } from '../../src/identity/keyStatements.ts';
import { localRecordAd } from '../../src/identity/localState.ts';
import { fingerprintMessage } from '../../src/identity/publicKeys.ts';
import { Canonical } from '../../src/primitives/canonical.ts';
import { LABELS } from '../../src/primitives/labels.ts';
import { nodeDeletionMessage } from '../../src/sections/nodeDeletions.ts';
import { sectionContentAd } from '../../src/sections/sectionContent.ts';
import { sectionHeaderMessage } from '../../src/sections/sectionWrites.ts';
import { logMessage } from '../../src/vault/logEntries.ts';
import { envelopeContext, previousKeyAd } from '../../src/vault/vaultKeys.ts';
import { identityNamed } from '../support/fixtures.ts';
import {
  fromHex,
  named,
  objects,
  text,
  texts,
  toHex,
  vectors,
  type Json,
} from '../support/vectors.ts';

const ENCODING = vectors('encoding.json');
const CASES = objects(ENCODING, 'cases');

/** Encodes one typed field of a vector. */
function encodeField(builder: Canonical, field: Json): Canonical {
  const value = field['value'];
  switch (text(field, 'type')) {
    case 'label':
    case 'str':
      return builder.str(String(value));
    case 'u8':
      return builder.u8(Number(value));
    case 'u32':
      return builder.u32(Number(value));
    case 'u64':
      return builder.u64(BigInt(String(value)));
    case 'flag':
      return builder.flag(value === 1);
    case 'uuid':
      return builder.uuid(String(value));
    case 'key32':
      return builder.key32(fromHex(String(value)));
    case 'digest32':
      return builder.digest32(fromHex(String(value)));
    default:
      throw new Error(`Unknown field type ${text(field, 'type')}`);
  }
}

/** The field values of a case, by position. */
function valuesOf(name: string): {
  str(index: number): string;
  num(index: number): number;
  bytes(index: number): Uint8Array;
} {
  const values = objects(named(CASES, name), 'fields').map((field) => String(field['value']));
  const at = (index: number): string => values[index] ?? '';
  return { str: at, num: (index) => Number(at(index)), bytes: (index) => fromHex(at(index)) };
}

describe('canonical encoding', () => {
  it.each(CASES.map((vector) => [text(vector, 'name'), vector] as const))(
    'encodes the fields of %s',
    (_, vector) => {
      const built = objects(vector, 'fields').reduce(encodeField, new Canonical()).build();
      expect(toHex(built)).toBe(text(vector, 'expected'));
    },
  );

  it('refuses values it cannot hold', () => {
    expect(() => new Canonical().u8(256)).toThrow(RangeError);
    expect(() => new Canonical().u32(-1)).toThrow(RangeError);
    expect(() => new Canonical().u64(2n ** 64n)).toThrow(RangeError);
    expect(() => new Canonical().key32(new Uint8Array(31))).toThrow(RangeError);
    expect(() => new Canonical().str('x'.repeat(65_536))).toThrow(RangeError);
    for (const value of texts(ENCODING, 'notWellFormed'))
      expect(() => new Canonical().str(value)).toThrow(RangeError);
  });
});

describe('protocol messages', () => {
  const v1 = identityNamed('alice-v1').keys;
  const v2 = identityNamed('alice-v2').keys;
  const alice = v1.userId;

  it.each([
    ['private-key-bundle-ad', () => bundleAd(LABELS.privateKeyBundle, alice, 2)],
    ['recovery-key-bundle-ad', () => bundleAd(LABELS.recoveryKeyBundle, alice, 1)],
    ['fingerprint-message', () => fingerprintMessage(v1)],
    ['key-statement-v1', () => keyStatementMessage(v1)],
    ['key-statement-v2', () => keyStatementMessage(v2, v1)],
    ['local-record-ad', () => localRecordAd(valuesOf('local-record-ad').str(1))],
    [
      'identity-deletion-message',
      () => {
        const v = valuesOf('identity-deletion-message');
        return identityDeletionMessage({
          userId: v.str(1),
          keyVersion: v.num(2),
          credentialsVersion: v.num(3),
          notAfter: v.num(4),
        });
      },
    ],
    [
      'envelope-context',
      () => {
        const v = valuesOf('envelope-context');
        return envelopeContext(v.str(1), v.num(2), { userId: v.str(3), userKeyVersion: v.num(4) });
      },
    ],
    [
      'vault-previous-ad',
      () => {
        const v = valuesOf('vault-previous-ad');
        return previousKeyAd({
          vaultId: v.str(1),
          keyVersion: v.num(2),
          previousVersion: v.num(3),
        });
      },
    ],
    [
      'vault-acceptance',
      () => {
        const v = valuesOf('vault-acceptance');
        return vaultAcceptanceMessage({
          userId: v.str(1),
          keyVersion: v.num(2),
          vaultId: v.str(3),
          logSeq: v.num(4),
          logHeadHash: v.bytes(5),
        });
      },
    ],
    [
      'vault-log-message',
      () => {
        const v = valuesOf('vault-log-message');
        return logMessage({
          vaultId: v.str(1),
          seq: v.num(2),
          previousHash: v.bytes(3),
          kind: 'member_keys_replaced',
          vaultKind: 'shared',
          subjectUserId: v.str(6),
          role: 'admin',
          keyVersion: v.num(8),
          subjectKeys: v.bytes(9),
          subjectKeyVersion: v.num(10),
          keyCommitment: v.bytes(11),
          checkpoint: v.bytes(12),
          authorUserId: v.str(13),
          authorKeyVersion: v.num(14),
        });
      },
    ],
    [
      'vault-log-message-absent-fields',
      () => {
        const v = valuesOf('vault-log-message-absent-fields');
        return logMessage({
          vaultId: v.str(1),
          seq: v.num(2),
          previousHash: v.bytes(3),
          kind: 'vault_deleted',
          keyVersion: v.num(8),
          authorUserId: v.str(13),
          authorKeyVersion: v.num(14),
        });
      },
    ],
    [
      'section-content-ad',
      () => {
        const v = valuesOf('section-content-ad');
        return sectionContentAd({
          vaultId: v.str(1),
          nodeId: v.str(2),
          sectionName: v.str(3),
          vaultKeyVersion: v.num(4),
        });
      },
    ],
    [
      'section-write-message',
      () => {
        const v = valuesOf('section-write-message');
        return sectionHeaderMessage({
          vaultId: v.str(1),
          nodeId: v.str(2),
          sectionName: v.str(3),
          vaultKeyVersion: v.num(4),
          dataVersion: v.num(5),
          deleted: false,
          logSeq: v.num(7),
          logHeadHash: v.bytes(8),
          previousWriteHash: v.bytes(9),
          writerUserId: v.str(10),
          writerKeyVersion: v.num(11),
          ciphertextHash: v.bytes(12),
        });
      },
    ],
    [
      'node-deletion-message',
      () => {
        const v = valuesOf('node-deletion-message');
        return nodeDeletionMessage({
          vaultId: v.str(1),
          nodeId: v.str(2),
          logSeq: v.num(3),
          logHeadHash: v.bytes(4),
          sectionsDigest: v.bytes(5),
          writerUserId: v.str(6),
          writerKeyVersion: v.num(7),
        });
      },
    ],
    [
      'key-replacement-message',
      () => {
        const v = valuesOf('key-replacement-message');
        return keyReplacementMessage({ keys: v2, notAfter: v.num(4) });
      },
    ],
  ] as const)('build %s', (name, build) => {
    expect(toHex(build())).toBe(text(named(CASES, name), 'expected'));
  });
});
