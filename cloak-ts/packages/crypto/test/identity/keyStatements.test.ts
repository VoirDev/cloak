import { describe, expect, it } from 'vitest';

import {
  followKeyChain,
  verifyKeyStatement,
  type KeyStatement,
  type PublicKeys,
} from '../../src/index.ts';
import { keyStatementMessage, signKeyStatement } from '../../src/identity/keyStatements.ts';
import { STATEMENTS, identityNamed, identityOf, toStatement } from '../support/fixtures.ts';
import {
  child,
  hex,
  num,
  objects,
  optionalText,
  reasonOf,
  text,
  toHex,
  vectors,
} from '../support/vectors.ts';

const IDENTITY = vectors('identity.json');
const v1 = identityNamed('alice-v1');
const v2 = identityNamed('alice-v2');
const chain = STATEMENTS.filter(({ keys }) => keys.userId === v1.keys.userId);
const second = chain.find(({ keys }) => keys.keyVersion === 2);
if (second === undefined) throw new Error('statement');

/** The version a statement follows, if any. */
const previousOf = ({ userId, keyVersion }: PublicKeys): PublicKeys | undefined =>
  keyVersion === 1 ? undefined : identityOf(userId, keyVersion - 1).keys;

describe('key statements', () => {
  it.each(
    objects(IDENTITY, 'statements').map(
      (json) => [text(json, 'userId'), num(json, 'keyVersion'), json] as const,
    ),
  )('of %s version %i are built, signed and verified', (userId, version, json) => {
    const { keys, signingSeed } = identityOf(userId, version);
    const previous = previousOf(keys);
    expect(toHex(keyStatementMessage(keys, previous))).toBe(text(json, 'message'));
    const signer =
      previous === undefined
        ? undefined
        : {
            keys: previous,
            recoverySigningSeed: identityOf(userId, version - 1).recoverySigningSeed,
          };
    const statement = toStatement(json);
    expect({
      recoverySignature: undefined,
      ...signKeyStatement(keys, signingSeed, signer),
    }).toEqual(statement);
    expect(verifyKeyStatement(statement, previous)).toBe(true);
  });

  it.each(
    objects(IDENTITY, 'statementNegatives').map((json) => [text(json, 'name'), json] as const),
  )('refuse %s', (_, json) => {
    expect(reasonOf(json)).toBe('bad_statement');
    const changed = json['changedKeys'] === undefined ? {} : child(json, 'changedKeys');
    const statement = {
      ...toStatement(child(json, 'statement')),
      keys: {
        ...identityNamed(text(json, 'identity')).keys,
        ...Object.fromEntries(Object.keys(changed).map((field) => [field, hex(changed, field)])),
      },
    };
    const previous = optionalText(json, 'previous');
    const follows = previous === undefined ? undefined : identityNamed(previous).keys;
    expect(verifyKeyStatement(statement, follows)).toBe(false);
  });

  it.each([
    ['a key version of 2^32', { keyVersion: 2 ** 32 }],
    ['an encryption key of 31 bytes', { encryptionPublicKey: new Uint8Array(31) }],
    ['a recovery signing key of 33 bytes', { recoverySigningPublicKey: new Uint8Array(33) }],
    ['an uppercase user id', { userId: v1.keys.userId.toUpperCase() }],
  ] as const)('refuse %s, without throwing', (_, change) => {
    expect(verifyKeyStatement({ ...second, keys: { ...second.keys, ...change } }, v1.keys)).toBe(
      false,
    );
  });

  it.each(['encryptionPublicKey', 'signingPublicKey', 'recoverySigningPublicKey'] as const)(
    'refuse an %s of small order',
    (field) => {
      const keys = { ...v1.keys, [field]: new Uint8Array(32) };
      expect(verifyKeyStatement(signKeyStatement(keys, v1.signingSeed))).toBe(false);
    },
  );
});

describe('a chain of key statements', () => {
  const alarm = (keyVersion: number) => ({ ok: false, reason: 'key_alarm', keyVersion });
  const broken = (keyVersion: number) => ({ ok: false, reason: 'bad_statement', keyVersion });
  const stranger = identityNamed('bob-v1').keys.signingPublicKey;

  it('leads from a trusted version to the newest', () => {
    expect(followKeyChain(v1.keys, STATEMENTS)).toEqual({ ok: true, versions: [v1.keys, v2.keys] });
    expect(followKeyChain(v1.keys, [])).toEqual({ ok: true, versions: [v1.keys] });
  });

  it('raises an alarm for other keys of a version', () => {
    const pinned = { ...v1.keys, signingPublicKey: stranger };
    expect(followKeyChain(pinned, chain)).toEqual(alarm(1));
    const other: KeyStatement = { ...second, keys: { ...v2.keys, signingPublicKey: stranger } };
    expect(followKeyChain(v1.keys, [...chain, other])).toEqual(alarm(2));
  });

  it('breaks at a statement that does not verify or fit its types', () => {
    const unsigned = { ...second, recoverySignature: undefined };
    expect(followKeyChain(v1.keys, [unsigned])).toEqual(broken(2));
    const short = { ...second, keys: { ...v2.keys, signingPublicKey: new Uint8Array(31) } };
    expect(followKeyChain(v1.keys, [short])).toEqual(broken(2));
    const last = { ...v1.keys, keyVersion: 2 ** 32 - 1 };
    const beyond = { ...second, keys: { ...v2.keys, keyVersion: 2 ** 32 } };
    expect(followKeyChain(last, [beyond])).toEqual(broken(2 ** 32));
  });
});
