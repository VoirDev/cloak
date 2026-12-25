import { describe, expect, it } from 'vitest';

import {
  addedBy,
  createVaultLogReader,
  entryHash,
  keysDigest,
  logHead,
  memberSince,
  membershipAt,
  signLogEntry,
  type KeyTrust,
  type LogEntry,
  type LogEntryFields,
  type LogEntryKind,
  type PublicKeys,
  type VaultLogState,
} from '../../src/index.ts';
import type { ReadVaultLogResult } from '../../src/vault/readVaultLog.ts';
import { readVaultLog } from '../support/readVaultLog.ts';
import { KIND_CODE, ROLE_CODE, VAULT_KIND_CODE, logMessage } from '../../src/vault/logEntries.ts';
import {
  TRUST,
  identityNamed,
  identityOf,
  logNamed,
  stateOf,
  toLogEntry,
} from '../support/fixtures.ts';
import {
  child,
  named,
  num,
  object,
  objects,
  reasonOf,
  text,
  toHex,
  vectors,
} from '../support/vectors.ts';

const FILE = vectors('vault-log.json');
const LOG_NAMES = objects(FILE, 'logs').map((json) => text(json, 'name'));
const ALICE = identityNamed('alice-v1').keys.userId;
const BOB = identityNamed('bob-v1').keys.userId;

/** Orders the members of a state, which the vectors list in another order than a map keeps. */
const byUserId = (a: object, b: object): number =>
  text(object(a), 'userId') < text(object(b), 'userId') ? -1 : 1;

/** The state after an entry as the vectors write it. */
function summary(state: VaultLogState): unknown {
  const { seq, keyVersion } = logHead(state);
  return {
    seq,
    vaultKind: state.kind,
    deleted: state.deleted,
    keyVersion,
    rotationDue: state.rotationDue,
    members: [...state.members]
      .map(([userId, member]) => ({
        userId,
        role: member.role,
        keyVersion: member.keyVersion,
      }))
      .toSorted(byUserId),
  };
}

/** The verdict of a reading as the vectors write it. */
function verdict(result: ReadVaultLogResult): readonly [string | undefined, number | undefined] {
  return result.ok ? [undefined, undefined] : [result.reason, result.failSeq];
}

describe('log entries', () => {
  it('use the protocol enumerations', () => {
    expect(child(FILE, 'enumerations')).toEqual({
      role: ROLE_CODE,
      vaultKind: VAULT_KIND_CODE,
      kind: KIND_CODE,
    });
  });

  it.each(LOG_NAMES)('are built, hashed, signed and confirmed as in %s', (name) => {
    for (const json of objects(logNamed(name).json, 'entries')) {
      const entry = toLogEntry(json);
      expect(toHex(logMessage(entry))).toBe(text(json, 'message'));
      expect(toHex(entryHash(entry))).toBe(text(json, 'entryHash'));
      const author = identityOf(entry.authorUserId, entry.authorKeyVersion);
      expect(signLogEntry(entry, author.signingSeed)).toEqual(entry.signature);
      if (entry.confirmation !== undefined)
        expect(signLogEntry(entry, author.recoverySigningSeed)).toEqual(entry.confirmation);
    }
  });
});

describe('reading a vault log', () => {
  it.each(LOG_NAMES)('accepts %s and gives its state after every entry', (name) => {
    const log = logNamed(name);
    for (const expected of objects(log.json, 'states'))
      expect(summary(stateOf(log, num(expected, 'seq')))).toEqual({
        ...expected,
        members: objects(expected, 'members').toSorted(byUserId),
      });
  });

  it.each(LOG_NAMES)('gives the same state of %s continued from every entry', (name) => {
    const log = logNamed(name);
    const { vaultId, entries } = log;
    const full = stateOf(log);
    for (const { seq } of full.points) {
      const from = stateOf(log, seq);
      const members = new Map(from.members);
      const result = readVaultLog({ vaultId, entries: entries.slice(seq), trust: TRUST, from });
      expect(result).toEqual({ ok: true, state: full });
      expect(from.members).toEqual(members);
    }
  });

  it.each(objects(FILE, 'negatives').map((json) => [text(json, 'name'), json] as const))(
    'refuses %s',
    (_, json) => {
      const { vaultId, entries } = logNamed(text(json, 'log'));
      const all = [
        ...entries.slice(0, num(json, 'after')),
        ...objects(json, 'entries').map(toLogEntry),
      ];
      expect(verdict(readVaultLog({ vaultId, entries: all, trust: TRUST }))).toEqual([
        reasonOf(json),
        num(json, 'failSeq'),
      ]);
    },
  );

  it('refuses another vault, an empty log and a gap', () => {
    const { vaultId, entries } = logNamed('shared');
    const from = stateOf(logNamed('shared'), 4);
    const other = logNamed('personal').vaultId;
    expect(verdict(readVaultLog({ vaultId: other, entries, trust: TRUST }))).toEqual([
      'broken_chain',
      1,
    ]);
    expect(verdict(readVaultLog({ vaultId, entries: [], trust: TRUST }))).toEqual([
      'broken_chain',
      1,
    ]);
    expect(
      verdict(readVaultLog({ vaultId, entries: entries.slice(5), trust: TRUST, from })),
    ).toEqual(['broken_chain', 5]);
    expect(verdict(readVaultLog({ vaultId: other, entries: [], trust: TRUST, from }))).toEqual([
      'broken_chain',
      5,
    ]);
  });

  it('holds a forgotten vault to the head the device kept', () => {
    const { vaultId, entries } = logNamed('shared');
    const { points } = stateOf(logNamed('shared'));
    const head = points[3];
    const later = points[4];
    if (head === undefined || later === undefined) throw new Error('point');
    const read = (part: readonly LogEntry[], verifiedHead: { seq: number; hash: Uint8Array }) =>
      verdict(readVaultLog({ vaultId, entries: part, trust: TRUST, verifiedHead }));
    expect(read(entries, head)).toEqual([undefined, undefined]);
    expect(read(entries.slice(0, 4), later)).toEqual(['rollback', 5]);
    expect(read(entries, { seq: 4, hash: later.hash })).toEqual(['rollback', 4]);
  });

  it('refuses values no typed entry holds as malformed, without throwing', () => {
    const { vaultId, entries } = logNamed('shared');
    const [first, ...rest] = entries;
    if (first === undefined) throw new Error('entry');
    const changes: readonly Partial<LogEntry>[] = [
      { keyVersion: -1 },
      { authorKeyVersion: 1.5 },
      { vaultId: vaultId.toUpperCase() },
      { kind: 'toString' as LogEntryKind },
    ];
    for (const change of changes)
      expect(
        verdict(
          readVaultLog({ vaultId, entries: [{ ...first, ...change }, ...rest], trust: TRUST }),
        ),
      ).toEqual(['malformed', 1]);
  });
});

describe('reading a log page by page', () => {
  it.each(LOG_NAMES)('gives the state of %s whatever the pages', (name) => {
    const { vaultId, entries } = logNamed(name);
    for (const size of [1, 2, 3]) {
      const reader = createVaultLogReader({ vaultId, trust: TRUST });
      for (let start = 0; start < entries.length; start += size) {
        expect(reader.nextSeq).toBe(start + 1);
        // An empty page is no error of the log's own.
        expect(reader.read([])).toBeUndefined();
        expect(reader.read(entries.slice(start, start + size))).toBeUndefined();
      }
      expect(reader.finish()).toEqual({ ok: true, state: stateOf(logNamed(name)) });
    }
  });

  it('stops at the page that breaks a rule', () => {
    const { vaultId, entries } = logNamed('shared');
    const [first, second] = entries;
    if (first === undefined || second === undefined) throw new Error('entry');
    const reader = createVaultLogReader({ vaultId, trust: TRUST });
    expect(reader.read([first])).toBeUndefined();
    const refused = reader.read([{ ...second, signature: first.signature }]);
    expect(refused).toEqual({ ok: false, reason: 'bad_signature', failSeq: 2 });
  });
});

describe('a chain that a fingerprint showed to be false', () => {
  it('still verifies the history that names it, and does not supersede the true one', () => {
    const { vaultId, entries } = logNamed('shared');
    const [real = []] = TRUST.chainsOf(BOB);
    const [first] = real;
    if (first === undefined) throw new Error('chain');
    const truth = { ...first, signingPublicKey: identityNamed('erin-v1').keys.signingPublicKey };
    const trust: KeyTrust = {
      chainsOf: (userId) => (userId === BOB ? [[truth], real] : TRUST.chainsOf(userId)),
    };
    expect(readVaultLog({ vaultId, entries, trust }).ok).toBe(true);

    // The negative adds Bob back with a version the log shows replaced; the true keys are not it.
    const json = named(objects(FILE, 'negatives'), 'added-back-with-replaced-keys');
    const after = num(json, 'after');
    const [added] = objects(json, 'entries').map(toLogEntry);
    if (added === undefined) throw new Error('entry');
    const entry = { ...added, subjectKeys: keysDigest(truth), entryHash: undefined };
    const author = identityOf(entry.authorUserId, entry.authorKeyVersion);
    const signed = { ...entry, signature: signLogEntry(entry, author.signingSeed) };
    const readded = readVaultLog({
      vaultId,
      entries: [...entries.slice(0, after), signed],
      trust,
    });
    expect(verdict(readded)).toEqual([undefined, undefined]);
  });
});

describe('what a log state tells', () => {
  it('knows memberships by entry and who added a member', () => {
    const state = stateOf(logNamed('shared'));
    for (const userId of state.members.keys()) {
      const since = memberSince(state, userId);
      if (since === undefined) throw new Error('member');
      expect(membershipAt(state, userId, since - 1)).toBeUndefined();
      expect(membershipAt(state, userId, since)).toBeDefined();
      expect(addedBy(state, userId)).toBe(state.points[since - 1]?.authorUserId);
    }
    const stranger = '0192f5a6-0000-7000-8000-000000000000';
    expect(addedBy(state, stranger)).toBeUndefined();
    expect(memberSince(state, stranger)).toBeUndefined();
  });

  it('grows with the log, not with the log times the members', () => {
    const alice = identityNamed('alice-v1');
    const { vaultId, entries: accepted } = logNamed('shared');
    const [created] = accepted;
    if (created === undefined) throw new Error('entry');
    const people = Array.from({ length: 300 }, (_, index): PublicKeys => ({
      ...alice.keys,
      userId: `0192f5a6-0000-7000-8000-${String(index).padStart(12, '0')}`,
    }));
    const byId = new Map(people.map((keys) => [keys.userId, keys]));
    const trust: KeyTrust = {
      chainsOf: (userId) => {
        const keys = byId.get(userId);
        return keys === undefined ? TRUST.chainsOf(userId) : [[keys]];
      },
    };
    const entries: LogEntry[] = [created];
    let previousHash = entryHash(created);
    const append = (
      fields: Pick<LogEntryFields, 'kind' | 'keyVersion'> & Partial<LogEntryFields>,
    ): void => {
      const entry: LogEntryFields = {
        vaultId,
        seq: entries.length + 1,
        previousHash,
        authorUserId: alice.keys.userId,
        authorKeyVersion: 1,
        ...fields,
      };
      entries.push({ ...entry, signature: signLogEntry(entry, alice.signingSeed) });
      previousHash = entryHash(entry);
    };
    const subject = (keys: PublicKeys) => ({
      keyVersion: 1,
      subjectUserId: keys.userId,
      subjectKeys: keysDigest(keys),
      subjectKeyVersion: 1,
    });
    for (const keys of people) append({ kind: 'member_added', role: 'editor', ...subject(keys) });
    for (const keys of people) append({ kind: 'member_removed', ...subject(keys) });
    append({
      kind: 'key_rotated',
      keyVersion: 2,
      keyCommitment: new Uint8Array(32).fill(9),
      checkpoint: new Uint8Array(32).fill(8),
    });

    const result = readVaultLog({ vaultId, entries, trust });
    if (!result.ok) throw new Error(`${result.reason} at ${String(result.failSeq)}`);
    const { state } = result;
    expect([...state.members.keys()]).toEqual([ALICE]);
    const changes = [...state.history.values()].reduce((sum, list) => sum + list.length, 0);
    expect(changes).toBe(1 + 2 * people.length);
  });
});
