import { describe, expect, it } from 'vitest';

import {
  checkNodeDeletion,
  judgingCheckpoints,
  sectionsDigest,
  signNodeDeletion,
  type NodeDeletion,
} from '../../src/index.ts';
import { nodeDeletionMessage } from '../../src/sections/nodeDeletions.ts';
import {
  TRUST,
  checkpointsOf,
  errorCode,
  identityOf,
  logNamed,
  stateOf,
  toLeaf,
} from '../support/fixtures.ts';
import {
  child,
  hex,
  named,
  num,
  objects,
  optionalNum,
  reasonOf,
  text,
  toHex,
  vectors,
  type Json,
} from '../support/vectors.ts';

const FILE = vectors('sections.json');
const DELETIONS = objects(FILE, 'deletions');

/** A deletion as the file writes it. */
function toDeletion(json: Json): NodeDeletion {
  const header = child(json, 'header');
  return {
    vaultId: text(header, 'vaultId'),
    nodeId: text(header, 'nodeId'),
    logSeq: num(header, 'logSeq'),
    logHeadHash: hex(header, 'logHeadHash'),
    sectionsDigest: hex(header, 'sectionsDigest'),
    writerUserId: text(header, 'writerUserId'),
    writerKeyVersion: num(header, 'writerKeyVersion'),
    signature: hex(json, 'signature'),
  };
}

describe('node deletions', () => {
  it.each(DELETIONS.map((json) => [text(json, 'name'), json] as const))(
    'builds and digests %s',
    (_, json) => {
      const deletion = toDeletion(json);
      expect(toHex(nodeDeletionMessage(deletion))).toBe(text(json, 'message'));
      const sections = objects(json, 'sections').map((section) =>
        toLeaf({ nodeId: deletion.nodeId, ...section }),
      );
      expect(sectionsDigest(sections.toReversed())).toEqual(deletion.sectionsDigest);
    },
  );

  it('signs as the vectors do', () => {
    const deletion = toDeletion(named(DELETIONS, 'personal/notes'));
    const { signingSeed } = identityOf(deletion.writerUserId, deletion.writerKeyVersion);
    expect(signNodeDeletion(deletion, signingSeed)).toEqual(deletion.signature);
  });

  it('refuses to digest a section twice', () => {
    const section = { sectionName: 'a', dataVersion: 1, writeHash: new Uint8Array(32) };
    expect(errorCode(() => sectionsDigest([section, section]))).toBe('invalid_format');
  });

  it.each(
    objects(FILE, 'deletionCases').map((json, index) => {
      const seq = optionalNum(json, 'seq');
      const place =
        seq === undefined ? text(json, 'log') : `${text(json, 'log')} to ${String(seq)}`;
      return [`${String(index)} ${text(json, 'deletion')} in ${place}`, json] as const;
    }),
  )('judges case %s', (_, json) => {
    const vectorLog = logNamed(text(json, 'log'));
    const log = stateOf(vectorLog, optionalNum(json, 'seq'));
    const deletion = toDeletion(named(DELETIONS, text(json, 'deletion')));
    const marks = objects(json, 'marks').map((mark) => ({ logSeq: num(mark, 'logSeq') }));
    const options = { trust: TRUST, checkpoints: checkpointsOf(vectorLog), marks };
    const result = checkNodeDeletion(deletion, log, options);
    expect(result.ok ? undefined : result.reason).toBe(reasonOf(json));
    if (result.ok)
      expect(result.isRemembered).toBe(judgingCheckpoints(log, deletion.logSeq) === undefined);
  });

  it('refuses a field outside its type, without throwing', () => {
    const log = logNamed('personal');
    const deletion = toDeletion(named(DELETIONS, 'personal/notes'));
    const options = { trust: TRUST, checkpoints: checkpointsOf(log), marks: [] };
    for (const change of [
      { writerKeyVersion: 2 ** 32 },
      { sectionsDigest: new Uint8Array(31) },
      { nodeId: 'x' },
    ])
      expect(checkNodeDeletion({ ...deletion, ...change }, stateOf(log), options)).toEqual({
        ok: false,
        reason: 'malformed',
      });
  });
});
