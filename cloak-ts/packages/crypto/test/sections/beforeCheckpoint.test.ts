import { describe, expect, it } from 'vitest';

import {
  checkBeforeCheckpoint,
  checkpointRoot,
  openCheckpoint,
  type BeforeCheckpoint,
  type LatestWrite,
} from '../../src/index.ts';
import { toLeaf } from '../support/fixtures.ts';
import {
  child,
  num,
  objects,
  optionalHex,
  optionalNum,
  reasonOf,
  text,
  texts,
  vectors,
  type Json,
} from '../support/vectors.ts';

const CHECKS = objects(vectors('checkpoints.json'), 'authorChecks');

/** The last checkpoint of a case, if the vault has one. */
function lastOf(json: Json): BeforeCheckpoint['last'] {
  if (json['last'] === undefined) return undefined;
  const last = child(json, 'last');
  const leaves = objects(last, 'leaves').map(toLeaf);
  const contents = openCheckpoint(leaves, checkpointRoot(leaves));
  return contents && { seq: num(last, 'seq'), contents };
}

/** A served write of a case. */
const toWrite = (json: Json): LatestWrite => ({
  ...toLeaf(json),
  logSeq: num(json, 'logSeq'),
  deleted: num(json, 'deleted') === 1,
  previousWriteHash: optionalHex(json, 'previousWriteHash'),
});

/** What a case serves and remembers. */
const toServed = (json: Json): BeforeCheckpoint => ({
  last: lastOf(json),
  writes: objects(json, 'headers').map(toWrite),
  ends: objects(json, 'ends').map((end) => ({
    nodeId: text(end, 'nodeId'),
    logSeq: optionalNum(end, 'logSeq'),
  })),
  marks: objects(json, 'marks').map((mark) => ({ ...toLeaf(mark), logSeq: num(mark, 'logSeq') })),
  deletedNodes: new Set(texts(json, 'endedNodes')),
});

describe('before signing a checkpoint', () => {
  it.each(CHECKS.map((json) => [text(json, 'name'), json] as const))(
    'the author judges %s',
    (_, json) => {
      expect(checkBeforeCheckpoint(toServed(json))).toBe(reasonOf(json));
    },
  );

  it('the author refuses a section named twice, also as a deletion', () => {
    const first = CHECKS.find((json) => text(json, 'name') === 'first-checkpoint');
    if (first === undefined) throw new Error('case');
    const served = toServed(first);
    const [write] = served.writes;
    if (write === undefined) throw new Error('write');
    const twice = [...served.writes, { ...write, deleted: true }];
    expect(checkBeforeCheckpoint({ ...served, writes: twice })).toBe('malformed');
  });
});
