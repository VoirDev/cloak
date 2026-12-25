import { describe, expect, it } from 'vitest';

import type { Limits, ServedEnd, ServedHeader } from '../../src/api/shapes.ts';
import { FeedRead, type FeedPage } from '../../src/sections/FeedRead.ts';

const VAULT = '0192f5a3-0000-7aaa-8bbb-0123456789ab';
const LIMITS: Limits = {
  maxRequestBytes: 1,
  maxPageSize: 100,
  maxIndexPageSize: 1000,
  maxPageBytes: 10,
  maxSectionsPerNode: 1,
  maxSectionsPerVault: 3,
  maxStoredEntriesPerVault: 3,
  maxChangesPerRequest: 1,
};

/** A write of a node at a change; only what a feed is judged by. */
function write(changeSeq: number, nodeId = `node-${String(changeSeq)}`, bytes = 0): ServedHeader {
  return {
    vaultId: VAULT,
    nodeId,
    sectionName: 'general',
    changeSeq,
    ...(bytes === 0 ? {} : { ciphertext: new Uint8Array(bytes) }),
  } as unknown as ServedHeader;
}

/** The end of a node at a change. */
function end(changeSeq: number, nodeId: string): ServedEnd {
  return { nodeId, changeSeq, endedAt: '2026-01-01T00:00:00Z' };
}

/** A page up to a change. */
function page(
  items: readonly ServedHeader[],
  throughChangeSeq: number,
  lastChangeSeq: number,
  ended: readonly ServedEnd[] = [],
): FeedPage {
  return { items: [...items], ended: [...ended], throughChangeSeq, lastChangeSeq };
}

/** Takes pages in a new read; whether the last one ended it. */
function take(pages: readonly FeedPage[], after = 0): boolean {
  const read = new FeedRead(VAULT, after, LIMITS);
  return pages.map((one) => read.take(one)).at(-1) ?? false;
}

describe('a read of a change feed', () => {
  it('goes on until it has what is written meanwhile, but not forever', () => {
    const read = new FeedRead(VAULT, 0, LIMITS);
    expect(read.take(page([write(1)], 1, 2))).toBe(false);
    expect(read.after).toBe(1);
    // Written again meanwhile: the node comes a second time, past the end of this read.
    expect(read.take(page([write(2), write(3, 'node-1')], 3, 4))).toBe(false);
    expect(read.take(page([write(4, 'node-2')], 4, 4))).toBe(true);
    expect(read.after).toBe(4);

    const endless = new FeedRead(VAULT, 0, LIMITS);
    const next = (seq: number) => endless.take(page([write(seq)], seq, seq + 1));
    for (let seq = 1; seq <= 21; seq += 1) expect(next(seq)).toBe(false);
    // Honest people may write that fast too, so it is no alarm.
    expect(() => next(22)).toThrow(expect.objectContaining({ kind: 'wait' }));
  });

  it('takes an empty vault, and a feed with nothing new', () => {
    expect(take([page([], 0, 0)])).toBe(true);
    expect(take([page([], 5, 5)], 5)).toBe(true);
    // The writes up to there were replaced or removed since.
    expect(take([page([], 7, 7)], 5)).toBe(true);
  });

  it('takes the ends of nodes, which count as stored too', () => {
    expect(take([page([write(1)], 5, 5, [end(2, 'x'), end(3, 'y')])])).toBe(true);
    const tooMany = page([write(1), write(2)], 5, 5, [end(3, 'x'), end(4, 'y')]);
    expect(() => take([tooMany])).toThrow();
  });

  it.each([
    ['an end of a node twice', [page([], 5, 5, [end(1, 'x'), end(2, 'x')])]],
    ['an end outside the page', [page([], 2, 5, [end(3, 'x')])]],
    ['a page that brings nothing but promises more', [page([], 1, 5)]],
    ['a page that makes no progress', [page([write(1)], 1, 5), page([], 1, 5)]],
    ['a write before the page', [page([write(1)], 1, 5), page([write(1, 'x')], 2, 5)]],
    ['a write after the page', [page([write(3)], 2, 5)]],
    ['an end that moves back', [page([write(1)], 1, 5), page([write(2)], 2, 4)]],
    ['a page past its own end', [page([write(1)], 6, 5)]],
    ['a section twice', [page([write(1, 'x'), write(2, 'x')], 5, 5)]],
    [
      'more sections than a vault stores',
      [
        page(
          [1, 2, 3, 4].map((seq) => write(seq)),
          5,
          5,
        ),
      ],
    ],
    ['more ciphertext than a page holds', [page([write(1, 'x', 6), write(2, 'y', 6)], 5, 5)]],
    ['a write of another vault', [page([{ ...write(1), vaultId: 'other' }], 5, 5)]],
  ])('refuses %s', (_, pages) => {
    expect(() => take(pages)).toThrow(expect.objectContaining({ reason: 'state_mismatch' }));
  });
});
