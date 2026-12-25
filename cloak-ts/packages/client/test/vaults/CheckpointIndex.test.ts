import { checkpointRoot, toBase64Url, type CheckpointLeaf } from '@voirdev/cloak-crypto';
import { describe, expect, it } from 'vitest';

import type { Limits } from '../../src/api/shapes.ts';
import { createApi } from '../../src/api/transport.ts';
import { CheckpointIndex } from '../../src/vaults/CheckpointIndex.ts';

const VAULT = '0192f5a3-0000-7aaa-8bbb-0123456789ab';
const LIMITS: Limits = {
  maxRequestBytes: 32_000_000,
  maxPageSize: 100,
  maxIndexPageSize: 1000,
  maxPageBytes: 8_388_608,
  maxSectionsPerNode: 1000,
  maxSectionsPerVault: 3,
  maxStoredEntriesPerVault: 1000,
  maxChangesPerRequest: 100,
};

/** A leaf of one of a few nodes. */
function leaf(node: number, dataVersion = 1): CheckpointLeaf {
  return {
    nodeId: `0192f5a5-1111-7aaa-8bbb-01234567890${String(node)}`,
    sectionName: 'general',
    dataVersion,
    writeHash: new Uint8Array(32).fill(dataVersion),
  };
}

/** What a server says of a checkpoint's leaves. */
interface Page {
  readonly leaves: readonly CheckpointLeaf[];
  readonly size?: number;
  readonly checkpointSeq?: number;
  readonly nextCursor?: string;
}

/** An index whose server gives these pages, one after another, counting the requests. */
function indexServing(pages: readonly Page[]) {
  const asked = { pages: 0 };
  const api = createApi({
    baseUrl: 'http://cloak.test/cloak/v1',
    fetch: () => {
      const page = pages[asked.pages % pages.length];
      asked.pages += 1;
      const leaves = page?.leaves.map((one) => ({ ...one, writeHash: toBase64Url(one.writeHash) }));
      return Promise.resolve(
        Response.json({ checkpointSeq: 3, size: leaves?.length, ...page, leaves }),
      );
    },
  });
  return { asked, index: new CheckpointIndex(api, () => Promise.resolve(LIMITS)) };
}

describe('the checkpoint index', () => {
  it('reads a list once for each signed root, and again once the vault is forgotten', async () => {
    const { index, asked } = indexServing([{ leaves: [leaf(1)] }]);
    const checkpoint = { seq: 3, root: checkpointRoot([leaf(1)]) };
    const contents = await index.open(VAULT, checkpoint);
    expect(contents.leafOf(leaf(1))).toEqual(leaf(1));
    expect(contents.holdsNode(leaf(2).nodeId)).toBe(false);
    await index.open(VAULT, checkpoint);
    expect(asked.pages).toBe(1);
    // Another history of the vault signs another checkpoint at the same entry.
    const other = { seq: 3, root: checkpointRoot([leaf(1, 2)]) };
    await expect(index.open(VAULT, other)).rejects.toMatchObject({ reason: 'bad_checkpoint' });
    index.forget(VAULT);
    await index.open(VAULT, checkpoint);
    expect(asked.pages).toBe(3);
  });

  it('puts the pages of a list together', async () => {
    const { index } = indexServing([
      { leaves: [leaf(1)], size: 2, nextCursor: 'more' },
      { leaves: [leaf(2)], size: 2 },
    ]);
    const root = checkpointRoot([leaf(1), leaf(2)]);
    expect((await index.open(VAULT, { seq: 3, root })).leaves).toHaveLength(2);
  });

  const whole = [leaf(1), leaf(2)];
  it.each([
    ['a leaf left out', [{ leaves: [leaf(1)] }], 'bad_checkpoint'],
    ['a leaf changed', [{ leaves: [leaf(1), leaf(2, 2)] }], 'bad_checkpoint'],
    ['another checkpoint', [{ leaves: whole, checkpointSeq: 4 }], 'state_mismatch'],
    ['more than it announced', [{ leaves: whole, size: 1 }], 'state_mismatch'],
    [
      'more than a vault holds',
      [{ leaves: [leaf(1)], size: 4, nextCursor: 'x' }],
      'state_mismatch',
    ],
    [
      'pages without an end',
      [
        { leaves: [leaf(1)], size: 3, nextCursor: 'x' },
        { leaves: [], size: 3, nextCursor: 'y' },
      ],
      'state_mismatch',
    ],
  ] satisfies [string, Page[], string][])('refuses %s', async (_, pages, reason) => {
    const { index } = indexServing(pages);
    const checkpoint = { seq: 3, root: checkpointRoot(whole) };
    await expect(index.open(VAULT, checkpoint)).rejects.toMatchObject({ reason });
  });
});
