import { describe, expect, it } from 'vitest';

import { readListing } from '../../src/api/listing.ts';

/** Reads the pages given, whose cursors are their numbers. */
function read(
  pages: readonly (readonly string[])[],
  isEndless = false,
): Promise<readonly string[]> {
  return readListing(
    (cursor) => {
      const index = Number(cursor ?? 0);
      const items = pages[index % pages.length] ?? [];
      const isLast = !isEndless && index === pages.length - 1;
      return Promise.resolve(isLast ? { items } : { items, nextCursor: String(index + 1) });
    },
    (item) => item,
    3,
  );
}

describe('a listing', () => {
  it('is read to its end, in order', async () => {
    expect(await read([['a', 'b'], ['c'], []])).toEqual(['a', 'b', 'c']);
    expect(await read([[]])).toEqual([]);
  });

  it('is refused when a page brings nothing new but promises more', async () => {
    const refused = { code: 'unexpected_response' };
    await expect(read([['a'], [], ['b']])).rejects.toMatchObject(refused);
    await expect(read([['a'], ['b']], true)).rejects.toMatchObject(refused);
  });

  it('is refused when it holds more than there can be', async () => {
    const refused = { code: 'unexpected_response' };
    await expect(
      read([
        ['a', 'b'],
        ['c', 'd'],
      ]),
    ).rejects.toMatchObject(refused);
  });
});
