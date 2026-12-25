import { CloakApiError } from '../errors/CloakApiError.ts';

/** One page of something the server lists with cursors. */
interface ListedPage<Item> {
  /** Items of the page. */
  readonly items: readonly Item[];
  /** Cursor of the next page; absent on the last. */
  readonly nextCursor?: string | undefined;
}

/**
 * Reads a listing to its end. The server picks the cursors, so it could keep a reader paging
 * forever: a page that promises more must bring something, nothing may be listed twice, and there is no
 * more than there can be.
 *
 * @param read Reads the page of a cursor, `undefined` for the first.
 * @param idOf What makes an item one of its kind.
 * @param most How many there can be (`PROTOCOL.md` §13).
 * @returns Every item, in the order listed.
 * @throws {CloakApiError} `unexpected_response` when a page makes no progress or there are too many items.
 */
export async function readListing<Item>(
  read: (cursor: string | undefined) => Promise<ListedPage<Item>>,
  idOf: (item: Item) => string | number,
  most: number,
): Promise<readonly Item[]> {
  const items = new Map<string | number, Item>();
  let cursor: string | undefined;
  do {
    const page = await read(cursor);
    cursor = page.nextCursor;
    if (cursor !== undefined && page.items.length === 0) throw new CloakApiError(200, undefined);
    for (const item of page.items) {
      const id = idOf(item);
      if (items.has(id)) throw new CloakApiError(200, undefined);
      items.set(id, item);
    }
    if (items.size > most) throw new CloakApiError(200, undefined);
  } while (cursor !== undefined);
  return [...items.values()];
}
