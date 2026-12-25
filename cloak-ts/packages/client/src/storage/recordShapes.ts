import { fromBase64Url, toBase64Url } from '@voirdev/cloak-crypto';
import * as z from 'zod';

/** Bytes, stored as base64url. */
export const storedBytes = z.codec(
  z.string(),
  z.custom<Uint8Array>((value) => value instanceof Uint8Array),
  { decode: (text) => fromBase64Url(text), encode: (bytes) => toBase64Url(bytes) },
);

/** A `seq`, a version or another count from 1. */
export const storedCount = z.number().int().positive();

/**
 * A map, stored as a list of pairs.
 *
 * @param pair Shape of a pair.
 * @returns The map's shape.
 */
export function storedMap<Key, Value>(pair: z.ZodType<[Key, Value]>) {
  return z.codec(
    z.array(pair),
    z.custom<ReadonlyMap<Key, Value>>((map) => map instanceof Map),
    { decode: (pairs) => new Map(pairs), encode: (map) => [...map] },
  );
}

/**
 * A set, stored as a list.
 *
 * @param item Shape of an item.
 * @returns The set's shape.
 */
export function storedSet<Item>(item: z.ZodType<Item>) {
  return z.codec(
    z.array(item),
    z.custom<ReadonlySet<Item>>((set) => set instanceof Set),
    { decode: (items) => new Set(items), encode: (set) => [...set] },
  );
}
