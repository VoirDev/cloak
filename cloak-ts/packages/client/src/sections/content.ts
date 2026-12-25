import { CloakInputError } from '../errors/CloakInputError.ts';

/**
 * Section content as JSON in UTF-8.
 *
 * @param content What the application saves.
 * @returns The bytes to encrypt.
 * @throws {CloakInputError} for a value without a JSON form, such as `undefined`, which must never pass
 *   for a deletion.
 */
export function encodeContent(content: unknown): Uint8Array {
  // Typed as a string, but `undefined`, functions and symbols have no JSON form.
  const text = JSON.stringify(content) as string | undefined;
  if (text === undefined) throw new CloakInputError('Section content has no JSON form');
  return new TextEncoder().encode(text);
}

/**
 * Reads decrypted content that was checked to be JSON.
 *
 * @param bytes The content.
 * @returns The value.
 */
export function decodeContent(bytes: Uint8Array): unknown {
  return JSON.parse(new TextDecoder().decode(bytes));
}

/**
 * Whether two values are saved as the same content.
 *
 * @param one A value.
 * @param other Another one.
 * @returns Whether their JSON is the same.
 */
export function sameContent(one: unknown, other: unknown): boolean {
  const normalized = (value: unknown): string =>
    JSON.stringify(decodeContent(encodeContent(value)));
  return normalized(one) === normalized(other);
}
