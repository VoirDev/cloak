/** A section name (`PROTOCOL.md` §8.1). */
const SECTION_NAME = /^[a-z][a-z0-9_]{0,63}$/;

/**
 * Whether a section name has the only form a writer signs and a reader accepts (`PROTOCOL.md` §8.1).
 *
 * @param name The name.
 * @returns Whether it is valid.
 */
export function isSectionName(name: unknown): name is string {
  return typeof name === 'string' && SECTION_NAME.test(name);
}
