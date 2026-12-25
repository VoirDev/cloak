/**
 * Makes the id of a new vault. Store it in the application's own row, then create the vault: an
 * interrupted creation can then be repeated.
 *
 * @returns A random lowercase UUID.
 */
export function newVaultId(): string {
  return crypto.randomUUID();
}

/**
 * Makes the node id of a new record. Store it in the application's own row, then create the record:
 * an interrupted creation can then be repeated.
 *
 * @returns A random lowercase UUID.
 */
export function newNodeId(): string {
  return crypto.randomUUID();
}

/** An id as the protocol writes it. */
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

/**
 * Whether a text is an id as the protocol writes it.
 *
 * @param id The text.
 * @returns Whether it is a lowercase UUID.
 */
export function isId(id: string): boolean {
  return UUID.test(id);
}
