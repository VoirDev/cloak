import type { Role, VaultKind } from '@voirdev/cloak-crypto';

import { vaultPage, type VaultView } from '../api/shapes.ts';
import { answer } from '../api/transport.ts';
import { CloakKeyChangedError } from '../errors/CloakKeyChangedError.ts';
import type { SessionContext } from '../SessionContext.ts';
import type { Keyring } from '../trust/Keyring.ts';

/** A vault as the server lists it, before verification: its word, not the log's. */
export interface VaultSummary {
  /** The vault. */
  readonly id: string;
  /** The kind the server claims. */
  readonly kind: VaultKind;
  /** The role the server claims for the signed-in user; `openVault` verifies it. */
  readonly role: Role;
  /** Instant it was created. */
  readonly createdAt: string;
  /** Whether the user accepted the vault. */
  readonly accepted: boolean;
  /**
   * Host user id of who added the user, when the server says and this device can name them. It could
   * say so of a vault of its own: `VerifiedVault.addedBy` comes from the signed log.
   */
  readonly addedBy?: string | undefined;
}

/** One page of a listing. */
export interface Page<T> {
  /** Items of this page. */
  readonly items: readonly T[];
  /** Cursor of the next page; absent on the last page. */
  readonly nextCursor?: string | undefined;
}

/** Which page of the user's vaults to read. */
export interface ListVaultsOptions {
  /** Lists the invitations the user has not answered instead of the vaults they accepted. */
  readonly pending?: boolean | undefined;
  /** Vaults per page, at most 100. */
  readonly limit?: number | undefined;
  /** `nextCursor` of the page before; the first page without it. */
  readonly cursor?: string | undefined;
}

/**
 * Reads a page of the user's vaults.
 *
 * @param context The session.
 * @param options Which page.
 * @returns The page.
 */
export async function listVaults(
  { api, keyring }: SessionContext,
  { pending, limit, cursor }: ListVaultsOptions = {},
): Promise<Page<VaultSummary>> {
  const query = {
    ...(pending === true ? { pending } : {}),
    ...(limit === undefined ? {} : { limit }),
    ...(cursor === undefined ? {} : { cursor }),
  };
  const page = await answer(api.GET('/vaults', { params: { query } }), vaultPage);
  try {
    await keyring.load(page.items.flatMap(({ addedByUserId }) => addedByUserId ?? []));
  } catch (error: unknown) {
    // A list says nothing certain: whoever's keys alarm keeps their vaults from opening, not this.
    if (!(error instanceof CloakKeyChangedError)) throw error;
  }
  return {
    items: page.items.map((view) => summaryOf(view, keyring)),
    ...(page.nextCursor === undefined ? {} : { nextCursor: page.nextCursor }),
  };
}

/**
 * A vault as the server lists it, for the application.
 *
 * @param view The server's word.
 * @param keyring Names people.
 * @returns The summary.
 */
function summaryOf(view: VaultView, keyring: Keyring): VaultSummary {
  const { id, kind, role, createdAt, accepted, addedByUserId } = view;
  const addedBy = addedByUserId === undefined ? undefined : keyring.hostIdOf(addedByUserId);
  return { id, kind, role, createdAt, accepted, ...(addedBy === undefined ? {} : { addedBy }) };
}
