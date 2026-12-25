import {
  encryptionKeyFor,
  equalBytes,
  isCloakCryptoError,
  isCommittedKey,
  logHead,
  openEnvelope,
  unwrapPreviousKey,
} from '@voirdev/cloak-crypto';

import type { Self } from '../account/Self.ts';
import { vaultKeys, type ServedVaultKey } from '../api/shapes.ts';
import { answer, type CloakApi } from '../api/transport.ts';
import { CloakApiError } from '../errors/CloakApiError.ts';
import { CloakKeyUnavailableError } from '../errors/CloakKeyUnavailableError.ts';
import { CloakSessionClosedError } from '../errors/CloakSessionClosedError.ts';
import type { OpenVault } from './OpenVault.ts';

/** Most items one page of a listing brings. */
const PAGE = 100;

/** An envelope that may hold a version's key. */
interface Envelope {
  /** Vault key version it is for. */
  readonly keyVersion: number;
  /** The user's key version it is sealed to. */
  readonly userKeyVersion: number;
  /** The sealed key. */
  readonly keyEnvelope: Uint8Array;
}

/** What a session opened of one vault's keys. */
interface OpenedKeys {
  /** Keys by version, each the one the log commits. */
  readonly keys: Map<number, Uint8Array>;
  /** What the log committed for each of them. */
  readonly commitments: Map<number, Uint8Array>;
  /** Which earlier version each opened key was seen to lead to. */
  readonly links: Map<number, number>;
  /** The log's length when everything the server has was tried last. */
  triedAt: number;
}

/** Keys an added member needs, from {@link VaultKeys.toHandOn}. */
export interface HeldKey {
  /** Vault key version. */
  readonly keyVersion: number;
  /** The key; the session owns it. */
  readonly key: Uint8Array;
}

/**
 * The keys of a session's vaults (`PROTOCOL.md` §6). A version is opened from any envelope the user
 * received or through the chain from a newer one, and the first key that matches the signed
 * commitment is taken; whatever does not match is passed over. So neither the server nor an admin
 * can hand the user another key, and a wrong one hides no more than the version it is for.
 */
export class VaultKeys {
  readonly #api: CloakApi;
  readonly #self: Self;
  readonly #vaults = new Map<string, OpenedKeys>();
  #closed = false;

  /**
   * @param api HTTP client.
   * @param self The user.
   */
  constructor(api: CloakApi, self: Self) {
    this.#api = api;
    this.#self = self;
  }

  /**
   * Opens a version of a vault's key.
   *
   * @param vault The verified vault.
   * @param keyVersion The version.
   * @returns The key, which the session owns; `undefined` when nothing the user was given opens it.
   */
  async open(vault: OpenVault, keyVersion: number): Promise<Uint8Array | undefined> {
    const opened = await this.#openCurrent(vault);
    if (!opened.keys.has(keyVersion)) await this.#openAll(vault, opened);
    return opened.keys.get(keyVersion);
  }

  /**
   * Opens the current version of a vault's key.
   *
   * @param vault The verified vault.
   * @returns The key and its version.
   * @throws {CloakKeyUnavailableError} when what the user was sent does not open.
   */
  async current(vault: OpenVault): Promise<HeldKey> {
    const { keyVersion } = logHead(vault.state);
    const key = await this.open(vault, keyVersion);
    if (key === undefined) throw new CloakKeyUnavailableError(vault.id, keyVersion);
    return { keyVersion, key };
  }

  /**
   * Opens the newest version the user can, which a rotation wraps by the next one (§7.4).
   *
   * @param vault The verified vault.
   * @returns It, or `undefined` when the user can open none.
   */
  async newest(vault: OpenVault): Promise<HeldKey | undefined> {
    const { keyVersion } = logHead(vault.state);
    await this.open(vault, keyVersion);
    const { keys } = this.#of(vault);
    const version = Math.max(0, ...keys.keys());
    const key = keys.get(version);
    return key && { keyVersion: version, key };
  }

  /**
   * The keys to seal to someone who is added (§6.3): the current one, and every version the user can
   * open that it does not lead to, as this client saw by opening the wraps.
   *
   * @param vault The verified vault.
   * @returns The keys, the current one first.
   * @throws {CloakKeyUnavailableError} when the user cannot open the current one.
   */
  async toHandOn(vault: OpenVault): Promise<readonly HeldKey[]> {
    const current = await this.current(vault);
    const opened = this.#of(vault);
    await this.#openAll(vault, opened);
    const reached = new Set<number>();
    let version: number | undefined = current.keyVersion;
    while (version !== undefined) {
      reached.add(version);
      version = opened.links.get(version);
    }
    const others = [...opened.keys]
      .filter(([keyVersion]) => !reached.has(keyVersion))
      .map(([keyVersion, key]) => ({ keyVersion, key }));
    return [current, ...others];
  }

  /** Wipes every opened key. Later calls fail. */
  close(): void {
    this.#closed = true;
    for (const { keys } of this.#vaults.values()) for (const key of keys.values()) key.fill(0);
    this.#vaults.clear();
  }

  /** What was opened of a vault, unless its log commits other keys now: a forgotten one may. */
  #of({ id, state }: OpenVault): OpenedKeys {
    if (this.#closed) throw new CloakSessionClosedError();
    const kept = this.#vaults.get(id);
    const isSame = [...(kept?.commitments ?? [])].every(([keyVersion, commitment]) =>
      equalBytes(commitment, state.commitments.get(keyVersion) ?? new Uint8Array()),
    );
    if (kept !== undefined && isSame) return kept;
    for (const key of kept?.keys.values() ?? []) key.fill(0);
    const opened = { keys: new Map(), commitments: new Map(), links: new Map(), triedAt: 0 };
    this.#vaults.set(id, opened);
    return opened;
  }

  /** Tries the envelope that came with the vault's view, which spares asking for the others. */
  async #openCurrent(vault: OpenVault): Promise<OpenedKeys> {
    const opened = this.#of(vault);
    const { keyVersion, keyEnvelope, envelopeUserKeyVersion: userKeyVersion } = vault.view;
    if (keyEnvelope !== undefined && userKeyVersion !== undefined)
      await this.#tryEnvelope(vault, opened, { keyVersion, userKeyVersion, keyEnvelope });
    return opened;
  }

  /** Opens every version the server has something for, once per state of the vault. */
  async #openAll(vault: OpenVault, opened: OpenedKeys): Promise<void> {
    const length = vault.state.points.length;
    if (opened.triedAt === length) return;
    const versions = await this.#readVersions(vault);
    this.#follow(vault, opened, versions);
    if (opened.keys.size < vault.state.commitments.size) {
      for (const { version: keyVersion, envelopes } of versions)
        for (const envelope of envelopes)
          await this.#tryEnvelope(vault, opened, { keyVersion, ...envelope });
      this.#follow(vault, opened, versions);
    }
    opened.triedAt = length;
  }

  /** Reads every version: the earlier key it carries and how the user received it. Newest first. */
  async #readVersions(vault: OpenVault): Promise<readonly ServedVaultKey[]> {
    const versions: ServedVaultKey[] = [];
    const { keyVersion: current } = logHead(vault.state);
    let after = 0;
    while (after < current) {
      const page = await answer(
        this.#api.GET('/vaults/{vaultId}/keys', {
          params: {
            path: { vaultId: vault.id },
            query: { limit: PAGE, ...(after === 0 ? {} : { afterVersion: after }) },
          },
        }),
        vaultKeys,
      );
      const last = page.items.at(-1);
      const rises = page.items.every(({ version }, index) => version === after + 1 + index);
      if (last === undefined || !rises) throw new CloakApiError(200, undefined);
      versions.push(...page.items);
      after = last.version;
    }
    return versions.reverse();
  }

  /** Opens what the opened keys lead to, from the newest version down. */
  #follow(vault: OpenVault, opened: OpenedKeys, versions: readonly ServedVaultKey[]): void {
    for (const { version, previousVersion, previousWrappedKey } of versions) {
      const key = opened.keys.get(version);
      if (key === undefined || previousWrappedKey === undefined || previousVersion >= version)
        continue;
      const link = { vaultId: vault.id, keyVersion: version, previousVersion };
      const previous = openedOrNothing(() => unwrapPreviousKey(key, link, previousWrappedKey));
      if (this.#take(vault, opened, previousVersion, previous))
        opened.links.set(version, previousVersion);
    }
  }

  /** Opens an envelope, unless its version is open already. */
  async #tryEnvelope(vault: OpenVault, opened: OpenedKeys, envelope: Envelope): Promise<void> {
    const { keyVersion, userKeyVersion, keyEnvelope } = envelope;
    if (opened.keys.has(keyVersion)) return;
    const { userId, keyVersion: ownVersion, secrets } = this.#self;
    const privateKey = encryptionKeyFor(secrets, ownVersion, userKeyVersion);
    if (privateKey === undefined) return;
    let key: Uint8Array | undefined;
    try {
      const recipient = { userId, userKeyVersion };
      key = await openEnvelope(privateKey, vault.id, keyVersion, recipient, keyEnvelope);
    } catch (error: unknown) {
      if (!isCloakCryptoError(error)) throw error;
    }
    this.#take(vault, opened, keyVersion, key);
  }

  /** Keeps a key that is the one the log commits for its version, and wipes any other. */
  #take(
    vault: OpenVault,
    opened: OpenedKeys,
    keyVersion: number,
    key: Uint8Array | undefined,
  ): boolean {
    if (key === undefined) return false;
    const committed = vault.state.commitments.get(keyVersion);
    const isRight =
      !this.#closed &&
      committed !== undefined &&
      isCommittedKey(key, vault.id, keyVersion, committed);
    if (isRight && !opened.keys.has(keyVersion)) {
      opened.keys.set(keyVersion, key);
      opened.commitments.set(keyVersion, committed);
    } else key.fill(0);
    return isRight;
  }
}

/** What [open] gives, or nothing when the ciphertext does not open. */
function openedOrNothing(open: () => Uint8Array): Uint8Array | undefined {
  try {
    return open();
  } catch (error: unknown) {
    if (isCloakCryptoError(error)) return undefined;
    throw error;
  }
}
