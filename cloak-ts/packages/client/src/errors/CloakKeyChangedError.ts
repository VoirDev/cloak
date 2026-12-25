import type { CloakErrorKind } from './CloakErrorKind.ts';

/** The fingerprints of a {@link CloakKeyChangedError}. */
export interface KeyChange {
  /** Fingerprint of the keys this device trusts, when it knows them. */
  readonly trusted?: string | undefined;
  /** Fingerprint of the keys the server gave, when it gave any. */
  readonly served?: string | undefined;
  /** Whether the user compared the trusted fingerprint in person. */
  readonly confirmed: boolean;
}

/**
 * The server gives other keys for a person than this device trusts, hides a newer version of them,
 * or gives statements that do not chain (`PROTOCOL.md` §9). The device keeps what it trusts and
 * opens nothing. Unless the trusted keys were compared in person, either may be the false ones.
 */
export class CloakKeyChangedError extends Error {
  /** What an application does with it. */
  readonly kind: CloakErrorKind = 'attack_possible';
  /** Host user id of the person, or their Cloak id when this device does not know it. */
  readonly userId: string;
  /** Fingerprint of the keys this device trusts, when it knows them. */
  readonly trusted: string | undefined;
  /** Fingerprint of the keys the server gave, when it gave any. */
  readonly served: string | undefined;
  /** Whether the user compared the trusted fingerprint in person. */
  readonly confirmed: boolean;

  /**
   * @param userId Host user id of the person.
   * @param change Both fingerprints.
   */
  constructor(userId: string, change: KeyChange) {
    super("The server's keys for this person are not the ones this device trusts");
    this.name = 'CloakKeyChangedError';
    this.userId = userId;
    this.trusted = change.trusted;
    this.served = change.served;
    this.confirmed = change.confirmed;
  }
}
