import { verifyKeyStatement, type KeyStatement } from './keyStatements.ts';
import { isWellFormedKeys, sameKeys, type PublicKeys } from './publicKeys.ts';

/** Outcome of following a user's key statements from a trusted version. */
export type KeyChainResult =
  | {
      /** Discriminant. */
      readonly ok: true;
      /** Every trusted version, oldest first, from the pinned one to the newest. */
      readonly versions: readonly PublicKeys[];
    }
  | {
      /** Discriminant. */
      readonly ok: false;
      /**
       * `key_alarm` when the served version the client already trusts differs from it;
       * `bad_statement` when a later statement does not chain.
       */
      readonly reason: 'key_alarm' | 'bad_statement';
      /** Version where the chain broke. */
      readonly keyVersion: number;
    };

/**
 * Follows a user's key statements from the version a client trusts (`PROTOCOL.md` §5.2, §9).
 *
 * @param trusted The version the client pinned or verified before.
 * @param statements Every statement the server serves for the user, in any order.
 * @returns The trusted chain up to the newest version, or where it breaks: a statement of the user
 *   whose fields do not fit their types (§3) breaks it at its version as `bad_statement`.
 */
export function followKeyChain(
  trusted: PublicKeys,
  statements: readonly KeyStatement[],
): KeyChainResult {
  // Only the user's own statements count; two different ones for a version are a key alarm.
  const byVersion = new Map<number, KeyStatement>();
  for (const statement of statements) {
    if (statement.keys.userId !== trusted.userId) continue;
    const version = statement.keys.keyVersion;
    // Checked before digesting, which needs a canonical message.
    if (!isWellFormedKeys(statement.keys))
      return { ok: false, reason: 'bad_statement', keyVersion: version };
    const seen = byVersion.get(version);
    if (seen !== undefined && !sameKeys(seen.keys, statement.keys)) {
      return { ok: false, reason: 'key_alarm', keyVersion: version };
    }
    byVersion.set(version, statement);
  }
  const pinned = byVersion.get(trusted.keyVersion);
  if (pinned !== undefined && !sameKeys(pinned.keys, trusted)) {
    return { ok: false, reason: 'key_alarm', keyVersion: trusted.keyVersion };
  }
  const versions: PublicKeys[] = [trusted];
  let current = trusted;
  for (;;) {
    const next = byVersion.get(current.keyVersion + 1);
    if (next === undefined) return { ok: true, versions };
    if (!verifyKeyStatement(next, current)) {
      return { ok: false, reason: 'bad_statement', keyVersion: current.keyVersion + 1 };
    }
    versions.push(next.keys);
    current = next.keys;
  }
}
