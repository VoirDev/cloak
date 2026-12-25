import { equalBytes } from '../primitives/bytes.ts';
import { fieldsFitKind, type SetFields } from './entryFields.ts';
import { areOnOneChain, trustedKeys, type CommittedKeys, type KeyTrust } from './keyTrust.ts';
import type { LogDraft } from './LogDraft.ts';
import {
  manages,
  roleIncludes,
  type LogEntryFields,
  type LogEntryKind,
  type Role,
} from './logEntries.ts';
import type { LogRefusal } from './logRefusal.ts';
import type { Membership } from './logState.ts';

/** Kinds a personal vault takes (`PROTOCOL.md` §7.2). */
const PERSONAL_KINDS: ReadonlySet<LogEntryKind> = new Set([
  'vault_created',
  'member_keys_replaced',
  'key_rotated',
  'vault_deleted',
]);

/**
 * Applies an entry to a draft, checked in the order of `PROTOCOL.md` §7.2. Its chain, author and
 * signature are checked before.
 *
 * @param draft The state the entries before it leave; changed only when the entry holds.
 * @param entry The entry.
 * @param fields The optional fields it sets.
 * @param trust Keys the reader trusts.
 * @returns Why the entry is refused, or `undefined` once it is applied.
 */
export function applyEntry(
  draft: LogDraft,
  entry: LogEntryFields,
  fields: SetFields,
  trust: KeyTrust,
): LogRefusal | undefined {
  if (!fieldsFitKind(entry.kind, fields)) return 'unexpected_field';
  const current = draft.points.at(-1)?.keyVersion ?? 0;
  if (entry.keyVersion !== keyVersionAfter(entry.kind, current)) return 'wrong_key_version';
  if (draft.kind === 'personal' && !PERSONAL_KINDS.has(entry.kind)) return 'invalid_entry';
  if (entry.kind === 'key_rotated') return rotate(draft, entry, fields);
  if (entry.kind === 'vault_deleted') return deleteVault(draft, entry);
  return applySubjectEntry(draft, entry.kind, entry, fields, trust);
}

/** The vault key version an entry of a kind leaves; a vault's first is always 1. */
function keyVersionAfter(kind: LogEntryKind, current: number): number {
  if (kind === 'vault_created') return 1;
  return kind === 'key_rotated' ? current + 1 : current;
}

/** Applies a `key_rotated`; its checkpoint is checked by the caller, after everything else. */
function rotate(draft: LogDraft, entry: LogEntryFields, fields: SetFields): LogRefusal | undefined {
  if (!roleIncludes(draft.members.get(entry.authorUserId)?.role, 'admin')) return 'not_authorized';
  draft.commitments.set(entry.keyVersion, required(fields.keyCommitment));
  draft.rotationDue = false;
  return undefined;
}

/** Applies a `vault_deleted`. */
function deleteVault(draft: LogDraft, entry: LogEntryFields): LogRefusal | undefined {
  if (draft.members.get(entry.authorUserId)?.role !== 'owner') return 'not_authorized';
  draft.deleted = true;
  return undefined;
}

/** Applies an entry about a person: their state first, then the author's right, then new keys. */
function applySubjectEntry(
  draft: LogDraft,
  kind: Exclude<LogEntryKind, 'key_rotated' | 'vault_deleted'>,
  entry: LogEntryFields,
  fields: SetFields,
  trust: KeyTrust,
): LogRefusal | undefined {
  const { role } = fields;
  const userId = required(fields.subjectUserId);
  const keys: CommittedKeys = {
    keyVersion: required(fields.subjectKeyVersion),
    keysDigest: required(fields.subjectKeys),
  };
  const member = draft.members.get(userId);
  const isSelf = userId === entry.authorUserId;
  const signsWithNamed = isSelf && keys.keyVersion === entry.authorKeyVersion;
  const author = draft.members.get(entry.authorUserId);
  const committed = member !== undefined && commits(member, keys) ? member : undefined;

  switch (kind) {
    case 'vault_created': {
      if (!signsWithNamed || role !== 'owner') return 'invalid_entry';
      draft.kind = fields.vaultKind;
      draft.commitments.set(1, required(fields.keyCommitment));
      draft.setMember(userId, { role, ...keys });
      return undefined;
    }

    case 'member_added': {
      if (member !== undefined || role === undefined || role === 'owner') return 'invalid_entry';
      if (!manages(author?.role, role)) return 'not_authorized';
      const refusal = refuseAddedKeys(draft, userId, keys, trust);
      if (refusal !== undefined) return refusal;
      draft.setMember(userId, { role, ...keys });
      return undefined;
    }

    case 'member_role_set': {
      if (committed === undefined || role === undefined) return 'invalid_entry';
      if (role === 'owner' || role === committed.role) return 'invalid_entry';
      if (!manages(author?.role, committed.role, role)) return 'not_authorized';
      draft.setMember(userId, { ...committed, role });
      if (losesWriting(committed.role, role)) draft.rotationDue = true;
      return undefined;
    }

    case 'member_removed': {
      if (committed === undefined) return 'invalid_entry';
      if (isSelf && committed.role === 'owner') return 'no_owner';
      if (!isSelf && !manages(author?.role, committed.role)) return 'not_authorized';
      draft.setMember(userId, undefined);
      draft.rotationDue = true;
      return undefined;
    }

    case 'member_keys_replaced': {
      if (member === undefined || !signsWithNamed) return 'invalid_entry';
      if (keys.keyVersion <= member.keyVersion) return 'superseded_keys';
      if (!areOnOneChain(trust, userId, member, keys)) return 'unverified_keys';
      draft.setMember(userId, { ...member, ...keys });
      draft.rotationDue = true;
      return undefined;
    }

    case 'ownership_transferred': {
      if (committed === undefined || isSelf || author === undefined) return 'invalid_entry';
      if (author.role !== 'owner') return 'not_authorized';
      draft.setMember(entry.authorUserId, { ...author, role: 'admin' });
      draft.setMember(userId, { ...committed, role: 'owner' });
      return undefined;
    }
  }
}

/** Whether an entry names the keys the vault commits for its subject. */
function commits(member: Membership, keys: CommittedKeys): boolean {
  return keys.keyVersion === member.keyVersion && equalBytes(keys.keysDigest, member.keysDigest);
}

/** Whether a new role takes the right to write from someone who had it. */
function losesWriting(before: Role, after: Role): boolean {
  return roleIncludes(before, 'editor') && !roleIncludes(after, 'editor');
}

/**
 * Why the keys a `member_added` names may not be committed (§7.2 step 5): they are not trusted, or
 * below a version of the same key chain this log committed for the person before.
 */
function refuseAddedKeys(
  draft: LogDraft,
  userId: string,
  keys: CommittedKeys,
  trust: KeyTrust,
): LogRefusal | undefined {
  if (trustedKeys(trust, userId, keys) === undefined) return 'unverified_keys';
  const isSuperseded = (draft.history.get(userId) ?? []).some(
    ({ membership }) =>
      membership !== undefined &&
      membership.keyVersion > keys.keyVersion &&
      areOnOneChain(trust, userId, membership, keys),
  );
  return isSuperseded ? 'superseded_keys' : undefined;
}

/** A value the field checks have already shown to be present. */
function required<T>(value: T | undefined): T {
  if (value === undefined) throw new RangeError('A checked field is missing');
  return value;
}
