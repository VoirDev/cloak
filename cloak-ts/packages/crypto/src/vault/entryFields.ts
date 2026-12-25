import { isAbsent } from '../primitives/bytes.ts';
import type { LogEntryFields, LogEntryKind } from './logEntries.ts';

/** The nil UUID, an absent id. */
const NIL_UUID = '00000000-0000-0000-0000-000000000000';

/** A field a kind may set, apart from those every entry has. */
type Field =
  | 'vaultKind'
  | 'subjectUserId'
  | 'role'
  | 'subjectKeys'
  | 'subjectKeyVersion'
  | 'keyCommitment'
  | 'checkpoint';

/** The subject with their committed or new keys. */
const SUBJECT = ['subjectUserId', 'subjectKeys', 'subjectKeyVersion'] as const;

/** The fields each kind sets (`PROTOCOL.md` §7.2). */
const KIND_FIELDS: Readonly<Record<LogEntryKind, readonly Field[]>> = {
  vault_created: ['vaultKind', 'role', 'keyCommitment', ...SUBJECT],
  member_added: ['role', ...SUBJECT],
  member_role_set: ['role', ...SUBJECT],
  member_removed: SUBJECT,
  member_keys_replaced: SUBJECT,
  key_rotated: ['keyCommitment', 'checkpoint'],
  ownership_transferred: SUBJECT,
  vault_deleted: [],
};

/** An entry whose absent values are left out, however they were served. */
export type SetFields = Readonly<Pick<Partial<LogEntryFields>, Field>>;

/**
 * The optional fields an entry sets. An absent value may be served left out or as what §3 encodes it
 * as: the nil UUID, zero bytes or 0.
 *
 * @param entry A well-formed entry.
 * @returns The fields that are set.
 */
export function setFields(entry: LogEntryFields): SetFields {
  const number = (value: number | undefined): number | undefined =>
    value === 0 ? undefined : value;
  const bytes = (value: Uint8Array | undefined): Uint8Array | undefined =>
    isAbsent(value) ? undefined : value;
  return {
    vaultKind: entry.vaultKind,
    subjectUserId: entry.subjectUserId === NIL_UUID ? undefined : entry.subjectUserId,
    role: entry.role,
    subjectKeys: bytes(entry.subjectKeys),
    subjectKeyVersion: number(entry.subjectKeyVersion),
    keyCommitment: bytes(entry.keyCommitment),
    checkpoint: bytes(entry.checkpoint),
  };
}

/**
 * Whether an entry sets the fields of its kind and no other (`PROTOCOL.md` §7.2 step 1).
 *
 * @param kind Kind of the entry.
 * @param fields The fields it sets.
 * @returns Whether they fit.
 */
export function fieldsFitKind(kind: LogEntryKind, fields: SetFields): boolean {
  return (Object.keys(fields) as Field[]).every(
    (field) => (fields[field] !== undefined) === KIND_FIELDS[kind].includes(field),
  );
}
