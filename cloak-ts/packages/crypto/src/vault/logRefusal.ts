import type { SignatureRefusal } from '../primitives/signatures.ts';

/**
 * Why a log is refused (`PROTOCOL.md` §7.2, §7.6):
 *
 * - `malformed`: a field is outside the range of its type in §3, in the entry or in a leaf of its
 *   checkpoint, so the entry has no canonical message;
 * - `broken_chain`: `seq`, `previousHash`, `entryHash` or the vault id do not continue the log;
 * - `rollback`: the log is behind the head the reader had verified, or does not pass through it;
 * - `vault_deleted`: an entry follows the vault's deletion;
 * - `unverified_keys`: the author's or subject's keys are not the committed or trusted ones;
 * - a {@link SignatureRefusal}: the signature or the confirmation does not verify;
 * - `missing_confirmation`: a transfer of ownership is not confirmed;
 * - `unexpected_field`: the kind sets a field it must not, or lacks one it must set;
 * - `wrong_key_version`: the entry names another vault key version than its kind leaves;
 * - `invalid_entry`: the vault's kind or the state of its subject does not allow the entry;
 * - `not_authorized`: the author has no right to it;
 * - `no_owner`: the owner would leave;
 * - `superseded_keys`: a member comes back, or replaces their keys, with a version the log shows
 *   replaced;
 * - `bad_checkpoint`: the leaves the reader holds name a section twice or do not give the signed
 *   root.
 */
export type LogRefusal =
  | 'malformed'
  | 'broken_chain'
  | 'rollback'
  | 'vault_deleted'
  | 'unverified_keys'
  | SignatureRefusal
  | 'missing_confirmation'
  | 'unexpected_field'
  | 'wrong_key_version'
  | 'invalid_entry'
  | 'not_authorized'
  | 'no_owner'
  | 'superseded_keys'
  | 'bad_checkpoint';
