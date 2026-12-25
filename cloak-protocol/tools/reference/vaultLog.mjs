// Reference verifier of a vault log (PROTOCOL.md §7.2, §7.6).

import { sha256 } from './bytes.mjs';
import { strictVerify } from './curves.mjs';
import { checkpointOf, namesSectionTwice } from './merkle.mjs';
import { KIND, NIL_UUID, ROLE, VAULT_KIND, ZERO32, keysDigest, logMessage } from './messages.mjs';

const U32 = 2 ** 32;

/** Kinds a personal vault takes (§7.2). */
const PERSONAL_KINDS = ['vault_created', 'member_keys_replaced', 'key_rotated', 'vault_deleted'];

/** Fields each kind sets (§7.2). */
const SUBJECT = ['subjectUserId', 'subjectKeys', 'subjectKeyVersion'];
const FIELDS = {
  vault_created: [...SUBJECT, 'vaultKind', 'role', 'keyCommitment'],
  member_added: [...SUBJECT, 'role'],
  member_role_set: [...SUBJECT, 'role'],
  member_removed: SUBJECT,
  member_keys_replaced: SUBJECT,
  key_rotated: ['keyCommitment', 'checkpoint'],
  ownership_transferred: SUBJECT,
  vault_deleted: [],
};

/** What an absent value of each field is (§3, §7.1), whatever form it was served in. */
const ABSENT = {
  vaultKind: undefined,
  subjectUserId: NIL_UUID,
  role: undefined,
  subjectKeys: ZERO32,
  subjectKeyVersion: 0,
  keyCommitment: ZERO32,
  checkpoint: ZERO32,
};
const isSet = (e, field) => {
  const value = e[field];
  if (value === undefined) return false;
  return Buffer.isBuffer(value) ? !value.equals(ABSENT[field]) : value !== ABSENT[field];
};

export const isU64 = (n) => Number.isSafeInteger(n) && n >= 0;
export const isU32 = (n) => isU64(n) && n < U32;
export const isDigest = (b) => Buffer.isBuffer(b) && b.length === 32;
const isStr = (s) => typeof s === 'string' && s.isWellFormed() && Buffer.byteLength(s) <= 0xffff;
const optional = (check, value) => value === undefined || check(value);

const isMalformedLeaf = (l) => !isStr(l.sectionName) || !isU64(l.dataVersion) || !isDigest(l.writeHash);

/** Whether a field is outside the range of its type, so that the entry has no canonical message. */
const isMalformed = (e) =>
  !(e.kind in KIND) || !optional((k) => k in VAULT_KIND, e.vaultKind) || !optional((r) => r in ROLE, e.role) ||
  !isU64(e.seq) || !isDigest(e.previousHash) || !isU32(e.keyVersion) || !isU32(e.authorKeyVersion) ||
  !optional(isU32, e.subjectKeyVersion) ||
  !optional(isDigest, e.subjectKeys) || !optional(isDigest, e.keyCommitment) || !optional(isDigest, e.checkpoint) ||
  (e.checkpointLeaves ?? []).some(isMalformedLeaf);

export const roleAtLeast = (role, needed) => role !== undefined && ROLE[role] >= ROLE[needed];
const stronger = (a, b) => ROLE[a] > ROLE[b];
const manages = (author, ...roles) => roleAtLeast(author, 'admin') && roles.every((role) => stronger(author, role));

/** §7.2 steps 1 and 2: the fields the kind sets, and the vault's key version. */
function refuseFields(e, keyVersion) {
  if (Object.keys(ABSENT).some((field) => isSet(e, field) !== FIELDS[e.kind].includes(field))) return 'unexpected_field';
  const next = { vault_created: 1, key_rotated: keyVersion + 1 }[e.kind] ?? keyVersion;
  return e.keyVersion === next ? null : 'wrong_key_version';
}

/** §7.2 step 3: the kind and the subject's state. */
function refuseState(s, e, subject) {
  const self = e.subjectUserId === e.authorUserId;
  const committed = subject !== undefined && subject.digest.equals(e.subjectKeys) && subject.keyVersion === e.subjectKeyVersion;
  if (s.vaultKind === 'personal' && !PERSONAL_KINDS.includes(e.kind)) return 'invalid_entry';
  const holds = {
    vault_created: () => self && e.subjectKeyVersion === e.authorKeyVersion && e.role === 'owner',
    member_added: () => subject === undefined && e.role !== 'owner',
    member_role_set: () => committed && e.role !== 'owner' && e.role !== subject.role,
    member_removed: () => committed,
    member_keys_replaced: () => self && e.subjectKeyVersion === e.authorKeyVersion,
    key_rotated: () => true,
    ownership_transferred: () => committed && !self,
    vault_deleted: () => true,
  };
  return holds[e.kind]() ? null : 'invalid_entry';
}

/** §7.2 step 4: the author's right. */
function refuseRight(e, rights, subject) {
  const leaves = e.kind === 'member_removed' && e.subjectUserId === e.authorUserId;
  if (leaves) return rights === 'owner' ? 'no_owner' : null;
  const authorized = {
    vault_created: () => true,
    member_added: () => manages(rights, e.role),
    member_role_set: () => manages(rights, subject.role, e.role),
    member_removed: () => manages(rights, subject.role),
    member_keys_replaced: () => true,
    key_rotated: () => roleAtLeast(rights, 'admin'),
    ownership_transferred: () => rights === 'owner',
    vault_deleted: () => rights === 'owner',
  };
  return authorized[e.kind]() ? null : 'not_authorized';
}

/** §7.2 step 5: keys the log has not committed yet. */
function refuseNewKeys(s, e, directory) {
  if (e.kind !== 'member_added' && e.kind !== 'member_keys_replaced') return null;
  const newest = s.newestCommitted.get(e.subjectUserId) ?? 0;
  const replaces = e.kind === 'member_keys_replaced';
  if (replaces && e.subjectKeyVersion <= newest) return 'superseded_keys';
  const keys = directory(e.subjectUserId, e.subjectKeyVersion);
  if (keys === undefined || !keysDigest(keys).equals(e.subjectKeys)) return 'unverified_keys';
  return e.subjectKeyVersion < newest ? 'superseded_keys' : null;
}

function apply(s, e, subject) {
  const commit = (role) => {
    s.members.set(e.subjectUserId, { role, keyVersion: e.subjectKeyVersion, digest: e.subjectKeys });
    s.newestCommitted.set(e.subjectUserId, e.subjectKeyVersion);
  };
  switch (e.kind) {
    case 'vault_created':
      s.vaultKind = e.vaultKind;
      s.commitments.set(1, e.keyCommitment);
      commit('owner');
      break;
    case 'member_added':
      commit(e.role);
      break;
    case 'member_role_set':
      s.members.set(e.subjectUserId, { ...subject, role: e.role });
      s.rotationDue ||= roleAtLeast(subject.role, 'editor') && e.role === 'viewer';
      break;
    case 'member_removed':
      s.members.delete(e.subjectUserId);
      s.rotationDue = true;
      break;
    case 'member_keys_replaced':
      commit(subject.role);
      s.rotationDue = true;
      break;
    case 'key_rotated':
      s.commitments.set(e.keyVersion, e.keyCommitment);
      s.rotationDue = false;
      break;
    case 'ownership_transferred':
      s.members.set(e.authorUserId, { ...s.members.get(e.authorUserId), role: 'admin' });
      s.members.set(e.subjectUserId, { ...subject, role: 'owner' });
      break;
    case 'vault_deleted':
      s.deleted = true;
      break;
  }
}

/**
 * Replays a log. `directory(userId, keyVersion)` gives the public keys of a version on the chain the
 * reader trusts, or undefined.
 *
 * Returns `{ reason, failSeq }`, or `{ reason: null, state }` where `state.history` holds the state
 * after each entry.
 */
export function replayLog(entries, directory) {
  const s = {
    vaultKind: undefined,
    members: new Map(),
    newestCommitted: new Map(),
    commitments: new Map(),
    rotationDue: false,
    checkpoints: [],
    history: [],
    deleted: false,
  };
  let previousHash = ZERO32;
  let keyVersion = 0;

  for (const [index, e] of entries.entries()) {
    const refuse = (reason) => ({ reason, failSeq: index + 1 });
    if (isMalformed(e)) return refuse('malformed');

    // Rule 1: the chain.
    const message = logMessage(e).bytes();
    const hash = sha256(message);
    if (e.seq !== index + 1 || !e.previousHash.equals(previousHash)) return refuse('broken_chain');
    if (e.entryHash !== undefined && !e.entryHash.equals(hash)) return refuse('broken_chain');
    if (s.deleted) return refuse('vault_deleted');

    // Rule 2: the author, their keys, the signature and the confirmation.
    if ((index === 0) !== (e.kind === 'vault_created')) return refuse('invalid_entry');
    const membership = s.members.get(e.authorUserId);
    if (index > 0 && membership === undefined) return refuse('not_authorized');
    const author = directory(e.authorUserId, e.authorKeyVersion);
    const named = ['vault_created', 'member_keys_replaced'].includes(e.kind) ? e.subjectKeys : membership.digest;
    if (author === undefined || named === undefined || !keysDigest(author).equals(named)) return refuse('unverified_keys');
    const signature = strictVerify(author.signingPublicKey, message, e.signature);
    if (signature !== null) return refuse(signature);
    const confirmed = e.kind === 'ownership_transferred';
    if (confirmed !== (e.confirmation !== undefined)) return refuse(confirmed ? 'missing_confirmation' : 'unexpected_field');
    if (confirmed) {
      const confirmation = strictVerify(author.recoverySigningPublicKey, message, e.confirmation);
      if (confirmation !== null) return refuse(confirmation);
    }

    // Rule 3: the rules of the kind, in the order of §7.2.
    const subject = s.members.get(e.subjectUserId);
    const refused = refuseFields(e, keyVersion) ?? refuseState(s, e, subject) ??
      refuseRight(e, membership?.role, subject) ?? refuseNewKeys(s, e, directory);
    if (refused !== null) return refuse(refused);

    // §7.5: the leaves, after everything else about the entry.
    if (e.kind === 'key_rotated') {
      const leaves = e.checkpointLeaves;
      if (namesSectionTwice(leaves) || !checkpointOf(leaves).root.equals(e.checkpoint)) return refuse('bad_checkpoint');
      s.checkpoints.push({ seq: e.seq, root: e.checkpoint, leaves });
    }

    apply(s, e, subject);
    keyVersion = e.keyVersion;
    previousHash = hash;
    s.history.push({ entry: e, hash, keyVersion, members: new Map(s.members) });
  }
  return { reason: null, state: s };
}
