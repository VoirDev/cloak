// Reference reader of section writes and node deletions (PROTOCOL.md §8.4, §8.5), and what the author
// of a checkpoint compares before signing it (§7.5).

import { sha256 } from './bytes.mjs';
import { decryptBlob, unpad } from './ciphers.mjs';
import { strictVerify } from './curves.mjs';
import { compareSections } from './merkle.mjs';
import { ZERO32, contentKeyOf, keyCommitmentOf, keysDigest, nodeDeletionMessage, sectionContentAd, sectionWriteMessage } from './messages.mjs';
import { isDigest, isU32, isU64, roleAtLeast } from './vaultLog.mjs';

const SECTION_NAME = /^[a-z][a-z0-9_]{0,63}$/;

/** An absent digest is left out or served as what §3 encodes it as, zero bytes. */
const isAbsent = (b) => b === undefined || b.equals(ZERO32);

const isMalformedWrite = (w) =>
  !SECTION_NAME.test(w.sectionName) || !isU32(w.vaultKeyVersion) || !isU32(w.writerKeyVersion) || !isU64(w.dataVersion) ||
  !isU64(w.logSeq) || ![0, 1].includes(w.deleted) || !isDigest(w.logHeadHash) ||
  ![w.previousWriteHash, w.ciphertextHash].every((b) => b === undefined || isDigest(b));

const isMalformedDeletion = (d) =>
  !isU64(d.logSeq) || !isU32(d.writerKeyVersion) || !isDigest(d.logHeadHash) || !isDigest(d.sectionsDigest);

/** The checkpoints that judge what cites `logSeq`: the first after it, and the latest (§8.4 rule 4). */
const judgingCheckpoints = (log, logSeq) => {
  const later = log.checkpoints.filter((c) => c.seq > logSeq);
  return { first: later[0], latest: later.at(-1) };
};

const isSameSection = (a, b) => compareSections(a, b) === 0;

/** §8.4 rule 1: the head. */
function refuseHead(log, signed, message, writer) {
  const cited = log.history[signed.logSeq - 1];
  if (cited === undefined) return 'not_a_head';
  if (cited.hash.equals(signed.logHeadHash)) return null;
  const isSigned = writer !== undefined && strictVerify(writer.signingPublicKey, message, signed.signature) === null;
  return isSigned ? 'fork' : 'bad_signature';
}

/** §8.4 rule 3: the writer. */
function refuseWriter(log, signed, message, writer) {
  const membership = log.history[signed.logSeq - 1].members.get(signed.writerUserId);
  const committed = writer !== undefined && membership?.keyVersion === signed.writerKeyVersion &&
    membership.digest.equals(keysDigest(writer));
  if (!committed || !roleAtLeast(membership.role, 'editor')) return 'not_an_editor';
  return strictVerify(writer.signingPublicKey, message, signed.signature);
}

/** Whether a write stands, by its header alone and without marks: null, or the first reason that refuses it. */
export function judgeWrite(w, log, directory) {
  if (isMalformedWrite(w)) return 'malformed';
  const message = sectionWriteMessage(w).bytes();
  const writeHash = sha256(message);
  if (w.writeHash !== undefined && !w.writeHash.equals(writeHash)) return 'bad_write_hash';
  if (log.deleted) return 'vault_deleted';

  const writer = directory(w.writerUserId, w.writerKeyVersion);
  const head = refuseHead(log, w, message, writer);
  if (head !== null) return head;
  if (w.vaultKeyVersion !== log.history[w.logSeq - 1].keyVersion) return 'wrong_key_version';
  if ((w.deleted === 1) !== isAbsent(w.ciphertextHash)) return 'bad_deletion';
  const right = refuseWriter(log, w, message, writer);
  if (right !== null) return right;

  // Rule 4: the checkpoints.
  const { first, latest } = judgingCheckpoints(log, w.logSeq);
  for (const checkpoint of first === undefined ? [] : [first, latest]) {
    const leaf = checkpoint.leaves.find((l) => isSameSection(l, w));
    if (w.deleted === 1) {
      if (leaf !== undefined) return leaf.dataVersion > w.dataVersion ? 'rollback' : 'not_in_checkpoint';
      continue;
    }
    if (leaf?.dataVersion === w.dataVersion && leaf.writeHash.equals(writeHash)) continue;
    if (checkpoint === first) return 'not_in_checkpoint';
    return leaf === undefined || leaf.dataVersion > w.dataVersion ? 'rollback' : 'fork';
  }
  return null;
}

/** §8.4 rule 5: a write against this device's mark for its section. */
export function judgeMark(mark, next) {
  if (next.dataVersion < mark.dataVersion) return 'rollback';
  if (next.dataVersion === mark.dataVersion) return next.writeHash.equals(mark.writeHash) ? null : 'fork';
  if (next.logSeq < mark.logSeq) return 'rollback';
  const chained = next.dataVersion > mark.dataVersion + 1 || next.previousWriteHash?.equals(mark.writeHash);
  return chained ? null : 'fork';
}

/** Whether a node's deletion stands (§8.5). `marks` are this device's marks for the node's sections. */
export function judgeNodeDeletion(d, log, directory, marks = []) {
  if (isMalformedDeletion(d)) return 'malformed';
  if (log.deleted) return 'vault_deleted';
  const message = nodeDeletionMessage(d).bytes();
  const writer = directory(d.writerUserId, d.writerKeyVersion);
  const refused = refuseHead(log, d, message, writer) ?? refuseWriter(log, d, message, writer);
  if (refused !== null) return refused;
  const { first, latest } = judgingCheckpoints(log, d.logSeq);
  if ([first, latest].some((c) => c?.leaves.some((l) => l.nodeId === d.nodeId))) return 'not_in_checkpoint';
  return marks.some((mark) => mark.logSeq > d.logSeq) ? 'rollback' : null;
}

/** Opens the content of a write that stands (§8.4): `{ reason }`, or `{ reason: null, content }`. */
export function readContent(w, ciphertext, log, vaultKeys) {
  if (!sha256(ciphertext).equals(w.ciphertextHash)) return { reason: 'bad_ciphertext' };
  const vaultKey = vaultKeys.find((key) =>
    keyCommitmentOf(key, w.vaultId, w.vaultKeyVersion).equals(log.commitments.get(w.vaultKeyVersion)));
  if (vaultKey === undefined) return { reason: 'key_unavailable' };
  let padded;
  try {
    const ad = sectionContentAd(w.vaultId, w.nodeId, w.sectionName, w.vaultKeyVersion).bytes();
    padded = decryptBlob(contentKeyOf(vaultKey, w.vaultId), ad, ciphertext);
  } catch {
    return { reason: 'decryption_failed' };
  }
  let content;
  try {
    content = unpad(padded);
  } catch {
    return { reason: 'bad_padding' };
  }
  try {
    JSON.parse(new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(content));
  } catch {
    return { reason: 'bad_content' };
  }
  return { reason: null, content };
}

/**
 * What the author of a checkpoint compares before signing it (§7.5): null, or `rollback` when the
 * server turns back time.
 *
 * `last` is the vault's last checkpoint, if any. The server serves the latest write of every section,
 * deletions included, as `headers`, and the end of every node as `ends`: `{ nodeId, logSeq }` for a
 * member's deletion, `{ nodeId }` for a removal by the host. `marks` and `endedNodes` are what this
 * device remembers.
 */
export function judgeBeforeCheckpoint({ last, headers, ends, marks, endedNodes }) {
  const leaves = last?.leaves ?? [];
  const endOf = (nodeId) => ends.find((end) => end.nodeId === nodeId);
  const turnsBack = (h) => {
    const leaf = leaves.find((l) => isSameSection(l, h));
    if (last === undefined) return false;
    if (h.logSeq >= last.seq) return leaf !== undefined && h.dataVersion <= leaf.dataVersion;
    if (h.deleted === 1) return leaf !== undefined;
    return leaf === undefined || leaf.dataVersion !== h.dataVersion || !leaf.writeHash.equals(h.writeHash);
  };
  const isUnexplained = (section) =>
    !headers.some((h) => isSameSection(h, section)) && endOf(section.nodeId) === undefined;

  if (headers.some(turnsBack)) return 'rollback';
  if (ends.some((end) => end.logSeq < last?.seq && leaves.some((l) => l.nodeId === end.nodeId))) return 'rollback';
  if (leaves.some(isUnexplained) || marks.some(isUnexplained)) return 'rollback';
  if (marks.some((mark) => mark.logSeq > endOf(mark.nodeId)?.logSeq)) return 'rollback';
  if (headers.some((h) => endedNodes.includes(h.nodeId))) return 'rollback';
  const contradicts = (h) => {
    const mark = marks.find((m) => isSameSection(m, h));
    return mark !== undefined && judgeMark(mark, h) !== null;
  };
  return headers.some(contradicts) ? 'rollback' : null;
}
