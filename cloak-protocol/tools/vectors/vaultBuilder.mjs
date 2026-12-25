// Builds signed logs, section writes and node deletions of one vault for the vectors, valid or not.

import { assert, fixture, sha256, utf8 } from '../reference/bytes.mjs';
import { encryptBlob, pad } from '../reference/ciphers.mjs';
import { signBlob } from '../reference/curves.mjs';
import { checkpointOf, leafData, leafHash, treeHash } from '../reference/merkle.mjs';
import {
  ZERO32, contentKeyOf, keyCommitmentOf, keysDigest, logMessage, nodeDeletionMessage, sectionContentAd, sectionWriteMessage, sectionsDigest,
} from '../reference/messages.mjs';
import { replayLog } from '../reference/vaultLog.mjs';
import { directory, vaultKeyOf } from './people.mjs';

/** The subject fields of an entry about a person at one of their key versions. */
export const about = (id) => ({ subjectUserId: id.userId, subjectKeys: keysDigest(id), subjectKeyVersion: id.keyVersion });

export class VaultBuilder {
  /** `after` says how many of the entries come from the log of the same `name`. */
  constructor(name, vaultId, entries = [], writes = new Map(), deletions = new Map()) {
    this.name = name;
    this.vaultId = vaultId;
    this.after = entries.length;
    this.entries = entries;
    this.writes = writes;
    this.deletions = deletions;
  }

  get seq() {
    return this.entries.length;
  }

  get keyVersion() {
    return this.entries.at(-1)?.keyVersion ?? 0;
  }

  /** A copy of the vault as it was after entry `seq`, to go on differently from there. */
  at(seq = this.seq) {
    return new VaultBuilder(this.name, this.vaultId, this.entries.slice(0, seq), new Map(this.writes), new Map(this.deletions));
  }

  /**
   * Signs and appends an entry. `checkpoint` names the writes it holds, `leaves` gives its leaf list
   * as it is. `confirm` signs it a second time with the author's recovery signing key. Nothing is
   * checked, so an entry may break any rule.
   */
  append(kind, author, { checkpoint, leaves, confirm = false, signer = author, confirmer = author, ...fields } = {}) {
    const e = {
      vaultId: this.vaultId,
      seq: this.seq + 1,
      previousHash: this.entries.at(-1)?.entryHash ?? ZERO32,
      kind,
      keyVersion: this.keyVersion,
      authorUserId: author.userId,
      authorKeyVersion: author.keyVersion,
      ...fields,
    };
    if (checkpoint !== undefined) {
      const { root, leaves: held } = checkpointOf(checkpoint.map((name) => this.leaf(name)));
      Object.assign(e, { checkpoint: root, checkpointLeaves: held });
    }
    if (leaves !== undefined) {
      Object.assign(e, { checkpoint: treeHash(leaves.map((l) => leafHash(leafData(l)))), checkpointLeaves: leaves });
    }
    const message = logMessage(e).bytes();
    e.entryHash = sha256(message);
    e.signature = signBlob(signer.signingSeed, message);
    if (confirm) e.confirmation = signBlob(confirmer.recoverySigningSeed, message);
    this.entries.push(e);
    return this;
  }

  /** Appends an entry with a field that has no canonical encoding, under a signature of nothing. */
  appendMalformed(kind, author, fields) {
    const valid = this.at().append(kind, author).entries.at(-1);
    this.entries.push({ ...valid, ...fields, entryHash: undefined, signature: fixture('malformed-entry', 65), unencodable: true });
    return this;
  }

  /** Changes what is served beside or in the last entry, without signing it again. */
  tamper(changes) {
    this.entries.push({ ...this.entries.pop(), ...changes });
    return this;
  }

  create(owner, vaultKind) {
    return this.append('vault_created', owner, {
      vaultKind, role: 'owner', keyVersion: 1, ...about(owner), keyCommitment: this.commitment(1),
    });
  }

  add(author, subject, role) {
    return this.append('member_added', author, { role, ...about(subject) });
  }

  remove(author, subject) {
    return this.append('member_removed', author, about(subject));
  }

  setRole(author, subject, role) {
    return this.append('member_role_set', author, { role, ...about(subject) });
  }

  transfer(author, subject, options = { confirm: true }) {
    return this.append('ownership_transferred', author, { ...about(subject), ...options });
  }

  rotate(author, checkpoint, fields = {}) {
    const keyVersion = this.keyVersion + 1;
    return this.append('key_rotated', author, { keyVersion, keyCommitment: this.commitment(keyVersion), checkpoint, ...fields });
  }

  commitment(version) {
    return keyCommitmentOf(vaultKeyOf(this.vaultId, version), this.vaultId, version);
  }

  /** The head a write or a deletion cites: the newest, or the one after entry `logSeq`. */
  #cite({ logSeq = this.seq }) {
    return { logSeq, logHeadHash: this.entries[logSeq - 1]?.entryHash ?? ZERO32 };
  }

  /**
   * Signs a write of a section at the newest head. `after` names the write it follows; `overrides`
   * replace any header field, `plaintext` the padded content and `ciphertext` the encrypted one.
   */
  write(name, writer, nodeId, sectionName, { content, after, plaintext, ciphertext, signer = writer, ...overrides } = {}) {
    assert(!this.writes.has(name), `write ${name} is named twice`);
    const previous = after === undefined ? undefined : this.writes.get(after);
    const w = {
      vaultId: this.vaultId,
      nodeId,
      sectionName,
      vaultKeyVersion: this.keyVersion,
      dataVersion: (previous?.dataVersion ?? 0) + 1,
      deleted: [content, plaintext, ciphertext].every((c) => c === undefined) ? 1 : 0,
      ...this.#cite(overrides),
      previousWriteHash: previous?.writeHash,
      writerUserId: writer.userId,
      writerKeyVersion: writer.keyVersion,
      ...overrides,
    };
    if (ciphertext !== undefined) {
      Object.assign(w, { ciphertext, ciphertextHash: sha256(ciphertext) });
    } else if (content !== undefined || plaintext !== undefined) {
      const key = contentKeyOf(vaultKeyOf(this.vaultId, w.vaultKeyVersion), this.vaultId);
      const ad = sectionContentAd(this.vaultId, w.nodeId, w.sectionName, w.vaultKeyVersion).bytes();
      w.content = content;
      w.ciphertext = encryptBlob(key, fixture(`write-nonce-${this.vaultId}-${name}`, 24), ad, plaintext ?? pad(utf8(JSON.stringify(content))));
      w.ciphertextHash = sha256(w.ciphertext);
    }
    const message = sectionWriteMessage(w).bytes();
    w.writeHash = sha256(message);
    w.signature = signBlob(signer.signingSeed, message);
    this.writes.set(name, w);
    return this;
  }

  /** Signs the deletion of a node whose live sections are the named writes. */
  deleteNode(name, writer, nodeId, sections, { signer = writer, ...overrides } = {}) {
    assert(!this.deletions.has(name), `deletion ${name} is named twice`);
    const leaves = sections.map((write) => this.leaf(write));
    const d = {
      vaultId: this.vaultId,
      nodeId,
      ...this.#cite(overrides),
      sectionsDigest: sectionsDigest(leaves),
      writerUserId: writer.userId,
      writerKeyVersion: writer.keyVersion,
      ...overrides,
    };
    this.deletions.set(name, { ...d, sections: leaves, signature: signBlob(signer.signingSeed, nodeDeletionMessage(d).bytes()) });
    return this;
  }

  leaf(name) {
    const { nodeId, sectionName, dataVersion, writeHash } = this.writes.get(name);
    return { nodeId, sectionName, dataVersion, writeHash };
  }

  /** The verified state of the log, which must be valid. */
  replay() {
    const { reason, failSeq, state } = replayLog(this.entries, directory);
    assert(reason === null, `log ${this.name}: ${reason} at ${failSeq}`);
    return state;
  }
}
