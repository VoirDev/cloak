// Checkpoints: RFC 6962 Merkle trees (PROTOCOL.md §7.5).

import { EMPTY, assert, sha256, u64, utf8, uuidBytes } from './bytes.mjs';
import { strBytes } from './canonical.mjs';

/** Leaf data of one section's latest write. */
export const leafData = (leaf) =>
  Buffer.concat([uuidBytes(leaf.nodeId), strBytes(leaf.sectionName), u64(leaf.dataVersion), leaf.writeHash]);

export const leafHash = (data) => sha256(Buffer.concat([Buffer.from([0x00]), data]));
export const nodeHash = (left, right) => sha256(Buffer.concat([Buffer.from([0x01]), left, right]));

/** Largest power of two below n (n > 1). */
export const splitPoint = (n) => {
  let k = 1;
  while (k * 2 < n) k *= 2;
  return k;
};

/** RFC 6962 §2.1 Merkle tree hash over leaf hashes. */
export function treeHash(hashes) {
  if (hashes.length === 0) return sha256(EMPTY);
  if (hashes.length === 1) return hashes[0];
  const k = splitPoint(hashes.length);
  return nodeHash(treeHash(hashes.slice(0, k)), treeHash(hashes.slice(k)));
}

/** The same tree hash computed bottom-up, as an independent check of `treeHash`. */
export function treeHashIterative(hashes) {
  if (hashes.length === 0) return sha256(EMPTY);
  // Split into perfect subtrees from the left, as RFC 6962's recursion does, then fold right to left.
  const subtrees = [];
  let start = 0;
  let remaining = hashes.length;
  while (remaining > 0) {
    let size = 1;
    while (size * 2 <= remaining) size *= 2;
    let level = hashes.slice(start, start + size);
    while (level.length > 1) {
      const next = [];
      for (let i = 0; i < level.length; i += 2) next.push(nodeHash(level[i], level[i + 1]));
      level = next;
    }
    subtrees.push(level[0]);
    start += size;
    remaining -= size;
  }
  let root = subtrees[subtrees.length - 1];
  for (let i = subtrees.length - 2; i >= 0; i--) root = nodeHash(subtrees[i], root);
  return root;
}

/** Orders sections by node id bytes, then section name bytes. */
export const compareSections = (a, b) =>
  Buffer.compare(uuidBytes(a.nodeId), uuidBytes(b.nodeId)) || Buffer.compare(utf8(a.sectionName), utf8(b.sectionName));

/** Whether a leaf list names some section twice, which no checkpoint does (PROTOCOL.md §7.5). */
export const namesSectionTwice = (leaves) => {
  const sorted = [...leaves].sort(compareSections);
  return sorted.some((l, i) => i > 0 && compareSections(sorted[i - 1], l) === 0);
};

/** A checkpoint over the latest writes of a vault's sections, one leaf per section. */
export function checkpointOf(leaves) {
  assert(!namesSectionTwice(leaves), 'a checkpoint names a section twice');
  const sorted = [...leaves].sort(compareSections);
  return { leaves: sorted, root: treeHash(sorted.map((l) => leafHash(leafData(l)))) };
}
