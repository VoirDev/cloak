import { sha256 } from '@noble/hashes/sha2.js';

import { CloakCryptoError } from '../CloakCryptoError.ts';
import {
  compareBytes,
  concatBytes,
  equalBytes,
  isUuid,
  utf8,
  uuidBytes,
} from '../primitives/bytes.ts';
import { Canonical, isBytes32, isStr, isU64 } from '../primitives/canonical.ts';

/** A section's latest write as a checkpoint holds it (`PROTOCOL.md` §7.5). */
export interface CheckpointLeaf {
  /** Node of the section. */
  readonly nodeId: string;
  /** Section name. */
  readonly sectionName: string;
  /** Data version of the write. */
  readonly dataVersion: number;
  /** `writeHash` of the write. */
  readonly writeHash: Uint8Array;
}

/** What a verified checkpoint holds (`PROTOCOL.md` §7.5); {@link openCheckpoint} makes one. */
export interface CheckpointContents {
  /** Its leaves, in checkpoint order. */
  readonly leaves: readonly CheckpointLeaf[];

  /**
   * The checkpoint's leaf for a section.
   *
   * @param section The section.
   * @returns The leaf, or `undefined` when the checkpoint does not hold the section.
   */
  leafOf(section: Pick<CheckpointLeaf, 'nodeId' | 'sectionName'>): CheckpointLeaf | undefined;

  /**
   * Whether the checkpoint holds any section of a node.
   *
   * @param nodeId The node.
   * @returns Whether it has a leaf for the node.
   */
  holdsNode(nodeId: string): boolean;
}

/**
 * Encodes a leaf's data: `uuid nodeId ‖ str sectionName ‖ u64 dataVersion ‖ digest32 writeHash`.
 *
 * @param leaf The leaf.
 * @returns Leaf data, before hashing.
 */
export function leafData(leaf: CheckpointLeaf): Uint8Array {
  return new Canonical()
    .uuid(leaf.nodeId)
    .str(leaf.sectionName)
    .u64(leaf.dataVersion)
    .digest32(leaf.writeHash)
    .build();
}

/**
 * Tells whether every field of a leaf fits its type in the canonical encoding (`PROTOCOL.md` §3),
 * so that {@link leafData} encodes it.
 *
 * @param leaf The leaf, as served.
 * @returns Whether it has leaf data.
 */
export function isWellFormedLeaf(leaf: CheckpointLeaf): boolean {
  return (
    isUuid(leaf.nodeId) &&
    isStr(leaf.sectionName) &&
    isU64(leaf.dataVersion) &&
    isBytes32(leaf.writeHash)
  );
}

/**
 * Hashes a leaf: `SHA-256(0x00 ‖ leafData)`.
 *
 * @param leaf The leaf.
 * @returns 32-byte leaf hash.
 */
export function leafHash(leaf: CheckpointLeaf): Uint8Array {
  return sha256(concatBytes(Uint8Array.of(0), leafData(leaf)));
}

/**
 * Orders sections by node id bytes, then section name bytes, the order of a checkpoint's leaves.
 *
 * @param a First section.
 * @param b Second section.
 * @returns Negative, zero or positive.
 */
export function compareSections(
  a: Pick<CheckpointLeaf, 'nodeId' | 'sectionName'>,
  b: Pick<CheckpointLeaf, 'nodeId' | 'sectionName'>,
): number {
  return (
    compareBytes(uuidBytes(a.nodeId), uuidBytes(b.nodeId)) ||
    compareBytes(utf8(a.sectionName), utf8(b.sectionName))
  );
}

/**
 * Sorts leaves into checkpoint order.
 *
 * @param leaves Leaves in any order.
 * @returns A sorted copy.
 */
function sortLeaves(leaves: readonly CheckpointLeaf[]): readonly CheckpointLeaf[] {
  return leaves.toSorted(compareSections);
}

/**
 * Computes a checkpoint: the RFC 6962 Merkle tree hash over the leaves in checkpoint order. Its
 * author lists one leaf per live section, from a map of the latest writes, so a list that names a
 * section twice is a bug, not a checkpoint.
 *
 * @param leaves Latest writes of the vault's sections, in any order.
 * @returns The 32-byte root; `SHA-256` of nothing when there are no leaves.
 * @throws {CloakCryptoError} `invalid_format` when the leaves name a section twice (§7.5).
 */
export function checkpointRoot(leaves: readonly CheckpointLeaf[]): Uint8Array {
  const sorted = sortLeaves(leaves);
  if (namesSectionTwice(sorted))
    throw new CloakCryptoError('invalid_format', 'A checkpoint holds one leaf per section');
  return treeHash(sorted.map(leafHash));
}

/**
 * Verifies a leaf list a server serves for a checkpoint, and opens it (`PROTOCOL.md` §7.5).
 *
 * @param leaves The whole list, in any order.
 * @param root The signed checkpoint.
 * @returns What the checkpoint holds, or `undefined` when a leaf is malformed, a section is named
 *   twice or the list does not give the root.
 */
export function openCheckpoint(
  leaves: readonly CheckpointLeaf[],
  root: Uint8Array,
): CheckpointContents | undefined {
  if (!leaves.every(isWellFormedLeaf)) return undefined;
  const sorted = sortLeaves(leaves);
  if (namesSectionTwice(sorted) || !equalBytes(treeHash(sorted.map(leafHash)), root))
    return undefined;
  const nodes = new Map<string, Map<string, CheckpointLeaf>>();
  for (const leaf of sorted) {
    const sections = nodes.get(leaf.nodeId) ?? new Map<string, CheckpointLeaf>();
    nodes.set(leaf.nodeId, sections.set(leaf.sectionName, leaf));
  }
  return {
    leaves: sorted,
    leafOf: ({ nodeId, sectionName }) => nodes.get(nodeId)?.get(sectionName),
    holdsNode: (nodeId) => nodes.has(nodeId),
  };
}

/** Whether two leaves in checkpoint order share a node id and section name. */
function namesSectionTwice(sorted: readonly CheckpointLeaf[]): boolean {
  return sorted.some((leaf, index) => {
    const previous = sorted[index - 1];
    return previous !== undefined && compareSections(previous, leaf) === 0;
  });
}

/**
 * RFC 6962 §2.1 Merkle tree hash over leaf hashes, built level by level: a lone last node moves
 * up unchanged, which gives the same tree as the recursive definition in linear time.
 *
 * @param hashes Leaf hashes in order.
 * @returns The root.
 */
export function treeHash(hashes: readonly Uint8Array[]): Uint8Array {
  if (hashes.length === 0) return sha256(new Uint8Array(0));
  let level = hashes;
  while (level.length > 1) {
    const next: Uint8Array[] = [];
    for (let index = 0; index < level.length; index += 2) {
      const left = level[index];
      const right = level[index + 1];
      if (left === undefined) break;
      next.push(right === undefined ? left : nodeHash(left, right));
    }
    level = next;
  }
  const [root] = level;
  if (root === undefined) throw new RangeError('A tree has a root');
  return root;
}

/** Hashes an inner node: `SHA-256(0x01 ‖ left ‖ right)`. */
function nodeHash(left: Uint8Array, right: Uint8Array): Uint8Array {
  return sha256(concatBytes(Uint8Array.of(1), left, right));
}
