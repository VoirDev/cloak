import { sha256 } from '@noble/hashes/sha2.js';
import { describe, expect, it } from 'vitest';

import { checkpointRoot, openCheckpoint, type CheckpointLeaf } from '../../src/index.ts';
import { leafData, leafHash, treeHash } from '../../src/vault/checkpoints.ts';
import { errorCode, toLeaf } from '../support/fixtures.ts';
import { child, hex, num, objects, text, toHex, vectors } from '../support/vectors.ts';

const FILE = vectors('checkpoints.json');

describe('checkpoints', () => {
  it('hash no leaves to SHA-256 of nothing', () => {
    expect(toHex(checkpointRoot([]))).toBe(text(FILE, 'emptyRoot'));
  });

  it.each(objects(FILE, 'trees').map((tree) => [num(tree, 'size'), tree] as const))(
    'hold %i leaves, in any order given',
    (_, tree) => {
      const root = hex(tree, 'root');
      const leaves = objects(tree, 'leaves').map(toLeaf);
      expect(checkpointRoot(leaves.toReversed())).toEqual(root);
      const contents = openCheckpoint(leaves.toReversed(), root);
      expect(contents?.leaves).toEqual(leaves);
      objects(tree, 'leaves').forEach((json) => {
        const leaf = toLeaf(json);
        expect(toHex(leafData(leaf))).toBe(text(json, 'leafData'));
        expect(toHex(leafHash(leaf))).toBe(text(json, 'leafHash'));
        expect(contents?.leafOf(leaf)).toEqual(leaf);
        expect(contents?.holdsNode(leaf.nodeId)).toBe(true);
      });
      expect(contents?.leafOf({ nodeId: leafAt(0).nodeId, sectionName: 'none' })).toBeUndefined();
      expect(contents?.holdsNode('0192f5a7-0000-7000-8000-ffffffffffff')).toBe(false);
    },
  );

  it('order their leaves by the bytes of the node id, then of the name', () => {
    const order = child(FILE, 'order');
    const contents = openCheckpoint(objects(order, 'given').map(toLeaf), hex(order, 'root'));
    expect(contents?.leaves).toEqual(objects(order, 'ordered').map(toLeaf));
  });

  it('do not open for another root, a missing leaf or a malformed one', () => {
    const leaves = [leafAt(0), leafAt(1), leafAt(2)];
    const root = checkpointRoot(leaves);
    expect(openCheckpoint(leaves, root)).toBeDefined();
    expect(openCheckpoint(leaves, new Uint8Array(32))).toBeUndefined();
    expect(openCheckpoint(leaves.slice(1), root)).toBeUndefined();
    const short = { ...leafAt(3), writeHash: new Uint8Array(31) };
    expect(openCheckpoint([...leaves, short], root)).toBeUndefined();
  });

  it('never name a section twice', () => {
    const twice = [leafAt(0), leafAt(1), { ...leafAt(1), dataVersion: 99 }];
    expect(errorCode(() => checkpointRoot(twice))).toBe('invalid_format');
    const root = treeHash(twice.map(leafHash));
    expect(openCheckpoint(twice, root)).toBeUndefined();
  });

  it('are the tree RFC 6962 defines, of any size', () => {
    const node = (left: Uint8Array, right: Uint8Array): Uint8Array =>
      sha256(Uint8Array.from([1, ...left, ...right]));
    const recursive = (hashes: readonly Uint8Array[]): Uint8Array => {
      const [only] = hashes;
      if (only === undefined) return sha256(new Uint8Array(0));
      if (hashes.length === 1) return only;
      let split = 1;
      while (split * 2 < hashes.length) split *= 2;
      return node(recursive(hashes.slice(0, split)), recursive(hashes.slice(split)));
    };
    for (let size = 0; size <= 300; size += size < 40 ? 1 : 13) {
      const hashes = Array.from({ length: size }, (_, index) => leafHash(leafAt(index)));
      expect(treeHash(hashes)).toEqual(recursive(hashes));
    }
  });
});

/** A leaf of a synthetic checkpoint. */
function leafAt(index: number): CheckpointLeaf {
  return {
    nodeId: `0192f5a7-0000-7000-8000-${String(Math.floor(index / 2)).padStart(12, '0')}`,
    sectionName: index % 2 === 0 ? 'general' : 'secrets',
    dataVersion: index + 1,
    writeHash: new Uint8Array(32).fill(index % 251),
  };
}
