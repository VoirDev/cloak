// checkpoints.json: Merkle trees, and what an author compares before signing one (PROTOCOL.md §7.5).

import { EMPTY, assert, fixture, sha256 } from '../reference/bytes.mjs';
import { checkpointOf, leafData, leafHash, treeHash, treeHashIterative } from '../reference/merkle.mjs';
import { judgeBeforeCheckpoint } from '../reference/sections.mjs';
import { encoded } from './json.mjs';

const nodeId = (i) => `0192f5a5-0000-7000-8000-${String(i).padStart(12, '0')}`;

function trees() {
  return Array.from({ length: 9 }, (_, size) => {
    const { leaves, root } = checkpointOf(Array.from({ length: size }, (_unused, i) => ({
      nodeId: nodeId(i),
      sectionName: i % 2 === 0 ? 'general' : 'secrets',
      dataVersion: i + 1,
      writeHash: fixture(`checkpoint-write-${size}-${i}`, 32),
    })));
    const hashes = leaves.map((l) => leafHash(leafData(l)));
    assert(treeHash(hashes).equals(treeHashIterative(hashes)), `tree ${size}`);
    return { size, root, leaves: leaves.map((l, i) => ({ ...l, leafData: leafData(l), leafHash: hashes[i] })) };
  });
}

/** Sections in the order of a checkpoint: by the bytes of the node id, then of the name. */
function order() {
  const given = [
    ['f0000000-0000-4000-8000-000000000000', 'a'],
    ['0f000000-0000-4000-8000-000000000000', 'b'],
    ['0f000000-0000-4000-8000-000000000000', 'a_b'],
    ['0f000000-0000-4000-8000-000000000000', 'a1'],
    ['0f000000-0000-4000-8000-000000000000', 'a'],
  ].map(([node, sectionName], i) => ({ nodeId: node, sectionName, dataVersion: 1, writeHash: fixture(`order-${i}`, 32) }));
  const { leaves, root } = checkpointOf(given);
  return { given, ordered: leaves, root };
}

/** What the server serves to an admin about to rotate, and what their device remembers. */
function authorChecks() {
  const SEQ = 10;
  const write = (node, sectionName, dataVersion, logSeq, { deleted = 0, previous, name = '' } = {}) => ({
    nodeId: nodeId(node), sectionName, dataVersion, logSeq, deleted,
    writeHash: fixture(`author-${node}-${sectionName}-${dataVersion}-${name}`, 32),
    previousWriteHash: previous?.writeHash,
  });
  const a2 = write(1, 'a', 2, 5);
  const b1 = write(1, 'b', 1, 5);
  const c1 = write(2, 'c', 1, 6);
  const a3 = write(1, 'a', 3, 10, { previous: a2 });
  const a4 = write(1, 'a', 4, 12, { previous: a3 });
  const leaf = ({ logSeq, deleted, previousWriteHash, ...l }) => l;
  const { leaves } = checkpointOf([a2, b1, c1].map(leaf));
  const last = { seq: SEQ, leaves };
  const mark = ({ previousWriteHash, ...m }) => m;
  const member = (node, logSeq) => ({ nodeId: nodeId(node), logSeq });
  const host = (node) => ({ nodeId: nodeId(node) });
  const cases = [
    ['nothing-changed', { headers: [a2, b1, c1] }, null],
    ['first-checkpoint', { last: undefined, headers: [a2] }, null],
    ['written-since', { headers: [a3, b1, c1] }, null],
    ['new-section-since', { headers: [a2, b1, c1, write(3, 'x', 1, 11)] }, null],
    ['section-deleted-since', { headers: [write(1, 'a', 3, 11, { deleted: 1, previous: a2 }), b1, c1] }, null],
    ['section-deleted-before', { headers: [a2, b1, c1, write(1, 'd', 2, 7, { deleted: 1 })] }, null],
    ['node-deleted-since', { headers: [a2, b1], ends: [member(2, 11)] }, null],
    ['node-deleted-before', { headers: [a2, b1, c1], ends: [member(4, 7)] }, null],
    ['node-removed-by-the-host', { headers: [a2, b1], ends: [host(2)] }, null],
    ['older-write-of-a-leaf', { headers: [write(1, 'a', 1, 4), b1, c1] }, 'rollback'],
    ['another-write-of-the-same-version', { headers: [write(1, 'a', 2, 5, { name: 'other' }), b1, c1] }, 'rollback'],
    ['newer-version-dated-before', { headers: [write(1, 'a', 3, 9), b1, c1] }, 'rollback'],
    ['live-write-the-checkpoint-lacks', { headers: [a2, b1, c1, write(3, 'x', 1, 9)] }, 'rollback'],
    ['deletion-of-a-leaf-dated-before', { headers: [write(1, 'a', 3, 9, { deleted: 1 }), b1, c1] }, 'rollback'],
    ['same-version-as-the-leaf-dated-after', { headers: [write(1, 'a', 2, 11, { name: 'other' }), b1, c1] }, 'rollback'],
    ['deletion-not-above-the-leaf', { headers: [write(1, 'a', 2, 11, { deleted: 1 }), b1, c1] }, 'rollback'],
    ['leaf-is-not-served', { headers: [a2, c1] }, 'rollback'],
    ['node-is-not-served', { headers: [a2, b1] }, 'rollback'],
    ['node-with-leaves-deleted-before', { headers: [a2, b1], ends: [member(2, 9)] }, 'rollback'],
    ['as-remembered', { headers: [a4, b1, c1], marks: [a4] }, null],
    ['newer-than-remembered', { headers: [a4, b1, c1], marks: [a3] }, null],
    ['behind-a-mark', { headers: [a3, b1, c1], marks: [a4] }, 'rollback'],
    ['another-write-than-marked', { headers: [write(1, 'a', 3, 10, { name: 'other', previous: a2 }), b1, c1], marks: [a3] }, 'rollback'],
    ['newer-than-marked-from-an-older-head', { headers: [write(1, 'a', 5, 11), b1, c1], marks: [a4] }, 'rollback'],
    ['does-not-chain-to-the-mark', { headers: [write(1, 'a', 4, 12, { name: 'other', previous: a2 }), b1, c1], marks: [a3] }, 'rollback'],
    ['marked-section-missing', { headers: [a2, b1, c1], marks: [write(3, 'x', 1, 11)] }, 'rollback'],
    ['marked-section-of-a-deleted-node', { headers: [a2, b1, c1], marks: [write(3, 'x', 1, 11)], ends: [member(3, 11)] }, null],
    ['marked-section-of-a-removed-node', { headers: [a2, b1, c1], marks: [write(3, 'x', 1, 11)], ends: [host(3)] }, null],
    ['node-deleted-before-a-mark', { headers: [a2, b1, c1], marks: [write(3, 'x', 1, 12)], ends: [member(3, 11)] }, 'rollback'],
    ['section-of-a-node-known-to-be-deleted', { headers: [a2, b1, c1, write(3, 'x', 1, 11)], endedNodes: [nodeId(3)] }, 'rollback'],
  ];
  return cases.map(([name, given, reason]) => {
    const input = { last, ends: [], marks: [], endedNodes: [], ...given };
    input.marks = input.marks.map(mark);
    const judged = judgeBeforeCheckpoint(input);
    assert(judged === reason, `author check ${name}: got ${judged}`);
    return { name, ...input, reason };
  });
}

export function checkpointVectors() {
  return encoded({
    description:
      'Checkpoints (PROTOCOL.md §7.5): RFC 6962 Merkle trees over leaf = SHA-256(0x00 || leafData), node = SHA-256(0x01 || left || right). `order` ' +
      'sorts leaves by node id bytes, then section name bytes. `authorChecks` say whether an admin signs the next checkpoint: `last` is the last ' +
      'one, `headers` and `ends` what the server serves, `marks` and `endedNodes` what the device remembers. An end without `logSeq` is a removal by ' +
      'the host. `reason` null means they sign.',
    emptyRoot: sha256(EMPTY),
    trees: trees(),
    order: order(),
    authorChecks: authorChecks(),
  });
}
