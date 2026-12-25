// sections.json: section writes and node deletions against the logs of vault-log.json (PROTOCOL.md §8).

import { assert, hex, utf8 } from '../reference/bytes.mjs';
import { judgeMark, judgeNodeDeletion, judgeWrite, readContent } from '../reference/sections.mjs';
import { deletionJson, encoded, writeJson } from './json.mjs';
import { directory, vaultKeyOf } from './people.mjs';
import { acceptedLogs } from './vaultLog.mjs';

/** Every write of the scenarios and its verdict against the log at its end. */
const WRITES = {
  personal: {
    'general-1': null,
    'secrets-1': 'not_in_checkpoint',
    'notes-1': null,
    'thief-secrets-2': null,
    'replaced-keys': 'not_an_editor',
    'secrets-3': null,
    'replaced-keys-backdated': 'not_in_checkpoint',
  },
  shared: {
    'general-1': 'not_in_checkpoint',
    'secrets-1': 'rollback',
    'general-2': 'rollback',
    'general-2-fork': 'not_in_checkpoint',
    'billing-1': 'not_in_checkpoint',
    'billing-deleted': null,
    'secrets-deleted-early': 'not_in_checkpoint',
    'viewer-writes': 'not_an_editor',
    'forged-writer': 'bad_signature',
    'not-a-member-yet': 'not_an_editor',
    'printer-1': 'not_in_checkpoint',
    'after-demotion': 'not_an_editor',
    'backdated': 'not_in_checkpoint',
    'scanner-1': null,
    'other-head-hash': 'fork',
    'forged-other-head-hash': 'bad_signature',
    'head-of-the-future': 'not_a_head',
    'stale-key': 'wrong_key_version',
    'general-3': 'rollback',
    'general-3-late': 'not_in_checkpoint',
    'deletion-with-content': 'bad_deletion',
    'content-without-digest': 'bad_deletion',
    'content-with-zero-digest': 'bad_deletion',
    'general-4': null,
    'secrets-2': null,
    'general-5': null,
    'secrets-deleted': null,
    'secrets-deleted-with-zero-digest': null,
    'router-1': null,
    'not-json': null,
    'badly-padded': null,
    'moved-ciphertext': null,
    'bad-section-name': 'malformed',
  },
  'dishonest-checkpoints': {
    'general-1': 'fork',
    'general-1-other': 'not_in_checkpoint',
    'notes-1': 'rollback',
    'plan-1': 'not_in_checkpoint',
    'plan-deleted': 'rollback',
    'plan-3': 'not_in_checkpoint',
  },
};

/** Every deletion of a node, its verdict, and the marks of a device that knows more (§8.5). */
const DELETIONS = [
  ['personal', 'notes', null],
  ['personal', 'notes', null, ['notes-1']],
  ['shared', 'printer', null],
  ['shared', 'viewer-deletes', 'not_an_editor'],
  ['shared', 'forged-deleter', 'bad_signature'],
  ['shared', 'backdated-server', 'not_in_checkpoint'],
  ['shared', 'backdated-newer-node', 'not_in_checkpoint'],
  ['shared', 'scanner', null],
  ['shared', 'scanner-by-replaced-keys', 'not_an_editor'],
  ['shared', 'scanner-on-another-branch', 'fork'],
  ['shared', 'scanner-in-the-future', 'not_a_head'],
  ['shared', 'server', null],
];

/** A deletion dated back before a node's creation, on a device that knows the node (§8.5). */
const BACKDATED = { vault: 'shared', seq: 8, deletion: 'backdated-newer-node', mark: 'scanner-1' };

export function sectionVectors() {
  const logs = new Map(acceptedLogs().map((v) => [v.name, { vault: v, state: v.replay() }]));
  const complete = (names, found, what) => {
    const missing = [...found].filter((name) => !names.includes(name));
    assert(missing.length === 0, `${what} without a verdict: ${missing}`);
  };

  const cases = [];
  for (const [name, verdicts] of Object.entries(WRITES)) {
    const { vault, state } = logs.get(name);
    complete(Object.keys(verdicts), vault.writes.keys(), `writes of ${name}`);
    for (const [write, reason] of Object.entries(verdicts)) {
      const judged = judgeWrite(vault.writes.get(write), state, directory);
      assert(judged === reason, `write ${name}/${write}: got ${judged}`);
      cases.push({ log: name, write: `${name}/${write}`, reason });
    }
  }
  assert(judgeWrite(logs.get('shared').vault.writes.get('general-5'), logs.get('deleted').state, directory) === 'vault_deleted', 'deleted vault');
  cases.push({ log: 'deleted', write: 'shared/general-5', reason: 'vault_deleted' });

  const writes = Object.entries(WRITES).flatMap(([name, verdicts]) =>
    Object.keys(verdicts).map((write) => ({ name: `${name}/${write}`, ...writeJson(logs.get(name).vault.writes.get(write)) })));
  const deletions = ['personal', 'shared'].flatMap((name) =>
    [...logs.get(name).vault.deletions].map(([deletion, d]) => ({ name: `${name}/${deletion}`, ...deletionJson(d) })));

  const markOf = (name, write) => {
    const { nodeId, sectionName, dataVersion, writeHash, logSeq, deleted } = logs.get(name).vault.writes.get(write);
    return { nodeId, sectionName, dataVersion, writeHash, logSeq, deleted };
  };
  const deletionCases = DELETIONS.map(([name, deletion, reason, marked = []]) => {
    const { vault, state } = logs.get(name);
    const marks = marked.map((write) => markOf(name, write));
    const judged = judgeNodeDeletion(vault.deletions.get(deletion), state, directory, marks);
    assert(judged === reason, `deletion ${name}/${deletion}: got ${judged}`);
    return { log: name, deletion: `${name}/${deletion}`, marks, reason };
  });
  for (const name of ['personal', 'shared']) {
    complete(DELETIONS.filter(([log]) => log === name).map(([, deletion]) => deletion), logs.get(name).vault.deletions.keys(), `deletions of ${name}`);
  }
  {
    // Before the next checkpoint the log alone cannot refuse it; the mark does.
    const { vault, seq, deletion, mark } = BACKDATED;
    const { vault: v } = logs.get(vault);
    const state = v.at(seq).replay();
    for (const [marks, reason] of [[[], null], [[markOf(vault, mark)], 'rollback']]) {
      const judged = judgeNodeDeletion(v.deletions.get(deletion), state, directory, marks);
      assert(judged === reason, `backdated deletion with ${marks.length} marks: got ${judged}`);
      deletionCases.push({ log: vault, seq, deletion: `${vault}/${deletion}`, marks, reason });
    }
  }
  {
    const { vault, state } = logs.get('deleted');
    assert(judgeNodeDeletion(vault.deletions.get('scanner'), state, directory) === 'vault_deleted', 'deletion in a deleted vault');
    deletionCases.push({ log: 'deleted', deletion: 'shared/scanner', marks: [], reason: 'vault_deleted' });
  }

  // Content of writes that stand, with the keys a reader holds (§6.1, §8.4).
  const content = (name, write, reason, { keyVersions = [1, 2, 3, 4, 5], ciphertext } = {}) => {
    const { vault, state } = logs.get(name);
    const w = vault.writes.get(write);
    const keys = keyVersions.map((version) => vaultKeyOf(vault.vaultId, version));
    const read = readContent(w, ciphertext ?? w.ciphertext, state, keys);
    assert(read.reason === reason, `content ${name}/${write}: got ${read.reason}`);
    if (reason === null) assert(read.content.equals(utf8(JSON.stringify(w.content))), `content ${name}/${write}`);
    return { log: name, write: `${name}/${write}`, vaultKeys: keys, ciphertext, reason, contentUtf8: read.content?.toString('utf8') };
  };
  const shared = logs.get('shared').vault.writes;
  const changed = Buffer.from(shared.get('general-5').ciphertext);
  changed[changed.length - 1] ^= 1;
  const contents = [
    content('personal', 'general-1', null),
    content('personal', 'secrets-3', null),
    content('shared', 'general-5', null),
    content('shared', 'general-5', 'bad_ciphertext', { ciphertext: changed }),
    content('shared', 'general-5', 'key_unavailable', { keyVersions: [1, 2] }),
    content('shared', 'moved-ciphertext', 'decryption_failed'),
    content('shared', 'badly-padded', 'bad_padding'),
    content('shared', 'not-json', 'bad_content'),
  ];

  const marks = [
    ['general-2', 'general-2', null],
    ['general-2', 'general-2-fork', 'fork'],
    ['general-2', 'general-1', 'rollback'],
    ['general-2', 'general-3', null],
    ['general-2-fork', 'general-3', 'fork'],
    ['general-2-fork', 'general-4', null],
    ['secrets-1', 'secrets-deleted-early', null],
    ['secrets-deleted-early', 'secrets-1', 'rollback'],
    ['general-3', 'backdated', 'fork'],
    ['general-1', 'general-2', null],
  ].map(([seen, next, reason]) => {
    assert(judgeMark(shared.get(seen), shared.get(next)) === reason, `mark ${seen} then ${next}`);
    return { seen: `shared/${seen}`, next: `shared/${next}`, reason };
  });
  // A newer version that cites an older head than the marked write.
  const early = { ...shared.get('general-4'), logSeq: 4 };
  assert(judgeMark(shared.get('general-3'), early) === 'rollback', 'mark before an older head');
  marks.push({ seen: 'shared/general-3', next: 'shared/general-4', nextLogSeq: 4, reason: 'rollback' });

  // The answer says another write hash than the header gives.
  const claimed = shared.get('general-4').writeHash;
  assert(judgeWrite({ ...shared.get('general-5'), writeHash: claimed }, logs.get('shared').state, directory) === 'bad_write_hash', 'write hash');

  return {
    description:
      'Section writes and node deletions (PROTOCOL.md §8). Each of `writes` and `deletions` has the `header` a server serves; build `message` from ' +
      'it, and a deletion\'s `sectionsDigest` from its `sections`. `cases` judge a write by its header against a log of vault-log.json (§8.4 rules 1 ' +
      'to 4); `reason` null means it stands. `deletionCases` judge a deletion (§8.5) against a log, or its first `seq` entries, on a device with ' +
      '`marks`. `contents` open writes that stand with the vault keys given, `ciphertext` in place of the write\'s own where it is given. `marks` ' +
      'judge a write by the one a device has seen before (rule 5), with `nextLogSeq` in place of its own where it is given.',
    writes,
    cases,
    servedWithAnotherHash: { log: 'shared', write: 'shared/general-5', servedWriteHash: hex(claimed), reason: 'bad_write_hash' },
    deletions,
    deletionCases: encoded(deletionCases),
    contents: encoded(contents),
    marks,
  };
}
