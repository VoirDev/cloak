// vault-log.json: logs every implementation accepts, and logs it refuses (PROTOCOL.md §7).

import { assert, fixture } from '../reference/bytes.mjs';
import { compareSections } from '../reference/merkle.mjs';
import { KIND, ROLE, VAULT_KIND } from '../reference/messages.mjs';
import { replayLog } from '../reference/vaultLog.mjs';
import { encoded, entryJson } from './json.mjs';
import { PERSONAL_VAULT_ID, SHARED_VAULT_ID, alice, alice2, bob, bob2, carol, dave, daveUnchained, directory, erin, vaultKeyOf } from './people.mjs';
import { deletedVault, dishonestCheckpoints, personalVault, sharedVault } from './scenarios.mjs';
import { about } from './vaultBuilder.mjs';

/** Every accepted log. */
export const acceptedLogs = () => [personalVault(), sharedVault(), deletedVault(), dishonestCheckpoints()];

/** What a log says after its first `seq` entries. */
function stateAfter(vault, seq) {
  const state = vault.at(seq).replay();
  const { members, keyVersion } = state.history.at(-1);
  return encoded({
    seq,
    vaultKind: state.vaultKind,
    deleted: state.deleted,
    keyVersion,
    rotationDue: state.rotationDue,
    members: [...members].map(([userId, { role, keyVersion: version }]) =>
      ({ userId, role, keyVersion: version })),
  });
}

function negatives() {
  const s = sharedVault();
  const p = personalVault();
  const list = [];
  const refuse = (reason, name, vault, note, failSeq = vault.seq) => {
    const result = replayLog(vault.entries, directory);
    assert(result.reason === reason && result.failSeq === failSeq, `log negative ${name}: got ${result.reason} at ${result.failSeq}`);
    assert(!list.some((n) => n.name === name), `log negative ${name} is named twice`);
    list.push({ name, reason, failSeq, note, log: vault.name, after: vault.after, entries: vault.entries.slice(vault.after).map(entryJson) });
  };
  const created = (id, vault) => ({ vaultKind: 'shared', role: 'owner', keyVersion: 1, ...about(id), keyCommitment: vault.commitment(1) });

  // §7.6: fields outside the range of their type.
  const malformed = (name, kind, fields, note) => refuse('malformed', name, s.at(4).appendMalformed(kind, alice, fields), note);
  malformed('key-version-out-of-range', 'key_rotated', { keyVersion: 2 ** 32 }, 'a u32 of 2^32');
  malformed('unknown-kind', 'key_rotated', { kind: 'vault_renamed' });
  malformed('unknown-role', 'member_added', { role: 'guest' });
  malformed('unknown-vault-kind', 'vault_created', { vaultKind: 'public' });
  malformed('short-digest', 'key_rotated', { keyCommitment: fixture('short', 31) });
  {
    const v = s.at(6);
    const e = v.entries.at(-1);
    v.after = 5;
    v.tamper({ checkpointLeaves: e.checkpointLeaves.map((l, i) => (i === 0 ? { ...l, writeHash: l.writeHash.subarray(1) } : l)) });
    refuse('malformed', 'leaf-with-a-short-digest', v);
  }

  // §7.6 rule 1: the chain.
  refuse('broken_chain', 'previous-hash-of-another-entry', s.at(4).append('key_rotated', alice, { previousHash: s.entries[0].entryHash }));
  refuse('broken_chain', 'seq-skipped', s.at(4).append('key_rotated', alice, { seq: 6 }), 'entry 5 says it is entry 6', 5);
  refuse('broken_chain', 'entry-hash-of-another-entry', s.at(4).add(alice, erin, 'viewer').tamper({ entryHash: s.entries[0].entryHash }));
  refuse('vault_deleted', 'entry-after-deletion', deletedVault().at().add(dave, erin, 'viewer'));

  // §7.6 rule 2: the author, their keys, the signature and the confirmation.
  refuse('invalid_entry', 'first-entry-of-another-kind', s.at(0).append('key_rotated', alice, { keyVersion: 1 }));
  refuse('invalid_entry', 'vault-created-twice', s.at(4).append('vault_created', alice, created(alice, s)));
  refuse('not_authorized', 'author-is-no-member', s.at(4).rotate(erin, []));
  refuse('not_authorized', 'author-was-removed', s.at(8).remove(carol, carol));
  refuse('not_authorized', 'replacement-by-a-stranger', s.at(4).append('member_keys_replaced', erin, about(erin)));
  refuse('bad_signature', 'signed-by-another', s.at(4).append('member_added', alice, {
    role: 'viewer', ...about(erin), signer: bob,
  }));
  refuse('unverified_keys', 'replaced-keys-sign', s.at(14).setRole(alice, bob2, 'viewer'), 'entry 14 committed Alice\'s version 2');
  refuse('unverified_keys', 'keys-not-committed-yet', s.at(4).remove(bob2, bob));
  refuse('unverified_keys', 'created-by-another-than-the-subject', s.at(0).append('vault_created', alice, created(bob, s)));
  refuse('unverified_keys', 'replacement-without-a-key-statement', s.at(4).append('member_keys_replaced', daveUnchained, about(daveUnchained)),
    'no key statement makes these keys Dave\'s version 2');
  refuse('missing_confirmation', 'transfer-without-confirmation', s.at(4).transfer(alice, dave, {}));
  refuse('unexpected_field', 'confirmation-on-another-kind', s.at(4).append('member_removed', alice, { ...about(bob), confirm: true }));
  refuse('bad_signature', 'confirmed-with-the-signing-key', s.at(4)
    .transfer(alice, dave, { confirm: true, confirmer: { recoverySigningSeed: alice.signingSeed } }));

  // §7.2 step 1: the fields each kind sets.
  refuse('unexpected_field', 'rotation-with-a-role', s.at(4).rotate(alice, [], { role: 'viewer' }));
  refuse('unexpected_field', 'rotation-without-a-checkpoint', s.at(4).rotate(alice));
  refuse('unexpected_field', 'created-without-a-vault-kind', s.at(0).append('vault_created', alice, { ...created(alice, s), vaultKind: undefined }));
  refuse('unexpected_field', 'vault-kind-on-another-kind', s.at(4).append('member_removed', alice, { ...about(bob), vaultKind: 'shared' }));
  refuse('unexpected_field', 'added-without-a-role', s.at(4).append('member_added', alice, about(erin)));
  refuse('unexpected_field', 'removal-with-a-checkpoint', s.at(4).append('member_removed', alice, { ...about(bob), checkpoint: ['general-2'] }));

  // §7.2 step 2: the key version.
  refuse('wrong_key_version', 'key-version-of-another-time', s.at(6).append('member_removed', dave, { ...about(bob), keyVersion: 1 }));
  refuse('wrong_key_version', 'rotation-skips-a-version', s.at(4).rotate(dave, [], { keyVersion: 3, keyCommitment: s.commitment(3) }));
  refuse('wrong_key_version', 'created-at-another-version', s.at(0).append('vault_created', alice, { ...created(alice, s), keyVersion: 2 }));

  // §7.2 step 3: the kind and the subject's state.
  refuse('invalid_entry', 'personal-vault-takes-no-member', p.at(3).add(alice2, bob, 'viewer'));
  refuse('invalid_entry', 'personal-vault-is-not-handed-over', p.at(3).transfer(alice2, bob));
  refuse('invalid_entry', 'personal-vault-owner-leaves', p.at(3).remove(alice2, alice2));
  refuse('invalid_entry', 'creator-is-not-the-owner', s.at(0).append('vault_created', alice, { ...created(alice, s), role: 'admin' }));
  refuse('invalid_entry', 'added-twice', s.at(4).add(alice, bob, 'viewer'));
  refuse('invalid_entry', 'added-as-owner', s.at(4).add(alice, erin, 'owner'));
  refuse('invalid_entry', 'raised-to-owner', s.at(4).setRole(alice, dave, 'owner'));
  refuse('invalid_entry', 'role-does-not-change', s.at(4).setRole(alice, bob, 'editor'));
  refuse('invalid_entry', 'role-of-a-stranger', s.at(4).setRole(alice, erin, 'viewer'));
  refuse('invalid_entry', 'removes-other-keys-than-committed', s.at(4).remove(alice, bob2));
  refuse('invalid_entry', 'transferred-to-oneself', s.at(4).transfer(alice, alice));
  refuse('invalid_entry', 'transferred-to-a-stranger', s.at(4).transfer(alice, erin));

  // §7.2 step 4: the author's right.
  refuse('not_authorized', 'editor-adds-a-member', s.at(4).add(bob, erin, 'viewer'));
  refuse('not_authorized', 'admin-adds-an-admin', s.at(4).add(dave, erin, 'admin'));
  refuse('not_authorized', 'admin-raises-to-admin', s.at(4).setRole(dave, bob, 'admin'));
  refuse('not_authorized', 'editor-raises-own-role', s.at(4).setRole(bob, bob, 'admin'));
  refuse('not_authorized', 'admin-lowers-own-role', s.at(4).setRole(dave, dave, 'viewer'));
  refuse('not_authorized', 'admin-lowers-the-owner', s.at(4).setRole(dave, alice, 'viewer'));
  refuse('not_authorized', 'owner-lowers-own-role', s.at(4).setRole(alice, alice, 'admin'));
  refuse('not_authorized', 'admin-removes-the-owner', s.at(12).remove(alice, dave), 'after the transfer Alice is an admin and Dave the owner');
  refuse('not_authorized', 'admin-removes-an-equal', s.at(4).add(alice, erin, 'admin').remove(dave, erin));
  refuse('not_authorized', 'editor-rotates', s.at(4).rotate(bob, []));
  refuse('not_authorized', 'admin-transfers-ownership', s.at(4).transfer(dave, bob));
  refuse('not_authorized', 'admin-deletes-the-vault', s.at(4).append('vault_deleted', dave));
  refuse('no_owner', 'owner-leaves', s.at(4).remove(alice, alice));

  // §7.2 step 5: new keys.
  refuse('superseded_keys', 'added-back-with-replaced-keys', s.at(18).add(dave, bob, 'viewer'), 'entry 13 committed Bob\'s version 2');
  refuse('superseded_keys', 'replacement-by-the-same-version', s.at(4).append('member_keys_replaced', dave, about(dave)));
  refuse('superseded_keys', 'replacement-by-an-older-version', s.at(14).append('member_keys_replaced', alice, about(alice)));
  refuse('unverified_keys', 'added-back-with-unknown-keys', s.at(18).append('member_added', dave, {
    role: 'viewer', ...about(bob), subjectKeys: about(bob2).subjectKeys,
  }), 'an older version, of keys nobody has a statement for');
  refuse('unverified_keys', 'added-without-a-key-statement', s.at(1).add(alice, daveUnchained, 'viewer'));

  // §7.5: checkpoints.
  {
    const served = s.entries[5].checkpointLeaves;
    const other = s.at(6).tamper({ checkpointLeaves: served.slice(1) });
    other.after = 5;
    refuse('bad_checkpoint', 'leaves-do-not-give-the-root', other);
    const twice = [...served, served[0]].sort(compareSections);
    refuse('bad_checkpoint', 'leaves-name-a-section-twice', s.at(5).rotate(dave, undefined, { leaves: twice }),
      'refused although the list gives the signed root');
  }
  return list;
}

export function vaultLogVectors() {
  const logs = acceptedLogs();
  return {
    description:
      'Vault log (PROTOCOL.md §7). Build each message from `entry` and `previousHash`, compare it with `message`, and apply §7.6 with the keys ' +
      'of identity.json as the ones the reader trusts. `logs` are accepted, and `states` say what each holds after its first `seq` entries. Each ' +
      'of `negatives` is the first `after` entries of an accepted log, then `entries`: it is refused at `failSeq` with `reason`. An entry without ' +
      '`message` has a field that cannot be encoded.',
    enumerations: { role: ROLE, vaultKind: VAULT_KIND, kind: KIND },
    vaultKeys: [PERSONAL_VAULT_ID, SHARED_VAULT_ID].flatMap((vaultId) =>
      [1, 2, 3, 4, 5].map((keyVersion) => encoded({ vaultId, keyVersion, vaultKey: vaultKeyOf(vaultId, keyVersion) }))),
    logs: logs.map((v) => ({
      name: v.name,
      vaultId: v.vaultId,
      states: v.entries.map((_, index) => stateAfter(v, index + 1)),
      entries: v.entries.map(entryJson),
    })),
    negatives: negatives(),
  };
}
