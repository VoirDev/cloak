// The vaults the vectors of the log and of sections are about.

import { ZERO32 } from '../reference/messages.mjs';
import { PERSONAL_VAULT_ID, SHARED_VAULT_ID, alice, alice2, bob, bob2, carol, dave, erin } from './people.mjs';
import { VaultBuilder, about } from './vaultBuilder.mjs';

/** Nodes, by the ids their creators chose. */
export const aliceServer = '3f2a6c1e-8b4d-4e57-9a30-5d1c7b9e2f01';
export const aliceNotes = '3f2a6c1e-8b4d-4e57-9a30-5d1c7b9e2f02';
export const teamServer = 'c81d4e2a-60f7-4b19-8c3e-1a2b3c4d5e01';
export const printer = 'c81d4e2a-60f7-4b19-8c3e-1a2b3c4d5e02';
export const scanner = 'c81d4e2a-60f7-4b19-8c3e-1a2b3c4d5e03';
export const router = 'c81d4e2a-60f7-4b19-8c3e-1a2b3c4d5e04';

/**
 * Alice's personal vault: a thief of her keys overwrites a secret; she replaces the keys, rotates
 * the vault key, which fixes the thief's write for good, and corrects the secret; she deletes a node.
 */
export function personalVault() {
  const v = new VaultBuilder('personal', PERSONAL_VAULT_ID).create(alice, 'personal'); // 1
  v.write('general-1', alice, aliceServer, 'general', { content: { name: 'db-1' } })
    .write('secrets-1', alice, aliceServer, 'secrets', { content: { password: 'hunter2' } })
    .write('notes-1', alice, aliceNotes, 'notes', { content: 'kept' })
    .write('thief-secrets-2', alice, aliceServer, 'secrets', { content: { password: 'false' }, after: 'secrets-1' });
  v.append('member_keys_replaced', alice2, about(alice2)); // 2
  v.write('replaced-keys', alice, aliceServer, 'general', { content: { name: 'x' }, after: 'general-1' });
  v.rotate(alice2, ['general-1', 'thief-secrets-2', 'notes-1']); // 3
  v.write('secrets-3', alice2, aliceServer, 'secrets', { content: { password: 'correct horse' }, after: 'thief-secrets-2' })
    .write('replaced-keys-backdated', alice, aliceServer, 'general', { content: { name: 'x' }, after: 'general-1', logSeq: 1, vaultKeyVersion: 1 })
    .deleteNode('notes', alice2, aliceNotes, ['notes-1']);
  return v;
}

/**
 * A shared vault through every kind of entry: Alice creates it and hands it to Dave; members come,
 * change roles, replace their keys, are removed, leave and return.
 */
export function sharedVault() {
  const v = new VaultBuilder('shared', SHARED_VAULT_ID)
    .create(alice, 'shared') // 1
    .add(alice, dave, 'admin') // 2
    .add(dave, bob, 'editor') // 3
    .add(dave, carol, 'viewer'); // 4
  v.write('general-1', bob, teamServer, 'general', { content: { name: 'db-1' } })
    .write('secrets-1', alice, teamServer, 'secrets', { content: { password: 'hunter2' } })
    .write('general-2', bob, teamServer, 'general', { content: { name: 'db-1', host: '10.0.0.5' }, after: 'general-1' })
    .write('general-2-fork', bob, teamServer, 'general', { content: { name: 'other' }, after: 'general-1' })
    .write('billing-1', bob, teamServer, 'billing', { content: { plan: 'x' } })
    .write('billing-deleted', bob, teamServer, 'billing', { after: 'billing-1' })
    .write('secrets-deleted-early', bob, teamServer, 'secrets', { dataVersion: 2, previousWriteHash: v.writes.get('secrets-1').writeHash })
    .write('viewer-writes', carol, teamServer, 'general', { content: { name: 'x' }, after: 'general-1' })
    .write('forged-writer', bob, teamServer, 'general', { content: { name: 'x' }, after: 'general-1', signer: carol })
    .write('not-a-member-yet', erin, teamServer, 'general', { content: { name: 'x' }, after: 'general-1' })
    .write('printer-1', bob, printer, 'general', { content: { name: 'printer' } });
  v.deleteNode('printer', bob, printer, ['printer-1'])
    .deleteNode('viewer-deletes', carol, printer, ['printer-1'])
    .deleteNode('forged-deleter', bob, printer, ['printer-1'], { signer: carol });
  v.setRole(dave, bob, 'viewer'); // 5
  v.write('after-demotion', bob, teamServer, 'secrets', { content: { password: 'x' }, after: 'secrets-1' });
  v.rotate(dave, ['general-2', 'secrets-1']) // 6
    .setRole(dave, bob, 'editor'); // 7
  // Bob signs an older head once he may write again: the first checkpoint still judges it.
  v.write('backdated', bob, teamServer, 'general', { content: { name: 'x' }, after: 'general-2', logSeq: 4, vaultKeyVersion: 1 })
    .write('scanner-1', dave, scanner, 'general', { content: { name: 'scanner' } });
  v.deleteNode('backdated-server', bob, teamServer, ['general-2', 'secrets-1'], { logSeq: 4 })
    .deleteNode('backdated-newer-node', bob, scanner, ['scanner-1'], { logSeq: 4 });
  v.remove(dave, carol) // 8
    .rotate(dave, ['general-2', 'secrets-1', 'scanner-1']); // 9
  v.write('other-head-hash', dave, teamServer, 'general', { content: { name: 'x' }, after: 'general-2', logSeq: 8, logHeadHash: v.entries[0].entryHash })
    .write('forged-other-head-hash', dave, teamServer, 'general', {
      content: { name: 'x' }, after: 'general-2', logHeadHash: v.entries[0].entryHash, signer: carol,
    })
    .write('head-of-the-future', dave, teamServer, 'general', { content: { name: 'x' }, after: 'general-2', logSeq: 99 })
    .write('stale-key', dave, teamServer, 'general', { content: { name: 'x' }, after: 'general-2', vaultKeyVersion: 1 })
    .write('general-3', bob, teamServer, 'general', { content: { name: 'db-1', host: '10.0.0.6' }, after: 'general-2' })
    .write('general-3-late', dave, teamServer, 'general', { content: { name: 'x' }, after: 'general-2' })
    .write('deletion-with-content', dave, teamServer, 'secrets', { content: { x: 1 }, after: 'secrets-1', deleted: 1 })
    .write('content-without-digest', dave, teamServer, 'secrets', { after: 'secrets-1', deleted: 0 })
    .write('content-with-zero-digest', dave, teamServer, 'secrets', { after: 'secrets-1', deleted: 0, ciphertextHash: ZERO32 });
  v.add(dave, erin, 'viewer') // 10
    .setRole(dave, erin, 'editor') // 11
    .transfer(alice, dave) // 12
    .append('member_keys_replaced', bob2, about(bob2)) // 13
    .append('member_keys_replaced', alice2, about(alice2)) // 14
    .rotate(alice2, ['general-3', 'secrets-1', 'scanner-1']); // 15
  v.write('general-4', bob2, teamServer, 'general', { content: { name: 'db-2' }, after: 'general-3' });
  v.remove(bob2, bob2) // 16
    .add(dave, carol, 'editor'); // 17
  v.write('secrets-2', carol, teamServer, 'secrets', { content: { password: 'new' }, after: 'secrets-1' });
  v.rotate(dave, ['general-4', 'secrets-2', 'scanner-1']); // 18
  v.write('general-5', carol, teamServer, 'general', { content: { name: 'db-3' }, after: 'general-4' })
    .write('secrets-deleted', carol, teamServer, 'secrets', { after: 'secrets-2' })
    .write('secrets-deleted-with-zero-digest', carol, teamServer, 'secrets', { after: 'secrets-2', ciphertextHash: ZERO32 })
    .write('router-1', carol, router, 'general', { content: { name: 'router' } })
    .write('not-json', carol, teamServer, 'raw', { plaintext: Buffer.concat([Buffer.from('not json'), Buffer.from([0x80]), Buffer.alloc(247)]) })
    .write('badly-padded', carol, teamServer, 'padding', { plaintext: Buffer.alloc(256, 0x31) })
    .write('bad-section-name', carol, teamServer, 'Bad-Name', { content: 1 });
  v.write('moved-ciphertext', carol, teamServer, 'moved', { ciphertext: v.writes.get('secrets-2').ciphertext });
  v.deleteNode('scanner', carol, scanner, ['scanner-1'])
    .deleteNode('scanner-by-replaced-keys', bob, scanner, ['scanner-1'], { logSeq: 13 })
    .deleteNode('scanner-on-another-branch', carol, scanner, ['scanner-1'], { logHeadHash: v.entries[0].entryHash })
    .deleteNode('scanner-in-the-future', carol, scanner, ['scanner-1'], { logSeq: 99 })
    .deleteNode('server', carol, teamServer, ['general-5', 'secrets-2']);
  return v.add(dave, bob2, 'viewer'); // 19
}

/**
 * A vault whose admin signs checkpoints that do not hold what the server stores: a reader refuses
 * the writes that depend on them, each for its own reason.
 */
export function dishonestCheckpoints() {
  const v = new VaultBuilder('dishonest-checkpoints', SHARED_VAULT_ID)
    .create(alice, 'shared')
    .add(alice, bob, 'editor');
  v.write('general-1', bob, teamServer, 'general', { content: 1 })
    .write('general-1-other', bob, teamServer, 'general', { content: 2 })
    .write('notes-1', bob, teamServer, 'notes', { content: 1 })
    .write('plan-1', bob, teamServer, 'plan', { content: 1 })
    .write('plan-deleted', bob, teamServer, 'plan', { after: 'plan-1' })
    .write('plan-3', bob, teamServer, 'plan', { content: 3, after: 'plan-deleted' });
  return v.rotate(alice, ['general-1', 'notes-1']).rotate(alice, ['general-1-other', 'plan-3']);
}

/** The shared vault once its owner deleted it. */
export const deletedVault = () => Object.assign(sharedVault().append('vault_deleted', dave), { name: 'deleted' });
