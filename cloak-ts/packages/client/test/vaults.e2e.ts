import { describe, expect, it } from 'vitest';

import { newNodeId, newVaultId, type CloakSession } from '../src/index.ts';
import {
  deviceOf,
  erase,
  isChange,
  meet,
  newDevice,
  newUser,
  PASSWORD,
  type User,
} from './support/users.ts';
import { accept, invite, newRecord, sharedVault } from './support/vaults.ts';

/** The ids of the vaults a user has. */
async function listed(session: CloakSession, pending = false): Promise<readonly string[]> {
  return (await session.listVaults({ pending })).items.map(({ id }) => id);
}

describe('vaults', () => {
  it('creates a vault of each kind, which every device of the user opens', async () => {
    const alice = await newUser();
    const phone = await newDevice(alice);
    for (const kind of ['personal', 'shared'] as const) {
      const id = newVaultId();
      const vault = await alice.session.createVault(id, kind);
      expect(vault).toMatchObject({ id, kind, role: 'owner', keyVersion: 1, rotationDue: false });
      expect(vault).not.toHaveProperty('addedBy');
      expect(await phone.session.openVault(id)).toEqual(vault);
    }
    expect(await listed(phone.session)).toHaveLength(2);
  });

  it('makes no second vault under an id, and gives nobody else’s', async () => {
    const [alice, bob] = await Promise.all([newUser(), newUser()]);
    const id = newVaultId();
    const made = await alice.session.createVault(id, 'shared');
    expect(await alice.session.createVault(id, 'shared')).toEqual(made);
    await expect(alice.session.createVault(id, 'personal')).rejects.toMatchObject({
      code: 'already_exists',
    });
    await expect(bob.session.createVault(id, 'shared')).rejects.toMatchObject({
      code: 'already_exists',
    });
  });

  it('adds a person only once their fingerprint is confirmed, and only they accept', async () => {
    const [alice, bob] = await Promise.all([newUser(), newUser()]);
    const id = await sharedVault(alice);
    const add = () => alice.session.addMember(id, bob.userId, 'editor');
    await expect(add()).rejects.toMatchObject({
      name: 'CloakFingerprintRequiredError',
      userId: bob.userId,
    });
    await meet(alice, bob);
    expect((await add()).members).toMatchObject([
      { userId: alice.userId, role: 'owner', accepted: true },
      { userId: bob.userId, role: 'editor', accepted: false },
    ]);
    expect(await listed(bob.session)).toEqual([]);
    expect(await listed(bob.session, true)).toEqual([id]);
    const shown = await bob.session.openVault(id);
    const notAccepted = { name: 'CloakNotAcceptedError', vaultId: id };
    const since = new Date(0);
    await expect(bob.session.readVault(id)).rejects.toMatchObject(notAccepted);
    await expect(bob.session.changes(id, 0)).rejects.toMatchObject(notAccepted);
    await expect(bob.session.history(id, { since })).rejects.toMatchObject(notAccepted);
    const address = { vaultId: id, nodeId: newNodeId() };
    await expect(bob.session.readNode(address)).rejects.toMatchObject(notAccepted);
    await bob.session.acceptVault(shown);
    expect(await listed(bob.session)).toEqual([id]);
    // Accepting again signs nothing and is no error.
    expect((await bob.session.acceptVault(shown)).logSeq).toBe(2);
    expect((await alice.session.openVault(id)).members[1]).toMatchObject({ accepted: true });
  });

  it('accepts only the members the user was shown', async () => {
    const [alice, bob, carl] = await Promise.all([newUser(), newUser(), newUser()]);
    const id = await sharedVault(alice);
    await invite(alice, id, bob);
    const shown = await bob.session.openVault(id);
    await invite(alice, id, carl, 'viewer');
    await expect(bob.session.acceptVault(shown)).rejects.toMatchObject({
      name: 'CloakMembersChangedError',
      members: [{ userId: alice.userId }, { userId: bob.userId }, { userId: carl.userId }],
    });
    expect(await listed(bob.session, true)).toEqual([id]);
    await accept(bob, id);
  });

  it('takes a repeated addition for done, and names the role somebody has', async () => {
    const [alice, bob] = await Promise.all([newUser(), newUser()]);
    const id = await sharedVault(alice, [[bob, 'viewer']]);
    const add = (role: 'viewer' | 'admin') => alice.session.addMember(id, bob.userId, role);
    expect((await add('viewer')).logSeq).toBe(2);
    await expect(add('admin')).rejects.toMatchObject({
      name: 'CloakAlreadyMemberError',
      role: 'viewer',
      vaultId: id,
    });
  });

  it('refuses members in a personal vault', async () => {
    const [alice, bob] = await Promise.all([newUser(), newUser()]);
    await meet(alice, bob);
    const { id } = await alice.session.createVault(newVaultId(), 'personal');
    await expect(alice.session.addMember(id, bob.userId, 'viewer')).rejects.toBeInstanceOf(Error);
    expect((await alice.session.openVault(id)).members).toHaveLength(1);
  });

  it('changes roles, and rotates the key when somebody loses the right to write', async () => {
    const [alice, bob, eve] = await Promise.all([newUser(), newUser(), newUser()]);
    const id = await sharedVault(alice, [[bob, 'editor']]);
    expect((await alice.session.setRole(id, bob.userId, 'admin')).keyVersion).toBe(1);
    expect((await bob.session.openVault(id)).role).toBe('admin');
    const demoted = await alice.session.setRole(id, bob.userId, 'viewer');
    expect(demoted).toMatchObject({ keyVersion: 2, rotationDue: false });
    expect((await bob.session.openVault(id)).role).toBe('viewer');
    await expect(alice.session.setRole(id, eve.userId, 'viewer')).rejects.toMatchObject({
      name: 'CloakNotAMemberError',
      userIds: [eve.userId],
    });
    await expect(bob.session.setRole(id, alice.userId, 'viewer')).rejects.toMatchObject({
      code: 'role_required',
    });
  });

  it('removes people from several vaults with new keys, and tells them who did it', async () => {
    const [alice, bob, eve] = await Promise.all([newUser(), newUser(), newUser()]);
    const [first, second, foreign] = [
      await sharedVault(alice, [[bob, 'editor']]),
      await sharedVault(alice, [[bob, 'viewer']]),
      await sharedVault(alice),
    ];
    await bob.session.openVault(first);
    const results = await alice.session.removeMembers([first, second, foreign], [bob.userId]);
    expect(results).toMatchObject([
      { vaultId: first, removed: true, keyRotated: true },
      { vaultId: second, removed: true, keyRotated: true },
      // A person a vault never had is a mistake, not a success.
      { vaultId: foreign, removed: false, error: { name: 'CloakNotAMemberError' } },
    ]);
    expect(await alice.session.openVault(first)).toMatchObject({
      keyVersion: 2,
      rotationDue: false,
      members: [{ userId: alice.userId }],
    });
    await expect(bob.session.openVault(first)).rejects.toMatchObject({
      name: 'CloakAccessEndedError',
      reason: 'removed',
      byUserId: alice.userId,
    });
    // Removing somebody who is gone changes nothing.
    expect(await alice.session.removeMembers([first], [bob.userId])).toMatchObject([
      { removed: true, keyRotated: true },
    ]);
    expect((await alice.session.openVault(first)).keyVersion).toBe(2);
    expect((await alice.session.rotate(first)).keyVersion).toBe(3);
    expect(await alice.session.removeMembers([first], [eve.userId])).toMatchObject([
      { removed: false, error: { userIds: [eve.userId] } },
    ]);
  });

  it('ends access everywhere before it rotates any key, and says what is left', async () => {
    const [alice, bob] = await Promise.all([newUser(), newUser()]);
    const ids = [
      await sharedVault(alice, [[bob, 'editor']]),
      await sharedVault(alice, [[bob, 'editor']]),
    ];
    const kinds: string[] = [];
    alice.wire.intercept = async (request) => {
      if (!isChange(request)) return undefined;
      const { changes } = (await request.json()) as { changes: { type: string }[] };
      kinds.push(...changes.map(({ type }) => type));
      if (kinds.includes('rotate_vault')) throw new TypeError('offline');
      return undefined;
    };
    const results = await alice.session.removeMembers(ids, [bob.userId]);
    expect(kinds.slice(0, 2)).toEqual(['append_entry', 'append_entry']);
    expect(results).toMatchObject(
      ids.map((vaultId) => ({ vaultId, removed: true, keyRotated: false })),
    );
    for (const id of ids) await expect(bob.session.openVault(id)).rejects.toBeInstanceOf(Error);
    const left = await alice.session.unfinished();
    expect(left).toHaveLength(2);
    expect(left).toMatchObject(ids.map(() => ({ needs: 'rotation', userIds: [bob.userId] })));
    alice.wire.intercept = undefined;
    expect(await alice.session.settle()).toEqual([]);
    expect((await alice.session.openVault(ids[0] ?? '')).keyVersion).toBe(2);
  });

  it('goes on with a rotation that was cut short, in the next session', async () => {
    const [alice, bob] = await Promise.all([newUser(), newUser()]);
    const id = await sharedVault(alice, [[bob, 'editor']]);
    await bob.session.leave(id);
    expect((await alice.session.openVault(id)).rotationDue).toBe(true);
    const { session } = await newDevice(alice);
    expect(await session.settle()).toEqual([]);
    expect(await session.openVault(id)).toMatchObject({ keyVersion: 2, rotationDue: false });
  });

  it('lets a member leave or decline with one signature, but never the owner', async () => {
    const [alice, bob] = await Promise.all([newUser(), newUser()]);
    const id = await sharedVault(alice, [[bob, 'editor']]);
    await bob.session.leave(id);
    await bob.session.leave(id);
    expect(await listed(bob.session)).toEqual([]);
    await expect(bob.session.openVault(id)).rejects.toMatchObject({ reason: 'left' });
    await expect(alice.session.leave(id)).rejects.toBeInstanceOf(Error);
    expect((await alice.session.openVault(id)).role).toBe('owner');

    await invite(alice, id, bob);
    await bob.session.leave(id);
    expect(await listed(bob.session, true)).toEqual([]);
  });

  it('tells who removed a person the moment they accepted', async () => {
    const [alice, bob] = await Promise.all([newUser(), newUser()]);
    const id = await sharedVault(alice);
    await invite(alice, id, bob, 'viewer');
    const shown = await bob.session.openVault(id);
    bob.wire.intercept = async (request) => {
      if (!isChange(request)) return undefined;
      bob.wire.intercept = undefined;
      await alice.session.removeMembers([id], [bob.userId]);
      return undefined;
    };
    await expect(bob.session.acceptVault(shown)).rejects.toMatchObject({
      name: 'CloakAccessEndedError',
      reason: 'removed',
      byUserId: alice.userId,
    });
  });

  it('opens many vaults, each on its own', async () => {
    const [alice, bob] = await Promise.all([newUser(), newUser()]);
    const own = await sharedVault(alice);
    const foreign = await sharedVault(bob);
    expect(await alice.session.openVaults([foreign, own])).toMatchObject([
      { vaultId: foreign, error: { code: 'not_found' } },
      { vaultId: own, vault: { id: own } },
    ]);
  });

  it('is deleted for everyone by its owner, and says so', async () => {
    const [alice, bob] = await Promise.all([newUser(), newUser()]);
    const id = await sharedVault(alice, [[bob, 'admin']]);
    await expect(bob.session.deleteVault(id)).rejects.toMatchObject({ code: 'role_required' });
    await alice.session.deleteVault(id);
    await alice.session.deleteVault(id);
    await expect(bob.session.openVault(id)).rejects.toMatchObject({
      name: 'CloakAccessEndedError',
      reason: 'vault_deleted',
      byUserId: alice.userId,
    });
    expect(await listed(bob.session)).toEqual([]);
  });

  it('goes on without an owner the host erased', async () => {
    const [alice, bob, eve] = await Promise.all([newUser(), newUser(), newUser()]);
    const id = await sharedVault(alice, [
      [bob, 'admin'],
      [eve, 'editor'],
    ]);
    await erase(alice.userId);
    expect(await bob.session.setRole(id, eve.userId, 'viewer')).toMatchObject({
      keyVersion: 2,
      rotationDue: false,
    });
    const record = await newRecord(bob, id);
    expect((await eve.session.readNode(record)).sections).toMatchObject([{ status: 'ok' }]);
    expect(await bob.session.settle()).toEqual([]);
  });

  it('shows somebody the host erased as deleted, and removes them', async () => {
    const [alice, bob] = await Promise.all([newUser(), newUser()]);
    const id = await sharedVault(alice, [[bob, 'editor']]);
    await erase(bob.userId);
    const phone = await newDevice(alice);
    expect((await phone.session.openVault(id)).members[1]).toMatchObject({ deleted: true });
    expect(await phone.session.removeMembers([id], [bob.userId])).toMatchObject([
      { removed: true, keyRotated: true },
    ]);
    expect((await phone.session.openVault(id)).members).toHaveLength(1);
  });

  it('keeps two admins who change a vault at once from losing either change', async () => {
    const [alice, bob, carl, dora] = await Promise.all([
      newUser(),
      newUser(),
      newUser(),
      newUser(),
    ]);
    const id = await sharedVault(alice, [[bob, 'admin']]);
    await Promise.all([
      invite(alice, id, carl, 'viewer'),
      invite(bob, id, dora, 'viewer'),
      alice.session.rotate(id),
    ]);
    const vault = await alice.session.openVault(id);
    expect(vault.members).toHaveLength(4);
    expect(vault.keyVersion).toBe(2);
    await accept(carl, id);
    await accept(dora, id);
  });
});

describe('an invitation', () => {
  it('ends when the person replaces their keys, and is made again for the new ones', async () => {
    const [alice, bob] = await Promise.all([newUser(), newUser()]);
    const id = await sharedVault(alice);
    await invite(alice, id, bob);
    const { recoveryKeyCode } = bob;
    const prepared = await bob.client.prepareKeyReplacement({
      recoveryKeyCode,
      newPassword: PASSWORD,
    });
    const session = await prepared.complete(prepared);
    await expect(session.openVault(id)).rejects.toMatchObject({ code: 'not_found' });
    expect(await session.settle()).toEqual([]);
    expect(await alice.session.settle()).toEqual([]);
    expect((await alice.session.openVault(id)).members).toMatchObject([
      {},
      { userId: bob.userId, keysCurrent: false, accepted: false },
    ]);
    await expect(alice.session.setRole(id, bob.userId, 'admin')).rejects.toMatchObject({
      name: 'CloakInvitationEndedError',
      userId: bob.userId,
    });
    const again = await alice.session.addMember(id, bob.userId, 'editor');
    expect(again.members).toMatchObject([{}, { userId: bob.userId, keysCurrent: true }]);
    await accept({ session }, id);
  });

  it('that ended is no attack to a session that still has the old keys', async () => {
    const [alice, bob] = await Promise.all([newUser(), newUser()]);
    const id = await sharedVault(alice, [[bob, 'viewer']]);
    await bob.session.leave(id);
    await invite(alice, id, bob, 'viewer');
    expect((await bob.session.openVault(id)).members).toHaveLength(2);
    const { recoveryKeyCode } = bob;
    const prepared = await newDevice(bob).then(({ client }) =>
      client.prepareKeyReplacement({ recoveryKeyCode, newPassword: PASSWORD }),
    );
    await prepared.complete(prepared);
    await expect(bob.session.openVault(id)).rejects.toMatchObject({
      name: 'CloakAccessEndedError',
      reason: 'left',
    });
  });

  it('after a removal vouches for nobody by what was accepted before', async () => {
    const [alice, bob, carl] = await Promise.all([newUser(), newUser(), newUser()]);
    const id = await sharedVault(alice, [
      [bob, 'viewer'],
      [carl, 'viewer'],
    ]);
    await bob.session.openVault(id);
    // Bob's device learns of the removal only together with the new invitation.
    await alice.session.removeMembers([id], [bob.userId]);
    await invite(alice, id, bob, 'viewer');
    await bob.session.openVault(id);
    const own = await sharedVault(bob);
    await expect(bob.session.addMember(own, carl.userId, 'viewer')).rejects.toMatchObject({
      name: 'CloakFingerprintRequiredError',
    });
  });

  it('has nothing to do with a member who replaced their keys since', async () => {
    const [alice, bob] = await Promise.all([newUser(), newUser()]);
    const id = await sharedVault(alice, [[bob, 'viewer']]);
    bob.wire.intercept = (request) =>
      isChange(request) ? Promise.reject(new TypeError('offline')) : Promise.resolve(undefined);
    const { recoveryKeyCode } = bob;
    const options = { recoveryKeyCode, newPassword: PASSWORD };
    const prepared = await bob.client.prepareKeyReplacement(options);
    await prepared.complete(prepared);
    expect(await alice.session.settle()).toEqual([]);
    await expect(alice.session.setRole(id, bob.userId, 'editor')).rejects.toMatchObject({
      code: 'not_accepted',
      userId: bob.userId,
    });
  });
});

describe('a transfer of ownership', () => {
  /** Hands a vault over. */
  const transfer = (from: User, id: string, to: User, recoveryKeyCode = from.recoveryKeyCode) =>
    from.session.transferOwnership(id, to.userId, { recoveryKeyCode });

  it('makes a member the owner at once, and the owner an admin', async () => {
    const [alice, bob] = await Promise.all([newUser(), newUser()]);
    const id = await sharedVault(alice, [[bob, 'editor']]);
    await expect(transfer(alice, id, bob, bob.recoveryKeyCode)).rejects.toMatchObject({
      name: 'CloakUnlockError',
      reason: 'wrong_recovery_key',
    });
    expect((await transfer(alice, id, bob)).role).toBe('admin');
    expect((await bob.session.openVault(id)).role).toBe('owner');
    // The same again is done; only the new owner can give it back.
    await transfer(alice, id, bob);
    await meet(bob, alice);
    await transfer(bob, id, alice);
    expect((await alice.session.openVault(id)).role).toBe('owner');
  });

  it('goes only to somebody compared in person who accepted the vault', async () => {
    const [alice, bob, carl] = await Promise.all([newUser(), newUser(), newUser()]);
    const id = await sharedVault(alice, [[bob, 'admin']]);
    const phone = { ...alice, ...(await newDevice(alice)) };
    await expect(transfer(phone, id, bob)).rejects.toMatchObject({
      name: 'CloakFingerprintRequiredError',
      userId: bob.userId,
    });
    await invite(alice, id, carl);
    await expect(transfer(alice, id, carl)).rejects.toMatchObject({
      code: 'not_accepted',
      userId: carl.userId,
    });
    await meet(bob, carl);
    await expect(transfer(bob, id, carl)).rejects.toMatchObject({ code: 'role_required' });
  });
});

describe('a change whose response is lost', () => {
  it('is found in the log when it was applied, and sent again when it was not', async () => {
    const [alice, bob] = await Promise.all([newUser(), newUser()]);
    const id = await sharedVault(alice);
    let sent = 0;
    alice.wire.rewrite = (request) => {
      if (!isChange(request)) return Promise.resolve(undefined);
      sent += 1;
      return Promise.reject(new TypeError('Connection lost'));
    };
    await invite(alice, id, bob, 'viewer');
    expect(sent).toBe(1);
    expect((await alice.session.openVault(id)).members).toHaveLength(2);

    const bodies: string[] = [];
    alice.wire.rewrite = undefined;
    alice.wire.intercept = async (request) => {
      if (!isChange(request)) return undefined;
      bodies.push(await request.text());
      if (bodies.length === 1) throw new TypeError('Connection lost');
      return undefined;
    };
    expect((await alice.session.rotate(id)).keyVersion).toBe(2);
    expect(bodies).toHaveLength(2);
    expect(bodies[0]).toBe(bodies[1]);
  });

  it('is found when it created a vault, accepted one or left one', async () => {
    const [alice, bob] = await Promise.all([newUser(), newUser()]);
    const losing = (user: User): void => {
      user.wire.rewrite = (request) =>
        isChange(request)
          ? Promise.reject(new TypeError('Connection lost'))
          : Promise.resolve(undefined);
    };
    losing(alice);
    losing(bob);
    const { id } = await alice.session.createVault(newVaultId(), 'shared');
    await invite(alice, id, bob);
    await accept(bob, id);
    expect(await listed(bob.session)).toEqual([id]);
    await bob.session.leave(id);
    await alice.session.deleteVault(id);
  });

  it('is reported as unknown when nothing can be read either', async () => {
    const alice = await newUser();
    const id = await sharedVault(alice);
    alice.wire.intercept = (request) =>
      isChange(request)
        ? Promise.reject(new TypeError('Connection lost'))
        : Promise.resolve(undefined);
    await expect(alice.session.rotate(id)).rejects.toMatchObject({
      code: 'network_error',
      kind: 'wait',
    });
  });
});

describe('a session', () => {
  it('turns away every call once closed, and aborts running ones', async () => {
    const alice = await newUser();
    const id = await sharedVault(alice);
    alice.wire.intercept = () => new Promise(() => undefined);
    const running = alice.session.openVault(id);
    const refused = expect(running).rejects.toMatchObject({
      name: 'CloakSessionClosedError',
      reason: 'closed',
      kind: 'app',
    });
    await alice.session.close();
    await refused;
    await expect(alice.session.openVault(id)).rejects.toMatchObject({ reason: 'closed' });
  });

  it('asks to try again when another tab moves it during every read', async () => {
    const alice = await newUser();
    const id = await sharedVault(alice);
    const { client } = deviceOf(alice.userId, alice.storage);
    const tab = await client.unlock({ password: PASSWORD, secretKeyCode: alice.secretKeyCode });
    await tab.settle();
    alice.wire.rewrite = async (request) => {
      if (request.url.endsWith('/vaults/batch-get')) await tab.rotate(id);
      return undefined;
    };
    await expect(alice.session.openVault(id)).rejects.toMatchObject({
      code: 'vault_changed',
      kind: 'wait',
    });
    alice.wire.rewrite = undefined;
    expect((await alice.session.openVault(id)).keyVersion).toBe(4);
  });

  it('is not looked for under an id that is none', async () => {
    const { session } = await newUser();
    const wrong = { name: 'CloakInputError' };
    await expect(session.openVault('nope')).rejects.toMatchObject(wrong);
    await expect(session.forgetVault(newVaultId().toUpperCase())).rejects.toMatchObject(wrong);
  });

  it('stops when the user is forgotten in another tab', async () => {
    const alice = await newUser();
    const id = await sharedVault(alice);
    await deviceOf(alice.userId, alice.storage).client.forgetUser(alice.userId);
    await expect(alice.session.rotate(id)).rejects.toMatchObject({
      name: 'CloakSessionClosedError',
      reason: 'user_forgotten',
      kind: 'user',
    });
    await expect(alice.session.openVault(id)).rejects.toMatchObject({ reason: 'user_forgotten' });
  });

  it('shares its records with another tab', async () => {
    const [alice, bob] = await Promise.all([newUser(), newUser()]);
    const { secretKeyCode } = alice;
    const tab = await deviceOf(alice.userId, alice.storage).client.unlock({
      password: PASSWORD,
      secretKeyCode,
    });
    await meet(alice, bob);
    const id = await sharedVault(alice);
    const added = await tab.addMember(id, bob.userId, 'viewer');
    expect(added.members).toHaveLength(2);
  });
});
