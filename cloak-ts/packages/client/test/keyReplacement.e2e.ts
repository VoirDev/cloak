import { describe, expect, it } from 'vitest';

import { newVaultId, type CloakSession, type UnfinishedWork } from '../src/index.ts';
import type { Schemas } from '../src/api/transport.ts';
import {
  ask,
  deviceOf,
  isChange,
  json,
  moment,
  newDevice,
  newUser,
  PASSWORD,
  pathOf,
  problem,
  type User,
  type Wire,
} from './support/users.ts';
import {
  accept,
  contentOf,
  invite,
  newRecord,
  personalVault,
  save,
  sharedVault,
} from './support/vaults.ts';

const NEW_PASSWORD = 'another battery';

/** Prepares a replacement of a user's keys on their own device. */
function prepare({ client, recoveryKeyCode }: User) {
  return client.prepareKeyReplacement({ recoveryKeyCode, newPassword: NEW_PASSWORD });
}

/** Replaces a user's keys; what was left in their vaults may still be going on. */
async function replace(user: User): Promise<User> {
  const prepared = await prepare(user);
  const { secretKeyCode, recoveryKeyCode } = prepared;
  return { ...user, secretKeyCode, recoveryKeyCode, session: await prepared.complete(prepared) };
}

/** Loses the response to a key replacement and whatever is asked after it. */
function loseReplacement(wire: Wire): void {
  let isLost = false;
  wire.rewrite = (request) => {
    isLost ||= pathOf(request) === '/identity/keys';
    return isLost ? Promise.reject(new TypeError('offline')) : Promise.resolve(undefined);
  };
}

/** A thief who took everything a user's device had. */
async function thiefOf(user: User): Promise<User> {
  return { ...user, ...(await newDevice(user)) };
}

/** What a vault still needs. */
async function needsOf(session: CloakSession, vaultId: string): Promise<readonly string[]> {
  const work: readonly UnfinishedWork[] = await session.settle();
  return work.filter((one) => one.vaultId === vaultId).map(({ needs }) => needs);
}

describe('a key replacement', () => {
  it('gives new keys everywhere and keeps everything', async () => {
    const [before, bob] = await Promise.all([newUser(), newUser()]);
    const personal = await personalVault(before);
    const own = await newRecord(before, personal);
    const shared = await sharedVault(before, [[bob, 'editor']]);
    const joint = await newRecord(bob, shared);
    const joined = await sharedVault(bob, [[before, 'viewer']]);

    const alice = await replace(before);
    expect(alice.session).toMatchObject({ keyVersion: 2 });
    const left = await alice.session.settle();
    expect(left).toHaveLength(3);
    for (const work of [
      { vaultId: shared, needs: 'answer', userIds: [] },
      { vaultId: joined, needs: 'answer', userIds: [] },
      { vaultId: joined, needs: 'rotation', userIds: [alice.userId] },
    ])
      expect(left).toContainEqual(work);
    for (const id of [shared, joined]) await accept(alice, id);
    expect(await contentOf(alice, own)).toEqual({ password: 'first' });
    expect(await contentOf(alice, joint)).toEqual({ password: 'first' });
    await save(alice, own, 'password', 'second');
    for (const id of [personal, shared])
      expect(await alice.session.openVault(id)).toMatchObject({
        keyVersion: 2,
        rotationDue: false,
      });

    // Where the user is no admin, an admin's client gives the vault its new key.
    expect(await bob.session.settle()).toEqual([]);
    expect(await bob.session.openVault(joined)).toMatchObject({ keyVersion: 2 });
    const { members } = await bob.session.openVault(shared);
    expect(members[0]).toMatchObject({ keysCurrent: true, accepted: true });

    // Only the new codes open the account, on any device.
    const device = deviceOf(alice.userId);
    const { secretKeyCode } = alice;
    const session = await device.client.unlock({ password: NEW_PASSWORD, secretKeyCode });
    expect(await contentOf({ session }, own)).toEqual({ password: 'second' });
    await expect(
      device.client.unlock({ password: PASSWORD, secretKeyCode: before.secretKeyCode }),
    ).rejects.toMatchObject({ reason: 'wrong_credentials' });
    expect(await session.checkRecoveryKeyCode(alice.recoveryKeyCode)).toBe(true);
    expect(await session.checkRecoveryKeyCode(before.recoveryKeyCode)).toBe(false);
  });

  it('is finished by completing again when its response was lost', async () => {
    const alice = await newUser();
    const address = await newRecord(alice, await personalVault(alice));
    const prepared = await prepare(alice);
    loseReplacement(alice.wire);
    await expect(prepared.complete(prepared)).rejects.toMatchObject({ code: 'network_error' });
    alice.wire.rewrite = undefined;
    const session = await prepared.complete(prepared);
    expect(session.keyVersion).toBe(2);
    expect(await contentOf({ session }, address)).toEqual({ password: 'first' });
  });

  it('is finished by completing again when another tab unlocked with the new codes', async () => {
    const alice = await newUser();
    const prepared = await prepare(alice);
    loseReplacement(alice.wire);
    await expect(prepared.complete(prepared)).rejects.toMatchObject({ code: 'network_error' });
    alice.wire.rewrite = undefined;
    const { secretKeyCode } = prepared;
    await alice.client.unlock({ password: NEW_PASSWORD, secretKeyCode });
    expect((await prepared.complete(prepared)).keyVersion).toBe(2);
  });

  it('leaves the account as it was when the server refuses', async () => {
    const alice = await newUser();
    const address = await newRecord(alice, await personalVault(alice));
    const prepared = await prepare(alice);
    alice.wire.intercept = (request) =>
      Promise.resolve(
        pathOf(request) === '/identity/keys' ? problem('rate_limited', 400) : undefined,
      );
    await expect(prepared.complete(prepared)).rejects.toBeInstanceOf(Error);
    alice.wire.intercept = undefined;
    expect(await contentOf(alice, address)).toEqual({ password: 'first' });
    expect((await prepared.complete(prepared)).keyVersion).toBe(2);
  });

  it('makes this device forget what it knew, like every other', async () => {
    const [before, bob] = await Promise.all([newUser(), newUser()]);
    await before.session.confirmFingerprint(bob.userId, bob.session.fingerprint);
    const alice = await replace(before);
    const vaultId = await sharedVault(alice);
    await expect(alice.session.addMember(vaultId, bob.userId, 'viewer')).rejects.toMatchObject({
      name: 'CloakFingerprintRequiredError',
    });
  });

  it('is worthless when another device replaced the keys first', async () => {
    const alice = await newUser();
    const prepared = await prepare(alice);
    await replace({ ...alice, ...deviceOf(alice.userId) });
    await expect(prepared.complete(prepared)).rejects.toMatchObject({
      code: 'identity_version_conflict',
    });
  });

  it('ends the user’s sessions on other devices and in other tabs', async () => {
    const alice = await newUser();
    const vaultId = await personalVault(alice);
    const phone = await newDevice(alice);
    await phone.session.openVault(vaultId);
    await (await replace(alice)).session.settle();
    await expect(phone.session.openVault(vaultId)).rejects.toMatchObject({
      name: 'CloakSessionOutdatedError',
    });
    await expect(phone.session.listVaults()).rejects.toMatchObject({ reason: 'keys_replaced' });
    await expect(alice.session.openVault(vaultId)).rejects.toMatchObject({
      reason: 'keys_replaced',
    });
  });

  it('goes on vault by vault in a later session when it was cut short', async () => {
    const before = await newUser();
    const ids = [await personalVault(before), await personalVault(before)];
    before.wire.intercept = (request) =>
      Promise.resolve(isChange(request) ? problem('role_required', 403) : undefined);
    const alice = await replace(before);
    const left = await alice.session.settle();
    expect(new Set(left.map(({ vaultId }) => vaultId))).toEqual(new Set(ids));
    expect(left.map(({ needs }) => needs)).toContain('new_keys');
    // Nothing is written with the old composition meanwhile.
    await expect(newRecord(alice, ids[0] ?? '')).rejects.toMatchObject({
      name: 'CloakNotAcceptedError',
      vaultId: ids[0],
    });
    const { secretKeyCode } = alice;
    const device = deviceOf(alice.userId);
    const later = await device.client.unlock({ password: NEW_PASSWORD, secretKeyCode });
    expect(await later.settle()).toEqual([]);
    for (const id of ids)
      expect(await later.openVault(id)).toMatchObject({ keyVersion: 2, rotationDue: false });
  });

  it('works twice', async () => {
    const before = await newUser();
    const address = await newRecord(before, await personalVault(before));
    const alice = await replace(await replace(before));
    expect(alice.session.keyVersion).toBe(3);
    expect(await alice.session.settle()).toEqual([]);
    expect(await contentOf(alice, address)).toEqual({ password: 'first' });
  });
});

describe('a key replacement after a theft', () => {
  it('waits for an answer in every shared vault, whatever the thief did there', async () => {
    const [before, bob, eve] = await Promise.all([newUser(), newUser(), newUser()]);
    const own = await newRecord(before, await personalVault(before));
    const quiet = await sharedVault(before, [[bob, 'editor']]);
    const touched = await sharedVault(before, [[bob, 'editor']]);
    const thief = await thiefOf(before);
    await invite(thief, touched, eve, 'admin');
    await accept(eve, touched);

    const alice = await replace(before);
    expect(await needsOf(alice.session, own.vaultId)).toEqual([]);
    const work = await alice.session.unfinished();
    expect(work).toHaveLength(2);
    for (const vaultId of [quiet, touched])
      expect(work).toContainEqual({ vaultId, needs: 'answer', userIds: [] });
    await accept(alice, quiet);
    await expect(newRecord(alice, touched)).rejects.toMatchObject({
      name: 'CloakNotAcceptedError',
      vaultId: touched,
    });
    const { members } = await alice.session.openVault(touched);
    expect(members.map(({ userId }) => userId)).toContain(eve.userId);
    expect(await alice.session.removeMembers([touched], [eve.userId])).toMatchObject([
      { removed: true, keyRotated: true },
    ]);
    await accept(alice, touched);
    expect(await alice.session.settle()).toEqual([]);
    await newRecord(alice, touched);
  });

  it('asks about a vault the thief accepted, which the user keeps or leaves', async () => {
    const [before, bob] = await Promise.all([newUser(), newUser()]);
    const [kept, left] = [await sharedVault(bob), await sharedVault(bob)];
    await invite(bob, kept, before);
    await invite(bob, left, before);
    const thief = await thiefOf(before);
    for (const id of [kept, left]) await accept(thief, id);

    const alice = await replace(before);
    expect(await needsOf(alice.session, kept)).toContain('answer');
    expect(await needsOf(alice.session, left)).toContain('answer');
    await accept(alice, kept);
    await alice.session.leave(left);
    const answers = (await alice.session.settle()).filter(({ needs }) => needs === 'answer');
    expect(answers).toEqual([]);
    expect(await alice.session.openVault(kept)).toMatchObject({ role: 'editor' });
  });

  it('undoes nothing, and each vault still tells what was done in the user’s name', async () => {
    const [before, bob] = await Promise.all([newUser(), newUser()]);
    const vaultId = await personalVault(before);
    const joined = await sharedVault(bob, [[before, 'editor']]);
    const [mine, gone] = [await newRecord(before, vaultId), await newRecord(before, vaultId)];
    const thief = await thiefOf(before);
    const since = await moment();
    await save(thief, mine, 'password', 'forged');
    await thief.session.deleteNode(gone, { basedOn: await thief.session.readNode(gone) });
    await thief.session.leave(joined);

    const alice = await replace(before);
    await alice.session.settle();
    const history = await alice.session.history(vaultId, { since });
    expect(history.sections).toMatchObject([{ address: mine, name: 'password' }]);
    expect(history.ended).toMatchObject([{ address: gone, ended: { userId: alice.userId } }]);
    expect(await contentOf(alice, mine)).toEqual({ password: 'forged' });
    expect((await bob.session.history(joined, { since, by: alice.userId })).entries).toMatchObject([
      { change: 'member_removed', byUserId: alice.userId },
    ]);
  });

  it('is recorded also by leaving a vault that does not verify', async () => {
    const [before, bob] = await Promise.all([newUser(), newUser()]);
    const id = await sharedVault(bob, [[before, 'viewer']]);
    before.wire.intercept = (request) =>
      isChange(request) ? Promise.reject(new TypeError('offline')) : Promise.resolve(undefined);
    const alice = await replace(before);
    before.wire.intercept = undefined;
    before.wire.rewrite = async (request, response) => {
      if (pathOf(request) !== '/vaults/batch-get') return undefined;
      const { items } = (await response.json()) as Schemas['BatchGetVaultsResponse'];
      for (const { vault } of items) if (vault !== undefined) vault.role = 'owner';
      return json({ items });
    };
    await alice.session.leave(id);
    const { items } = await ask<Schemas['VaultLogPage']>(bob, `/vaults/${id}/log?afterSeq=2`);
    expect(items).toMatchObject([
      { kind: 'member_keys_replaced', subjectKeyVersion: 2 },
      { kind: 'member_removed' },
    ]);
  });

  it('gives the thief nothing to sign with', async () => {
    const before = await newUser();
    const vaultId = await personalVault(before);
    const thief = await thiefOf(before);
    await thief.session.openVault(vaultId);
    await replace(before);
    await expect(newRecord(thief, vaultId)).rejects.toBeInstanceOf(Error);
    await expect(thief.session.createVault(newVaultId(), 'shared')).rejects.toBeInstanceOf(Error);
  });
});

describe('a server that hides a vault', () => {
  /** Leaves a vault out of every list. */
  const hide = (user: User, hidden: string): void => {
    user.wire.rewrite = async (request, response) => {
      if (pathOf(request) !== '/vaults' || request.method !== 'GET') return undefined;
      const page = (await response.json()) as { items: { id: string }[] };
      return json({ ...page, items: page.items.filter(({ id }) => id !== hidden) });
    };
  };

  it('cannot keep it out of a key replacement when the user opens it by its id', async () => {
    const before = await newUser();
    const vaultId = await personalVault(before);
    hide(before, vaultId);
    const alice = await replace(before);
    expect(await alice.session.settle()).toEqual([]);
    expect(await alice.session.openVault(vaultId)).toMatchObject({ keyVersion: 1 });
    await accept(alice, vaultId);
    await alice.session.settle();
    expect((await alice.session.openVault(vaultId)).keyVersion).toBe(2);
  });

  it('is told of when it does not serve the vault either', async () => {
    const alice = await newUser();
    const vaultId = await personalVault(alice);
    hide(alice, vaultId);
    alice.wire.intercept = async (request) => {
      if (pathOf(request) !== '/vaults/batch-get') return undefined;
      const { items } = (await request.json()) as { items: { vaultId: string }[] };
      return json({ items: items.map((item) => ({ vaultId: item.vaultId, found: false })) });
    };
    expect(await alice.session.unfinished()).toMatchObject([
      { vaultId, needs: 'unavailable', userIds: [], error: { kind: expect.any(String) as string } },
    ]);
  });
});

describe('an invitation of someone whose keys were replaced', () => {
  it('stands when they were its sender', async () => {
    const [before, bob] = await Promise.all([newUser(), newUser()]);
    const id = await sharedVault(before);
    await invite(before, id, bob);
    const alice = await replace(before);
    await accept(alice, id);
    expect(await alice.session.settle()).toEqual([]);
    await accept(bob, id);
    await expect(alice.session.addMember(id, bob.userId, 'editor')).resolves.toMatchObject({
      members: [{}, { accepted: true }],
    });
  });
});
