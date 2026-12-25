import { describe, expect, it } from 'vitest';

import type { DeletionProgress } from '../src/index.ts';
import { erase, isChange, newUser, pathOf } from './support/users.ts';
import { contentOf, newRecord, personalVault, sharedVault } from './support/vaults.ts';

describe('deleting an account', () => {
  it('leaves others’ vaults, deletes the user’s own, and ends the session', async () => {
    const [alice, bob] = await Promise.all([newUser(), newUser()]);
    const personal = await personalVault(alice);
    await newRecord(alice, personal);
    const joined = await sharedVault(bob, [[alice, 'editor']]);
    const address = await newRecord(alice, joined);
    const { recoveryKeyCode } = alice;
    await expect(
      alice.session.deleteAccount({ recoveryKeyCode: bob.recoveryKeyCode }),
    ).rejects.toMatchObject({ reason: 'wrong_recovery_key' });
    expect((await alice.session.openVault(personal)).id).toBe(personal);

    const progress: DeletionProgress[] = [];
    await alice.session.deleteAccount({
      recoveryKeyCode,
      onProgress: (now) => progress.push(now),
    });
    expect(progress).toEqual([
      { done: 1, total: 2 },
      { done: 2, total: 2 },
    ]);
    await expect(alice.session.listVaults()).rejects.toMatchObject({ reason: 'closed' });
    expect(await alice.client.identityStatus()).toBe('deleted');
    expect(await alice.storage.keys('cloak/')).toEqual([]);
    const { members } = await bob.session.openVault(joined);
    expect(members.map(({ userId }) => userId)).toEqual([bob.userId]);
    expect(await contentOf(bob, address)).toEqual({ password: 'first' });
  });

  it('is refused, changing nothing, while others are in a vault of the user', async () => {
    const [alice, bob] = await Promise.all([newUser(), newUser()]);
    const { recoveryKeyCode } = alice;
    const personal = await personalVault(alice);
    const shared = await sharedVault(alice, [[bob, 'admin']]);
    await expect(alice.session.deleteAccount({ recoveryKeyCode })).rejects.toMatchObject({
      name: 'CloakAccountNotEmptyError',
      vaultIds: [shared],
    });
    expect((await alice.session.openVault(personal)).id).toBe(personal);
    await alice.session.transferOwnership(shared, bob.userId, { recoveryKeyCode });
    await alice.session.deleteAccount({ recoveryKeyCode });
    expect((await bob.session.openVault(shared)).members).toHaveLength(1);
  });

  it('goes on where it stopped', async () => {
    const alice = await newUser();
    const { recoveryKeyCode } = alice;
    for (let index = 0; index < 3; index += 1) await personalVault(alice);
    let sent = 0;
    alice.wire.intercept = (request) => {
      if (isChange(request)) sent += 1;
      return isChange(request) && sent > 1
        ? Promise.reject(new TypeError('offline'))
        : Promise.resolve(undefined);
    };
    await expect(alice.session.deleteAccount({ recoveryKeyCode })).rejects.toMatchObject({
      code: 'network_error',
    });
    expect(await alice.client.identityStatus()).toBe('registered');
    alice.wire.intercept = undefined;
    const totals: number[] = [];
    await alice.session.deleteAccount({
      recoveryKeyCode,
      onProgress: ({ total }) => totals.push(total),
    });
    expect(totals).toEqual([2, 2]);
    expect(await alice.client.identityStatus()).toBe('deleted');
  });

  it('signs nothing for a vault whose other members the server marks deleted', async () => {
    const [alice, bob] = await Promise.all([newUser(), newUser()]);
    await sharedVault(alice, [[bob, 'editor']]);
    await erase(bob.userId);
    let changes = 0;
    alice.wire.intercept = (request) => {
      if (isChange(request)) changes += 1;
      return Promise.resolve(undefined);
    };
    await alice.session.deleteAccount({ recoveryKeyCode: alice.recoveryKeyCode });
    expect(changes).toBe(0);
    expect(await alice.client.identityStatus()).toBe('deleted');
  });

  it('is found done when only its responses were lost', async () => {
    const alice = await newUser();
    await personalVault(alice);
    alice.wire.rewrite = (request) =>
      isChange(request) || pathOf(request) === '/identity/deletion'
        ? Promise.reject(new TypeError('offline'))
        : Promise.resolve(undefined);
    await alice.session.deleteAccount({ recoveryKeyCode: alice.recoveryKeyCode });
    expect(await alice.client.identityStatus()).toBe('deleted');
  });
});
