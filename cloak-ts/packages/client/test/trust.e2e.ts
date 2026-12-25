import { createIdentity, fingerprint, toBase64Url } from '@voirdev/cloak-crypto';
import { describe, expect, it } from 'vitest';

import { newVaultId } from '../src/index.ts';
import type { Schemas } from '../src/api/transport.ts';
import {
  ask,
  deviceOf,
  isChange,
  json,
  meet,
  newUser,
  PASSWORD,
  pathOf,
  problem,
  type User,
  type Wire,
} from './support/users.ts';
import { newRecord, save, sharedVault } from './support/vaults.ts';

type Batch = Schemas['BatchGetVaultsResponse'];
type KeysBatch = Schemas['BatchGetUserKeysResponse'];

/** Another tab of a user: a session over the same records. */
async function newTab(user: User) {
  const tab = deviceOf(user.userId, user.storage);
  const { secretKeyCode } = user;
  return { ...tab, session: await tab.client.unlock({ password: PASSWORD, secretKeyCode }) };
}

/** Serves an impostor's keys for a person. */
async function posing(wire: Wire, person: User): Promise<string> {
  const { keys, statement } = await createIdentity(person.cloakId, 'impostor');
  const version = {
    keys: {
      userId: person.cloakId,
      keyVersion: 1,
      cryptoSuite: 1,
      encryptionPublicKey: toBase64Url(keys.encryptionPublicKey),
      signingPublicKey: toBase64Url(keys.signingPublicKey),
      recoverySigningPublicKey: toBase64Url(keys.recoverySigningPublicKey),
    },
    signature: toBase64Url(statement.signature),
  };
  const before = wire.rewrite;
  wire.rewrite = async (request, response) => {
    if (pathOf(request) !== '/users/keys/batch-get') return undefined;
    const said = (await before?.(request, response.clone())) ?? response;
    const { items, missingUserIds } = (await said.json()) as KeysBatch;
    return json({
      items: items.map((item) =>
        item.userId === person.cloakId ? { ...item, versions: [version] } : item,
      ),
      missingUserIds,
    });
  };
  return fingerprint(keys);
}

describe('what a device trusts', () => {
  it('follows a member’s new keys that another tab read first', async () => {
    const [alice, bob] = await Promise.all([newUser(), newUser()]);
    const id = await sharedVault(bob, [[alice, 'viewer']]);
    const tab = await newTab(alice);
    await tab.session.openVault(id);
    await alice.session.openVault(id);
    const prepared = await bob.client.prepareKeyReplacement({
      recoveryKeyCode: bob.recoveryKeyCode,
      newPassword: PASSWORD,
    });
    await (await prepared.complete(prepared)).settle();
    expect(await tab.session.openVault(id)).toMatchObject({ keyVersion: 2 });
    expect(await alice.session.openVault(id)).toMatchObject({ keyVersion: 2 });
  });

  it('writes nothing for a member another tab showed to be false', async () => {
    const [alice, bob] = await Promise.all([newUser(), newUser()]);
    const id = await sharedVault(alice, [[bob, 'editor']]);
    const address = await newRecord(alice, id);
    const device = deviceOf(alice.userId);
    const { secretKeyCode } = alice;
    const session = await device.client.unlock({ password: PASSWORD, secretKeyCode });
    const tab = await newTab({ ...alice, storage: device.storage });
    await session.openVault(id);
    await tab.session.openVault(id);
    const code = await posing(device.wire, bob);
    await posing(tab.wire, bob);
    expect(await session.confirmFingerprint(bob.userId, code)).toEqual({ falseIn: [id] });
    for (const one of [session, tab.session])
      await expect(save({ session: one }, address, 'password', 's')).rejects.toMatchObject({
        name: 'CloakKeyChangedError',
      });
  });

  it('seals nothing to keys another tab showed to be false meanwhile', async () => {
    const [alice, bob] = await Promise.all([newUser(), newUser()]);
    const { id } = await alice.session.createVault(newVaultId(), 'shared');
    const tab = await newTab(alice);
    await posing(tab.wire, bob);
    let isFirst = true;
    let changes = 0;
    tab.wire.intercept = async (request) => {
      if (isChange(request)) changes += 1;
      if (pathOf(request) === '/vaults/batch-get' && isFirst) {
        // The false keys are loaded by now, and pinned by nobody.
        isFirst = false;
        await meet(alice, bob);
      }
      return undefined;
    };
    await expect(tab.session.addMember(id, bob.userId, 'viewer')).rejects.toMatchObject({
      name: 'CloakKeyChangedError',
      trusted: bob.session.fingerprint,
      confirmed: true,
    });
    expect(changes).toBe(0);
  });

  it('pins a member it missed once, whatever kept it from that', async () => {
    const [alice, bob, carl] = await Promise.all([newUser(), newUser(), newUser()]);
    const id = await sharedVault(alice, [[bob, 'viewer']]);
    await meet(alice, carl);
    await alice.session.addMember(id, carl.userId, 'viewer');
    // The server hides the acceptance just when the new entry is read.
    bob.wire.rewrite = async (request, response) => {
      if (pathOf(request) !== '/vaults/batch-get') return undefined;
      const { items } = (await response.json()) as Batch;
      for (const { vault } of items)
        if (vault !== undefined) {
          delete vault.acceptance;
          vault.accepted = false;
        }
      return json({ items });
    };
    await bob.session.openVault(id);
    bob.wire.rewrite = undefined;
    await bob.session.openVault(id);
    const own = await bob.session.createVault(newVaultId(), 'shared');
    const { members } = await bob.session.addMember(own.id, carl.userId, 'viewer');
    expect(members).toHaveLength(2);

    // The same when the store lost the pin.
    await bob.storage.delete(`cloak/v1/${bob.cloakId}/keys-1/people/${carl.cloakId}`);
    const tab = await newTab(bob);
    await tab.session.openVault(id);
    const other = await tab.session.createVault(newVaultId(), 'shared');
    await tab.session.addMember(other.id, carl.userId, 'viewer');
  });

  it('forgets a vault whose kept log no longer opens', async () => {
    const [alice, bob] = await Promise.all([newUser(), newUser()]);
    const id = await sharedVault(alice, [[bob, 'viewer']]);
    const [name] = (await bob.storage.keys(`cloak/v1/${bob.cloakId}/`)).filter((key) =>
      key.endsWith(`${id}/log`),
    );
    if (name === undefined) throw new Error('No log is kept');
    await bob.storage.set(name, new Uint8Array(64));
    const { session } = await newTab(bob);
    await expect(session.openVault(id)).rejects.toMatchObject({ code: 'decryption_failed' });
    await session.forgetVault(id);
    expect((await session.openVault(id)).role).toBe('viewer');
  });

  it('checks the user’s own keys before it changes their password', async () => {
    const alice = await newUser();
    await posing(alice.wire, alice);
    const { secretKeyCode, recoveryKeyCode } = alice;
    const before = await ask<Schemas['Identity']>(alice, '/identity');
    const change = { password: PASSWORD, newPassword: 'new', secretKeyCode };
    const alarm = { name: 'CloakKeyChangedError' };
    await expect(alice.client.changePassword(change)).rejects.toMatchObject(alarm);
    await expect(
      alice.client.prepareRecovery({ recoveryKeyCode, newPassword: 'new' }),
    ).rejects.toMatchObject(alarm);
    expect(await ask<Schemas['Identity']>(alice, '/identity')).toEqual(before);
  });

  it('says that the user was forgotten when another tab did so during an unlock', async () => {
    const alice = await newUser();
    let isFirst = true;
    const storage = {
      ...alice.storage,
      lock: async <T>(name: string, work: () => Promise<T>): Promise<T> => {
        const result = await alice.storage.lock(name, work);
        if (isFirst) {
          isFirst = false;
          await alice.client.forgetUser(alice.userId);
        }
        return result;
      },
    };
    const { secretKeyCode } = alice;
    const unlock = { password: PASSWORD, secretKeyCode, rememberSecretKey: true };
    await expect(deviceOf(alice.userId, storage).client.unlock(unlock)).rejects.toMatchObject({
      name: 'CloakSessionClosedError',
      reason: 'user_forgotten',
      kind: 'user',
    });
  });

  it('names the vaults where somebody else goes by a person’s name, and lets them be removed', async () => {
    const [alice, bob, carl] = await Promise.all([newUser(), newUser(), newUser()]);
    const id = await sharedVault(carl, [
      [bob, 'editor'],
      [alice, 'admin'],
    ]);
    const address = await newRecord(alice, id);
    // To Alice the person she meets is Bob, so whoever the vault holds under his name is not.
    const met = await posing(alice.wire, bob);
    await expect(alice.session.openVault(id)).resolves.toBeDefined();
    expect(await alice.session.confirmFingerprint(bob.userId, met)).toEqual({ falseIn: [id] });
    const shown = await alice.session.openVault(id);
    expect(shown.members.find(({ userId }) => userId === bob.userId)).toMatchObject({
      falseKeys: true,
    });
    await expect(save(alice, address, 'password', 'secret')).rejects.toBeInstanceOf(Error);
    await expect(alice.session.acceptVault(shown)).rejects.toBeInstanceOf(Error);
    expect(await alice.session.removeMembers([id], [bob.userId])).toMatchObject([
      { removed: true },
    ]);
    const after = await alice.session.openVault(id);
    expect(after.members.some(({ falseKeys }) => falseKeys)).toBe(false);
    await alice.session.acceptVault(after);
    await save(alice, address, 'password', 'secret');
  });

  it('gives nobody false the next secrets, when they are removed and still hold the key', async () => {
    const [alice, bob, carl] = await Promise.all([newUser(), newUser(), newUser()]);
    const id = await sharedVault(carl, [
      [bob, 'editor'],
      [alice, 'admin'],
    ]);
    const address = await newRecord(alice, id);
    await alice.session.confirmFingerprint(bob.userId, await posing(alice.wire, bob));
    alice.wire.intercept = async (request) => {
      if (!isChange(request)) return undefined;
      const { changes } = (await request.json()) as Schemas['ApplyChangesRequest'];
      return changes.some(({ type }) => type === 'rotate_vault')
        ? problem('forbidden', 403)
        : undefined;
    };
    expect(await alice.session.removeMembers([id], [bob.userId])).toMatchObject([
      { removed: true, keyRotated: false },
    ]);
    const alarm = { name: 'CloakKeyChangedError' };
    const { session, wire } = await newTab(alice);
    wire.rewrite = alice.wire.rewrite;
    const shown = await session.openVault(id);
    await expect(save({ session }, address, 'password', 'secret')).rejects.toMatchObject(alarm);
    await expect(session.acceptVault(shown)).rejects.toMatchObject(alarm);
    await expect(session.setRole(id, carl.userId, 'viewer')).rejects.toBeInstanceOf(Error);

    alice.wire.intercept = undefined;
    await alice.session.removeMembers([id], [bob.userId]);
    await alice.session.acceptVault(await alice.session.openVault(id));
    await save(alice, address, 'password', 'secret');
  });

  it('shows two impostors in one vault, one comparison after the other', async () => {
    const [alice, bob, carl] = await Promise.all([newUser(), newUser(), newUser()]);
    const id = await sharedVault(alice, [
      [bob, 'editor'],
      [carl, 'editor'],
    ]);
    const address = await newRecord(alice, id);
    // Her new device has met them only through the vault.
    const device = deviceOf(alice.userId);
    const { secretKeyCode } = alice;
    const session = await device.client.unlock({ password: PASSWORD, secretKeyCode });
    await session.openVault(id);
    await session.confirmFingerprint(bob.userId, await posing(device.wire, bob));
    const met = await posing(device.wire, carl);
    // A session that meets the other keys only now, before anybody compared them.
    const tab = deviceOf(alice.userId, device.storage);
    tab.wire.rewrite = device.wire.rewrite;
    const later = await tab.client.unlock({ password: PASSWORD, secretKeyCode });
    await expect(later.openVault(id)).rejects.toMatchObject({ reason: 'unverified_keys' });
    expect(await session.confirmFingerprint(carl.userId, met)).toEqual({ falseIn: [id] });
    await session.removeMembers([id], [bob.userId]);
    const { members } = await session.openVault(id);
    expect(members.find(({ userId }) => userId === carl.userId)).toMatchObject({ falseKeys: true });
    await expect(save({ session }, address, 'password', 'secret')).rejects.toMatchObject({
      name: 'CloakKeyChangedError',
    });
  });
});
