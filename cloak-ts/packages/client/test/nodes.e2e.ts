import { toBase64Url } from '@voirdev/cloak-crypto';
import { describe, expect, it } from 'vitest';

import { newNodeId, type DecryptedSection, type NodeAddress } from '../src/index.ts';
import type { Schemas } from '../src/api/transport.ts';
import {
  deviceOf,
  isChange,
  json,
  newDevice,
  newUser,
  PASSWORD,
  pathOf,
  purge,
  type User,
} from './support/users.ts';
import { contentOf, newRecord, personalVault, save, sharedVault } from './support/vaults.ts';

/** A section as a form shows it, which must be there. */
async function shown(
  { session }: Pick<User, 'session'>,
  address: NodeAddress,
  name = 'password',
): Promise<DecryptedSection> {
  const section = await session.readSection(address, name);
  if (section === null) throw new Error('The section is missing');
  return section;
}

describe('a record', () => {
  it('is read by every member and changed by editors only', async () => {
    const [alice, bob, carl] = await Promise.all([newUser(), newUser(), newUser()]);
    const vaultId = await sharedVault(alice, [
      [bob, 'editor'],
      [carl, 'viewer'],
    ]);
    const address = await newRecord(alice, vaultId, { password: 'first', notes: { a: [1, 'ü'] } });
    const read = await bob.session.readNode(address);
    expect(read).toMatchObject({
      address,
      sections: [
        { name: 'notes', status: 'ok', content: { a: [1, 'ü'] }, writerUserId: alice.userId },
        { name: 'password', status: 'ok', content: 'first', dataVersion: 1 },
      ],
    });
    expect(read).not.toHaveProperty('ended');

    const basedOn = await shown(bob, address);
    const saved = await bob.session.writeSection(address, 'password', {
      content: 'second',
      basedOn,
    });
    expect(saved).toMatchObject({ status: 'ok', writerUserId: bob.userId, dataVersion: 2 });
    expect(await contentOf(carl, address)).toMatchObject({ password: 'second' });
    await expect(save(carl, address, 'password', 'mine')).rejects.toMatchObject({
      name: 'CloakSectionError',
      reason: 'not_an_editor',
    });
    expect(await alice.session.readSection(address, 'never')).toBeNull();
    const unknown = { vaultId, nodeId: newNodeId() };
    await expect(alice.session.readNode(unknown)).rejects.toMatchObject({ code: 'not_found' });
    await expect(alice.session.readSection(unknown, 'password')).rejects.toMatchObject({
      code: 'not_found',
    });
  });

  it('is created once: the same again is done, another is refused', async () => {
    const alice = await newUser();
    const vaultId = await personalVault(alice);
    const address = await newRecord(alice, vaultId, { password: { a: 1, b: 2 } });
    await alice.session.createNode(address, { password: { a: 1, b: 2 } });
    await expect(alice.session.createNode(address, { password: 'other' })).rejects.toMatchObject({
      name: 'CloakNodeExistsError',
      nodes: [address],
    });
    const { nodeId } = address;
    const another = newNodeId();
    // The one that is there is left, and the other is made.
    await alice.session.createNodes(vaultId, [
      { nodeId, sections: { password: { a: 1, b: 2 } } },
      { nodeId: another, sections: { password: 'new' } },
    ]);
    expect(await contentOf(alice, { vaultId, nodeId: another })).toEqual({ password: 'new' });
    await expect(alice.session.createNode(address, {})).rejects.toMatchObject({
      name: 'CloakInputError',
      kind: 'app',
    });
    await expect(
      alice.session.createNode({ vaultId, nodeId: 'x' }, { password: 1 }),
    ).rejects.toMatchObject({ name: 'CloakInputError', kind: 'app' });
  });

  it('is found created when the response was lost', async () => {
    const alice = await newUser();
    const vaultId = await personalVault(alice);
    alice.wire.rewrite = (request) =>
      isChange(request)
        ? Promise.reject(new TypeError('Connection lost'))
        : Promise.resolve(undefined);
    const address = await newRecord(alice, vaultId);
    await save(alice, address, 'password', 'second');
    const basedOn = await alice.session.readNode(address);
    await alice.session.deleteNode(address, { basedOn });
    alice.wire.rewrite = undefined;
    expect(await alice.session.readNode(address)).toMatchObject({
      ended: { by: 'member', userId: alice.userId },
    });
  });

  it('keeps two people from overwriting each other', async () => {
    const [alice, bob] = await Promise.all([newUser(), newUser()]);
    const vaultId = await sharedVault(alice, [[bob, 'editor']]);
    const address = await newRecord(alice, vaultId);
    const [forAlice, forBob] = await Promise.all([shown(alice, address), shown(bob, address)]);
    const change = { content: 'from Alice', basedOn: forAlice };
    const saved = await alice.session.writeSection(address, 'password', change);
    // The same again after a lost response is done already.
    expect(await alice.session.writeSection(address, 'password', change)).toMatchObject({
      status: 'ok',
      dataVersion: saved.status === 'ok' ? saved.dataVersion : 0,
    });

    const { nodeId } = address;
    await expect(
      bob.session.writeSection(address, 'password', { content: 'from Bob', basedOn: forBob }),
    ).rejects.toMatchObject({
      name: 'CloakConflictError',
      conflicts: [{ address, name: 'password', current: { status: 'ok', content: 'from Alice' } }],
    });
    await expect(
      bob.session.writeSections(vaultId, [
        { nodeId, name: 'password', deleted: true, basedOn: null },
      ]),
    ).rejects.toMatchObject({ name: 'CloakConflictError' });
    await expect(
      bob.session.writeSection(address, 'password', {
        content: 'x',
        basedOn: undefined as unknown as null,
      }),
    ).rejects.toMatchObject({ name: 'CloakInputError' });
  });

  it('takes many changes of one vault together or none', async () => {
    const alice = await newUser();
    const vaultId = await personalVault(alice);
    const first = await newRecord(alice, vaultId, { password: 'a' });
    const second = await newRecord(alice, vaultId, { password: 'b', notes: 'n' });
    const basis = { first: await shown(alice, first), second: await shown(alice, second) };
    const written = await alice.session.writeSections(vaultId, [
      { nodeId: second.nodeId, name: 'password', deleted: true, basedOn: basis.second },
      { nodeId: first.nodeId, name: 'password', content: 'new', basedOn: basis.first },
      { nodeId: first.nodeId, name: 'notes', content: 'n', basedOn: null },
    ]);
    expect(written).toMatchObject([
      { address: second, name: 'password', status: 'deleted' },
      { address: first, name: 'password', content: 'new' },
      { address: first, name: 'notes', content: 'n' },
    ]);
    await expect(
      alice.session.writeSections(vaultId, [
        { nodeId: first.nodeId, name: 'notes', content: 'm', basedOn: written[2] ?? null },
        { nodeId: first.nodeId, name: 'password', content: 'x', basedOn: basis.first },
      ]),
    ).rejects.toMatchObject({ conflicts: [{ name: 'password' }] });
    expect(await contentOf(alice, first)).toEqual({ notes: 'n', password: 'new' });
    // A deleted section can be written again, and counts as nothing shown.
    await alice.session.writeSection(second, 'password', {
      content: 'back',
      basedOn: written[0] ?? null,
    });
    expect(await contentOf(alice, second)).toEqual({ notes: 'n', password: 'back' });
  });

  it('keeps its last section until the record itself is deleted', async () => {
    const alice = await newUser();
    const address = await newRecord(alice, await personalVault(alice));
    const { vaultId, nodeId } = address;
    const basedOn = await shown(alice, address);
    await expect(
      alice.session.writeSections(vaultId, [{ nodeId, name: 'password', deleted: true, basedOn }]),
    ).rejects.toMatchObject({
      name: 'CloakSectionError',
      reason: 'last_section',
      kind: 'user',
    });
    expect(await contentOf(alice, address)).toEqual({ password: 'first' });
  });

  it('is deleted for good, and tells who did it', async () => {
    const [alice, bob] = await Promise.all([newUser(), newUser()]);
    const vaultId = await sharedVault(alice, [[bob, 'editor']]);
    const address = await newRecord(alice, vaultId);
    const old = await alice.session.readNode(address);
    await save(bob, address, 'password', 'second');
    await expect(alice.session.deleteNode(address, { basedOn: old })).rejects.toMatchObject({
      name: 'CloakConflictError',
    });
    const basedOn = await bob.session.readNode(address);
    await bob.session.deleteNode(address, { basedOn });
    await bob.session.deleteNode(address, { basedOn });

    const ended = { by: 'member', userId: bob.userId, confirmed: true };
    expect(await alice.session.readNode(address)).toMatchObject({ sections: [], ended });
    const refusal = { name: 'CloakNodeEndedError', ended };
    await expect(alice.session.readSection(address, 'password')).rejects.toMatchObject(refusal);
    await expect(
      alice.session.writeSection(address, 'password', { content: 'x', basedOn: null }),
    ).rejects.toMatchObject(refusal);
    await expect(alice.session.createNode(address, { password: 'x' })).rejects.toMatchObject(
      refusal,
    );
  });

  it('is known to be deleted by whom after the key was rotated, by who saw it before', async () => {
    const alice = await newUser();
    const vaultId = await personalVault(alice);
    const address = await newRecord(alice, vaultId);
    const [phone, late] = [await newDevice(alice), await newDevice(alice)];
    await phone.session.readNode(address);
    await alice.session.deleteNode(address, { basedOn: await alice.session.readNode(address) });
    await alice.session.rotate(vaultId);
    const ended = (confirmed: boolean) => ({ ended: { by: 'member', confirmed } });
    // Twice: what the first read drops or keeps decides the second.
    for (let read = 1; read <= 2; read += 1) {
      expect(await alice.session.readNode(address)).toMatchObject(ended(true));
      expect(await phone.session.readNode(address)).toMatchObject(ended(true));
      expect(await late.session.readNode(address)).toMatchObject(ended(false));
    }
  });

  it('is told to be removed by the service when the host purged it', async () => {
    const [alice, bob] = await Promise.all([newUser(), newUser()]);
    const vaultId = await sharedVault(alice, [[bob, 'viewer']]);
    const address = await newRecord(alice, vaultId);
    const before = await bob.session.readVault(vaultId);
    await purge(alice, address);
    const ended = { by: 'service' };
    expect(await bob.session.readNode(address)).toMatchObject({ sections: [], ended });
    expect((await bob.session.changes(vaultId, before.lastChangeSeq)).ended).toMatchObject([
      { address, ended },
    ]);
    expect((await bob.session.readVault(vaultId)).sections).toEqual([]);
  });

  it('is told to be gone by the next read of the whole vault, once and with who did it', async () => {
    const [alice, bob] = await Promise.all([newUser(), newUser()]);
    const vaultId = await sharedVault(alice, [[bob, 'editor']]);
    const [deleted, purged] = [await newRecord(alice, vaultId), await newRecord(alice, vaultId)];
    const kept = await newRecord(alice, vaultId);
    expect((await alice.session.readVault(vaultId)).ended).toEqual([]);
    await bob.session.deleteNode(deleted, { basedOn: await bob.session.readNode(deleted) });
    await purge(alice, purged);
    // Learned on the way, and still to be told.
    await alice.session.readNode(deleted);

    const { sections, ended } = await alice.session.readVault(vaultId);
    expect(sections.map(({ address }) => address)).toEqual([kept]);
    expect(ended).toHaveLength(2);
    expect(ended).toContainEqual({
      address: deleted,
      ended: { by: 'member', userId: bob.userId, confirmed: true, at: expect.any(Date) as Date },
    });
    expect(ended).toContainEqual({
      address: purged,
      ended: { by: 'service', at: expect.any(Date) as Date },
    });
    expect((await alice.session.readVault(vaultId)).ended).toEqual([]);
    // Nothing is gone for a device that reads the vault for the first time.
    expect((await (await newDevice(alice)).session.readVault(vaultId)).ended).toEqual([]);
  });

  it('is deleted while another tab saves it, and that is a conflict', async () => {
    const alice = await newUser();
    const address = await newRecord(alice, await personalVault(alice));
    const tab = deviceOf(alice.userId, alice.storage);
    const { secretKeyCode } = alice;
    const session = await tab.client.unlock({ password: PASSWORD, secretKeyCode });
    const basedOn = await alice.session.readNode(address);
    let isFirst = true;
    // The other tab saves once the server has answered this one.
    alice.wire.rewrite = async (request, response) => {
      if (!isFirst || !pathOf(request).endsWith(`/nodes/${address.nodeId}`)) return undefined;
      isFirst = false;
      const before: unknown = await response.json();
      await save({ session }, address, 'password', 'second');
      return json(before);
    };
    await expect(alice.session.deleteNode(address, { basedOn })).rejects.toMatchObject({
      name: 'CloakConflictError',
    });
  });

  it('stays in a vault that is read while somebody saves it', async () => {
    const alice = await newUser();
    const vaultId = await personalVault(alice);
    const nodes = Array.from({ length: 201 }, () => ({
      nodeId: newNodeId(),
      sections: { password: 'first' },
    }));
    for (let at = 0; at < nodes.length; at += 100)
      await alice.session.createNodes(vaultId, nodes.slice(at, at + 100));
    const phone = await newDevice(alice);
    let isFirst = true;
    phone.wire.rewrite = async (request, response) => {
      if (!isFirst || pathOf(request) !== `/vaults/${vaultId}/sections`) return undefined;
      isFirst = false;
      const page = (await response.json()) as Schemas['SectionPage'];
      const read = new Set(page.items.map(({ nodeId }) => nodeId));
      const left = nodes.find(({ nodeId }) => !read.has(nodeId));
      if (left === undefined) throw new Error('One page held everything');
      await save(alice, { vaultId, nodeId: left.nodeId }, 'password', 'second');
      return json(page);
    };
    expect((await phone.session.readVault(vaultId)).sections).toHaveLength(201);
  });

  it('is changed on top of a refused section only when the user chose that', async () => {
    const alice = await newUser();
    const address = await newRecord(alice, await personalVault(alice));
    alice.wire.rewrite = async (request, response) => {
      if (!pathOf(request).endsWith(`/nodes/${address.nodeId}`)) return undefined;
      const node = (await response.json()) as Schemas['NodeSections'];
      const signature = toBase64Url(new Uint8Array(65).fill(1));
      return json({ ...node, sections: node.sections.map((write) => ({ ...write, signature })) });
    };
    const basedOn = await shown(alice, address);
    expect(basedOn).toMatchObject({ status: 'refused', kind: 'attack_possible' });
    const change = { content: 'mine', basedOn };
    await expect(alice.session.writeSection(address, 'password', change)).rejects.toMatchObject({
      name: 'CloakSectionError',
      reason: 'refused_basis',
    });
    const whole = await alice.session.readNode(address);
    await expect(alice.session.deleteNode(address, { basedOn: whole })).rejects.toMatchObject({
      reason: 'refused_basis',
    });
    alice.wire.rewrite = undefined;
    await alice.session.writeSection(address, 'password', { ...change, replaceRefused: true });
    expect(await contentOf(alice, address)).toEqual({ password: 'mine' });
  });
});

describe('a record put into a shared vault', () => {
  it('is created there, then deleted where it was, and both can be repeated', async () => {
    const [alice, bob] = await Promise.all([newUser(), newUser()]);
    const contents = { password: 'p', notes: 'n' };
    const from = await newRecord(alice, await personalVault(alice), contents);
    const to = { vaultId: await sharedVault(alice, [[bob, 'viewer']]), nodeId: newNodeId() };
    const basedOn = await alice.session.readNode(from);

    // The app was closed after the first step, and does both again.
    await alice.session.createNode(to, contents);
    expect(await contentOf(alice, from)).toEqual(contents);
    for (let time = 0; time < 2; time += 1) {
      await alice.session.createNode(to, contents);
      await alice.session.deleteNode(from, { basedOn });
    }

    expect(await contentOf(bob, to)).toEqual(contents);
    expect(await alice.session.readNode(from)).toMatchObject({
      ended: { by: 'member', userId: alice.userId },
    });
  });

  it('is not deleted where somebody saved it since it was shown', async () => {
    const alice = await newUser();
    const from = await newRecord(alice, await personalVault(alice));
    const basedOn = await alice.session.readNode(from);
    await save(alice, from, 'password', 'newer');
    await expect(alice.session.deleteNode(from, { basedOn })).rejects.toMatchObject({
      name: 'CloakConflictError',
    });
    expect(await contentOf(alice, from)).toEqual({ password: 'newer' });
  });
});

describe('a vault', () => {
  it('is read whole, then only what changed, by a later session too', async () => {
    const [alice, bob] = await Promise.all([newUser(), newUser()]);
    const vaultId = await sharedVault(alice, [[bob, 'editor']]);
    const [first, second] = [await newRecord(alice, vaultId), await newRecord(alice, vaultId)];
    const before = await bob.session.readVault(vaultId);
    expect(before.sections).toHaveLength(2);

    await save(alice, first, 'password', 'second');
    const basedOn = await alice.session.readNode(second);
    await alice.session.deleteNode(second, { basedOn });
    const changes = await bob.session.changes(vaultId, before.lastChangeSeq);
    expect(changes.sections).toMatchObject([{ address: first, content: 'second' }]);
    expect(changes.ended).toMatchObject([
      { address: second, ended: { by: 'member', userId: alice.userId } },
    ]);
    const after = await bob.session.readVault(vaultId);
    expect(after.sections).toMatchObject([{ status: 'ok', content: 'second' }]);
    expect(after.lastChangeSeq).toBe(changes.lastChangeSeq);
    const phone = await newDevice(bob);
    expect(await phone.session.readVault(vaultId)).toEqual({ ...after, ended: [] });
  });

  it('tells who did what since a date, also by someone who left', async () => {
    const [alice, bob, eve] = await Promise.all([newUser(), newUser(), newUser()]);
    const vaultId = await sharedVault(alice, [[bob, 'editor']]);
    const [kept, gone] = [await newRecord(alice, vaultId), await newRecord(alice, vaultId)];
    await save(bob, kept, 'password', 'by Bob');
    await bob.session.deleteNode(gone, { basedOn: await bob.session.readNode(gone) });
    await bob.session.leave(vaultId);
    const since = new Date(Date.now() - 60_000);
    const all = await alice.session.history(vaultId, { since });
    expect(all.entries.map(({ change }) => change)).toEqual(
      expect.arrayContaining(['vault_created', 'member_added', 'member_removed']),
    );
    const byBob = await alice.session.history(vaultId, { since, by: bob.userId });
    expect(byBob.entries).toMatchObject([{ change: 'member_removed', byUserId: bob.userId }]);
    expect(byBob.sections).toMatchObject([{ name: 'password', writerUserId: bob.userId }]);
    expect(byBob.sections[0]).not.toHaveProperty('content');
    expect(byBob.ended).toMatchObject([{ address: gone, ended: { userId: bob.userId } }]);
    const later = await alice.session.history(vaultId, { since: new Date(Date.now() + 60_000) });
    expect(later).toEqual({ entries: [], sections: [], ended: [] });
    await expect(alice.session.history(vaultId, { since, by: eve.userId })).rejects.toMatchObject({
      name: 'CloakNotAMemberError',
    });
  });

  it('keeps its records through a rotation, and reads a removed editor’s writes', async () => {
    const [alice, bob] = await Promise.all([newUser(), newUser()]);
    const vaultId = await sharedVault(alice, [[bob, 'editor']]);
    const address = await newRecord(bob, vaultId, { password: 'by Bob', notes: 'n' });
    await alice.session.removeMembers([vaultId], [bob.userId]);
    await save(alice, address, 'notes', 'after');
    const phone = await newDevice(alice);
    expect(await contentOf(phone, address)).toEqual({ password: 'by Bob', notes: 'after' });
    expect((await phone.session.readVault(vaultId)).sections).toMatchObject([
      { status: 'ok' },
      { status: 'ok' },
    ]);
  });
});

describe('two tabs', () => {
  it('keep every record when one creates it while the other reads the vault', async () => {
    const alice = await newUser();
    const mine = await personalVault(alice);
    await newRecord(alice, mine);
    const { secretKeyCode } = alice;
    const unlocked = (storage = alice.storage) =>
      deviceOf(alice.userId, storage).client.unlock({ password: PASSWORD, secretKeyCode });
    let release = (): void => undefined;
    let reached = (): void => undefined;
    let held: Promise<void> | undefined;
    const slow = await unlocked({
      ...alice.storage,
      get: async (name) => {
        if (held !== undefined && name.includes('/sections/')) {
          reached();
          await held;
        }
        return alice.storage.get(name);
      },
    });
    held = new Promise((resolve) => {
      release = resolve;
    });
    const isHeld = new Promise<void>((resolve) => {
      reached = resolve;
    });
    const reading = slow.readVault(mine);
    await isHeld;
    await newRecord(alice, mine);
    expect((await alice.session.readVault(mine)).sections).toHaveLength(2);
    release();
    held = undefined;
    await reading;
    expect((await alice.session.readVault(mine)).sections).toHaveLength(2);
    expect((await slow.readVault(mine)).sections).toHaveLength(2);
  });
});
