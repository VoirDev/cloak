import {
  fromBase64Url,
  headerWriteHash,
  toBase64Url,
  toSectionHeader,
} from '@voirdev/cloak-crypto';
import { describe, expect, it } from 'vitest';

import type { Schemas } from '../src/api/transport.ts';
import { newNodeId, type NodeAddress } from '../src/index.ts';
import {
  ask,
  isChange,
  json,
  newDevice,
  newUser,
  PASSWORD,
  pathOf,
  problem,
  type User,
  type Wire,
} from './support/users.ts';
import { contentOf, newRecord, personalVault, save, sharedVault } from './support/vaults.ts';

type Write = Schemas['SectionWrite'];
type Node = Schemas['NodeSections'];
type LeafPage = Schemas['CheckpointLeafPage'];

/** One node, by its path. */
const NODE = /^\/vaults\/[^/]+\/nodes\/[^/]+$/;

/** Rewrites the answers whose path matches. */
function rewritingMatching(wire: Wire, path: RegExp, change: (body: never) => unknown): void {
  wire.rewrite = async (request, response) =>
    path.test(pathOf(request)) && response.ok
      ? json(change((await response.json()) as never))
      : undefined;
}

/** A user as they are on a device that has never seen them. */
async function freshDevice(user: User): Promise<User> {
  return { ...user, ...(await newDevice(user)) };
}

/** Reads a record's password section. */
function passwordOf(user: Pick<User, 'session'>, address: NodeAddress) {
  return user.session.readSection(address, 'password');
}

/** A section as the server really has it. */
async function served(
  user: User,
  { vaultId, nodeId }: NodeAddress,
  name = 'password',
): Promise<Write> {
  const { sections } = await ask<Node>(user, `/vaults/${vaultId}/nodes/${nodeId}`);
  const write = sections.find(({ sectionName }) => sectionName === name);
  if (write === undefined) throw new Error('No such section');
  return write;
}

/** Serves these writes as a whole node, whichever way it is asked for. */
function serving(wire: Wire, { vaultId, nodeId }: NodeAddress, sections: readonly Write[]): void {
  wire.intercept = async (request) => {
    if (pathOf(request) === `/vaults/${vaultId}/nodes/${nodeId}`)
      return json({ vaultId, nodeId, sections });
    if (pathOf(request) !== `/vaults/${vaultId}/section-headers/batch-get`) return undefined;
    const asked = (await request.json()) as Schemas['BatchGetSectionHeadersRequest'];
    const found = (name: string) => sections.find(({ sectionName }) => sectionName === name);
    return json({
      items: asked.sections.flatMap(({ sectionName }) => {
        const { ciphertext, ...header } = found(sectionName) ?? {};
        return ciphertext === undefined ? [] : [header];
      }),
      missing: asked.sections.filter(({ sectionName }) => found(sectionName) === undefined),
      ended: [],
    });
  };
}

/** A record with many sections in a vault with a checkpoint after them. */
async function checkpointed(user: User, sections: number): Promise<NodeAddress> {
  const vaultId = await personalVault(user);
  const names = Array.from({ length: sections }, (_, index) => [`item_${String(index)}`, index]);
  const address = await newRecord(
    user,
    vaultId,
    Object.fromEntries(names) as object as Record<string, number>,
  );
  await user.session.rotate(vaultId);
  return address;
}

/** Takes a write a user signed and does not store it, as a server keeps one for later. */
async function heldWrite(user: User, write: () => Promise<unknown>): Promise<Write> {
  let held: Schemas['WriteSectionChange'] | undefined;
  let vaultId = '';
  user.wire.intercept = async (request) => {
    if (!isChange(request)) return undefined;
    const { changes } = (await request.json()) as Schemas['ApplyChangesRequest'];
    vaultId = pathOf(request).split('/')[2] ?? '';
    held = changes.find((change) => change.type === 'write_section');
    return problem('role_required', 403);
  };
  await expect(write()).rejects.toBeInstanceOf(Error);
  user.wire.intercept = undefined;
  if (held?.ciphertext === undefined) throw new Error('Nothing was written');
  const { signature, ciphertext, logHeadHash, previousWriteHash, type, createsNode, ...rest } =
    held;
  expect(createsNode).toBeTypeOf('boolean');
  expect(type).toBe('write_section');
  const header = toSectionHeader({
    ...rest,
    vaultId,
    writerUserId: user.cloakId,
    logHeadHash: fromBase64Url(logHeadHash),
    ciphertext: fromBase64Url(ciphertext),
    ...(previousWriteHash === undefined
      ? {}
      : { previousWriteHash: fromBase64Url(previousWriteHash) }),
  });
  return {
    ...rest,
    vaultId,
    writerUserId: user.cloakId,
    logHeadHash,
    ...(previousWriteHash === undefined ? {} : { previousWriteHash }),
    ciphertext,
    ciphertextHash: toBase64Url(header.ciphertextHash ?? new Uint8Array()),
    signature,
    writeHash: toBase64Url(headerWriteHash(header)),
    changeSeq: 1_000,
    writtenAt: new Date().toISOString(),
  };
}

describe('a malicious server with records', () => {
  it('cannot serve an older write, or nothing, to a device that saw a newer one', async () => {
    const alice = await newUser();
    const address = await newRecord(alice, await personalVault(alice), {
      password: 'p',
      note: 'n',
    });
    const [first, note] = [await served(alice, address), await served(alice, address, 'note')];
    await save(alice, address, 'password', 'second');
    serving(alice.wire, address, [first, note]);
    expect(await passwordOf(alice, address)).toMatchObject({
      status: 'refused',
      reason: 'rollback',
      kind: 'attack_possible',
    });
    // Nor can it leave the section out, or the whole record.
    serving(alice.wire, address, [note]);
    expect(await passwordOf(alice, address)).toMatchObject({ status: 'missing' });
    const { sections } = await alice.session.readNode(address);
    expect(sections).toMatchObject([
      { name: 'note', status: 'ok' },
      { name: 'password', status: 'missing' },
    ]);
    alice.wire.intercept = (request) =>
      Promise.resolve(NODE.test(pathOf(request)) ? problem('not_found', 404) : undefined);
    expect((await alice.session.readNode(address)).sections).toMatchObject([
      { status: 'missing' },
      { status: 'missing' },
    ]);
  });

  it('cannot leave a section out of a change feed unnoticed', async () => {
    const alice = await newUser();
    const address = await newRecord(alice, await personalVault(alice), {
      password: 'p',
      note: 'n',
    });
    const phone = await freshDevice(alice);
    await phone.session.readNode(address);
    const without = (page: Schemas['SectionPage']) => ({
      ...page,
      items: page.items.filter(({ sectionName }) => sectionName !== 'note'),
    });
    const lie = (items: readonly { sectionName: string }[]) =>
      items.filter(({ sectionName }) => sectionName !== 'note');
    phone.wire.rewrite = async (request, response) => {
      if (pathOf(request).endsWith('/sections'))
        return json(without((await response.json()) as Schemas['SectionPage']));
      if (!NODE.test(pathOf(request))) return undefined;
      const node = (await response.json()) as Node;
      return json({ ...node, sections: lie(node.sections) });
    };
    expect((await phone.session.readVault(address.vaultId)).sections).toMatchObject([
      { name: 'note', status: 'missing' },
      { name: 'password', status: 'ok' },
    ]);
  });

  it('cannot have a record deleted whose sections it hides', async () => {
    const alice = await newUser();
    const address = await newRecord(alice, await personalVault(alice), {
      password: 'p',
      note: 'n',
    });
    serving(alice.wire, address, [await served(alice, address, 'note')]);
    const basedOn = await alice.session.readNode(address);
    const refused = { name: 'CloakSectionError' };
    await expect(alice.session.deleteNode(address, { basedOn })).rejects.toMatchObject(refused);
    alice.wire.intercept = undefined;
    expect(await contentOf(alice, address)).toEqual({ password: 'p', note: 'n' });
  });

  it('cannot collect versions of a write by making up what is there', async () => {
    const alice = await newUser();
    const address = await newRecord(alice, await personalVault(alice));
    const { ciphertext, ciphertextHash, ...real } = await served(alice, address);
    expect([ciphertext, ciphertextHash]).not.toContain(undefined);
    const sent = new Set<string>();
    alice.wire.intercept = async (request) => {
      if (!isChange(request)) return undefined;
      sent.add(await request.text());
      return problem('vault_changed', 409);
    };
    let dataVersion = 0;
    rewritingMatching(alice.wire, /\/section-headers\/batch-get$/, () => {
      dataVersion += 10;
      const forged = { ...real, sectionName: 'notes', deleted: true, dataVersion };
      return { items: [forged], missing: [], ended: [] };
    });
    await expect(
      alice.session.writeSection(address, 'notes', { content: 'n', basedOn: null }),
    ).rejects.toBeInstanceOf(Error);
    expect(sent.size).toBe(0);
  });

  it('cannot change anything in a write', async () => {
    const [alice, bob] = await Promise.all([newUser(), newUser()]);
    const vaultId = await sharedVault(alice, [[bob, 'editor']]);
    const node = await newRecord(alice, vaultId, { password: 'first', note: 'other' });
    const real = await served(alice, node);
    const other = await served(alice, node, 'note');
    const zero = toBase64Url(new Uint8Array(32));
    const forgeries: Partial<Write>[] = [
      { dataVersion: 2, previousWriteHash: zero },
      { deleted: true },
      { writerUserId: bob.cloakId },
      { logHeadHash: zero },
      { writeHash: zero },
      { signature: other.signature },
      ...(other.ciphertext === undefined ? [] : [{ ciphertext: other.ciphertext }]),
      ...(other.ciphertextHash === undefined ? [] : [{ ciphertextHash: other.ciphertextHash }]),
    ];
    for (const forged of forgeries) {
      const device = await freshDevice(bob);
      const body = { ...real, ...forged };
      if (forged.deleted === true) {
        delete body.ciphertext;
        delete body.ciphertextHash;
      }
      serving(device.wire, node, [body]);
      const read = await passwordOf(device, node).then(
        (section) => section?.status,
        () => 'error',
      );
      expect(['refused', 'error'], JSON.stringify(Object.keys(forged))).toContain(read);
    }
    // Another record's section is no section of this one.
    const device = await freshDevice(bob);
    serving(device.wire, node, [{ ...real, nodeId: newNodeId() }]);
    await expect(passwordOf(device, node)).rejects.toBeInstanceOf(Error);
  });

  it('cannot get a write accepted that a demoted editor made', async () => {
    const [alice, bob] = await Promise.all([newUser(), newUser()]);
    const vaultId = await sharedVault(alice, [[bob, 'editor']]);
    const node = await newRecord(alice, vaultId);
    const held = await heldWrite(bob, () => save(bob, node, 'password', 'forged'));
    await alice.session.setRole(vaultId, bob.userId, 'viewer');
    const device = await freshDevice(alice);
    serving(device.wire, node, [held]);
    expect(await passwordOf(device, node)).toMatchObject({ reason: 'not_in_checkpoint' });
  });

  it('cannot get a write accepted that replaced keys made', async () => {
    const alice = await newUser();
    const node = await newRecord(alice, await personalVault(alice));
    const thief = await freshDevice(alice);
    const held = await heldWrite(thief, () => save(thief, node, 'password', 'forged'));
    const { recoveryKeyCode } = alice;
    const prepared = await alice.client.prepareKeyReplacement({
      recoveryKeyCode,
      newPassword: PASSWORD,
    });
    const owner = await prepared.complete(prepared);
    await owner.settle();
    const { secretKeyCode } = prepared;
    const device = await freshDevice({ ...alice, secretKeyCode });
    serving(device.wire, node, [held]);
    expect(await passwordOf(device, node)).toMatchObject({
      status: 'refused',
      reason: 'not_in_checkpoint',
    });
  });

  it('cannot make a write stand by claiming its record was created', async () => {
    const [alice, bob] = await Promise.all([newUser(), newUser()]);
    const vaultId = await sharedVault(alice, [[bob, 'editor']]);
    const node = { vaultId, nodeId: newNodeId() };
    const held = await heldWrite(bob, () => bob.session.createNode(node, { password: 'ghost' }));
    // The right to write ends, and the checkpoint knows nothing of the record.
    await alice.session.setRole(vaultId, bob.userId, 'viewer');
    const device = await freshDevice(alice);
    serving(device.wire, node, [held]);
    expect(await passwordOf(device, node)).toMatchObject({
      status: 'refused',
      reason: 'not_in_checkpoint',
    });
  });

  it('is caught when it goes on without a write it said it stored', async () => {
    const alice = await newUser();
    const node = await newRecord(alice, await personalVault(alice));
    const { logSeq, logHeadHash } = await ask<Write>(
      alice,
      `/vaults/${node.vaultId}/nodes/${node.nodeId}`,
    ).then((body) => (body as unknown as Node).sections[0] ?? body);
    const said = { vaultId: node.vaultId, logSeq, logHeadHash, lastChangeSeq: 2 };
    alice.wire.intercept = (request) => Promise.resolve(isChange(request) ? json(said) : undefined);
    await save(alice, node, 'password', 'second');
    alice.wire.intercept = undefined;
    // The device knows what it wrote, and what it is served is older.
    expect(await passwordOf(alice, node)).toMatchObject({ status: 'refused', reason: 'rollback' });
  });

  it('cannot collect several signed versions of a write by claiming conflicts', async () => {
    const alice = await newUser();
    const node = await newRecord(alice, await personalVault(alice));
    for (const code of ['vault_changed', 'already_exists', 'not_found']) {
      const bodies = new Set<string>();
      alice.wire.intercept = async (request) => {
        if (!isChange(request)) return undefined;
        bodies.add(await request.text());
        return problem(code, 409);
      };
      await expect(save(alice, node, 'password', 'next')).rejects.toBeInstanceOf(Error);
      expect(bodies.size, code).toBe(1);
    }
  });

  it('cannot stall a change feed or stretch it', async () => {
    const alice = await newUser();
    const node = await newRecord(alice, await personalVault(alice));
    await save(alice, node, 'password', 'second');
    const feed = new RegExp(`^/vaults/${node.vaultId}/sections$`);
    const lies: ((page: Schemas['SectionPage']) => unknown)[] = [
      // Never done.
      (page) => ({ ...page, items: [], throughChangeSeq: 0 }),
      // The same page again and again.
      (page) => ({ ...page, lastChangeSeq: page.lastChangeSeq + 1000 }),
      // A change past what the page covers.
      (page) => ({ ...page, throughChangeSeq: 1, lastChangeSeq: 1 }),
    ];
    for (const lie of lies) {
      const device = await freshDevice(alice);
      rewritingMatching(device.wire, feed, lie);
      await expect(device.session.readVault(node.vaultId)).rejects.toMatchObject({
        name: 'CloakVaultLogError',
      });
    }
  });

  it('cannot pass off a leaf list that is not the signed checkpoint', async () => {
    const alice = await newUser();
    const node = await checkpointed(alice, 120);
    const lies: ((page: LeafPage) => unknown)[] = [
      ({ leaves: [first, ...rest], ...page }) => ({
        ...page,
        leaves: first === undefined ? [] : [{ ...first, dataVersion: 7 }, ...rest],
      }),
      ({ checkpointSeq, size, leaves }) => ({ checkpointSeq, size, leaves: leaves.slice(0, 10) }),
      ({ checkpointSeq, leaves }) => ({ checkpointSeq, size: 10, leaves: leaves.slice(0, 10) }),
      ({ checkpointSeq, size }) => ({ checkpointSeq, size, leaves: [], nextCursor: 'again' }),
      ({ checkpointSeq, leaves }) => ({
        checkpointSeq,
        size: 2_000_000_000,
        leaves,
        nextCursor: 'again',
      }),
    ];
    for (const lie of lies) {
      const device = await freshDevice(alice);
      rewritingMatching(device.wire, /\/checkpoints\/\d+\/leaves$/, lie);
      await expect(device.session.readVault(node.vaultId)).rejects.toMatchObject({
        name: 'CloakVaultLogError',
        kind: 'attack_possible',
      });
    }
  });

  it('cannot blame a member for the end of a record without the signed entry', async () => {
    const alice = await newUser();
    const node = await newRecord(alice, await personalVault(alice));
    const real = await served(alice, node);
    const zero = (bytes: number): string => toBase64Url(new Uint8Array(bytes).fill(1));
    const end = { nodeId: node.nodeId, changeSeq: 9, endedAt: '2026-01-01T00:00:00Z' };
    const deletion = {
      logSeq: real.logSeq,
      logHeadHash: real.logHeadHash,
      sectionsDigest: zero(32),
      writerUserId: alice.cloakId,
      writerKeyVersion: 1,
      signature: zero(65),
    };
    // A signature that does not hold is no better than none.
    for (const claimed of [{ ...end, deletion }, end]) {
      const device = await freshDevice(alice);
      device.wire.intercept = (request) =>
        Promise.resolve(
          NODE.test(pathOf(request)) ? json({ ...node, sections: [], end: claimed }) : undefined,
        );
      rewritingMatching(device.wire, /\/section-headers\/batch-get$/, () => ({
        items: [],
        missing: [],
        ended: [claimed],
      }));
      expect(await device.session.readNode(node)).toMatchObject({ ended: { by: 'service' } });
      // Nor is the user told that the record they wanted gone is deleted.
      const basedOn = await alice.session.readNode(node);
      await expect(device.session.deleteNode(node, { basedOn })).rejects.toMatchObject({
        name: 'CloakNodeEndedError',
        ended: { by: 'service' },
      });
    }
  });

  it('cannot bring back a deleted record when the device forgets another at the same time', async () => {
    const alice = await newUser();
    const vaultId = await personalVault(alice);
    // Both are remembered in one place, which holds as many before as after.
    const [first, second] = [0, 1].map(() => ({ vaultId, nodeId: `ab${newNodeId().slice(2)}` }));
    if (first === undefined || second === undefined) throw new Error('Two records');
    const end = async (address: NodeAddress): Promise<void> => {
      await alice.session.deleteNode(address, { basedOn: await alice.session.readNode(address) });
    };
    await newRecord(alice, vaultId);
    await alice.session.createNode(first, { password: 'a' });
    const phone = await freshDevice(alice);
    await end(first);
    await phone.session.readNode(first);
    await alice.session.rotate(vaultId);
    await alice.session.createNode(second, { password: 'b' });
    const old = await served(alice, second);
    await end(second);
    expect((await phone.session.readNode(second)).ended).toBeDefined();
    serving(phone.wire, second, [old]);
    expect(await phone.session.readNode(second)).toMatchObject({
      sections: [{ status: 'refused', reason: 'node_deleted' }],
    });
  });

  it('cannot bring back a deleted record by hiding the deletion from who rotates', async () => {
    const [alice, carol] = await Promise.all([newUser(), newUser()]);
    const vaultId = await sharedVault(alice, [[carol, 'admin']]);
    const node = await newRecord(alice, vaultId);
    // The server says it deleted the record, and keeps it.
    alice.wire.intercept = async (request) => {
      if (!isChange(request)) return undefined;
      const { changes } = (await request.json()) as Schemas['ApplyChangesRequest'];
      const [change] = changes;
      if (change?.type !== 'delete_node') throw new Error('Not a deletion');
      const { logSeq, logHeadHash } = change;
      return json({ vaultId, logSeq, logHeadHash, lastChangeSeq: 9 });
    };
    await alice.session.deleteNode(node, { basedOn: await alice.session.readNode(node) });
    alice.wire.intercept = undefined;
    await carol.session.rotate(vaultId);
    const refused = { sections: [{ status: 'refused', reason: 'node_deleted' }] };
    expect(await alice.session.readNode(node)).toMatchObject(refused);
    expect(await alice.session.readVault(vaultId)).toMatchObject(refused);
    // Nor does she sign a checkpoint that holds it.
    await expect(alice.session.rotate(vaultId)).rejects.toMatchObject({
      name: 'CloakVaultLogError',
      reason: 'rollback',
    });
  });

  it('cannot pass off a rotation it stops as one that only waits', async () => {
    const [alice, bob] = await Promise.all([newUser(), newUser()]);
    const vaultId = await sharedVault(alice, [[bob, 'editor']]);
    const [hidden] = [await newRecord(alice, vaultId), await newRecord(alice, vaultId)];
    rewritingMatching(alice.wire, /\/section-headers$/, (page: Schemas['SectionHeaderPage']) => ({
      ...page,
      items: page.items.filter(({ nodeId }) => nodeId !== hidden.nodeId),
    }));
    expect(await alice.session.setRole(vaultId, bob.userId, 'viewer')).toMatchObject({
      rotationDue: true,
    });
    const rotation = { vaultId, needs: 'rotation', userIds: [bob.userId] };
    expect(await alice.session.settle()).toMatchObject([
      { ...rotation, error: { name: 'CloakVaultLogError', kind: 'attack_possible' } },
    ]);
    alice.wire.rewrite = undefined;
    alice.wire.intercept = (request) =>
      Promise.resolve(isChange(request) ? problem('role_required', 403) : undefined);
    expect(await alice.session.settle()).toMatchObject([
      { ...rotation, error: { code: 'role_required' } },
    ]);
    alice.wire.intercept = undefined;
    expect(await alice.session.settle()).toEqual([]);
  });

  it('cannot get a record’s content anywhere in clear', async () => {
    const alice = await newUser();
    const secret = 'correct-horse-battery-staple';
    const bodies: string[] = [];
    alice.wire.intercept = async (request) => {
      bodies.push(request.url, await request.text());
      return undefined;
    };
    const node = await newRecord(alice, await personalVault(alice), { password: secret });
    await alice.session.writeSection(node, 'note', { content: secret, basedOn: null });
    await alice.session.deleteNode(node, { basedOn: await alice.session.readNode(node) });
    expect(bodies.length).toBeGreaterThan(0);
    for (const body of bodies) expect(body).not.toContain(secret);
  });
});
