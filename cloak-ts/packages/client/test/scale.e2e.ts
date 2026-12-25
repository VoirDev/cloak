import { describe, expect, it } from 'vitest';

import { newNodeId, type SectionChange } from '../src/index.ts';
import { deviceOf, newDevice, newUser, PASSWORD, pathOf, type User } from './support/users.ts';
import { newRecord, personalVault, save, sharedVault } from './support/vaults.ts';

/** Requests a client sent, by what they ask for. */
interface Sent {
  /** How many went to paths that match. */
  readonly count: (path: RegExp) => number;
  /** The query of each that matches. */
  readonly queries: (path: RegExp) => readonly URLSearchParams[];
  /** Starts counting anew. */
  readonly clear: () => void;
}

/** Counts the requests of a user's client. */
function counting({ wire }: Pick<User, 'wire'>): Sent {
  let urls: { readonly path: string; readonly query: URLSearchParams }[] = [];
  wire.intercept = (request) => {
    urls.push({ path: pathOf(request), query: new URL(request.url).searchParams });
    return Promise.resolve(undefined);
  };
  return {
    count: (path) => urls.filter((sent) => path.test(sent.path)).length,
    queries: (path) => urls.filter((sent) => path.test(sent.path)).map(({ query }) => query),
    clear: () => {
      urls = [];
    },
  };
}

const CHANGES = /^\/vaults\/[^/]+\/changes$/;
const HEADERS = /\/section-headers$/;
const CONTENT = /^\/vaults\/[^/]+\/sections$/;
const LEAVES = /\/checkpoints\/\d+\/leaves$/;
const LOOKUPS = /\/section-headers\/batch-get$/;

/** Writes many sections of records in one vault, a hundred at a time. */
async function writeMany(user: User, vaultId: string, total: number): Promise<void> {
  for (let start = 0; start < total; start += 100) {
    const { nodeId } = await newRecord(user, vaultId, { first: 0 });
    const changes = Array.from(
      { length: Math.min(100, total - start) - 1 },
      (_, index): SectionChange => ({
        nodeId,
        name: `field_${String(index)}`,
        content: start + index,
        basedOn: null,
      }),
    );
    await user.session.writeSections(vaultId, changes);
  }
}

describe('the client on large vaults', () => {
  it('builds checkpoints from headers and leaf lists, never from content', async () => {
    const [alice, bob] = await Promise.all([newUser(), newUser()]);
    const vaultId = await sharedVault(alice, [[bob, 'editor']]);
    await writeMany(bob, vaultId, 1_200);

    const sent = counting(alice);
    await alice.session.setRole(vaultId, bob.userId, 'viewer');
    expect(sent.count(HEADERS)).toBeLessThanOrEqual(3);
    expect(sent.count(CONTENT)).toBe(0);

    // The demotion's leaf list, two pages read once, answers for all 1 200 writes.
    const node = await newRecord(alice, vaultId, { field_0: 0 });
    await writeMany(alice, vaultId, 99);
    sent.clear();
    await alice.session.rotate(vaultId);
    expect(sent.count(LEAVES)).toBeLessThanOrEqual(2);
    expect(sent.count(CONTENT)).toBe(0);

    // A new device reads every section, with a page per 100 writes and the leaf lists.
    const device = { ...alice, ...deviceOf(alice.userId) };
    const reads = counting(device);
    const { secretKeyCode } = alice;
    const session = await device.client.unlock({ password: PASSWORD, secretKeyCode });
    const { sections } = await session.readVault(vaultId);
    expect(sections).toHaveLength(1_300);
    expect(sections.every(({ status }) => status === 'ok')).toBe(true);
    expect(reads.count(CONTENT)).toBe(13);
    expect(reads.count(LEAVES)).toBeLessThanOrEqual(4);

    // One record is read without the rest of the vault.
    const reader = { ...alice, ...(await newDevice(alice)) };
    const single = counting(reader);
    expect((await reader.session.readSection(node, 'field_0'))?.status).toBe('ok');
    expect(single.count(CONTENT)).toBe(0);
  });

  it('writes a hundred sections or records with one request', async () => {
    const alice = await newUser();
    const vaultId = await personalVault(alice);
    const { nodeId } = await newRecord(alice, vaultId, { first: 0 });
    const names = Array.from({ length: 100 }, (_, index) => `field_${String(index)}`);
    const sent = counting(alice);
    let basedOn = new Map<string, SectionChange['basedOn']>();
    for (const round of [1, 2]) {
      sent.clear();
      const written = await alice.session.writeSections(
        vaultId,
        names.map((name) => ({
          nodeId,
          name,
          content: round,
          basedOn: basedOn.get(name) ?? null,
        })),
      );
      expect(written).toMatchObject(names.map(() => ({ status: 'ok', dataVersion: round })));
      basedOn = new Map(written.map((info) => [info.name, info]));
      expect(sent.count(CHANGES)).toBe(1);
      expect(sent.count(LOOKUPS)).toBeLessThanOrEqual(2);
      expect(sent.count(/\/nodes\//)).toBe(0);
    }
    sent.clear();
    await alice.session.createNodes(
      vaultId,
      names.map((password) => ({ nodeId: newNodeId(), sections: { password } })),
    );
    expect(sent.count(CHANGES)).toBe(1);
  });

  it('continues a later session from what this device kept', async () => {
    const alice = await newUser();
    const vaultId = await personalVault(alice);
    await writeMany(alice, vaultId, 300);
    const device = { ...alice, ...(await newDevice(alice)) };
    const sent = counting(device);
    expect((await device.session.readVault(vaultId)).sections).toHaveLength(300);
    expect(sent.count(CONTENT)).toBe(3);

    // A later session on the same device reads nothing but the news.
    const { secretKeyCode } = alice;
    const later = await device.client.unlock({ password: PASSWORD, secretKeyCode });
    await writeMany(alice, vaultId, 5);
    sent.clear();
    expect((await later.readVault(vaultId)).sections).toHaveLength(305);
    expect(sent.count(CONTENT)).toBe(1);

    // A checkpoint makes the device judge what it kept again, from the leaf list.
    await alice.session.rotate(vaultId);
    sent.clear();
    const { sections } = await later.readVault(vaultId);
    expect(sections.every(({ status }) => status === 'ok')).toBe(true);
    expect(sent.count(LEAVES)).toBe(1);

    // Buckets the store lost only make the device read more.
    const kept = (await device.storage.keys('cloak/')).filter((name) =>
      name.includes(`${vaultId}/sections/`),
    );
    expect(kept).toHaveLength(16);
    for (const name of kept.slice(0, 8)) await device.storage.delete(name);
    sent.clear();
    expect((await later.readVault(vaultId)).sections).toHaveLength(305);
    expect(sent.count(CONTENT)).toBe(4);
  });

  it('finishes a checkpoint while others keep writing', async () => {
    const [alice, bob] = await Promise.all([newUser(), newUser()]);
    const vaultId = await sharedVault(alice, [[bob, 'editor']]);
    const node = await newRecord(bob, vaultId, { password: 0 });
    const progress = { isDone: false };
    const writing = (async () => {
      let content = 0;
      while (!progress.isDone) {
        content += 1;
        const [section] = (await bob.session.readVault(vaultId)).sections;
        if (section !== undefined) await save(bob, node, 'password', content);
      }
      return content;
    })();
    const rotated = await alice.session.rotate(vaultId);
    progress.isDone = true;
    expect(rotated.keyVersion).toBe(2);
    const last = await writing;
    const { sections } = await alice.session.readVault(vaultId);
    expect(sections).toMatchObject([{ status: 'ok', content: last }]);
  });
});
