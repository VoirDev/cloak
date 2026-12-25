import {
  createIdentity,
  entryHash,
  fromBase64Url,
  generateVaultKey,
  keysDigest,
  sealEnvelope,
  signLogEntry,
  toBase64Url,
  type LogEntryFields,
} from '@voirdev/cloak-crypto';
import { describe, expect, it } from 'vitest';

import { newVaultId } from '../src/index.ts';
import type { Schemas } from '../src/api/transport.ts';
import {
  ask,
  deviceOf,
  isChange,
  json,
  meet,
  newDevice,
  newUser,
  PASSWORD,
  pathOf,
  problem,
  type User,
  type Wire,
} from './support/users.ts';
import { accept, invite, sharedVault } from './support/vaults.ts';

type Batch = Schemas['BatchGetVaultsResponse'];
type KeysBatch = Schemas['BatchGetUserKeysResponse'];

/** Rewrites every answer of one path. */
function rewriting(wire: Wire, path: string, change: (body: never) => unknown): void {
  wire.rewrite = async (request, response) =>
    pathOf(request) === path && response.ok
      ? json(await change((await response.json()) as never))
      : undefined;
}

/** Rewrites what the server says of vaults when they are read. */
function rewritingVaults(
  wire: Wire,
  change: (item: Batch['items'][number]) => Batch['items'][number],
): void {
  rewriting(wire, '/vaults/batch-get', ({ items }: Batch) => ({ items: items.map(change) }));
}

/** A shared vault of a user with one more member, who has not accepted it. */
async function invited(owner: User, member: User): Promise<string> {
  const id = await sharedVault(owner);
  await invite(owner, id, member);
  return id;
}

/** The log and view of a vault as they are now. */
async function snapshotOf(user: User, vaultId: string): Promise<Batch['items'][number]> {
  const { items } = await ask<Batch>(user, '/vaults/batch-get', { items: [{ vaultId }] });
  const [item] = items;
  if (item === undefined) throw new Error('No vault');
  return item;
}

describe('a malicious server', () => {
  it('cannot add a member nobody authorized', async () => {
    const alice = await newUser();
    const { id } = await alice.session.createVault(newVaultId(), 'shared');
    const intruder = await createIdentity(crypto.randomUUID(), 'intruder');
    const forger = await createIdentity(alice.cloakId, 'forger');
    const device = await newDevice(alice);
    rewritingVaults(device.wire, (item) => {
      const last = item.log?.items.at(-1);
      if (last === undefined || item.vault === undefined) return item;
      const { userId } = intruder.keys;
      const digest = keysDigest(intruder.keys);
      const fields: LogEntryFields = {
        vaultId: id,
        seq: last.seq + 1,
        previousHash: fromBase64Url(last.entryHash),
        kind: 'member_added',
        subjectUserId: userId,
        role: 'admin',
        keyVersion: last.keyVersion,
        subjectKeys: digest,
        subjectKeyVersion: 1,
        authorUserId: alice.cloakId,
        authorKeyVersion: 1,
      };
      const hash = toBase64Url(entryHash(fields));
      const forged: Schemas['LogEntry'] = {
        seq: fields.seq,
        kind: 'member_added',
        subjectUserId: userId,
        role: 'admin',
        keyVersion: last.keyVersion,
        subjectKeys: toBase64Url(digest),
        subjectKeyVersion: 1,
        authorUserId: alice.cloakId,
        authorKeyVersion: 1,
        signature: toBase64Url(signLogEntry(fields, forger.secrets.signingSeed)),
        entryHash: hash,
        createdAt: last.createdAt,
      };
      return {
        ...item,
        vault: { ...item.vault, logSeq: fields.seq, logHeadHash: hash },
        log: { items: [...(item.log?.items ?? []), forged], headSeq: fields.seq },
      };
    });
    await expect(device.session.openVault(id)).rejects.toMatchObject({
      name: 'CloakVaultLogError',
      reason: 'bad_signature',
      kind: 'attack_possible',
    });
  });

  it('cannot hand a member a vault key of its choosing', async () => {
    const [alice, bob] = await Promise.all([newUser(), newUser()]);
    const id = await invited(alice, bob);
    const identity = await ask<Schemas['Identity']>(bob, '/identity');
    const chosen = toBase64Url(
      await sealEnvelope(
        fromBase64Url(identity.keys.encryptionPublicKey),
        id,
        1,
        { userId: bob.cloakId, userKeyVersion: 1 },
        generateVaultKey(),
      ),
    );
    bob.wire.rewrite = async (request, response) => {
      const text = (await response.text()).replace(
        /"keyEnvelope":"[^"]+"/g,
        `"keyEnvelope":"${chosen}"`,
      );
      return response.ok && request.method !== 'PUT' ? json(JSON.parse(text)) : undefined;
    };
    await expect(accept(bob, id)).rejects.toMatchObject({
      name: 'CloakKeyUnavailableError',
    });
    bob.wire.rewrite = undefined;
    expect((await snapshotOf(bob, id)).vault?.accepted).toBe(false);
  });

  it('cannot swap the keys of a person this device trusts', async () => {
    const [alice, bob] = await Promise.all([newUser(), newUser()]);
    await meet(alice, bob);
    const { id } = await alice.session.createVault(newVaultId(), 'shared');
    const impostor = await createIdentity(bob.cloakId, 'impostor');
    const { keys, statement } = impostor;
    rewriting(alice.wire, '/users/keys/batch-get', (batch: KeysBatch) => ({
      ...batch,
      items: batch.items.map((item) =>
        item.userId === bob.cloakId
          ? {
              ...item,
              versions: [
                {
                  ...item.versions[0],
                  keys: {
                    ...item.versions[0]?.keys,
                    encryptionPublicKey: toBase64Url(keys.encryptionPublicKey),
                    signingPublicKey: toBase64Url(keys.signingPublicKey),
                    recoverySigningPublicKey: toBase64Url(keys.recoverySigningPublicKey),
                  },
                  signature: toBase64Url(statement.signature),
                },
              ],
            }
          : item,
      ),
    }));
    await expect(alice.session.addMember(id, bob.userId, 'viewer')).rejects.toMatchObject({
      name: 'CloakKeyChangedError',
      userId: bob.userId,
      trusted: bob.session.fingerprint,
      confirmed: true,
      kind: 'attack_possible',
    });
  });

  it("cannot pass another person's identity off as the user's", async () => {
    const [alice, eve] = await Promise.all([newUser(), newUser()]);
    const identity = await ask<Schemas['Identity']>(eve, '/identity');
    const phone = deviceOf(alice.userId);
    rewriting(phone.wire, '/identity', () => identity);
    await expect(
      phone.client.unlock({ password: PASSWORD, secretKeyCode: alice.secretKeyCode }),
    ).rejects.toMatchObject({ name: 'CloakUnlockError', reason: 'wrong_credentials' });
    expect(await phone.client.remembersSecretKey(alice.userId)).toBe(false);
  });

  it('cannot roll a vault back, or hide what happened in it', async () => {
    const [alice, bob] = await Promise.all([newUser(), newUser()]);
    const id = await invited(alice, bob);
    await accept(bob, id);
    const old = await snapshotOf(bob, id);
    await alice.session.setRole(id, bob.userId, 'viewer');
    await bob.session.openVault(id);
    rewritingVaults(bob.wire, () => old);
    await expect(bob.session.openVault(id)).rejects.toMatchObject({ kind: 'attack_possible' });
    // The same after a new unlock, from what the device kept.
    const later = deviceOf(bob.userId, bob.storage);
    const { secretKeyCode } = bob;
    const session = await later.client.unlock({ password: PASSWORD, secretKeyCode });
    rewritingVaults(later.wire, () => old);
    await expect(session.openVault(id)).rejects.toMatchObject({ reason: 'rollback' });
    // Until the user says to trust the server anew.
    await session.forgetVault(id);
    expect((await session.openVault(id)).role).toBe('editor');
  });

  it('cannot lie about the kind, the role, the head or the acceptance', async () => {
    const [alice, bob] = await Promise.all([newUser(), newUser()]);
    const id = await invited(alice, bob);
    const lies: Partial<Schemas['Vault']>[] = [
      { kind: 'personal' },
      { role: 'admin' },
      { keyVersion: 2 },
      { logSeq: 1 },
      { logHeadHash: toBase64Url(new Uint8Array(32)) },
      { createdByUserId: bob.cloakId },
      { deleted: true },
    ];
    for (const lie of lies) {
      rewritingVaults(bob.wire, (item) =>
        item.vault === undefined ? item : { ...item, vault: { ...item.vault, ...lie } },
      );
      await expect(bob.session.openVault(id), JSON.stringify(lie)).rejects.toMatchObject({
        name: 'CloakVaultLogError',
        reason: 'state_mismatch',
      });
    }
  });

  it('cannot make a vault vouch that the user never accepted', async () => {
    const [alice, bob, carl] = await Promise.all([newUser(), newUser(), newUser()]);
    const id = await invited(alice, bob);
    await invite(alice, id, carl, 'viewer');
    const own = await bob.session.createVault(newVaultId(), 'shared');
    const real = (await snapshotOf(bob, own.id)).vault;
    rewritingVaults(bob.wire, (item) =>
      item.vaultId !== id || item.vault === undefined || real?.acceptance === undefined
        ? item
        : { ...item, vault: { ...item.vault, accepted: true, acceptance: real.acceptance } },
    );
    await bob.session.openVault(id).catch(() => undefined);
    await expect(bob.session.addMember(own.id, carl.userId, 'viewer')).rejects.toMatchObject({
      name: 'CloakFingerprintRequiredError',
    });
  });

  it('cannot claim that the user is out of a vault without the signed entry', async () => {
    const alice = await newUser();
    const { id } = await alice.session.createVault(newVaultId(), 'shared');
    rewritingVaults(alice.wire, ({ vaultId }) => ({ vaultId, found: false }));
    await expect(alice.session.openVault(id)).rejects.not.toMatchObject({
      name: 'CloakAccessEndedError',
    });
    alice.wire.rewrite = undefined;
    expect((await alice.session.openVault(id)).role).toBe('owner');
  });

  it('cannot collect several signed versions of a change by claiming conflicts', async () => {
    const [alice, bob] = await Promise.all([newUser(), newUser()]);
    await meet(alice, bob);
    const { id } = await alice.session.createVault(newVaultId(), 'shared');
    const codes = ['vault_changed', 'identity_version_conflict', 'already_exists', 'not_found'];
    for (const code of codes) {
      const bodies = new Set<string>();
      alice.wire.intercept = async (request) => {
        if (!isChange(request)) return undefined;
        bodies.add(await request.text());
        return problem(code, 409);
      };
      await expect(alice.session.addMember(id, bob.userId, 'viewer')).rejects.toMatchObject({
        code,
      });
      expect(bodies.size, code).toBe(1);
      bodies.clear();
      await expect(alice.session.rotate(id)).rejects.toMatchObject({ code });
      expect(bodies.size, code).toBe(1);
    }
  });

  it('gets only the same bytes again by answering busy', async () => {
    const alice = await newUser();
    const { id } = await alice.session.createVault(newVaultId(), 'shared');
    const bodies: string[] = [];
    alice.wire.intercept = async (request) => {
      if (!isChange(request)) return undefined;
      bodies.push(await request.text());
      return bodies.length === 1 ? problem('busy', 503) : undefined;
    };
    await alice.session.rotate(id);
    expect(bodies).toHaveLength(2);
    expect(bodies[0]).toBe(bodies[1]);
  });

  it('cannot tell a user that a change succeeded which it did not store', async () => {
    const [alice, bob] = await Promise.all([newUser(), newUser()]);
    const id = await invited(alice, bob);
    alice.wire.intercept = (request) =>
      Promise.resolve(
        isChange(request)
          ? json({
              vaultId: id,
              logSeq: 1,
              logHeadHash: toBase64Url(new Uint8Array(32)),
              lastChangeSeq: 0,
            })
          : undefined,
      );
    await expect(alice.session.rotate(id)).rejects.toMatchObject({
      name: 'CloakVaultLogError',
      reason: 'state_mismatch',
    });
  });

  it('is caught when it goes on without a change it said it stored', async () => {
    const alice = await newUser();
    const id = await sharedVault(alice);
    const head = (await snapshotOf(alice, id)).vault?.logHeadHash ?? '';
    alice.wire.intercept = async (request) => {
      if (!isChange(request)) return undefined;
      const { changes } = (await request.json()) as Schemas['ApplyChangesRequest'];
      const [change] = changes;
      if (change?.type !== 'rotate_vault') return undefined;
      const { log } = change;
      const fields: LogEntryFields = {
        vaultId: id,
        seq: log.seq,
        kind: 'key_rotated',
        previousHash: fromBase64Url(head),
        keyVersion: log.keyVersion,
        keyCommitment: fromBase64Url(log.keyCommitment ?? ''),
        checkpoint: fromBase64Url(log.checkpoint ?? ''),
        authorUserId: alice.cloakId,
        authorKeyVersion: 1,
      };
      const logHeadHash = toBase64Url(entryHash(fields));
      return json({ vaultId: id, logSeq: log.seq, logHeadHash, lastChangeSeq: 0 });
    };
    await alice.session.rotate(id);
    await expect(alice.session.openVault(id)).rejects.toMatchObject({
      name: 'CloakVaultLogError',
      kind: 'attack_possible',
    });
  });

  it('cannot keep a user in a vault by serving a log that does not verify', async () => {
    const [alice, bob] = await Promise.all([newUser(), newUser()]);
    const id = await invited(alice, bob);
    await accept(bob, id);
    rewritingVaults(bob.wire, (item) => ({
      ...item,
      ...(item.log !== undefined && {
        log: {
          ...item.log,
          items: item.log.items.map((entry) => ({ ...entry, createdAt: entry.createdAt, seq: 9 })),
        },
      }),
      ...(item.vault !== undefined && { vault: { ...item.vault, role: 'admin' as const } }),
    }));
    await expect(bob.session.openVault(id)).rejects.toMatchObject({ kind: 'attack_possible' });
    await bob.session.leave(id);
    expect((await alice.session.openVault(id)).members).toHaveLength(1);
  });

  it('cannot keep a reader paging a log forever', async () => {
    const alice = await newUser();
    const { id } = await alice.session.createVault(newVaultId(), 'shared');
    const device = await newDevice(alice);
    let pages = 0;
    rewritingVaults(device.wire, (item) =>
      item.log === undefined ? item : { ...item, log: { items: item.log.items, headSeq: 1e9 } },
    );
    device.wire.intercept = (request) => {
      if (pathOf(request) !== `/vaults/${id}/log`) return Promise.resolve(undefined);
      pages += 1;
      return Promise.resolve(json({ items: [], headSeq: 1e9 }));
    };
    await expect(device.session.openVault(id)).rejects.toMatchObject({ reason: 'state_mismatch' });
    expect(pages).toBe(1);
  });

  it('cannot get an answer of the wrong shape or size used', async () => {
    const alice = await newUser();
    const { id } = await alice.session.createVault(newVaultId(), 'shared');
    const spoiled: ((item: Batch['items'][number]) => unknown)[] = [
      () => ({}),
      ({ vaultId }) => ({ vaultId, found: true }),
      (item) => ({ ...item, vaultId: crypto.randomUUID() }),
      (item) => ({ ...item, vault: { ...item.vault, logHeadHash: 'AAAA' } }),
      (item) => ({ ...item, vault: { ...item.vault, logSeq: 1.5 } }),
      (item) => ({ ...item, vault: { ...item.vault, role: 'god' } }),
    ];
    for (const spoil of spoiled) {
      rewriting(alice.wire, '/vaults/batch-get', ({ items }: Batch) => ({
        items: items.map(spoil),
      }));
      await expect(alice.session.openVault(id)).rejects.toMatchObject({
        name: 'CloakApiError',
        code: 'unexpected_response',
      });
    }
    rewriting(alice.wire, '/vaults', () => ({ items: 'many' }));
    await expect(alice.session.listVaults()).rejects.toMatchObject({ code: 'unexpected_response' });
  });

  it("cannot put another person's name on somebody's keys", async () => {
    const [alice, bob, carl] = await Promise.all([newUser(), newUser(), newUser()]);
    const id = await invited(alice, bob);
    rewriting(bob.wire, '/users/keys/batch-get', (batch: KeysBatch) => ({
      ...batch,
      items: batch.items.map((item) =>
        item.userId === alice.cloakId ? { ...item, hostUserId: carl.userId } : item,
      ),
    }));
    // The name does not give the id of the keys (§5.0).
    await expect(accept(bob, id)).rejects.toMatchObject({
      code: 'unexpected_response',
    });
  });

  it('cannot keep a former member asking about a vault without end', async () => {
    const [alice, bob] = await Promise.all([newUser(), newUser()]);
    const id = await sharedVault(alice, [[bob, 'viewer']]);
    await bob.session.leave(id);
    await invite(alice, id, bob, 'viewer');
    await bob.session.openVault(id);
    let asked = 0;
    bob.wire.intercept = async (request) => {
      const path = pathOf(request);
      if (path === '/vaults/batch-get') {
        asked += 1;
        if (asked > 20) throw new TypeError('offline');
        return json({ items: [{ vaultId: id, found: false }] });
      }
      if (path !== `/vaults/${id}/log`) return undefined;
      const { search } = new URL(request.url);
      const real = await ask<Schemas['VaultLogPage']>(alice, `/vaults/${id}/log${search}`);
      return json(asked === 3 ? { ...real, items: [], headSeq: 1 } : real);
    };
    await expect(bob.session.openVault(id)).rejects.toBeInstanceOf(Error);
    expect(asked).toBeLessThan(6);
  });
});
