import { describe, expect, it } from 'vitest';

import {
  createMemoryStorage,
  isCloakApiError,
  type CloakSession,
  newVaultId,
  type PreparedCredentials,
} from '../src/index.ts';
import {
  argon2id,
  deviceOf,
  erase,
  newDevice,
  newUser,
  PASSWORD,
  pathOf,
  type Device,
} from './support/users.ts';
import { accept, invite, sharedVault } from './support/vaults.ts';

/** Prepares a registration on a fresh device of a fresh user. */
async function prepared(): Promise<
  Device & { readonly userId: string; readonly credentials: PreparedCredentials<CloakSession> }
> {
  const userId = crypto.randomUUID();
  const device = deviceOf(userId, createMemoryStorage(), argon2id);
  const credentials = await device.client.prepareRegistration({ userId, password: PASSWORD });
  return { userId, ...device, credentials };
}

describe('an account', () => {
  it('registers with two codes, and unlocks only with the right secrets', async () => {
    const { client, userId, credentials } = await prepared();
    expect(await client.identityStatus()).toBe('none');
    expect(credentials.secretKeyCode).toMatch(/^CS1-/);
    expect(credentials.recoveryKeyCode).toMatch(/^CR1-/);
    const { recoveryKeyCode } = credentials;
    // Nothing is registered until the user has typed the recovery code back.
    const typo = recoveryKeyCode.replace(/.$/, (last) => (last === '0' ? '1' : '0'));
    await expect(credentials.complete({ recoveryKeyCode: typo })).rejects.toBeInstanceOf(Error);
    expect(await client.identityStatus()).toBe('none');
    const session = await credentials.complete({ recoveryKeyCode });
    expect(await credentials.complete({ recoveryKeyCode })).toBe(session);
    expect(await session.checkRecoveryKeyCode(recoveryKeyCode)).toBe(true);
    await expect(session.checkRecoveryKeyCode(typo)).rejects.toMatchObject({ code: 'bad_code' });
    const other = await newUser();
    expect(await session.checkRecoveryKeyCode(other.recoveryKeyCode)).toBe(false);
    expect(session).toMatchObject({ userId, keyVersion: 1 });
    expect(await client.identityStatus()).toBe('registered');

    const { secretKeyCode } = credentials;
    const unlocked = await client.unlock({ password: PASSWORD, secretKeyCode });
    expect(unlocked.fingerprint).toBe(session.fingerprint);
    await expect(client.unlock({ password: 'wrong', secretKeyCode })).rejects.toMatchObject({
      name: 'CloakUnlockError',
      reason: 'wrong_credentials',
    });
    await expect(client.unlock({ password: PASSWORD })).rejects.toMatchObject({
      name: 'CloakSecretKeyMissingError',
    });
    await expect(
      client.unlock({ password: PASSWORD, secretKeyCode: 'CS1-?' }),
    ).rejects.toMatchObject({ name: 'CloakCryptoError', code: 'bad_code' });
  });

  it('remembers the secret key only when asked, and shows it for the password', async () => {
    const alice = await newUser();
    const { client, userId, secretKeyCode } = alice;
    expect(await client.remembersSecretKey(userId)).toBe(false);
    await client.unlock({ password: PASSWORD, secretKeyCode, rememberSecretKey: true });
    expect(await client.remembersSecretKey(userId)).toBe(true);
    await client.unlock({ password: PASSWORD });
    expect(await client.showSecretKeyCode({ password: PASSWORD })).toBe(secretKeyCode);
    await expect(client.showSecretKeyCode({ password: 'wrong' })).rejects.toMatchObject({
      reason: 'wrong_credentials',
    });
    await client.forgetSecretKey(userId);
    expect(await client.remembersSecretKey(userId)).toBe(false);
  });

  it('changes the password, keeping the keys and the codes', async () => {
    const alice = await newUser();
    const { client, secretKeyCode } = alice;
    await client.changePassword({ password: PASSWORD, newPassword: 'new one', secretKeyCode });
    await expect(client.unlock({ password: PASSWORD, secretKeyCode })).rejects.toMatchObject({
      reason: 'wrong_credentials',
    });
    const session = await client.unlock({ password: 'new one', secretKeyCode });
    expect(session.fingerprint).toBe(alice.session.fingerprint);
  });

  it('recovers with the recovery code, which stays', async () => {
    const [alice, bob] = await Promise.all([newUser(), newUser()]);
    const { client, recoveryKeyCode } = alice;
    await expect(
      client.prepareRecovery({ recoveryKeyCode: bob.recoveryKeyCode, newPassword: 'x' }),
    ).rejects.toMatchObject({ name: 'CloakUnlockError', reason: 'wrong_recovery_key' });

    const recovery = await client.prepareRecovery({ recoveryKeyCode, newPassword: 'third' });
    const session = await recovery.complete();
    expect(session.fingerprint).toBe(alice.session.fingerprint);
    await expect(
      client.unlock({ password: 'third', secretKeyCode: alice.secretKeyCode }),
    ).rejects.toMatchObject({ reason: 'wrong_credentials' });
    await client.unlock({ password: 'third', secretKeyCode: recovery.secretKeyCode });
    expect(await session.checkRecoveryKeyCode(recoveryKeyCode)).toBe(true);
  });

  it('is not lost with a response: completing again finishes', async () => {
    const { client, wire, credentials } = await prepared();
    wire.rewrite = () => Promise.reject(new TypeError('Connection lost'));
    const { secretKeyCode, recoveryKeyCode } = credentials;
    await expect(credentials.complete({ recoveryKeyCode })).rejects.toMatchObject({
      code: 'network_error',
    });
    wire.rewrite = undefined;
    const session = await credentials.complete({ recoveryKeyCode });
    expect((await client.unlock({ password: PASSWORD, secretKeyCode })).fingerprint).toBe(
      session.fingerprint,
    );
  });

  it('never replaces an identity that another device registered first', async () => {
    const { userId, credentials } = await prepared();
    const other = await deviceOf(userId).client.prepareRegistration({ userId, password: 'other' });
    await other.complete(other);
    await expect(credentials.complete(credentials)).rejects.toMatchObject({
      code: 'already_exists',
    });
  });

  it('tells a deleted identity from none, and never registers it again', async () => {
    const alice = await newUser();
    await erase(alice.userId);
    expect(await alice.client.identityStatus()).toBe('deleted');
    const { userId } = alice;
    const again = await alice.client.prepareRegistration({ userId, password: PASSWORD });
    await expect(again.complete(again)).rejects.toMatchObject({ code: 'identity_deleted' });
    await expect(alice.session.createVault(newVaultId(), 'personal')).rejects.toSatisfy(
      (error: unknown) => isCloakApiError(error, 'identity_deleted'),
    );
  });

  it('keeps nothing of a user the device forgets', async () => {
    const storage = createMemoryStorage();
    const alice = await newUser();
    const { client } = deviceOf(alice.userId, storage);
    const { secretKeyCode } = alice;
    const session = await client.unlock({
      password: PASSWORD,
      secretKeyCode,
      rememberSecretKey: true,
    });
    await session.createVault(newVaultId(), 'shared');
    await session.close();
    expect(await storage.keys('')).not.toHaveLength(0);
    await client.forgetUser(alice.userId);
    expect(await storage.keys('')).toHaveLength(0);
  });

  it('shows fingerprints, and trusts only one that matches', async () => {
    const [alice, bob, carl] = await Promise.all([newUser(), newUser(), newUser()]);
    expect(await alice.session.fingerprintOf(bob.userId)).toBe(bob.session.fingerprint);
    await expect(
      alice.session.confirmFingerprint(bob.userId, carl.session.fingerprint),
    ).rejects.toMatchObject({ name: 'CloakFingerprintMismatchError' });
    expect(await alice.session.confirmFingerprint(bob.userId, bob.session.fingerprint)).toEqual({
      falseIn: [],
    });
    // The application is told of a stranger by the name it used.
    const stranger = 'nobody@example.com';
    const vaultId = await sharedVault(alice);
    for (const ask of [
      () => alice.session.fingerprintOf(stranger),
      () => alice.session.confirmFingerprint(stranger, bob.session.fingerprint),
      () => alice.session.addMember(vaultId, stranger, 'viewer'),
    ])
      await expect(ask()).rejects.toMatchObject({ code: 'identity_required', userId: stranger });
  });

  it('vouches for the members of a vault the user accepted', async () => {
    const [alice, bob, carl] = await Promise.all([newUser(), newUser(), newUser()]);
    const id = await sharedVault(alice);
    await invite(alice, id, bob, 'viewer');
    await invite(alice, id, carl, 'viewer');
    const own = await sharedVault(bob);
    const invited = await bob.session.openVault(id);
    expect(invited.addedBy).toEqual({ userId: alice.userId, vouched: false });
    const add = (session: CloakSession, vaultId: string) =>
      session.addMember(vaultId, carl.userId, 'viewer');
    await expect(add(bob.session, own)).rejects.toMatchObject({
      name: 'CloakFingerprintRequiredError',
    });
    await accept(bob, id);
    expect((await add(bob.session, own)).members).toHaveLength(2);
    // Another device learns it from the accepted vault too.
    const phone = await newDevice(bob);
    await phone.session.openVault(id);
    const second = await phone.session.createVault(newVaultId(), 'shared');
    await add(phone.session, second.id);
  });

  it('sends the password, the codes and the private keys to nobody', async () => {
    const { wire, credentials } = await prepared();
    const sent: string[] = [];
    wire.intercept = async (request) => {
      sent.push(pathOf(request), await request.text());
      return undefined;
    };
    const session = await credentials.complete(credentials);
    await session.createVault(newVaultId(), 'personal');
    const everything = sent.join('\n');
    const { secretKeyCode, recoveryKeyCode } = credentials;
    for (const secret of [PASSWORD, secretKeyCode, recoveryKeyCode])
      expect(everything).not.toContain(secret);
  });
});
