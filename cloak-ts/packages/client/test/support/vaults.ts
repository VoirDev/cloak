import {
  newNodeId,
  newVaultId,
  type DecryptedSection,
  type MemberRole,
  type NodeAddress,
} from '../../src/index.ts';
import { meet, type User } from './users.ts';

/** Invites somebody whose fingerprint the user has compared. */
export async function invite(
  user: User,
  vaultId: string,
  other: User,
  role: MemberRole = 'editor',
): Promise<void> {
  await meet(user, other);
  await user.session.addMember(vaultId, other.userId, role);
}

/** Accepts a vault as it is now. */
export async function accept({ session }: Pick<User, 'session'>, vaultId: string): Promise<void> {
  await session.acceptVault(await session.openVault(vaultId));
}

/** A shared vault of a user that others accepted, each with their role. */
export async function sharedVault(
  owner: User,
  members: readonly (readonly [User, MemberRole])[] = [],
): Promise<string> {
  const { id } = await owner.session.createVault(newVaultId(), 'shared');
  for (const [member, role] of members) {
    await invite(owner, id, member, role);
    await accept(member, id);
  }
  return id;
}

/** A user's personal vault. */
export async function personalVault(owner: User): Promise<string> {
  return (await owner.session.createVault(newVaultId(), 'personal')).id;
}

/** Creates a record with sections in a vault. */
export async function newRecord(
  user: User,
  vaultId: string,
  sections: Readonly<Record<string, unknown>> = { password: 'first' },
): Promise<NodeAddress> {
  const address = { vaultId, nodeId: newNodeId() };
  await user.session.createNode(address, sections);
  return address;
}

/** Saves a section over whatever it holds now. */
export async function save(
  { session }: Pick<User, 'session'>,
  address: NodeAddress,
  name: string,
  content: unknown,
): Promise<DecryptedSection> {
  const basedOn = await session.readSection(address, name);
  return session.writeSection(address, name, { content, basedOn });
}

/** What the live sections of a record hold, by name. */
export async function contentOf(
  { session }: Pick<User, 'session'>,
  address: NodeAddress,
): Promise<Readonly<Record<string, unknown>>> {
  const { sections } = await session.readNode(address);
  return Object.fromEntries(
    sections.map((section) => [
      section.name,
      section.status === 'ok' ? section.content : section.status,
    ]),
  );
}
