// Every canonical message, associated data and derived key of the protocol (PROTOCOL.md §5–§9, §15).

import crypto from 'node:crypto';

import { hex, sha256, u32, u64, utf8, uuidBytes } from './bytes.mjs';
import { Canonical, strBytes } from './canonical.mjs';
import { hkdf } from './ciphers.mjs';

export const SUITE = 1;
export const ROLE = { viewer: 1, editor: 2, admin: 3, owner: 4 };
export const VAULT_KIND = { personal: 1, shared: 2 };
export const KIND = {
  vault_created: 1,
  member_added: 2,
  member_role_set: 3,
  member_removed: 4,
  member_keys_replaced: 5,
  key_rotated: 6,
  ownership_transferred: 7,
  vault_deleted: 8,
};

export const NIL_UUID = '00000000-0000-0000-0000-000000000000';
export const ZERO32 = Buffer.alloc(32);

// ---------------------------------------------------------------------------------------------
// Ids (§5.0)
// ---------------------------------------------------------------------------------------------

/** RFC 9562 §5.5 UUIDv5 of `name` bytes under `namespace`, lowercase. */
export function uuidV5(namespace, name) {
  const hash = crypto.createHash('sha1').update(uuidBytes(namespace)).update(name).digest();
  const bytes = hash.subarray(0, 16);
  bytes[6] = (bytes[6] & 0x0f) | 0x50;
  bytes[8] = (bytes[8] & 0x3f) | 0x80;
  return hex(bytes).replace(/^(.{8})(.{4})(.{4})(.{4})(.{12})$/, '$1-$2-$3-$4-$5');
}

/** The namespace of Cloak user ids: UUIDv5 of NameSpace_URL and `urn:cloak:v1:user`. */
export const USER_NAMESPACE = uuidV5('6ba7b811-9dad-11d1-80b4-00c04fd430c8', utf8('urn:cloak:v1:user'));

export const userIdOf = (hostUserId) => uuidV5(USER_NAMESPACE, utf8(hostUserId));

// ---------------------------------------------------------------------------------------------
// Identity (§5)
// ---------------------------------------------------------------------------------------------

export const fingerprintMessage = (id) =>
  new Canonical()
    .label('cloak/v1/fingerprint')
    .uuid(id.userId)
    .u8(SUITE)
    .u32(id.keyVersion)
    .key32(id.encryptionPublicKey)
    .key32(id.signingPublicKey)
    .key32(id.recoverySigningPublicKey);

export const keysDigest = (id) => sha256(fingerprintMessage(id).bytes());

export const keyStatementMessage = (id, previousKeysDigest) =>
  new Canonical()
    .label('cloak/v1/key-statement')
    .uuid(id.userId)
    .u32(id.keyVersion)
    .digest32(keysDigest(id))
    .digest32(previousKeysDigest ?? ZERO32);

/** A key replacement (§5.6), about the new version. */
export const keyReplacementMessage = (r) =>
  new Canonical()
    .label('cloak/v1/key-replacement')
    .uuid(r.userId)
    .u32(r.keyVersion)
    .digest32(r.keysDigest)
    .u64(r.notAfter);

export const privateKeyBundleAd = (userId, keyVersion) =>
  new Canonical().label('cloak/v1/private-key-bundle').uuid(userId).u8(SUITE).u32(keyVersion);

export const recoveryKeyBundleAd = (userId, keyVersion) =>
  new Canonical().label('cloak/v1/recovery-key-bundle').uuid(userId).u8(SUITE).u32(keyVersion);

/** Private key bundle plaintext (§5.4): current keys, then earlier encryption keys, newest first. */
export const bundlePlaintext = (id, localStateKey, earlierEncryptionPrivateKeys = []) =>
  Buffer.concat([Buffer.from([1]), id.encryptionPrivateKey, id.signingSeed, localStateKey, ...earlierEncryptionPrivateKeys]);

export const secretKeyMaterialOf = (secretKey, userId) => hkdf(secretKey, uuidBytes(userId), utf8('cloak/v1/secret-key'));
export const privateKeyBundleKeyOf = (masterKey) => hkdf(masterKey, Buffer.alloc(0), utf8('cloak/v1/private-key-bundle'));
export const recoveryKeyBundleKeyOf = (recoveryKey, userId) =>
  hkdf(recoveryKey, uuidBytes(userId), utf8('cloak/v1/recovery-key-bundle'));
export const recoverySigningSeedOf = (recoveryKey, userId) =>
  hkdf(recoveryKey, uuidBytes(userId), utf8('cloak/v1/recovery-sign'));

export const credentialsMessage = (c) =>
  new Canonical()
    .label('cloak/v1/credentials')
    .uuid(c.userId)
    .u32(c.keyVersion)
    .u32(c.credentialsVersion)
    .digest32(sha256(c.privateKeyBundle))
    .digest32(sha256(c.salt))
    .u32(c.memoryKib)
    .u32(c.iterations)
    .u8(1);

export const identityDeletionMessage = (d) =>
  new Canonical()
    .label('cloak/v1/identity-deletion')
    .uuid(d.userId)
    .u32(d.keyVersion)
    .u32(d.credentialsVersion)
    .u64(d.notAfter);

// ---------------------------------------------------------------------------------------------
// Vaults (§6, §7, §9)
// ---------------------------------------------------------------------------------------------

export const contentKeyOf = (vaultKey, vaultId) => hkdf(vaultKey, uuidBytes(vaultId), utf8('cloak/v1/vault-content'));
export const wrapKeyOf = (vaultKey, vaultId) => hkdf(vaultKey, uuidBytes(vaultId), utf8('cloak/v1/vault-wrap'));
export const keyCommitmentOf = (vaultKey, vaultId, version) =>
  hkdf(vaultKey, Buffer.concat([uuidBytes(vaultId), u32(version)]), utf8('cloak/v1/vault-key-commit'));

export const previousWrappedKeyAd = (vaultId, version, previousVersion) =>
  new Canonical().label('cloak/v1/vault-previous').uuid(vaultId).u32(version).u32(previousVersion);

export const ENVELOPE_INFO = utf8('cloak/v1/vault-key');
export const envelopeContext = (vaultId, keyVersion, userId, userKeyVersion) =>
  new Canonical().label('cloak/v1/vault-key').uuid(vaultId).u32(keyVersion).uuid(userId).u32(userKeyVersion);

/** A vault log entry's signed message (§7.1); absent values are nil, zero, 0 or empty. */
export const logMessage = (e) =>
  new Canonical()
    .label('cloak/v1/vault-log')
    .uuid(e.vaultId)
    .u64(e.seq)
    .digest32(e.previousHash)
    .u8(KIND[e.kind])
    .u8(e.vaultKind === undefined ? 0 : VAULT_KIND[e.vaultKind])
    .uuid(e.subjectUserId ?? NIL_UUID)
    .u8(e.role === undefined ? 0 : ROLE[e.role])
    .u32(e.keyVersion)
    .digest32(e.subjectKeys ?? ZERO32)
    .u32(e.subjectKeyVersion ?? 0)
    .digest32(e.keyCommitment ?? ZERO32)
    .digest32(e.checkpoint ?? ZERO32)
    .uuid(e.authorUserId)
    .u32(e.authorKeyVersion);

export const vaultAcceptanceMessage = (a) =>
  new Canonical()
    .label('cloak/v1/vault-acceptance')
    .uuid(a.userId)
    .u32(a.keyVersion)
    .uuid(a.vaultId)
    .u64(a.logSeq)
    .digest32(a.logHeadHash);

// ---------------------------------------------------------------------------------------------
// Sections (§8) and local state (§15)
// ---------------------------------------------------------------------------------------------

export const sectionContentAd = (vaultId, nodeId, sectionName, vaultKeyVersion) =>
  new Canonical().label('cloak/v1/section-content').uuid(vaultId).uuid(nodeId).text(sectionName).u32(vaultKeyVersion);

/** A section write's signed message (§8.2), over its header. */
export const sectionWriteMessage = (w) =>
  new Canonical()
    .label('cloak/v1/section-write')
    .uuid(w.vaultId)
    .uuid(w.nodeId)
    .text(w.sectionName)
    .u32(w.vaultKeyVersion)
    .u64(w.dataVersion)
    .flag(w.deleted)
    .u64(w.logSeq)
    .digest32(w.logHeadHash)
    .digest32(w.previousWriteHash ?? ZERO32)
    .uuid(w.writerUserId)
    .u32(w.writerKeyVersion)
    .digest32(w.ciphertextHash ?? ZERO32);

/** The digest of a node's live sections, given as leaves (§8.5). */
export const sectionsDigest = (sections) =>
  sha256(Buffer.concat([...sections]
    .sort((a, b) => Buffer.compare(utf8(a.sectionName), utf8(b.sectionName)))
    .map((s) => Buffer.concat([strBytes(s.sectionName), u64(s.dataVersion), s.writeHash]))));

export const nodeDeletionMessage = (d) =>
  new Canonical()
    .label('cloak/v1/node-deletion')
    .uuid(d.vaultId)
    .uuid(d.nodeId)
    .u64(d.logSeq)
    .digest32(d.logHeadHash)
    .digest32(d.sectionsDigest)
    .uuid(d.writerUserId)
    .u32(d.writerKeyVersion);

export const localRecordKeyOf = (localStateKey, userId) => hkdf(localStateKey, uuidBytes(userId), utf8('cloak/v1/local-state'));
export const localRecordAd = (recordName) => new Canonical().label('cloak/v1/local-state').text(recordName);
