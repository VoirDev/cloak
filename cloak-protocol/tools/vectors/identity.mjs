// identity.json: ids, keys, key statements and everything a user signs about themselves
// (PROTOCOL.md §5, §9).

import { assert, fixture, fromHex } from '../reference/bytes.mjs';
import { SMALL_ORDER, X25519_SMALL_ORDER, checkEncryptionKey, checkSigningKey, signBlob, strictVerify } from '../reference/curves.mjs';
import {
  USER_NAMESPACE, credentialsMessage, identityDeletionMessage, keyReplacementMessage, keyStatementMessage, keysDigest, userIdOf,
  vaultAcceptanceMessage,
} from '../reference/messages.mjs';
import { encoded, identityJson, messageJson } from './json.mjs';
import { SHARED_VAULT_ID, alice, alice2, bob, directory, published } from './people.mjs';
import { sharedVault } from './scenarios.mjs';
import { encryptionKeyVectors } from './signatures.mjs';

const NOT_AFTER = 1_793_000_000;

function statement(id, previous, { signer = id, recoverySeed = previous?.recoverySigningSeed } = {}) {
  const message = keyStatementMessage(id, previous && keysDigest(previous));
  return {
    userId: id.userId,
    keyVersion: id.keyVersion,
    keysDigest: keysDigest(id),
    previousKeysDigest: previous && keysDigest(previous),
    ...messageJson(message),
    signature: signBlob(signer.signingSeed, message.bytes()),
    recoverySignature: recoverySeed && signBlob(recoverySeed, message.bytes()),
  };
}

/** Whether a statement makes `id` the version after `previous`, or the first one (§5.2). */
function provesVersion(s, id, previous) {
  if (id.keyVersion !== (previous?.keyVersion ?? 0) + 1 || (s.recoverySignature !== undefined) !== (previous !== undefined)) return false;
  if (checkEncryptionKey(id.encryptionPublicKey) !== null) return false;
  if ([id.signingPublicKey, id.recoverySigningPublicKey].some((key) => checkSigningKey(key) !== null)) return false;
  const message = keyStatementMessage(id, previous && keysDigest(previous)).bytes();
  return strictVerify(id.signingPublicKey, message, s.signature) === null &&
    (previous === undefined || strictVerify(previous.recoverySigningPublicKey, message, s.recoverySignature) === null);
}

function statements() {
  const valid = published.map((id) => {
    const previous = directory(id.userId, id.keyVersion - 1);
    const s = statement(id, previous);
    assert(provesVersion(s, id, previous), `statement ${id.name}`);
    return s;
  });
  const negatives = [
    ['signed-by-another-key', statement(alice, undefined, { signer: bob }), alice],
    ['recovery-signature-by-the-new-recovery-key', statement(alice2, alice, { recoverySeed: alice2.recoverySigningSeed }), alice2, alice],
    ['recovery-signature-by-the-old-signing-key', statement(alice2, alice, { recoverySeed: alice.signingSeed }), alice2, alice],
    ['no-recovery-signature', { ...statement(alice2, alice), recoverySignature: undefined }, alice2, alice],
    ['first-version-with-a-recovery-signature', statement(alice, undefined, { recoverySeed: alice.recoverySigningSeed }), alice],
    ['follows-another-version', statement(alice2, bob), alice2, alice],
  ].map(([name, s, id, previous]) => {
    assert(!provesVersion(s, id, previous), `statement ${name}`);
    return { name, identity: id.name, previous: previous?.name, statement: s, reason: 'bad_statement' };
  });
  // Each key of a version must be usable (§5.1), however well the statement is signed.
  const unusable = [
    ['encryptionPublicKey', X25519_SMALL_ORDER[3]],
    ['signingPublicKey', SMALL_ORDER[4]],
    ['recoverySigningPublicKey', SMALL_ORDER[4]],
  ].map(([field, point]) => {
    const changedKeys = { [field]: fromHex(point) };
    const id = { ...alice, ...changedKeys };
    const s = statement(id, undefined);
    assert(!provesVersion(s, id, undefined), `statement of an unusable ${field}`);
    return { name: `unusable-${field}`, identity: alice.name, changedKeys, statement: s, reason: 'bad_statement' };
  });
  return { statements: valid, statementNegatives: [...negatives, ...unusable] };
}

/** Requests Alice signs with her second key version. */
function signedRequests() {
  const by = { userId: alice.userId, keyVersion: 2 };
  const signed = (message, ...seeds) => ({ ...messageJson(message), ...Object.fromEntries(seeds.map(([name, seed]) => [name, signBlob(seed, message.bytes())])) });
  const signature = ['signature', alice2.signingSeed];
  const recoverySignature = ['recoverySignature', alice2.recoverySigningSeed];

  const kdf = { salt: fixture('credentials-salt', 16), memoryKib: 65_536, iterations: 3, parallelism: 1 };
  const change = { privateKeyBundle: Buffer.concat([Buffer.of(1), fixture('credentials-bundle', 169)]), credentialsVersion: 3 };
  const deletion = { credentialsVersion: 3, notAfter: NOT_AFTER };
  const head = sharedVault().entries.at(-1);
  const acceptance = { vaultId: SHARED_VAULT_ID, logSeq: head.seq, logHeadHash: head.entryHash };
  const replacement = { keysDigest: keysDigest(alice2), notAfter: NOT_AFTER };
  return {
    signer: by,
    credentials: { ...change, kdf, ...signed(credentialsMessage({ ...by, ...change, ...kdf }), signature) },
    identityDeletion: { ...deletion, ...signed(identityDeletionMessage({ ...by, ...deletion }), signature, recoverySignature) },
    vaultAcceptance: { ...acceptance, ...signed(vaultAcceptanceMessage({ ...by, ...acceptance }), signature) },
    keyReplacement: { ...replacement, ...signed(keyReplacementMessage({ ...by, ...replacement }), signature) },
  };
}

export function identityVectors() {
  return encoded({
    description:
      'Identities (PROTOCOL.md §5). `statements` make every version of `identities` the ones a reader trusts: version 1 is signed by its signing key, ' +
      'version n + 1 also by the recovery signing key of version n; each of `statementNegatives` fails to make `identity`, with ' +
      '`changedKeys` in place of its own where given, follow `previous`. ' +
      '`userIds` derive ids (§5.0); no id derives from `refusedHostUserIds`. `requests` are signed by `signer`: `signature` with the signing key, ' +
      '`recoverySignature` with the recovery signing key (§5.5–§5.7, §9).',
    identities: published.map(identityJson),
    ...statements(),
    encryptionKeys: encryptionKeyVectors(),
    userNamespace: USER_NAMESPACE,
    userIds: [
      'alice', 'user@example.com', '0192f5a4-7c3e-7b1a-9d2e-5f6a7b8c9d0e', '0192F5A4-7C3E-7B1A-9D2E-5F6A7B8C9D0E', 'auth0|64b7f1c2e4', ' padded ',
      'Ünïcødé 用户', 'x'.repeat(255),
    ].map((hostUserId) => ({ hostUserId, userId: userIdOf(hostUserId) })),
    refusedHostUserIds: ['', 'é'.repeat(128), 'a\0b', 'x\uD800', '\uDC00'],
    requests: signedRequests(),
  });
}
