export {
  CloakCryptoError,
  isCloakCryptoError,
  type CloakCryptoErrorCode,
} from './CloakCryptoError.ts';

export { equalBytes, fromBase64Url, randomBytes, toBase64Url } from './primitives/bytes.ts';
export {
  fromRecoveryKeyCode,
  fromSecretKeyCode,
  toRecoveryKeyCode,
  toSecretKeyCode,
} from './primitives/codes.ts';
export { checkSignature, sign, type SignatureRefusal } from './primitives/signatures.ts';

export {
  credentialsMessage,
  identityDeletionMessage,
  type CredentialsChange,
  type IdentityDeletion,
} from './identity/credentials.ts';
export {
  encryptionKeyFor,
  openPrivateKeyBundle,
  openRecoveryKeyBundle,
  sealPrivateKeyBundle,
  wipeIdentitySecrets,
  type IdentitySecrets,
} from './identity/keyBundles.ts';
export { keyReplacementMessage, type KeyReplacement } from './identity/keyReplacement.ts';
export { followKeyChain, type KeyChainResult } from './identity/keyChain.ts';
export { verifyKeyStatement, type KeyStatement } from './identity/keyStatements.ts';
export {
  createIdentity,
  holdsKeys,
  publicKeysOf,
  replaceIdentityKeys,
  type NewKeyVersion,
  type ReplaceIdentityKeysOptions,
} from './identity/keyVersions.ts';
export { deriveLocalRecordKey, openLocalRecord, sealLocalRecord } from './identity/localState.ts';
export {
  DEFAULT_KDF_COST,
  deriveMasterKey,
  derivePasswordKey,
  requireKdfParams,
  type DeriveMasterKeyOptions,
  type KdfParams,
  type PasswordHasher,
} from './identity/masterKey.ts';
export { fingerprint, keysDigest, sameKeys, type PublicKeys } from './identity/publicKeys.ts';
export { deriveRecoverySigningKey, type RecoverySigningKey } from './identity/recoveryKey.ts';
export { cloakUserId } from './identity/userIds.ts';

export { vaultAcceptanceMessage, type VaultAcceptance } from './vault/acceptances.ts';
export {
  checkpointRoot,
  compareSections,
  openCheckpoint,
  type CheckpointContents,
  type CheckpointLeaf,
} from './vault/checkpoints.ts';
export { trustedKeys, type CommittedKeys, type KeyTrust } from './vault/keyTrust.ts';
export {
  entryHash,
  manages,
  roleIncludes,
  signLogEntry,
  type LogEntryFields,
  type LogEntryKind,
  type Role,
  type VaultKind,
} from './vault/logEntries.ts';
export type { LogRefusal } from './vault/logRefusal.ts';
export {
  addedBy,
  logHead,
  memberSince,
  membershipAt,
  type CheckpointRecord,
  type LogPoint,
  type Membership,
  type MembershipChange,
  type VaultLogState,
} from './vault/logState.ts';
export {
  createVaultLogReader,
  type LogEntry,
  type ReadVaultLogResult,
  type RefusedLog,
  type VaultLogReader,
  type VaultLogStart,
} from './vault/readVaultLog.ts';
export {
  generateVaultKey,
  isCommittedKey,
  keyCommitment,
  openEnvelope,
  sealEnvelope,
  unwrapPreviousKey,
  wrapPreviousKey,
  type EnvelopeRecipient,
  type KeyLink,
} from './vault/vaultKeys.ts';

export {
  checkBeforeCheckpoint,
  type BeforeCheckpoint,
  type LatestWrite,
  type MarkedSection,
  type NodeEnd,
} from './sections/beforeCheckpoint.ts';
export {
  checkNodeDeletion,
  sectionsDigest,
  signNodeDeletion,
  type NodeDeletion,
  type NodeDeletionCheck,
  type NodeDeletionFields,
  type NodeDeletionOptions,
  type NodeDeletionRefusal,
} from './sections/nodeDeletions.ts';
export {
  encryptSection,
  openSectionContent,
  type ContentCheck,
  type ContentRefusal,
  type SectionAddress,
} from './sections/sectionContent.ts';
export { checkSectionOrder, type OrderedWrite, type SectionMark } from './sections/sectionMarks.ts';
export { isSectionName } from './sections/sectionNames.ts';
export {
  checkSectionStanding,
  type StandingCheck,
  type StandingOptions,
  type StandingRefusal,
} from './sections/sectionStanding.ts';
export {
  headerWriteHash,
  signSectionWrite,
  toSectionHeader,
  writeHash,
  type SectionHeader,
  type SectionHeaderFields,
  type SectionWrite,
  type SectionWriteFields,
} from './sections/sectionWrites.ts';
export {
  judgingCheckpoints,
  type HeadRefusal,
  type JudgingCheckpoints,
  type OpenCheckpoints,
  type SignedAtHead,
} from './sections/signedHead.ts';
