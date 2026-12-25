export {
  CloakCryptoError,
  isCloakCryptoError,
  type CloakCryptoErrorCode,
  type PasswordHasher,
  type Role,
  type VaultKind,
} from '@voirdev/cloak-crypto';

export type { DeletionProgress } from './account/deleteAccount.ts';
export type { PreparedCredentials, PreparedRecovery } from './account/PreparedCredentials.ts';
export type { CloakHttpOptions } from './api/transport.ts';
export {
  createCloakClient,
  type CloakClient,
  type CloakClientOptions,
  type IdentityStatus,
  type KeyReplacementOptions,
  type RememberSecretKeyOption,
} from './CloakClient.ts';
export type { CloakSession, DeleteAccountOptions, OpenedVault } from './CloakSession.ts';

export {
  CloakAccessEndedError,
  type CloakAccessEndedReason,
} from './errors/CloakAccessEndedError.ts';
export { CloakAccountNotEmptyError } from './errors/CloakAccountNotEmptyError.ts';
export { CloakAlreadyMemberError } from './errors/CloakAlreadyMemberError.ts';
export {
  CloakApiError,
  isCloakApiError,
  type CloakApiErrorCode,
  type CloakFieldError,
} from './errors/CloakApiError.ts';
export { CloakConflictError, type SectionConflict } from './errors/CloakConflictError.ts';
export type { CloakErrorKind } from './errors/CloakErrorKind.ts';
export { CloakFingerprintMismatchError } from './errors/CloakFingerprintMismatchError.ts';
export { CloakFingerprintRequiredError } from './errors/CloakFingerprintRequiredError.ts';
export { CloakInputError } from './errors/CloakInputError.ts';
export { CloakInvitationEndedError } from './errors/CloakInvitationEndedError.ts';
export { CloakKeyChangedError } from './errors/CloakKeyChangedError.ts';
export { CloakKeyUnavailableError } from './errors/CloakKeyUnavailableError.ts';
export { CloakMembersChangedError } from './errors/CloakMembersChangedError.ts';
export { CloakNodeEndedError } from './errors/CloakNodeEndedError.ts';
export { CloakNodeExistsError } from './errors/CloakNodeExistsError.ts';
export { CloakNotAcceptedError } from './errors/CloakNotAcceptedError.ts';
export { CloakNotAMemberError } from './errors/CloakNotAMemberError.ts';
export { CloakPasswordWorkerError } from './errors/CloakPasswordWorkerError.ts';
export { CloakSecretKeyMissingError } from './errors/CloakSecretKeyMissingError.ts';
export {
  CloakSectionError,
  type CloakSectionErrorReason,
  type SectionRefusal,
} from './errors/CloakSectionError.ts';
export {
  CloakSessionClosedError,
  type CloakSessionClosedReason,
} from './errors/CloakSessionClosedError.ts';
export { CloakSessionOutdatedError } from './errors/CloakSessionOutdatedError.ts';
export { CloakUnlockError, type CloakUnlockErrorReason } from './errors/CloakUnlockError.ts';
export { CloakVaultLogError, type CloakVaultLogErrorReason } from './errors/CloakVaultLogError.ts';

export { newNodeId, newVaultId } from './ids.ts';
export {
  createWorkerPasswordHasher,
  type PasswordWorker,
} from './kdf/createWorkerPasswordHasher.ts';
export type { NewNode, NewSections } from './nodes/createNodes.ts';
export type { DeleteNodeOptions } from './nodes/deleteNode.ts';
export type { NodeEnd } from './nodes/NodeEnd.ts';
export type { NodeAddress } from './nodes/NodeAddress.ts';
export type { DecryptedNode } from './nodes/readNode.ts';
export type { DecryptedSection, WrittenSection } from './sections/DecryptedSection.ts';
export type { EndedNode, SectionChanges, VaultContents } from './sections/readVault.ts';
export type { ChangeBasis, SectionChange, WriteSectionOptions } from './sections/writeSections.ts';
export { createMemoryStorage, type CloakStorage } from './storage/CloakStorage.ts';
export {
  createIndexedDbStorage,
  type IndexedDbStorageOptions,
} from './storage/indexedDbStorage.ts';
export type {
  HistoryEntry,
  HistoryOptions,
  HistorySection,
  VaultChange,
  VaultHistory,
} from './vaults/history.ts';
export type { ListVaultsOptions, Page, VaultSummary } from './vaults/listVaults.ts';
export type { MemberRole } from './vaults/members.ts';
export type { RemovalResult } from './vaults/removeMembers.ts';
export type { UnfinishedWork, VaultNeed } from './vaults/unfinishedWork.ts';
export type { VaultInviter, VaultMember, VerifiedVault } from './vaults/VerifiedVault.ts';
