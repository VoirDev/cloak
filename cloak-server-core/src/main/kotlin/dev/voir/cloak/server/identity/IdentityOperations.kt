package dev.voir.cloak.server.identity

import dev.voir.cloak.server.access.StatementDeadline
import dev.voir.cloak.server.access.Validation
import dev.voir.cloak.server.error.CloakErrorCode
import dev.voir.cloak.server.error.CloakException
import dev.voir.cloak.server.identity.domain.DeleteIdentityCommand
import dev.voir.cloak.server.identity.domain.HostUserId
import dev.voir.cloak.server.identity.domain.Identity
import dev.voir.cloak.server.identity.domain.KeyStatement
import dev.voir.cloak.server.identity.domain.PublicKeys
import dev.voir.cloak.server.identity.domain.RegisterIdentityCommand
import dev.voir.cloak.server.identity.domain.ReplaceKeysCommand
import dev.voir.cloak.server.identity.domain.UpdateCredentialsCommand
import dev.voir.cloak.server.identity.domain.UserId
import dev.voir.cloak.server.identity.domain.UserKeys
import dev.voir.cloak.server.identity.domain.UserKeysBatch
import dev.voir.cloak.server.identity.persistence.Account
import dev.voir.cloak.server.identity.persistence.IdentityLock
import dev.voir.cloak.server.identity.persistence.IdentityRepository
import dev.voir.cloak.server.meta.Limits
import dev.voir.cloak.server.persistence.CloakContext
import dev.voir.cloak.server.protocol.BlobRules
import dev.voir.cloak.server.protocol.Messages
import dev.voir.cloak.server.vault.domain.OwnedVault
import dev.voir.cloak.server.vault.domain.Role
import dev.voir.cloak.server.vault.persistence.MemberRepository
import dev.voir.cloak.server.vault.persistence.MemberRow
import dev.voir.cloak.server.vault.persistence.VaultRepository
import kotlin.uuid.toJavaUuid
import org.slf4j.LoggerFactory

/** The caller's own identity, other users' key versions, and the host's erasure of a user. */
public class IdentityOperations internal constructor(
    /** Runs each operation in its transaction. */
    private val context: CloakContext,
) {
    /**
     * Returns the caller's identity, so a client can unlock locally.
     *
     * @param caller Authenticated user.
     * @return The identity at its current key version.
     * @throws CloakException `identity_required` when the caller has not registered.
     */
    public fun get(caller: UserId): Identity =
        context.operation("getIdentity") {
            asCaller(caller) { IdentityRepository.find(caller) ?: throw CloakException.identityRequired() }
        }

    /**
     * Registers the caller's identity at key version 1 (`PROTOCOL.md` §12.1). The user id is the
     * one derived from [caller] (§5.0), and the host id is kept beside it.
     *
     * @param caller Authenticated user, by the host's id.
     * @param command Public keys, the self-signed statement, KDF parameters and both bundles.
     * @return The stored identity.
     * @throws CloakException `already_exists` when the caller or the signing key is registered,
     *   `identity_deleted` when the caller's identity was deleted, which never registers again,
     *   `bad_signature` when the statement does not verify, `validation_failed` for malformed values.
     */
    public fun register(caller: HostUserId, command: RegisterIdentityCommand): Identity = context.operation("registerIdentity") {
        val userId = caller.userId
        Validation.require(command.cryptoSuite == IdentityRules.CRYPTO_SUITE, "/cryptoSuite", "enum", "Must be ${IdentityRules.CRYPTO_SUITE}.")
        val keys = PublicKeys(
            userId = userId,
            keyVersion = 1,
            cryptoSuite = command.cryptoSuite,
            encryptionPublicKey = command.encryptionPublicKey,
            signingPublicKey = command.signingPublicKey,
            recoverySigningPublicKey = command.recoverySigningPublicKey,
        )
        IdentityRules.checkKeys(keys, "")
        BlobRules.signature(command.signature, "/signature")
        IdentityRules.checkKdf(command.kdf, "/kdf")
        BlobRules.bundle(command.privateKeyBundle, keys.keyVersion, "/privateKeyBundle")
        BlobRules.bundle(command.recoveryKeyBundle, keys.keyVersion, "/recoveryKeyBundle")
        IdentityRules.requireSignature(keys.signingPublicKey, Messages.keyStatement(keys, null), command.signature, "/signature")
        withoutCaller {
            refuseRegistered(userId)
            IdentityRules.requireFreshSigningKey(keys.signingPublicKey)
            val now = context.clock.now()
            // The primary key decides between racing registrations, and keeps a deleted user id from
            // registering again: the memberships a host erasure left would pass to its new holder.
            if (!IdentityRepository.insertIdentity(caller, command.kdf, command.privateKeyBundle, command.recoveryKeyBundle, now)) {
                refuseRegistered(userId)
                error("The caller's identity was neither stored nor found")
            }
            if (!IdentityRepository.insertStatement(KeyStatement(keys, null, command.signature, null, now))) {
                throw IdentityRules.signingKeyTaken()
            }
            checkNotNull(IdentityRepository.find(userId))
        }
    }

    /** Refuses a user who has an identity, or had one. */
    private fun refuseRegistered(userId: UserId) {
        val account = IdentityRepository.account(userId) ?: return
        if (account.deleted) throw CloakException.identityDeleted()
        throw CloakException(CloakErrorCode.ALREADY_EXISTS, "You already have an identity.")
    }

    /**
     * Replaces the private key bundle and KDF parameters after a password change or a recovery
     * (`PROTOCOL.md` §5.5). Keys and the recovery key do not change. The change is signed with the
     * caller's current signing key, so someone holding only the host's session cannot replace the bundle
     * and lock the user out.
     *
     * @param caller The user making the request.
     * @param command Key version that signs, expected credentials version, KDF parameters, bundle and
     *   signature.
     * @return The updated identity, at the next credentials version.
     * @throws CloakException `identity_version_conflict` when another device replaced the keys,
     *   `credentials_version_conflict` when one changed the credentials first, `bad_signature` when
     *   the statement does not verify with the current keys, `validation_failed` for malformed values.
     */
    public fun updateCredentials(caller: UserId, command: UpdateCredentialsCommand): Identity = context.operation("updateCredentials") {
        IdentityRules.checkKeyVersion(command.keyVersion, "/keyVersion")
        Validation.require(command.expectedCredentialsVersion >= 1, "/expectedCredentialsVersion", "minimum", "Must be at least 1.")
        IdentityRules.checkKdf(command.kdf, "/kdf")
        BlobRules.bundle(command.privateKeyBundle, command.keyVersion, "/privateKeyBundle")
        BlobRules.signature(command.signature, "/signature")
        asSigner(caller, IdentityLock.EXCLUSIVE) { account ->
            requireVersions(account, command.keyVersion, command.expectedCredentialsVersion)
            val next = account.credentialsVersion + 1
            val message = Messages.credentials(account.userId, command.keyVersion, next, command.privateKeyBundle, command.kdf)
            IdentityRules.requireSignature(currentKeys(account).signingPublicKey, message, command.signature, "/signature")
            IdentityRepository.updateCredentials(account.userId, next, command.kdf, command.privateKeyBundle, context.clock.now())
            stored(account.userId)
        }
    }

    /**
     * Replaces the caller's keys (`PROTOCOL.md` §5.6): from then on everything signed with the earlier
     * ones is refused, in every vault. Whoever held the old keys may still read through a session of the
     * user at the host, so Cloak runs [endOtherSessions] once, after the new keys are stored. When it
     * throws, the keys stay replaced and the error is logged: trying again is the host's part.
     *
     * @param caller The user making the request.
     * @param command The new keys, the two signatures of their statement, the signed replacement and the
     *   new bundles.
     * @param endOtherSessions Ends every session of the user at the host but the one that makes this
     *   request. What it throws is logged, so name nobody there.
     * @return The identity at its new key version.
     * @throws CloakException `identity_version_conflict` when another device replaced the keys first,
     *   `already_exists` when the signing key belongs to another key version, `bad_signature`, or
     *   `validation_failed`, also for a `notAfter` that passed and a version past the limit.
     */
    public fun replaceKeys(caller: UserId, command: ReplaceKeysCommand, endOtherSessions: Runnable): Identity = context.operation("replaceKeys") {
        KeyReplacer.checkFormat(caller, command)
        val replaced = asSigner(caller, IdentityLock.EXCLUSIVE) { account ->
            KeyReplacer.replace(account, command, context.clock.now())
            stored(account.userId)
        }
        try {
            endOtherSessions.run()
        } catch (failure: Exception) {
            logger.error("The host did not end the other sessions of a user who replaced their keys, and has to try again itself", failure)
        }
        replaced
    }

    /**
     * Deletes the caller's identity, and with it the vaults they still own (`PROTOCOL.md` §5.7).
     *
     * @param caller The user making the request.
     * @param command The statement, signed with the current signing key and the recovery signing key.
     * @throws CloakException `identity_in_vaults` while they own a vault with another member who is not
     *   deleted, or are a member of someone else's they accepted, `identity_version_conflict`,
     *   `credentials_version_conflict`, `bad_signature`, or `validation_failed`, also for a `notAfter` that
     *   passed.
     */
    public fun delete(caller: UserId, command: DeleteIdentityCommand) {
        context.operation("deleteIdentity") {
            IdentityRules.checkKeyVersion(command.keyVersion, "/keyVersion")
            Validation.require(command.credentialsVersion >= 1, "/credentialsVersion", "minimum", "Must be at least 1.")
            BlobRules.signature(command.signature, "/signature")
            BlobRules.signature(command.recoverySignature, "/recoverySignature")
            asSigner(caller, IdentityLock.EXCLUSIVE) { account ->
                requireVersions(account, command.keyVersion, command.credentialsVersion)
                val now = context.clock.now()
                StatementDeadline.check(command.notAfter, now, "/notAfter")
                val keys = currentKeys(account)
                val message = Messages.identityDeletion(account.userId, command.keyVersion, command.credentialsVersion, command.notAfter)
                IdentityRules.requireSignature(keys.signingPublicKey, message, command.signature, "/signature")
                IdentityRules.requireSignature(keys.recoverySigningPublicKey, message, command.recoverySignature, "/recoverySignature")
                IdentityEnd(account.userId).byUser(now)
            }
        }
    }

    /** Refuses a statement made for other versions than the caller's current ones. */
    private fun requireVersions(account: Account, keyVersion: Int, credentialsVersion: Int) {
        if (keyVersion != account.keyVersion) throw CloakException.keysReplaced(account.keyVersion)
        if (credentialsVersion != account.credentialsVersion) throw IdentityRules.credentialsChanged(account.credentialsVersion)
    }

    /** The caller's current public keys. */
    private fun currentKeys(account: Account): PublicKeys =
        checkNotNull(IdentityRepository.findKeys(account.userId, account.keyVersion)) { "The current key version is missing" }

    /** An identity that was just stored. */
    private fun stored(userId: UserId): Identity = checkNotNull(IdentityRepository.find(userId)) { "The stored identity is missing" }

    /**
     * Erases a user's identity on the host's word (`PROTOCOL.md` §5.7): for a person who cannot or will
     * not delete it, such as on an erasure request. Put it behind your own authorization; it needs no
     * signature and cannot be undone. Erasing a user who never registered, or is deleted, changes
     * nothing.
     *
     * The vaults they own stay, and nobody can hand them over any more: have the user do that first, and
     * erase those that are to go with `VaultOperations.erase`.
     *
     * @param user The user, by the host's id.
     * @return The vaults they own that are not erased; the same call returns what is left later. One they
     *   deleted is among them while its log stays with nobody to read it.
     */
    public fun erase(user: HostUserId): List<OwnedVault> = context.operation("eraseIdentity") {
        withoutCaller {
            val account = IdentityRepository.account(user.userId, IdentityLock.EXCLUSIVE)
            if (account != null && !account.deleted) IdentityEnd(user.userId).byHost(context.clock.now())
            ownedVaults(user.userId)
        }
    }

    /** The vaults a user owns, but for deleted ones whose log others may still read. */
    private fun ownedVaults(userId: UserId): List<OwnedVault> {
        val owned = MemberRepository.ofUser(userId).filter { it.membership.role == Role.OWNER }.map(MemberRow::vaultId)
        val shared = MemberRepository.withOtherLivingMembers(userId)
        return VaultRepository.find(owned).values
            .filter { !it.isDeleted || it.id !in shared }
            .map { OwnedVault(it.id.value.toJavaUuid(), it.id in shared) }
    }

    /**
     * Refuses a deleted caller before an adapter reads the request, so a deleted user's every request
     * answers the same; the operations check again inside their transaction, which is what counts.
     *
     * @param caller Authenticated user.
     * @throws CloakException `identity_deleted` when the caller is deleted.
     */
    public fun requireNotDeleted(caller: UserId) {
        if (context.unrecorded { IdentityRepository.account(caller)?.deleted == true }) throw CloakException.identityDeleted()
    }

    /**
     * Returns every key version of several users with its statement, oldest first.
     *
     * @param caller Authenticated user.
     * @param userIds 1 to 100 distinct users.
     * @return Key versions of users with an identity, deleted ones marked, and the ids of the others.
     */
    public fun userKeys(caller: UserId, userIds: List<UserId>): UserKeysBatch = context.operation("batchGetUserKeys") {
        Validation.size(userIds, 1..Limits.MAX_BATCH_SIZE, "/userIds")
        Validation.unique(userIds, "/userIds") { it }
        asCaller(caller) {
            val found = IdentityRepository.statements(userIds)
            val hostIds = IdentityRepository.hostUserIds(found.keys)
            UserKeysBatch(
                items = userIds.mapNotNull { id -> found[id]?.let { UserKeys(id, hostIds[id], hostIds[id] == null, it) } },
                missingUserIds = userIds.filterNot(found::containsKey),
            )
        }
    }

    /** Where a failure of the host is logged. */
    private companion object {
        /** Its logger. */
        val logger = LoggerFactory.getLogger(IdentityOperations::class.java)
    }
}
