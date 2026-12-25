package dev.voir.cloak.server.identity.persistence

import dev.voir.cloak.server.identity.domain.HostUserId
import dev.voir.cloak.server.identity.domain.Identity
import dev.voir.cloak.server.identity.domain.KdfParams
import dev.voir.cloak.server.identity.domain.KeyStatement
import dev.voir.cloak.server.identity.domain.PublicKeys
import dev.voir.cloak.server.identity.domain.UserId
import dev.voir.cloak.server.persistence.inChunks
import dev.voir.cloak.server.persistence.toByteString
import kotlinx.io.bytestring.ByteString
import org.jetbrains.exposed.v1.core.ResultRow
import org.jetbrains.exposed.v1.core.SortOrder
import org.jetbrains.exposed.v1.core.and
import org.jetbrains.exposed.v1.core.eq
import org.jetbrains.exposed.v1.core.greater
import org.jetbrains.exposed.v1.core.inList
import org.jetbrains.exposed.v1.core.isNull
import org.jetbrains.exposed.v1.core.plus
import org.jetbrains.exposed.v1.core.statements.UpdateBuilder
import org.jetbrains.exposed.v1.core.vendors.ForUpdateOption
import org.jetbrains.exposed.v1.jdbc.insertIgnore
import org.jetbrains.exposed.v1.jdbc.select
import org.jetbrains.exposed.v1.jdbc.selectAll
import org.jetbrains.exposed.v1.jdbc.update
import kotlin.time.Instant

/**
 * Reads and writes `cloak.identities` and `cloak.identity_keys`. Every function runs inside the
 * caller's transaction.
 */
internal object IdentityRepository {
    /**
     * Loads an identity with its current key version.
     *
     * @param userId Owner.
     * @return The identity, or `null` when the user has not registered or is deleted.
     */
    fun find(userId: UserId): Identity? {
        val row = IdentitiesTable.selectAll().where { IdentitiesTable.userId eq userId.value }.singleOrNull() ?: return null
        if (row[IdentitiesTable.deletedAt] != null) return null
        val keys = checkNotNull(findKeys(userId, row[IdentitiesTable.keyVersion])) { "Current key version is missing" }
        return Identity(
            hostUserId = HostUserId.of(checkNotNull(row[IdentitiesTable.hostUserId])),
            keys = keys,
            kdf = KdfParams(
                salt = checkNotNull(row[IdentitiesTable.kdfSalt]).toByteString(),
                memoryKib = checkNotNull(row[IdentitiesTable.kdfMemoryKib]),
                iterations = checkNotNull(row[IdentitiesTable.kdfIterations]),
                parallelism = checkNotNull(row[IdentitiesTable.kdfParallelism]),
            ),
            privateKeyBundle = checkNotNull(row[IdentitiesTable.privateKeyBundle]).toByteString(),
            recoveryKeyBundle = checkNotNull(row[IdentitiesTable.recoveryKeyBundle]).toByteString(),
            credentialsVersion = row[IdentitiesTable.credentialsVersion],
            createdAt = row[IdentitiesTable.createdAt],
            updatedAt = row[IdentitiesTable.updatedAt],
        )
    }

    /**
     * Reads accounts, deleted ones included.
     *
     * @param userIds Users.
     * @param lock How to lock their rows, in id order, for the rest of the transaction; `null` to only
     *   read them.
     * @return The accounts by user, as they are once locked; users who never registered are absent.
     */
    fun accounts(userIds: Collection<UserId>, lock: IdentityLock? = null): Map<UserId, Account> =
        userIds.distinct().sortedBy(UserId::value).inChunks { chunk ->
            val query = IdentitiesTable
                .select(
                    IdentitiesTable.userId,
                    IdentitiesTable.keyVersion,
                    IdentitiesTable.credentialsVersion,
                    IdentitiesTable.deletedAt,
                )
                .where { IdentitiesTable.userId inList chunk.map(UserId::value) }
                .orderBy(IdentitiesTable.userId)
            when (lock) {
                null -> query
                IdentityLock.SHARED -> query.forUpdate(ForUpdateOption.PostgreSQL.ForKeyShare)
                IdentityLock.EXCLUSIVE -> query.forUpdate(ForUpdateOption.PostgreSQL.ForUpdate())
            }.map { it.toAccount() }
        }.associateBy(Account::userId)

    /**
     * Reads one account.
     *
     * @param userId The user.
     * @param lock How to lock its row; `null` to only read it.
     * @return The account, also when it is deleted; `null` for a user who never registered.
     */
    fun account(userId: UserId, lock: IdentityLock? = null): Account? = accounts(listOf(userId), lock)[userId]

    /**
     * Loads named key versions.
     *
     * @param versions Users with a key version each.
     * @return The keys of those that exist.
     */
    fun keys(versions: Collection<Pair<UserId, Int>>): Map<Pair<UserId, Int>, PublicKeys> =
        versions.distinct().inChunks { chunk ->
            IdentityKeysTable.selectAll()
                .where { (IdentityKeysTable.userId to IdentityKeysTable.keyVersion) inList chunk.map { it.first.value to it.second } }
                .map { it.toPublicKeys() }
        }.associateBy { it.userId to it.keyVersion }

    /**
     * Loads one key version.
     *
     * @param userId Owner.
     * @param keyVersion Key version.
     * @return The keys, or `null` when the version does not exist.
     */
    fun findKeys(userId: UserId, keyVersion: Int): PublicKeys? =
        IdentityKeysTable.selectAll()
            .where { (IdentityKeysTable.userId eq userId.value) and (IdentityKeysTable.keyVersion eq keyVersion) }
            .singleOrNull()
            ?.toPublicKeys()

    /**
     * Loads every key version of several users, oldest first, in one query.
     *
     * @param userIds Users.
     * @return Statements by user; users without an identity are absent.
     */
    fun statements(userIds: Collection<UserId>): Map<UserId, List<KeyStatement>> {
        if (userIds.isEmpty()) return emptyMap()
        return IdentityKeysTable.selectAll()
            .where { IdentityKeysTable.userId inList userIds.map(UserId::value) }
            .orderBy(IdentityKeysTable.userId to SortOrder.ASC, IdentityKeysTable.keyVersion to SortOrder.ASC)
            .map { it.toStatement() }
            .groupBy { it.keys.userId }
    }

    /**
     * Returns users' host user ids.
     *
     * @param userIds Users.
     * @return Host user id by user, `null` for a deleted one; users without an identity are absent.
     */
    fun hostUserIds(userIds: Collection<UserId>): Map<UserId, HostUserId?> {
        if (userIds.isEmpty()) return emptyMap()
        return IdentitiesTable.select(IdentitiesTable.userId, IdentitiesTable.hostUserId)
            .where { IdentitiesTable.userId inList userIds.map(UserId::value) }
            .associate { UserId(it[IdentitiesTable.userId]) to it[IdentitiesTable.hostUserId]?.let(HostUserId::of) }
    }

    /**
     * Turns an identity into a tombstone (`PROTOCOL.md` §5.7): erases its host user id, KDF
     * parameters and both bundles. Its key versions stay. Lock it exclusively first; a
     * tombstone stays as it is.
     *
     * @param userId User.
     * @param now Deletion instant.
     */
    fun tombstone(userId: UserId, now: Instant) {
        IdentitiesTable.update(where = { (IdentitiesTable.userId eq userId.value) and IdentitiesTable.deletedAt.isNull() }) {
            it[hostUserId] = null
            it[kdfSalt] = null
            it[kdfMemoryKib] = null
            it[kdfIterations] = null
            it[kdfParallelism] = null
            it[privateKeyBundle] = null
            it[recoveryKeyBundle] = null
            it[updatedAt] = now
            it[deletedAt] = now
        }
    }

    /**
     * Tells whether any user's key version already uses a signing key.
     *
     * @param signingPublicKey Raw Ed25519 public key.
     * @return Whether the key is taken.
     */
    fun isSigningKeyTaken(signingPublicKey: ByteString): Boolean =
        !IdentityKeysTable.select(IdentityKeysTable.userId)
            .where { IdentityKeysTable.signingPublicKey eq signingPublicKey.toByteArray() }
            .empty()

    /**
     * Stores a new identity at key version 1 unless its user id has a row, live or deleted; insert
     * its statement right after. The primary key decides, so two registrations racing cannot both
     * succeed, and a tombstone's user id never registers again.
     *
     * @param hostUserId Owner, by the host's id; the user id derives from it.
     * @param kdf Argon2id parameters.
     * @param privateKeyBundle Bundle under the master key.
     * @param recoveryKeyBundle Bundle under the recovery key.
     * @param now Registration instant.
     * @return Whether the identity was stored; `false` when the user id already has a row.
     */
    fun insertIdentity(hostUserId: HostUserId, kdf: KdfParams, privateKeyBundle: ByteString, recoveryKeyBundle: ByteString, now: Instant): Boolean =
        IdentitiesTable.insertIgnore {
            it[IdentitiesTable.userId] = hostUserId.userId.value
            it[IdentitiesTable.hostUserId] = hostUserId.value
            it[keyVersion] = 1
            it[kdfSalt] = kdf.salt.toByteArray()
            it[kdfMemoryKib] = kdf.memoryKib
            it[kdfIterations] = kdf.iterations
            it[kdfParallelism] = kdf.parallelism
            it[IdentitiesTable.privateKeyBundle] = privateKeyBundle.toByteArray()
            it[IdentitiesTable.recoveryKeyBundle] = recoveryKeyBundle.toByteArray()
            it[credentialsVersion] = 1
            it[createdAt] = now
            it[updatedAt] = now
        }.insertedCount == 1

    /**
     * Stores a key version with its statement unless another key version uses its signing key.
     * The unique constraint `uq_identity_keys__signing_public_key` decides, so of two requests
     * racing for one signing key past [isSigningKeyTaken] only one stores it. It is the only
     * conflict there can be: the version follows a row this transaction inserted or advanced
     * ([insertIdentity], [advanceKeys]), so its primary key is free.
     *
     * @param statement The verified statement.
     * @return Whether it was stored; `false` when its signing key is taken.
     */
    fun insertStatement(statement: KeyStatement): Boolean {
        val keys = statement.keys
        return IdentityKeysTable.insertIgnore {
            it[userId] = keys.userId.value
            it[keyVersion] = keys.keyVersion
            it[cryptoSuite] = keys.cryptoSuite.toShort()
            it[encryptionPublicKey] = keys.encryptionPublicKey.toByteArray()
            it[signingPublicKey] = keys.signingPublicKey.toByteArray()
            it[recoverySigningPublicKey] = keys.recoverySigningPublicKey.toByteArray()
            it[previousKeysDigest] = statement.previousKeysDigest?.toByteArray()
            it[signature] = statement.signature.toByteArray()
            it[recoverySignature] = statement.recoverySignature?.toByteArray()
            it[createdAt] = statement.createdAt
        }.insertedCount == 1
    }

    /**
     * Replaces the private key bundle and KDF parameters. Lock the identity exclusively first.
     *
     * @param userId Owner.
     * @param credentialsVersion The new credentials version.
     * @param kdf New KDF parameters.
     * @param privateKeyBundle New bundle.
     * @param now Update instant.
     */
    fun updateCredentials(userId: UserId, credentialsVersion: Int, kdf: KdfParams, privateKeyBundle: ByteString, now: Instant) {
        IdentitiesTable.update(where = { IdentitiesTable.userId eq userId.value }) {
            it.setKdf(kdf)
            it[IdentitiesTable.privateKeyBundle] = privateKeyBundle.toByteArray()
            it[IdentitiesTable.credentialsVersion] = credentialsVersion
            it[updatedAt] = now
        }
    }

    /**
     * Moves an identity to its next key version with the new bundles; insert the new statement right
     * after. Lock the identity exclusively first.
     *
     * @param userId Owner.
     * @param keyVersion The new key version.
     * @param kdf New KDF parameters.
     * @param privateKeyBundle New bundle under the master key.
     * @param recoveryKeyBundle New bundle under the recovery key.
     * @param now Update instant.
     */
    fun advanceKeys(userId: UserId, keyVersion: Int, kdf: KdfParams, privateKeyBundle: ByteString, recoveryKeyBundle: ByteString, now: Instant) {
        IdentitiesTable.update(where = { IdentitiesTable.userId eq userId.value }) {
            it[IdentitiesTable.keyVersion] = keyVersion
            it.setKdf(kdf)
            it[IdentitiesTable.privateKeyBundle] = privateKeyBundle.toByteArray()
            it[IdentitiesTable.recoveryKeyBundle] = recoveryKeyBundle.toByteArray()
            // New keys start the credentials over (`PROTOCOL.md` §5.5): every credentials statement
            // names its key version, so none made for the old keys verifies with the new ones.
            it[credentialsVersion] = 1
            it[updatedAt] = now
        }
    }

    /** Sets the KDF columns. */
    private fun UpdateBuilder<*>.setKdf(kdf: KdfParams) {
        this[IdentitiesTable.kdfSalt] = kdf.salt.toByteArray()
        this[IdentitiesTable.kdfMemoryKib] = kdf.memoryKib
        this[IdentitiesTable.kdfIterations] = kdf.iterations
        this[IdentitiesTable.kdfParallelism] = kdf.parallelism
    }

    /** Reads an account. */
    private fun ResultRow.toAccount(): Account =
        Account(
            userId = UserId(this[IdentitiesTable.userId]),
            keyVersion = this[IdentitiesTable.keyVersion],
            credentialsVersion = this[IdentitiesTable.credentialsVersion],
            deleted = this[IdentitiesTable.deletedAt] != null,
        )

    /** Maps the public-key columns. */
    private fun ResultRow.toPublicKeys(): PublicKeys =
        PublicKeys(
            userId = UserId(this[IdentityKeysTable.userId]),
            keyVersion = this[IdentityKeysTable.keyVersion],
            cryptoSuite = this[IdentityKeysTable.cryptoSuite].toInt(),
            encryptionPublicKey = this[IdentityKeysTable.encryptionPublicKey].toByteString(),
            signingPublicKey = this[IdentityKeysTable.signingPublicKey].toByteString(),
            recoverySigningPublicKey = this[IdentityKeysTable.recoverySigningPublicKey].toByteString(),
        )

    /** Maps a full key row. */
    private fun ResultRow.toStatement(): KeyStatement =
        KeyStatement(
            keys = toPublicKeys(),
            previousKeysDigest = this[IdentityKeysTable.previousKeysDigest]?.toByteString(),
            signature = this[IdentityKeysTable.signature].toByteString(),
            recoverySignature = this[IdentityKeysTable.recoverySignature]?.toByteString(),
            createdAt = this[IdentityKeysTable.createdAt],
        )
}
