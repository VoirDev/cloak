package dev.voir.cloak.server.testing

import dev.voir.cloak.server.identity.domain.DeleteIdentityCommand
import dev.voir.cloak.server.identity.domain.HostUserId
import dev.voir.cloak.server.identity.domain.KdfParams
import dev.voir.cloak.server.identity.domain.PublicKeys
import dev.voir.cloak.server.identity.domain.RegisterIdentityCommand
import dev.voir.cloak.server.identity.domain.ReplaceKeysCommand
import dev.voir.cloak.server.identity.domain.UserId
import dev.voir.cloak.server.protocol.BlobRules
import dev.voir.cloak.server.protocol.Messages
import dev.voir.cloak.server.protocol.log.LogFields
import dev.voir.cloak.server.vault.domain.AcceptanceSignature
import dev.voir.cloak.server.vault.domain.VaultId
import kotlinx.io.bytestring.ByteString
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.SecureRandom
import java.security.Signature
import kotlin.uuid.Uuid

/**
 * A client of one user that signs exactly like a real Cloak client. Envelopes, bundles and
 * ciphertext are random blobs of the right shape: the server never opens them.
 *
 * @property hostUserId The user, by the host's id; a random one by default.
 */
public class TestClient private constructor(
    public val hostUserId: HostUserId,
    /** The key pairs of the version this device holds. */
    private var held: HeldKeys,
) {
    /**
     * A new user with fresh keys of version 1.
     *
     * @param hostUserId The user, by the host's id; a random one by default.
     */
    public constructor(hostUserId: HostUserId = HostUserId.of("host-${Uuid.random()}")) : this(hostUserId, HeldKeys(hostUserId.userId, 1))

    /** The user's Cloak id, derived from [hostUserId]. */
    public val id: UserId = hostUserId.userId

    /** The public keys of the version this device holds. */
    public val keys: PublicKeys get() = held.public

    /** Another device of the user with the same keys, which a later [replaceKeys] here leaves as they are. */
    public fun device(): TestClient = TestClient(hostUserId, held)

    /**
     * Makes the next key version (`PROTOCOL.md` §5.6). This device signs with it from here on.
     *
     * @param notAfter Unix time in seconds after which the request is refused.
     * @return The command that stores it, signed with the new signing key and the old recovery key.
     */
    public fun replaceKeys(notAfter: Long): ReplaceKeysCommand {
        val old = held
        held = HeldKeys(id, old.public.keyVersion + 1)
        val statement = Messages.keyStatement(keys, Messages.keysDigest(old.public))
        val bundleBytes = BlobRules.FIRST_BUNDLE_BYTES + 32 * (keys.keyVersion - 1)
        return ReplaceKeysCommand(
            expectedKeyVersion = old.public.keyVersion,
            encryptionPublicKey = keys.encryptionPublicKey,
            signingPublicKey = keys.signingPublicKey,
            recoverySigningPublicKey = keys.recoverySigningPublicKey,
            signature = sign(statement),
            recoverySignature = sign(old.recovery, statement),
            notAfter = notAfter,
            replacementSignature = sign(Messages.keyReplacement(id, keys.keyVersion, Messages.keysDigest(keys), notAfter)),
            kdf = kdf(),
            privateKeyBundle = TestBlobs.blob(bundleBytes),
            recoveryKeyBundle = TestBlobs.blob(bundleBytes),
        )
    }

    /**
     * Signs the deletion of the user's identity (`PROTOCOL.md` §5.7).
     *
     * @param notAfter Unix time in seconds after which the statement is refused.
     * @param credentialsVersion The user's current credentials version.
     * @return The command.
     */
    public fun deleteIdentity(notAfter: Long, credentialsVersion: Int = 1): DeleteIdentityCommand {
        val statement = Messages.identityDeletion(id, keys.keyVersion, credentialsVersion, notAfter)
        return DeleteIdentityCommand(keys.keyVersion, credentialsVersion, notAfter, sign(statement), sign(held.recovery, statement))
    }

    /** Registration of key version 1 with its self-signed statement. */
    public fun registration(): RegisterIdentityCommand =
        RegisterIdentityCommand(
            cryptoSuite = 1,
            encryptionPublicKey = keys.encryptionPublicKey,
            signingPublicKey = keys.signingPublicKey,
            recoverySigningPublicKey = keys.recoverySigningPublicKey,
            signature = sign(Messages.keyStatement(keys, null)),
            kdf = kdf(),
            privateKeyBundle = TestBlobs.blob(BlobRules.FIRST_BUNDLE_BYTES),
            recoveryKeyBundle = TestBlobs.blob(BlobRules.FIRST_BUNDLE_BYTES),
        )

    /**
     * Signs a log entry.
     *
     * @param fields The entry; its author must be this user.
     * @return The signature blob.
     */
    internal fun signEntry(fields: LogFields): ByteString = sign(Messages.logEntry(fields))

    /**
     * Confirms a log entry with the recovery signing key (`PROTOCOL.md` §7.1).
     *
     * @param fields The entry; its author must be this user.
     * @return The confirmation.
     */
    internal fun confirmEntry(fields: LogFields): ByteString = sign(held.recovery, Messages.logEntry(fields))

    /**
     * Signs this user's `vaultAcceptance` (`PROTOCOL.md` §9).
     *
     * @param vaultId The vault to accept.
     * @param logSeq The head they verified.
     * @param logHeadHash `entryHash` of that head.
     * @return The acceptance.
     */
    public fun vaultAcceptance(vaultId: VaultId, logSeq: Long, logHeadHash: ByteString): AcceptanceSignature =
        AcceptanceSignature(logSeq, keys.keyVersion, sign(Messages.vaultAcceptance(id, keys.keyVersion, vaultId, logSeq, logHeadHash)))

    /**
     * Signs a canonical message with the signing key.
     *
     * @param message Canonical message.
     * @return `0x01` followed by the Ed25519 signature.
     */
    public fun sign(message: ByteString): ByteString = sign(held.signing, message)

    /**
     * The key pairs of one key version.
     *
     * @param userId Whose they are.
     * @param keyVersion The version.
     */
    private class HeldKeys(userId: UserId, keyVersion: Int) {
        /** Signing key pair. */
        val signing: KeyPair = newKeyPair()

        /** Recovery signing key pair. */
        val recovery: KeyPair = newKeyPair()

        /**
         * The public keys, with a real X25519 encryption key: the server never seals to it, but
         * refuses one nothing could be sealed to (`PROTOCOL.md` §5.1).
         */
        val public: PublicKeys = PublicKeys(
            userId = userId,
            keyVersion = keyVersion,
            cryptoSuite = 1,
            encryptionPublicKey = raw(KeyPairGenerator.getInstance("X25519").generateKeyPair()),
            signingPublicKey = raw(signing),
            recoverySigningPublicKey = raw(recovery),
        )
    }

    /** Helpers shared by every client. */
    private companion object {
        /** Source of fresh keys. */
        val RANDOM = SecureRandom()

        /** A fresh Ed25519 key pair. */
        fun newKeyPair(): KeyPair = KeyPairGenerator.getInstance("Ed25519").apply { initialize(255, RANDOM) }.generateKeyPair()

        /** Raw 32-byte Ed25519 public key: the last 32 bytes of the X.509 encoding. */
        fun raw(pair: KeyPair): ByteString = ByteString(pair.public.encoded.takeLast(32).toByteArray())

        /** KDF parameters of a valid shape. */
        fun kdf(): KdfParams = KdfParams(salt = TestBlobs.random(16), memoryKib = 65_536, iterations = 3, parallelism = 1)

        /** Signs [message] with [pair]. */
        fun sign(pair: KeyPair, message: ByteString): ByteString {
            val signature = Signature.getInstance("Ed25519").run {
                initSign(pair.private)
                update(message.toByteArray())
                sign()
            }
            return ByteString(byteArrayOf(1) + signature)
        }
    }
}
