package dev.voir.cloak.server.identity

import dev.voir.cloak.server.access.StatementDeadline
import dev.voir.cloak.server.access.Validation
import dev.voir.cloak.server.error.CloakException
import dev.voir.cloak.server.identity.domain.KeyStatement
import dev.voir.cloak.server.identity.domain.PublicKeys
import dev.voir.cloak.server.identity.domain.ReplaceKeysCommand
import dev.voir.cloak.server.identity.domain.UserId
import dev.voir.cloak.server.identity.persistence.Account
import dev.voir.cloak.server.identity.persistence.IdentityRepository
import dev.voir.cloak.server.meta.Limits
import dev.voir.cloak.server.protocol.BlobRules
import dev.voir.cloak.server.protocol.Messages
import kotlin.time.Instant

/** Replaces a user's keys (`PROTOCOL.md` §5.6). It reads and changes nothing of any vault. */
internal object KeyReplacer {
    /**
     * Checks the form of a replacement, before anything is read.
     *
     * @param caller The user.
     * @param command The replacement.
     */
    fun checkFormat(caller: UserId, command: ReplaceKeysCommand) {
        IdentityRules.checkKeyVersion(command.expectedKeyVersion, "/expectedKeyVersion")
        val keyVersion = command.expectedKeyVersion + 1
        Validation.require(
            keyVersion <= Limits.MAX_KEY_VERSIONS,
            "/expectedKeyVersion",
            "max_key_versions",
            "An identity has at most ${Limits.MAX_KEY_VERSIONS} key versions.",
        )
        IdentityRules.checkKeys(keysOf(caller, command), "")
        BlobRules.signature(command.signature, "/signature")
        BlobRules.signature(command.recoverySignature, "/recoverySignature")
        BlobRules.signature(command.replacementSignature, "/replacementSignature")
        IdentityRules.checkKdf(command.kdf, "/kdf")
        BlobRules.bundle(command.privateKeyBundle, keyVersion, "/privateKeyBundle")
        BlobRules.bundle(command.recoveryKeyBundle, keyVersion, "/recoveryKeyBundle")
    }

    /**
     * Verifies a replacement and stores it. The user's identity is locked exclusively.
     *
     * @param account The user's account.
     * @param command The replacement.
     * @param now The server's time.
     * @throws CloakException `identity_version_conflict` when the keys are at another version,
     *   `validation_failed` for a date out of range, `bad_signature`, or `already_exists` for a signing key
     *   another key version uses.
     */
    fun replace(account: Account, command: ReplaceKeysCommand, now: Instant) {
        if (command.expectedKeyVersion != account.keyVersion) throw CloakException.keysReplaced(account.keyVersion)
        StatementDeadline.check(command.notAfter, now, "/notAfter")
        val previous = checkNotNull(IdentityRepository.findKeys(account.userId, account.keyVersion)) { "The current key version is missing" }
        val keys = keysOf(account.userId, command)
        val digest = Messages.keysDigest(keys)
        val previousDigest = Messages.keysDigest(previous)
        val statement = Messages.keyStatement(keys, previousDigest)
        IdentityRules.requireSignature(keys.signingPublicKey, statement, command.signature, "/signature")
        IdentityRules.requireSignature(previous.recoverySigningPublicKey, statement, command.recoverySignature, "/recoverySignature")
        val replacement = Messages.keyReplacement(account.userId, keys.keyVersion, digest, command.notAfter)
        IdentityRules.requireSignature(keys.signingPublicKey, replacement, command.replacementSignature, "/replacementSignature")
        IdentityRepository.advanceKeys(account.userId, keys.keyVersion, command.kdf, command.privateKeyBundle, command.recoveryKeyBundle, now)
        val stored = IdentityRepository.insertStatement(KeyStatement(keys, previousDigest, command.signature, command.recoverySignature, now))
        if (!stored) throw IdentityRules.signingKeyTaken()
    }

    /** The key version the replacement makes. */
    private fun keysOf(userId: UserId, command: ReplaceKeysCommand): PublicKeys =
        PublicKeys(
            userId = userId,
            keyVersion = command.expectedKeyVersion + 1,
            cryptoSuite = IdentityRules.CRYPTO_SUITE,
            encryptionPublicKey = command.encryptionPublicKey,
            signingPublicKey = command.signingPublicKey,
            recoverySigningPublicKey = command.recoverySigningPublicKey,
        )
}
