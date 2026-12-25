package dev.voir.cloak.server.identity

import dev.voir.cloak.server.access.Validation
import dev.voir.cloak.server.error.CloakErrorCode
import dev.voir.cloak.server.error.CloakException
import dev.voir.cloak.server.identity.domain.KdfParams
import dev.voir.cloak.server.identity.domain.PublicKeys
import dev.voir.cloak.server.identity.persistence.IdentityRepository
import dev.voir.cloak.server.meta.Limits
import dev.voir.cloak.server.protocol.BlobRules
import dev.voir.cloak.server.protocol.StrictEd25519
import dev.voir.cloak.server.protocol.X25519Keys
import kotlinx.io.bytestring.ByteString

/** What a registration, a credentials change and a key replacement check alike (`PROTOCOL.md` §5). */
internal object IdentityRules {
    /** The only crypto suite. */
    const val CRYPTO_SUITE: Int = 1

    /**
     * Checks that every public key of a key version is usable (`PROTOCOL.md` §5.1).
     *
     * @param keys The keys.
     * @param pointer JSON Pointer of the object that holds them.
     */
    fun checkKeys(keys: PublicKeys, pointer: String) {
        requirePublicKey(keys.encryptionPublicKey, X25519Keys.refusal(keys.encryptionPublicKey)?.code, "$pointer/encryptionPublicKey")
        requirePublicKey(keys.signingPublicKey, StrictEd25519.refusal(keys.signingPublicKey)?.code, "$pointer/signingPublicKey")
        requirePublicKey(
            keys.recoverySigningPublicKey,
            StrictEd25519.refusal(keys.recoverySigningPublicKey)?.code,
            "$pointer/recoverySigningPublicKey",
        )
    }

    /** Refuses a public key of another size, or one with a [refusal]. */
    private fun requirePublicKey(key: ByteString, refusal: String?, pointer: String) {
        BlobRules.raw(key, BlobRules.KEY_BYTES, pointer)
        Validation.require(refusal == null, pointer, "public_key", "Not a usable public key: $refusal.")
    }

    /**
     * Checks Argon2id parameters against the protocol's bounds.
     *
     * @param kdf The parameters.
     * @param pointer JSON Pointer of them.
     */
    fun checkKdf(kdf: KdfParams, pointer: String) {
        BlobRules.raw(kdf.salt, BlobRules.SALT_BYTES, "$pointer/salt")
        Validation.require(
            kdf.memoryKib in Limits.MIN_KDF_MEMORY_KIB..Limits.MAX_KDF_MEMORY_KIB,
            "$pointer/memoryKib",
            "range",
            "Must be ${Limits.MIN_KDF_MEMORY_KIB} to ${Limits.MAX_KDF_MEMORY_KIB}.",
        )
        Validation.require(
            kdf.iterations in Limits.MIN_KDF_ITERATIONS..Limits.MAX_KDF_ITERATIONS,
            "$pointer/iterations",
            "range",
            "Must be ${Limits.MIN_KDF_ITERATIONS} to ${Limits.MAX_KDF_ITERATIONS}.",
        )
        Validation.require(kdf.parallelism == 1, "$pointer/parallelism", "const", "Must be 1.")
    }

    /**
     * Checks that a key version is one an identity can have.
     *
     * @param keyVersion The key version.
     * @param pointer JSON Pointer of it.
     */
    fun checkKeyVersion(keyVersion: Int, pointer: String) {
        Validation.require(keyVersion in 1..Limits.MAX_KEY_VERSIONS, pointer, "range", "Must be 1 to ${Limits.MAX_KEY_VERSIONS}.")
    }

    /**
     * Refuses a signing key any user's key version already uses. A request racing this one past the
     * check loses at [IdentityRepository.insertStatement] instead, with the same refusal.
     *
     * @param signingPublicKey The new signing key.
     * @throws CloakException `already_exists` when it is taken.
     */
    fun requireFreshSigningKey(signingPublicKey: ByteString) {
        if (IdentityRepository.isSigningKeyTaken(signingPublicKey)) throw signingKeyTaken()
    }

    /** An `already_exists` for a signing key another key version uses. */
    fun signingKeyTaken(): CloakException =
        CloakException(CloakErrorCode.ALREADY_EXISTS, "This signing key belongs to another key version.")

    /**
     * Verifies a signature strictly or throws.
     *
     * @param publicKey Signer's key.
     * @param message Canonical message.
     * @param signature Signature blob.
     * @param pointer JSON Pointer of the signature, for the detail.
     * @throws CloakException `bad_signature` when it does not verify.
     */
    fun requireSignature(publicKey: ByteString, message: ByteString, signature: ByteString, pointer: String) {
        val refusal = StrictEd25519.check(publicKey, message, signature) ?: return
        throw CloakException(CloakErrorCode.BAD_SIGNATURE, "The signature at $pointer is refused: ${refusal.code}.")
    }

    /**
     * A `credentials_version_conflict`.
     *
     * @param currentVersion The credentials version now.
     * @return The exception.
     */
    fun credentialsChanged(currentVersion: Int): CloakException =
        CloakException(
            CloakErrorCode.CREDENTIALS_VERSION_CONFLICT,
            "Your credentials changed on another device.",
            currentVersion = currentVersion,
        )
}
