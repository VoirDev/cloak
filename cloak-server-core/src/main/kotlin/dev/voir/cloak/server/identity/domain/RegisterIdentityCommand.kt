package dev.voir.cloak.server.identity.domain

import kotlinx.io.bytestring.ByteString

/**
 * Registers the caller's identity: key version 1 with its self-signed statement.
 *
 * @property cryptoSuite Algorithm suite; only `1` is accepted.
 * @property encryptionPublicKey Raw 32-byte X25519 public key.
 * @property signingPublicKey Raw 32-byte Ed25519 public key; unique across users and versions.
 * @property recoverySigningPublicKey Raw 32-byte Ed25519 public key derived from the recovery key.
 * @property signature Signature of the version-1 key statement by the signing key.
 * @property kdf Argon2id parameters.
 * @property privateKeyBundle Private keys encrypted under the master key.
 * @property recoveryKeyBundle Private keys encrypted under the recovery key.
 */
public data class RegisterIdentityCommand(
    /** Algorithm suite. */
    public val cryptoSuite: Int,
    /** Raw X25519 public key. */
    public val encryptionPublicKey: ByteString,
    /** Raw Ed25519 public key. */
    public val signingPublicKey: ByteString,
    /** Raw Ed25519 recovery signing public key. */
    public val recoverySigningPublicKey: ByteString,
    /** Statement signature. */
    public val signature: ByteString,
    /** Argon2id parameters. */
    public val kdf: KdfParams,
    /** Private keys under the master key. */
    public val privateKeyBundle: ByteString,
    /** Private keys under the recovery key. */
    public val recoveryKeyBundle: ByteString,
)
