package dev.voir.cloak.server.identity.domain

import kotlinx.io.bytestring.ByteString

/**
 * Replaces the private key bundle and KDF parameters after a password change or a recovery
 * (`PROTOCOL.md` §5.5). Keys do not change.
 *
 * @property keyVersion The caller's current identity key version, whose signing key signs.
 * @property expectedCredentialsVersion Version the client last read.
 * @property kdf New Argon2id parameters.
 * @property privateKeyBundle Private keys encrypted under the new master key.
 * @property signature `credentialsStatement` for version [expectedCredentialsVersion] + 1, signed
 *   with the caller's current signing key (`PROTOCOL.md` §5.5).
 */
public data class UpdateCredentialsCommand(
    /** The caller's current key version. */
    public val keyVersion: Int,
    /** Version the client last read. */
    public val expectedCredentialsVersion: Int,
    /** New Argon2id parameters. */
    public val kdf: KdfParams,
    /** Private keys under the new master key. */
    public val privateKeyBundle: ByteString,
    /** The signed credentials statement. */
    public val signature: ByteString,
)
