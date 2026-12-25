package dev.voir.cloak.server.identity.domain

import kotlinx.io.bytestring.ByteString

/** Stores the caller's next key version and ends the current one (`PROTOCOL.md` §5.6). */
public data class ReplaceKeysCommand(
    /** The current key version, which the new one follows. */
    public val expectedKeyVersion: Int,
    /** New X25519 encryption key. */
    public val encryptionPublicKey: ByteString,
    /** New Ed25519 signing key. */
    public val signingPublicKey: ByteString,
    /** New Ed25519 recovery signing key. */
    public val recoverySigningPublicKey: ByteString,
    /** The new key statement, signed with the new signing key. */
    public val signature: ByteString,
    /** The same statement, signed with the current version's recovery signing key. */
    public val recoverySignature: ByteString,
    /** Unix time in seconds after which the replacement is refused, at most 10 minutes ahead. */
    public val notAfter: Long,
    /** The `keyReplacement`, signed with the new signing key. */
    public val replacementSignature: ByteString,
    /** New Argon2id parameters. */
    public val kdf: KdfParams,
    /** New private key bundle. */
    public val privateKeyBundle: ByteString,
    /** New recovery bundle. */
    public val recoveryKeyBundle: ByteString,
)
