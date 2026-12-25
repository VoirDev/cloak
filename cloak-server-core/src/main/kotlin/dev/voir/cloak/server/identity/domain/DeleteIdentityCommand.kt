package dev.voir.cloak.server.identity.domain

import kotlinx.io.bytestring.ByteString

/** Deletes the caller's identity (`PROTOCOL.md` §5.7), with a statement signed by two keys. */
public data class DeleteIdentityCommand(
    /** The caller's current key version, which signs. */
    public val keyVersion: Int,
    /** The caller's current credentials version. */
    public val credentialsVersion: Int,
    /** Unix time in seconds after which the statement is refused, at most 10 minutes ahead. */
    public val notAfter: Long,
    /** The statement, signed with the signing key. */
    public val signature: ByteString,
    /** The same statement, signed with the recovery signing key. */
    public val recoverySignature: ByteString,
)
