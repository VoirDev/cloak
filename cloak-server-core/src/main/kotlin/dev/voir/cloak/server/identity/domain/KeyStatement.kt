package dev.voir.cloak.server.identity.domain

import kotlinx.io.bytestring.ByteString
import kotlin.time.Instant

/**
 * A key version as published (`PROTOCOL.md` §5.2): signed by its own signing key, and from
 * version 2 on also by the previous version's recovery signing key.
 *
 * @property keys The key version.
 * @property previousKeysDigest `keysDigest` of the previous version; `null` for version 1.
 * @property signature Signature by the version's signing key.
 * @property recoverySignature Signature by the previous version's recovery signing key; `null` for version 1.
 * @property createdAt Instant the version was published.
 */
public data class KeyStatement(
    /** The key version. */
    public val keys: PublicKeys,
    /** Digest of the previous version. */
    public val previousKeysDigest: ByteString?,
    /** Signature by the version's signing key. */
    public val signature: ByteString,
    /** Signature by the previous version's recovery signing key. */
    public val recoverySignature: ByteString?,
    /** Publication instant. */
    public val createdAt: Instant,
)
