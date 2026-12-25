package dev.voir.cloak.server.node.domain

import dev.voir.cloak.server.identity.domain.UserId
import kotlinx.io.bytestring.ByteString

/**
 * A member's signed deletion of a node (`PROTOCOL.md` §8.5).
 *
 * @property logSeq Head of the vault log the writer verified right before.
 * @property logHeadHash Hash of that head.
 * @property sectionsDigest Digest of the live sections it ended.
 * @property writerUserId Who deleted the node.
 * @property writerKeyVersion Their key version that signed.
 * @property signature Signature over the canonical deletion.
 */
public data class NodeDeletion(
    /** Head of the vault log the writer verified right before. */
    public val logSeq: Long,
    /** Hash of that head. */
    public val logHeadHash: ByteString,
    /** Digest of the live sections it ended. */
    public val sectionsDigest: ByteString,
    /** Who deleted the node. */
    public val writerUserId: UserId,
    /** Their key version that signed. */
    public val writerKeyVersion: Int,
    /** Signature over the canonical deletion. */
    public val signature: ByteString,
)
