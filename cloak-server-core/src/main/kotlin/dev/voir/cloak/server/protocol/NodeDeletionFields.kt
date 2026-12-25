package dev.voir.cloak.server.protocol

import dev.voir.cloak.server.identity.domain.UserId
import kotlinx.io.bytestring.ByteString

/**
 * The fields of a node deletion's signed message (`PROTOCOL.md` §8.5), but for the node.
 *
 * @property logSeq Log head the writer verified.
 * @property logHeadHash `entryHash` of that head.
 * @property sectionsDigest Digest of the live sections the deletion ends.
 * @property writerUserId Who deletes the node.
 * @property writerKeyVersion Their identity key version that signs.
 */
internal data class NodeDeletionFields(
    /** Log head the writer verified. */
    val logSeq: Long,
    /** Hash of that head. */
    val logHeadHash: ByteString,
    /** Digest of the live sections. */
    val sectionsDigest: ByteString,
    /** Who deletes the node. */
    val writerUserId: UserId,
    /** Their key version. */
    val writerKeyVersion: Int,
)
