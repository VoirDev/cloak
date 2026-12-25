package dev.voir.cloak.server.vault.domain

import dev.voir.cloak.server.node.domain.NodeId
import dev.voir.cloak.server.section.domain.SectionName
import kotlinx.io.bytestring.ByteString

/**
 * A section's latest write as a checkpoint holds it (`PROTOCOL.md` §7.5).
 *
 * @property nodeId Node of the section.
 * @property sectionName Section name.
 * @property dataVersion Data version of the write.
 * @property writeHash `writeHash` of the write.
 */
public data class CheckpointLeaf(
    /** Node of the section. */
    public val nodeId: NodeId,
    /** Section name. */
    public val sectionName: SectionName,
    /** Data version of the write. */
    public val dataVersion: Long,
    /** `writeHash` of the write. */
    public val writeHash: ByteString,
)

/**
 * One page of a checkpoint's leaves in checkpoint order.
 *
 * @property checkpointSeq Log entry carrying the checkpoint.
 * @property size Number of leaves of the whole checkpoint.
 * @property leaves Leaves of this page, continuing the previous page.
 * @property nextCursor Cursor of the next page, or `null` on the last page.
 */
public data class CheckpointLeafPage(
    /** Log entry carrying the checkpoint. */
    public val checkpointSeq: Long,
    /** Number of leaves of the checkpoint. */
    public val size: Int,
    /** Leaves of this page. */
    public val leaves: List<CheckpointLeaf>,
    /** Cursor of the next page, or `null`. */
    public val nextCursor: String?,
)
