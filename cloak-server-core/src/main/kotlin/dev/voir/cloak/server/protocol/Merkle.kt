package dev.voir.cloak.server.protocol

import dev.voir.cloak.server.vault.domain.CheckpointLeaf
import kotlinx.io.bytestring.ByteString

/**
 * Checkpoints as RFC 6962 Merkle trees over the latest write of every section of a vault
 * (`PROTOCOL.md` §7.5).
 */
internal object Merkle {
    /** Orders sections by node id bytes, then section name bytes: the order of a checkpoint's leaves. */
    val sectionOrder: Comparator<CheckpointLeaf> = Comparator { a, b ->
        compareBytes(a.nodeId.value.toByteArray(), b.nodeId.value.toByteArray()).takeIf { it != 0 }
            ?: compareBytes(a.sectionName.value.encodeToByteArray(), b.sectionName.value.encodeToByteArray())
    }

    /**
     * Encodes a leaf's data: `uuid nodeId ‖ str sectionName ‖ u64 dataVersion ‖ digest32 writeHash`.
     *
     * @param leaf The leaf.
     * @return Leaf data, before hashing.
     */
    fun leafData(leaf: CheckpointLeaf): ByteString =
        Canonical()
            .uuid(leaf.nodeId.value)
            .str(leaf.sectionName.value)
            .u64(leaf.dataVersion)
            .digest32(leaf.writeHash)
            .build()

    /**
     * Hashes a leaf: `SHA-256(0x00 ‖ leafData)`.
     *
     * @param leaf The leaf.
     * @return 32-byte leaf hash.
     */
    fun leafHash(leaf: CheckpointLeaf): ByteString = sha256(ByteString(byteArrayOf(0) + leafData(leaf).toByteArray()))

    /**
     * Computes a checkpoint over leaves already in [sectionOrder].
     *
     * Each level hashes adjacent pairs of the one below and carries a lone last node up unchanged: the
     * tree of RFC 6962 §2.1, whose split at the largest power of two below n puts every incomplete
     * subtree at the right edge.
     *
     * @param sortedLeaves Leaves in checkpoint order.
     * @return The root; SHA-256 of nothing when there are none.
     */
    fun root(sortedLeaves: List<CheckpointLeaf>): ByteString {
        var level = sortedLeaves.map(::leafHash)
        while (level.size > 1) {
            level = level.chunked(2) { pair -> if (pair.size == 2) nodeHash(pair[0], pair[1]) else pair[0] }
        }
        return level.singleOrNull() ?: sha256(ByteString())
    }

    /** Hashes an inner node: `SHA-256(0x01 ‖ left ‖ right)`. */
    private fun nodeHash(left: ByteString, right: ByteString): ByteString =
        sha256(ByteString(byteArrayOf(1) + left.toByteArray() + right.toByteArray()))

    /** Compares byte arrays lexicographically as unsigned bytes. */
    private fun compareBytes(a: ByteArray, b: ByteArray): Int = java.util.Arrays.compareUnsigned(a, b)
}
