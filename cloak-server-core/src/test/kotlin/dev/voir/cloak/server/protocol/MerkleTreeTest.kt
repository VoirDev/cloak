package dev.voir.cloak.server.protocol

import dev.voir.cloak.server.node.domain.NodeId
import dev.voir.cloak.server.section.domain.SectionName
import dev.voir.cloak.server.vault.domain.CheckpointLeaf
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.uuid.Uuid
import kotlinx.io.bytestring.ByteString

/** Checks the checkpoint root against the recursive definition of RFC 6962 §2.1. */
class MerkleTreeTest {
    @Test
    fun `the root matches RFC 6962 for sizes 0 to 300`() {
        for (size in 0..300) {
            val leaves = List(size) { CheckpointLeaf(NodeId(Uuid.fromLongs(it.toLong(), 1)), SectionName("a"), 1, sha256(ByteString(it.toByte()))) }

            assertEquals(referenceRoot(leaves.map(Merkle::leafHash)), Merkle.root(leaves), "root of $size")
        }
    }

    /** RFC 6962 §2.1 MTH, recursively. */
    private fun referenceRoot(hashes: List<ByteString>): ByteString =
        when (hashes.size) {
            0 -> sha256(ByteString())
            1 -> hashes.single()
            else -> {
                val split = split(hashes.size)
                val left = referenceRoot(hashes.subList(0, split)).toByteArray()
                sha256(ByteString(byteArrayOf(1) + left + referenceRoot(hashes.subList(split, hashes.size)).toByteArray()))
            }
        }

    /** Largest power of two below [n]. */
    private fun split(n: Int): Int = generateSequence(1) { it * 2 }.takeWhile { it < n }.last()
}
