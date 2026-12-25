package dev.voir.cloak.server.section

import dev.voir.cloak.server.node.domain.NodeEnd
import dev.voir.cloak.server.node.persistence.NodeRepository
import dev.voir.cloak.server.section.domain.SectionHeaderPage
import dev.voir.cloak.server.section.domain.SectionPage
import dev.voir.cloak.server.section.persistence.SectionReads
import dev.voir.cloak.server.vault.domain.VaultId

/**
 * Reads a vault's changes in the order of their numbers: the latest write of every section, deletions
 * included, and every node that ended. Every function runs in the caller's transaction.
 */
internal object ChangeFeed {
    /**
     * One page with ciphertext.
     *
     * @param vaultId The vault.
     * @param afterChange Only changes with a higher number.
     * @param limit Most writes and most ends.
     * @param last The vault's last change number, read before.
     * @return The page.
     */
    fun writes(vaultId: VaultId, afterChange: Long, limit: Int, last: Long): SectionPage {
        val read = SectionReads.pageByChange(vaultId, afterChange, limit)
        val ends = NodeRepository.endsByChange(vaultId, afterChange, limit)
        val through = through(last, limit, read.next?.let { read.writes.last().header.changeSeq }, ends)
        return SectionPage(read.writes.filter { it.header.changeSeq <= through }, ends.filter { it.changeSeq <= through }, through, last)
    }

    /**
     * One page without ciphertext.
     *
     * @param vaultId The vault.
     * @param afterChange Only changes with a higher number.
     * @param limit Most headers and most ends.
     * @param last The vault's last change number, read before.
     * @return The page.
     */
    fun headers(vaultId: VaultId, afterChange: Long, limit: Int, last: Long): SectionHeaderPage {
        val headers = SectionReads.headersByChange(vaultId, afterChange, limit)
        val ends = NodeRepository.endsByChange(vaultId, afterChange, limit)
        val through = through(last, limit, headers.takeIf { it.size >= limit }?.last()?.changeSeq, ends)
        return SectionHeaderPage(headers.filter { it.changeSeq <= through }, ends.filter { it.changeSeq <= through }, through, last)
    }

    /**
     * The last change a page covers without a gap. What was read after [last] was committed later: the
     * next page has it.
     */
    private fun through(last: Long, limit: Int, writesEnd: Long?, ends: List<NodeEnd>): Long =
        listOfNotNull(last, writesEnd, ends.takeIf { it.size >= limit }?.last()?.changeSeq).min()
}
