package dev.voir.cloak.server.section

import dev.voir.cloak.server.access.Validation
import dev.voir.cloak.server.error.CloakException
import dev.voir.cloak.server.identity.domain.UserId
import dev.voir.cloak.server.meta.Limits
import dev.voir.cloak.server.node.domain.NodeEnd
import dev.voir.cloak.server.node.persistence.NodeRepository
import dev.voir.cloak.server.paging.KeysetCursor
import dev.voir.cloak.server.paging.PageRequest
import dev.voir.cloak.server.persistence.CloakContext
import dev.voir.cloak.server.section.domain.SectionHeaderPage
import dev.voir.cloak.server.section.domain.SectionHeadersBatch
import dev.voir.cloak.server.section.domain.SectionPage
import dev.voir.cloak.server.section.domain.SectionRef
import dev.voir.cloak.server.section.persistence.SectionReads
import dev.voir.cloak.server.vault.VaultReads
import dev.voir.cloak.server.vault.domain.VaultId

/** Reads the sections of a vault the caller accepted. */
public class SectionOperations internal constructor(
    /** Runs each operation in its transaction. */
    private val context: CloakContext,
) {
    /**
     * Lists a vault's changes: the latest write of each section, deletions included, and the nodes that
     * ended.
     *
     * @param caller The user making the request.
     * @param vaultId The vault.
     * @param afterChange Only changes with a higher number; `null` for all.
     * @param limit Most writes and most ends, 1 to [PageRequest.MAX_LIMIT].
     * @return One page, of whole sections up to [Limits.MAX_PAGE_BYTES] of ciphertext.
     * @throws CloakException `not_found`, or `not_accepted` while the caller holds an invitation.
     */
    @JvmOverloads
    public fun list(caller: UserId, vaultId: VaultId, afterChange: Long? = null, limit: Int = PageRequest.DEFAULT_LIMIT): SectionPage =
        context.operation("listVaultSections") {
            KeysetCursor.checkLimit(limit)
            val after = checkedAfter(afterChange)
            asCaller(caller) {
                ChangeFeed.writes(vaultId, after, limit, VaultReads(caller).readable(vaultId).changeSeq)
            }
        }

    /**
     * Lists a vault's changes like [list], without ciphertext: what a checkpoint covers.
     *
     * @param caller The user making the request.
     * @param vaultId The vault.
     * @param afterChange Only changes with a higher number; `null` for all.
     * @param limit Most headers and most ends, 1 to [PageRequest.MAX_INDEX_LIMIT].
     * @return One page.
     * @throws CloakException `not_found`, or `not_accepted` while the caller holds an invitation.
     */
    @JvmOverloads
    public fun headers(
        caller: UserId,
        vaultId: VaultId,
        afterChange: Long? = null,
        limit: Int = PageRequest.MAX_INDEX_LIMIT,
    ): SectionHeaderPage = context.operation("listVaultSectionHeaders") {
        KeysetCursor.checkLimit(limit, PageRequest.MAX_INDEX_LIMIT)
        val after = checkedAfter(afterChange)
        asCaller(caller) {
            ChangeFeed.headers(vaultId, after, limit, VaultReads(caller).readable(vaultId).changeSeq)
        }
    }

    /**
     * Returns the latest headers of up to [Limits.MAX_BATCH_SIZE] sections of a vault: what a writer reads
     * before it chains its writes (`PROTOCOL.md` §8.3).
     *
     * @param caller The user making the request.
     * @param vaultId The vault.
     * @param sections Distinct sections of it.
     * @return The headers found, the other sections, and the ends of the nodes named.
     * @throws CloakException `not_found`, or `not_accepted` while the caller holds an invitation.
     */
    public fun headers(caller: UserId, vaultId: VaultId, sections: List<SectionRef>): SectionHeadersBatch =
        context.operation("batchGetSectionHeaders") {
            Validation.size(sections, 1..Limits.MAX_BATCH_SIZE, "/sections")
            Validation.unique(sections, "/sections") { it }
            require(sections.all { it.vaultId == vaultId }) { "Every section must be one of the vault" }
            asCaller(caller) {
                VaultReads(caller).readable(vaultId)
                val found = SectionReads.headers(sections)
                val ends = NodeRepository.ends(vaultId, sections.map { it.nodeId }.distinct())
                SectionHeadersBatch(sections.mapNotNull(found::get), sections.filterNot(found::containsKey), ends.values.sortedBy(NodeEnd::changeSeq))
            }
        }

    /** The change number to read after. */
    private fun checkedAfter(afterChange: Long?): Long {
        Validation.require(afterChange == null || afterChange >= 0, "#/query/afterChange", "minimum", "Must be at least 0.")
        return afterChange ?: 0
    }
}
