package dev.voir.cloak.server.vault

import dev.voir.cloak.server.access.Validation
import dev.voir.cloak.server.changes.ChangeApplier
import dev.voir.cloak.server.changes.domain.ChangedVault
import dev.voir.cloak.server.changes.domain.CloakChange
import dev.voir.cloak.server.error.CloakException
import dev.voir.cloak.server.identity.domain.UserId
import dev.voir.cloak.server.meta.Limits
import dev.voir.cloak.server.paging.KeysetCursor
import dev.voir.cloak.server.paging.LeafCursor
import dev.voir.cloak.server.paging.Page
import dev.voir.cloak.server.paging.PageRequest
import dev.voir.cloak.server.persistence.CloakContext
import dev.voir.cloak.server.vault.domain.CheckpointLeafPage
import dev.voir.cloak.server.vault.domain.Vault
import dev.voir.cloak.server.vault.domain.VaultId
import dev.voir.cloak.server.vault.domain.VaultKey
import dev.voir.cloak.server.vault.domain.VaultLogBatchItem
import dev.voir.cloak.server.vault.domain.VaultLogPage
import dev.voir.cloak.server.vault.domain.VaultLogQuery
import dev.voir.cloak.server.vault.persistence.CheckpointRepository
import dev.voir.cloak.server.vault.persistence.LeafPosition
import dev.voir.cloak.server.vault.persistence.LogRepository
import dev.voir.cloak.server.vault.persistence.MemberRepository
import dev.voir.cloak.server.vault.persistence.VaultKeyRepository
import dev.voir.cloak.server.vault.persistence.VaultRepository
import java.util.UUID
import kotlin.uuid.toKotlinUuid

/** Changes vaults with everything in them, and reads their logs, keys and checkpoints. */
public class VaultOperations internal constructor(
    /** Runs each operation in its transaction. */
    private val context: CloakContext,
) {
    /**
     * Applies one action of a user to one vault, whole or not at all (`PROTOCOL.md` §12.0): the only way
     * to change a vault, its members or its sections. Each change is checked in the state the ones before
     * it leave.
     *
     * @param caller The user making the request.
     * @param vaultId The vault.
     * @param changes What the action changes, in order, at most [Limits.MAX_CHANGES_PER_REQUEST].
     * @return The vault as it is afterwards.
     * @throws CloakException The first refusal, with the index of its change; nothing was applied then.
     */
    public fun apply(caller: UserId, vaultId: VaultId, changes: List<CloakChange>): ChangedVault =
        ChangeApplier(context).apply(caller, vaultId, changes)

    /**
     * Erases a vault for everyone in it, on the host's word (`PROTOCOL.md` §5.7), such as one whose owner
     * was erased. Put it behind your own authorization; it needs no signature and cannot be undone. Only
     * its row stays, so its id is taken for good.
     *
     * Runs in a transaction of its own: call it again on `busy`.
     *
     * @param vaultId The vault. Take it from your own data, never from a request.
     * @return Whether there was anything to erase; `false` for a vault erased before and for an id no
     *   vault has, so a wrong id does not pass for an erasure.
     * @throws CloakException `busy` when the vault is in use.
     */
    public fun erase(vaultId: UUID): Boolean =
        context.operation("eraseVault") {
            withoutCaller {
                val locked = VaultRepository.lock(listOf(VaultId(vaultId.toKotlinUuid())))
                VaultRepository.erase(locked.keys, context.clock.now()) > 0
            }
        }

    /**
     * Lists the caller's vaults, newest first. Deleted vaults and invitations that ended are not listed.
     *
     * @param caller The user making the request.
     * @param page Which page.
     * @param pending Lists the invitations the caller has not answered instead of the vaults they
     *   accepted, be it with keys they replaced since.
     * @return One page of vaults.
     */
    @JvmOverloads
    public fun list(caller: UserId, page: PageRequest = PageRequest(), pending: Boolean = false): Page<Vault> = context.operation("listVaults") {
        val limit = KeysetCursor.checkLimit(page.limit)
        val after = KeysetCursor.decode(page.cursor, KeysetCursor.Kind.VAULTS)
        asCaller(caller) {
            val rows = MemberRepository.page(caller, pending, after, limit + 1)
            val items = rows.take(limit)
            val next = items.lastOrNull()?.takeIf { rows.size > limit }?.let { (vault, _) ->
                KeysetCursor(KeysetCursor.Kind.VAULTS, vault.createdAt, vault.id.value).encode()
            }
            Page(VaultReads(caller).views(items), next)
        }
    }

    /**
     * Returns up to 100 vaults as the caller sees them, deleted ones included, each with at most
     * [PageRequest.DEFAULT_LIMIT] of its next log entries.
     *
     * @param caller The user making the request.
     * @param queries The vaults, each with the last entry the caller holds.
     * @return Every vault asked, in order, without a view when the caller cannot see it.
     */
    public fun getMany(caller: UserId, queries: List<VaultLogQuery>): List<VaultLogBatchItem> = context.operation("batchGetVaults") {
        Validation.size(queries, 1..Limits.MAX_BATCH_SIZE, "/items")
        Validation.unique(queries, "/items") { it.vaultId }
        queries.forEachIndexed { index, query -> requireAfter(query.afterSeq, "/items/$index/afterSeq") }
        asCaller(caller) {
            val reads = VaultReads(caller)
            val views = reads.views(reads.visible(queries.map { it.vaultId }).values.toList()).associateBy(Vault::id)
            val ranges = queries.mapNotNull { query -> views[query.vaultId]?.let { range(it.id, query.afterSeq, it.logSeq, PageRequest.DEFAULT_LIMIT) } }
            val entries = LogRepository.entries(ranges)
            queries.map { query ->
                val view = views[query.vaultId]
                val log = view?.let { VaultLogPage(entries[it.id].orEmpty(), it.logSeq) }
                VaultLogBatchItem(query.vaultId, view, log)
            }
        }
    }

    /**
     * Reads a vault's log, oldest entry first. A former member reads it up to the request that ended
     * their membership.
     *
     * @param caller The user making the request.
     * @param vaultId The vault.
     * @param afterSeq Only entries after this one; `null` for the first.
     * @param limit Most entries to return.
     * @return One page of entries.
     */
    @JvmOverloads
    public fun log(caller: UserId, vaultId: VaultId, afterSeq: Long? = null, limit: Int = PageRequest.DEFAULT_LIMIT): VaultLogPage =
        context.operation("listVaultLog") {
            KeysetCursor.checkLimit(limit)
            requireAfter(afterSeq, "#/query/afterSeq")
            asCaller(caller) {
                val head = VaultReads(caller).visible(listOf(vaultId))[vaultId]?.first?.logSeq
                    ?: LogRepository.endOfMembership(vaultId, caller)
                    ?: throw CloakException.notFound("vault")
                VaultLogPage(LogRepository.entries(listOf(range(vaultId, afterSeq, head, limit)))[vaultId].orEmpty(), head)
            }
        }

    /** The next entries of a log up to a head. */
    private fun range(vaultId: VaultId, afterSeq: Long?, head: Long, limit: Int): LogRepository.Range {
        val after = (afterSeq ?: 0).coerceAtMost(head)
        return LogRepository.Range(vaultId, after, minOf(after + limit, head))
    }

    /** Refuses an `afterSeq` no entry has. */
    private fun requireAfter(afterSeq: Long?, pointer: String) {
        Validation.require(afterSeq == null || afterSeq >= 1, pointer, "minimum", "Must be at least 1.")
    }

    /**
     * Lists a vault's key versions, oldest first, each with the earlier key it carries and the
     * envelopes the caller received.
     *
     * @param caller The user making the request.
     * @param vaultId The vault.
     * @param afterVersion Only versions after this one; `null` for the first.
     * @param limit Most versions to return.
     * @return The versions.
     */
    @JvmOverloads
    public fun keys(
        caller: UserId,
        vaultId: VaultId,
        afterVersion: Int? = null,
        limit: Int = PageRequest.DEFAULT_LIMIT,
    ): List<VaultKey> = context.operation("listVaultKeys") {
        KeysetCursor.checkLimit(limit)
        Validation.require(afterVersion == null || afterVersion >= 1, "#/query/afterVersion", "minimum", "Must be at least 1.")
        asCaller(caller) {
            VaultReads(caller).undeleted(vaultId)
            VaultKeyRepository.page(vaultId, caller, afterVersion ?: 0, limit)
        }
    }

    /**
     * Lists the leaves of a checkpoint in its order.
     *
     * @param caller The user making the request.
     * @param vaultId The vault.
     * @param seq The entry that carries the checkpoint.
     * @param cursor Where to go on; `null` for the first page.
     * @param limit Most leaves to return.
     * @return One page of leaves.
     */
    @JvmOverloads
    public fun checkpointLeaves(
        caller: UserId,
        vaultId: VaultId,
        seq: Long,
        cursor: String? = null,
        limit: Int = PageRequest.MAX_INDEX_LIMIT,
    ): CheckpointLeafPage = context.operation("listCheckpointLeaves") {
        KeysetCursor.checkLimit(limit, PageRequest.MAX_INDEX_LIMIT)
        requireAfter(seq, "#/path/seq")
        val after = LeafCursor.decode(cursor, seq)
        asCaller(caller) {
            VaultReads(caller).readable(vaultId)
            val checkpoint = LogRepository.checkpoints(vaultId, listOf(seq))[seq] ?: throw CloakException.notFound("checkpoint")
            val rows = CheckpointRepository.page(vaultId, seq, after, limit + 1)
            val leaves = rows.take(limit)
            val next = leaves.lastOrNull()?.takeIf { rows.size > limit }?.let { LeafCursor.encode(seq, LeafPosition(it.nodeId, it.sectionName)) }
            CheckpointLeafPage(seq, checkpoint.size, leaves, next)
        }
    }
}
