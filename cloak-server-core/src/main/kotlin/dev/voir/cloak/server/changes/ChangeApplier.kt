package dev.voir.cloak.server.changes

import dev.voir.cloak.server.changes.domain.ChangedVault
import dev.voir.cloak.server.changes.domain.CloakChange
import dev.voir.cloak.server.error.CloakException
import dev.voir.cloak.server.identity.domain.UserId
import dev.voir.cloak.server.identity.persistence.Account
import dev.voir.cloak.server.identity.persistence.IdentityLock
import dev.voir.cloak.server.persistence.CloakContext
import dev.voir.cloak.server.persistence.EventRecorder
import dev.voir.cloak.server.persistence.RequestTurns
import dev.voir.cloak.server.vault.domain.LogEntryKind
import dev.voir.cloak.server.vault.domain.VaultId
import dev.voir.cloak.server.vault.persistence.MemberRepository
import dev.voir.cloak.server.vault.persistence.VaultRepository
import dev.voir.cloak.server.vault.persistence.VaultRow
import kotlin.time.Instant

/**
 * Applies one request that changes a vault, whole or not at all (`PROTOCOL.md` §12.0, §13): checks its
 * form, checks without a lock that the caller may change the vault at all, locks, makes the changes in
 * order in memory, each checked again, and writes them.
 *
 * @property context Runs the transaction.
 */
internal class ChangeApplier(private val context: CloakContext) {
    /**
     * Changes one vault.
     *
     * @param caller The user making the request.
     * @param vaultId The vault.
     * @param changes The changes in order.
     * @return The vault as it is afterwards.
     */
    fun apply(caller: UserId, vaultId: VaultId, changes: List<CloakChange>): ChangedVault = context.operation("applyChanges") {
        val part = RequestPart(vaultId, changes)
        ChangeFormat.check(part)
        // What counts the caller's vaults must not run twice at once.
        val counts = changes.any { it is CloakChange.CreateVault || it is CloakChange.AcceptVault }
        asSigner(caller, if (counts) IdentityLock.EXCLUSIVE else IdentityLock.SHARED, before = { admit(it, part) }) { account ->
            val rows = VaultRepository.lock(listOf(vaultId))
            change(part, rows[vaultId], account, context.clock.now(), this)
        }.result()
    }

    /**
     * Refuses, before anything is locked, whoever may not make even the first change, and a second request
     * of theirs at the same time. The changes behind the first depend on it.
     */
    private fun admit(account: Account, part: RequestPart) {
        val rights = CallerRights(account)
        part.refusingAs(0) {
            val first = part.changes.first()
            rights.requireCurrentKeys(first)
            if (first !is CloakChange.CreateVault) {
                val members = MemberRepository.find(listOfNotNull(account.userId, first.subject).distinct().map { part.vaultId to it })
                    .associateBy { it.userId }
                val member = members[account.userId]?.takeUnless { it.invitationEnded(account.keyVersion) }
                    ?: throw CloakException.notFound("vault")
                rights.require(member, first, members[first.subject])
            }
            RequestTurns.take(account.userId, part.vaultId)
        }
    }

    /** Makes the changes of one vault in order, each on what the ones before it left, and writes them. */
    private fun change(part: RequestPart, row: VaultRow?, account: Account, now: Instant, events: EventRecorder): VaultWork {
        var work = row?.let { VaultLoader.load(it, account.userId, part.changes) }
        val session = ChangeSession(account, now, events, part.vaultId, part.changes, work?.members?.keys.orEmpty())
        val handlers = Handlers(session)
        val rights = CallerRights(account)
        part.forEach { _, change, pointer ->
            rights.requireCurrentKeys(change)
            if (change is CloakChange.CreateVault) {
                work = handlers.vaults.create(part.vaultId, change, pointer)
            } else {
                handlers.change(work ?: throw CloakException.notFound("vault"), rights, change, pointer)
            }
            events.record { it.changeApplied(change.kind) }
        }
        val changed = checkNotNull(work) { "A request without a vault made a change" }
        requireNoEmptyNodes(part, changed)
        VaultWriter.write(changed)
        return changed
    }

    /** Refuses a request that leaves a node without a live section: only its deletion ends one (`PROTOCOL.md` §8.3). */
    private fun requireNoEmptyNodes(part: RequestPart, work: VaultWork) {
        val last = part.changes.withIndex().mapNotNull { (index, change) -> (change as? CloakChange.WriteSection)?.let { it.input.nodeId to index } }.toMap()
        val (_, index) = last.entries.find { (nodeId, _) -> work.node(nodeId).let { !it.ended && it.live == 0 } } ?: return
        part.refusingAs(index) {
            throw CloakException.invalid(part.pointerOf(index), "last_section", "The node would be left without a section; delete the node instead.")
        }
    }

    /**
     * What makes each kind of change.
     *
     * @property session The request.
     */
    private class Handlers(private val session: ChangeSession) {
        /** Appends to the log. */
        private val appender = LogAppender(session)

        /** Changes of the vault itself. */
        val vaults = VaultChanges(session, appender)

        /** Changes of its members. */
        private val members = MemberChanges(session, appender)

        /** Its key rotation. */
        private val rotation = KeyRotation(session, appender)

        /** Changes of its sections and nodes. */
        private val sections = SectionChanges(session)

        /** Makes one change of a vault that exists. */
        fun change(work: VaultWork, rights: CallerRights, change: CloakChange, pointer: String) {
            val member = work.visibleTo(session.caller, session.account.keyVersion)
            rights.require(member, change, change.subject?.let(work.members::get))
            when (change) {
                is CloakChange.CreateVault -> error("A vault is created before anything is read of it")
                is CloakChange.AcceptVault -> vaults.accept(work, member, change, pointer)
                is CloakChange.AddMember -> members.add(work, change, pointer)
                is CloakChange.RotateVault -> rotation.rotate(work, change, pointer)
                is CloakChange.WriteSection -> sections.write(work, change, pointer)
                is CloakChange.DeleteNode -> sections.delete(work, change, pointer)
                is CloakChange.AppendEntry ->
                    if (change.log.kind == LogEntryKind.VAULT_DELETED) vaults.delete(work, change, pointer) else members.append(work, change, pointer)
            }
        }
    }
}
