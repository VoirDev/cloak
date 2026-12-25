package dev.voir.cloak.server.changes

import dev.voir.cloak.server.changes.domain.CloakChange
import dev.voir.cloak.server.identity.domain.UserId
import dev.voir.cloak.server.vault.domain.LogEntryKind

/** What a change is called in metrics: its type, or the kind of the entry it appends. */
internal val CloakChange.kind: String
    get() = when (this) {
        is CloakChange.CreateVault -> "create_vault"
        is CloakChange.AppendEntry -> log.kind.code
        is CloakChange.AddMember -> "add_member"
        is CloakChange.RotateVault -> "rotate_vault"
        is CloakChange.AcceptVault -> "accept_vault"
        is CloakChange.WriteSection -> "write_section"
        is CloakChange.DeleteNode -> "delete_node"
    }

/** Every key version of the caller the change is signed with. */
internal val CloakChange.signedWith: List<Int>
    get() = when (this) {
        is CloakChange.CreateVault -> listOf(log.authorKeyVersion, acceptance.keyVersion)
        is CloakChange.AppendEntry -> listOf(log.authorKeyVersion)
        is CloakChange.AddMember -> listOf(log.authorKeyVersion)
        is CloakChange.RotateVault -> listOf(log.authorKeyVersion)
        is CloakChange.AcceptVault -> listOf(acceptance.keyVersion)
        is CloakChange.WriteSection -> listOf(input.writerKeyVersion)
        is CloakChange.DeleteNode -> listOf(writerKeyVersion)
    }

/** The person the change is about, when its log entry names one. */
internal val CloakChange.subject: UserId?
    get() = when (this) {
        is CloakChange.AppendEntry -> log.subjectUserId
        is CloakChange.AddMember -> log.subjectUserId
        else -> null
    }

/**
 * Whether the change appends an entry of a kind.
 *
 * @param kind The kind.
 * @return Whether it does.
 */
internal fun CloakChange.appends(kind: LogEntryKind): Boolean = this is CloakChange.AppendEntry && log.kind == kind

/**
 * Whether the change takes its author out of the vault.
 *
 * @param caller The author.
 * @return Whether it does.
 */
internal fun CloakChange.leaves(caller: UserId): Boolean = appends(LogEntryKind.MEMBER_REMOVED) && subject == caller
