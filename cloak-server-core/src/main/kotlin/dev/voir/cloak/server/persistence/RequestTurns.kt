package dev.voir.cloak.server.persistence

import dev.voir.cloak.server.error.CloakException
import dev.voir.cloak.server.identity.domain.UserId
import dev.voir.cloak.server.protocol.sha256
import dev.voir.cloak.server.vault.domain.VaultId
import kotlinx.io.bytestring.ByteString
import org.jetbrains.exposed.v1.core.LongColumnType
import org.jetbrains.exposed.v1.core.statements.StatementType
import org.jetbrains.exposed.v1.jdbc.transactions.TransactionManager
import java.nio.ByteBuffer

/**
 * Lets one request of a person at a time change a vault (`PROTOCOL.md` §13), across every instance of
 * the server, so nobody makes the others wait behind a queue of their own requests.
 */
internal object RequestTurns {
    /** Seconds to wait for the person's other request to end. */
    private const val RETRY_SECONDS = 1

    /** Tells these locks from any other the host takes in the same database. */
    private val LABEL = "cloak/request-turn".encodeToByteArray()

    /**
     * Takes the turn until the transaction ends, without waiting for it.
     *
     * @param userId The person.
     * @param vaultId The vault.
     * @throws CloakException `busy` while another request of theirs has it.
     */
    fun take(userId: UserId, vaultId: VaultId) {
        val taken = TransactionManager.current().exec(
            "select pg_try_advisory_xact_lock(?)",
            args = listOf(LongColumnType() to keyOf(userId, vaultId)),
            explicitStatementType = StatementType.SELECT,
        ) { rows -> rows.next() && rows.getBoolean(1) }
        if (taken != true) throw CloakException.busy(RETRY_SECONDS)
    }

    /** The lock's key: 64 bits of a digest, so two pairs meet by chance only. */
    private fun keyOf(userId: UserId, vaultId: VaultId): Long =
        ByteBuffer.wrap(sha256(ByteString(LABEL + userId.value.toByteArray() + vaultId.value.toByteArray())).toByteArray()).getLong()
}
