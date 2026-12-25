package dev.voir.cloak.server.changes

import dev.voir.cloak.server.changes.domain.CloakChange
import dev.voir.cloak.server.error.CloakException
import dev.voir.cloak.server.vault.domain.VaultId

/**
 * The vault a request changes, and how.
 *
 * @property vaultId The vault.
 * @property changes The changes in order.
 */
internal class RequestPart(
    val vaultId: VaultId,
    val changes: List<CloakChange>,
) {
    /**
     * Goes through the changes in order, so that a refusal names the one it is about and the vault.
     *
     * @param block Handles one change, given its index in [changes] and its JSON Pointer.
     */
    inline fun forEach(block: (index: Int, change: CloakChange, pointer: String) -> Unit) {
        changes.forEachIndexed { index, change -> refusingAs(index) { block(index, change, pointerOf(index)) } }
    }

    /**
     * Runs what is about one change.
     *
     * @param index Its index in [changes].
     * @param block What to run.
     * @return What [block] returns.
     */
    inline fun <T> refusingAs(index: Int, block: () -> T): T =
        try {
            block()
        } catch (refusal: CloakException) {
            throw refusal.forChange(index, vaultId)
        }

    /**
     * JSON Pointer of a change.
     *
     * @param index Its index in [changes].
     * @return The pointer.
     */
    fun pointerOf(index: Int): String = "/changes/$index"
}
