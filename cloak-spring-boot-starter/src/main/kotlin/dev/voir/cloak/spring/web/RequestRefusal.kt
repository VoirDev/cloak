package dev.voir.cloak.spring.web

import dev.voir.cloak.server.error.CloakException
import dev.voir.cloak.server.vault.domain.VaultId

/**
 * A request the web layer refuses before its operation runs, such as one without a session or with
 * a value of the wrong form. The core throws a [CloakException] itself and logs it; this one is
 * logged where it is answered.
 *
 * @property refusal What the caller is answered.
 */
internal class RequestRefusal(
    val refusal: CloakException,
) : RuntimeException(refusal.message, refusal) {
    /**
     * The same refusal, naming the change that caused it.
     *
     * @param index The change's index.
     * @param vaultId The vault it changes.
     * @return The refusal to throw.
     */
    fun forChange(index: Int, vaultId: VaultId): RequestRefusal =
        RequestRefusal(CloakException(refusal.code, refusal.detail, fieldErrors = refusal.fieldErrors, vaultId = vaultId, change = index))
}
