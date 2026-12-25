package dev.voir.cloak.spring.web

import dev.voir.cloak.api.models.ApplyChangesRequest
import dev.voir.cloak.api.models.ChangedVault
import dev.voir.cloak.server.CloakServer
import dev.voir.cloak.spring.guard.Admission
import dev.voir.cloak.spring.web.mapping.countByKind
import dev.voir.cloak.spring.web.mapping.toApi
import dev.voir.cloak.spring.web.mapping.toCore
import jakarta.servlet.http.HttpServletRequest
import org.springframework.web.bind.annotation.PathVariable
import org.springframework.web.bind.annotation.PostMapping
import org.springframework.web.bind.annotation.RequestBody
import org.springframework.web.bind.annotation.RequestMapping
import org.springframework.web.bind.annotation.RestController

/**
 * What changes vaults: `/vaults/{vaultId}/changes`. The guard is told the vault and how many changes of
 * each kind come, before any is looked at.
 *
 * @property cloak Cloak operations.
 * @property callers Caller resolution.
 * @property admission The host's request guard.
 * @param problems Builds the problems.
 */
@RestController
@RequestMapping(CloakPaths.BASE)
internal class ChangeController(
    private val cloak: CloakServer,
    private val callers: Callers,
    private val admission: Admission,
    problems: Problems,
) : CloakController(problems) {
    /** `POST /vaults/{vaultId}/changes`. */
    @PostMapping("/vaults/{vaultId}/changes")
    @CloakOperation("applyChanges")
    fun apply(request: HttpServletRequest, @PathVariable vaultId: String, @RequestBody body: ApplyChangesRequest): ChangedVault {
        val vault = Params.vault(vaultId)
        admission.admitChanges(callers.requireHost(request), vault, body.changes.countByKind())
        return cloak.vaults.apply(callers.require(request), vault, body.toCore(vault)).toApi()
    }
}
