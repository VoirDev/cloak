package dev.voir.cloak.spring.web

import dev.voir.cloak.api.models.BatchGetVaultsRequest
import dev.voir.cloak.api.models.BatchGetVaultsResponse
import dev.voir.cloak.api.models.CheckpointLeafPage
import dev.voir.cloak.api.models.VaultKeyList
import dev.voir.cloak.api.models.VaultLogPage
import dev.voir.cloak.api.models.VaultPage
import dev.voir.cloak.server.CloakServer
import dev.voir.cloak.spring.web.mapping.toApi
import dev.voir.cloak.spring.web.mapping.toCore
import dev.voir.cloak.spring.web.mapping.toVaultPage
import jakarta.servlet.http.HttpServletRequest
import org.springframework.web.bind.annotation.GetMapping
import org.springframework.web.bind.annotation.PathVariable
import org.springframework.web.bind.annotation.PostMapping
import org.springframework.web.bind.annotation.RequestBody
import org.springframework.web.bind.annotation.RequestMapping
import org.springframework.web.bind.annotation.RequestParam
import org.springframework.web.bind.annotation.RestController

/**
 * Reads of vaults: `/vaults`, `/vaults/batch-get`, and `…/log`, `…/keys` and `…/checkpoints/{seq}/leaves` of
 * one.
 *
 * @property cloak Cloak operations.
 * @property callers Caller resolution.
 * @param problems Builds the problems.
 */
@RestController
@RequestMapping(CloakPaths.BASE)
internal class VaultController(
    private val cloak: CloakServer,
    private val callers: Callers,
    problems: Problems,
) : CloakController(problems) {
    /** `GET /vaults`. */
    @GetMapping("/vaults")
    @CloakOperation("listVaults")
    fun list(
        request: HttpServletRequest,
        @RequestParam(required = false) pending: String?,
        @RequestParam(required = false) limit: String?,
        @RequestParam(required = false) cursor: String?,
    ): VaultPage = cloak.vaults.list(callers.require(request), Params.page(limit, cursor), Params.queryFlag(pending, "pending")).toVaultPage()

    /** `GET /vaults/{vaultId}/log`. */
    @GetMapping("/vaults/{vaultId}/log")
    @CloakOperation("listVaultLog")
    fun log(
        request: HttpServletRequest,
        @PathVariable vaultId: String,
        @RequestParam(required = false) afterSeq: String?,
        @RequestParam(required = false) limit: String?,
    ): VaultLogPage =
        cloak.vaults.log(callers.require(request), Params.vault(vaultId), Params.queryLong(afterSeq, "afterSeq", minimum = 1), Params.limit(limit)).toApi()

    /** `GET /vaults/{vaultId}/keys`. */
    @GetMapping("/vaults/{vaultId}/keys")
    @CloakOperation("listVaultKeys")
    fun keys(
        request: HttpServletRequest,
        @PathVariable vaultId: String,
        @RequestParam(required = false) afterVersion: String?,
        @RequestParam(required = false) limit: String?,
    ): VaultKeyList =
        cloak.vaults.keys(
            callers.require(request),
            Params.vault(vaultId),
            Params.queryInt(afterVersion, "afterVersion", minimum = 1),
            Params.limit(limit),
        ).toApi()

    /** `GET /vaults/{vaultId}/checkpoints/{seq}/leaves`. */
    @GetMapping("/vaults/{vaultId}/checkpoints/{seq}/leaves")
    @CloakOperation("listCheckpointLeaves")
    fun checkpointLeaves(
        request: HttpServletRequest,
        @PathVariable vaultId: String,
        @PathVariable seq: String,
        @RequestParam(required = false) cursor: String?,
        @RequestParam(required = false) limit: String?,
    ): CheckpointLeafPage =
        cloak.vaults.checkpointLeaves(
            callers.require(request),
            Params.vault(vaultId),
            Params.checkpointSeq(seq),
            cursor,
            Params.indexLimit(limit),
        ).toApi()

    /** `POST /vaults/batch-get`. */
    @PostMapping("/vaults/batch-get")
    @CloakOperation("batchGetVaults")
    fun getMany(request: HttpServletRequest, @RequestBody body: BatchGetVaultsRequest): BatchGetVaultsResponse =
        cloak.vaults.getMany(callers.require(request), body.toCore()).toApi()
}
