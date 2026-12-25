package dev.voir.cloak.spring.web

import dev.voir.cloak.api.models.BatchGetSectionHeadersRequest
import dev.voir.cloak.api.models.BatchGetSectionHeadersResponse
import dev.voir.cloak.api.models.NodeSections
import dev.voir.cloak.api.models.SectionHeaderPage
import dev.voir.cloak.api.models.SectionPage
import dev.voir.cloak.server.CloakServer
import dev.voir.cloak.server.node.domain.NodeAddress
import dev.voir.cloak.spring.web.mapping.toApi
import dev.voir.cloak.spring.web.mapping.toCore
import jakarta.servlet.http.HttpServletRequest
import org.springframework.web.bind.annotation.GetMapping
import org.springframework.web.bind.annotation.PathVariable
import org.springframework.web.bind.annotation.PostMapping
import org.springframework.web.bind.annotation.RequestBody
import org.springframework.web.bind.annotation.RequestMapping
import org.springframework.web.bind.annotation.RequestParam
import org.springframework.web.bind.annotation.RestController

/**
 * What a vault holds: `…/sections`, `…/section-headers`, `…/section-headers/batch-get` and
 * `…/nodes/{nodeId}` of `/vaults/{vaultId}`.
 *
 * @property cloak Cloak operations.
 * @property callers Caller resolution.
 * @param problems Builds the problems.
 */
@RestController
@RequestMapping("${CloakPaths.BASE}/vaults/{vaultId}")
internal class SectionController(
    private val cloak: CloakServer,
    private val callers: Callers,
    problems: Problems,
) : CloakController(problems) {
    /** `GET /vaults/{vaultId}/sections`. */
    @GetMapping("/sections")
    @CloakOperation("listVaultSections")
    fun list(
        request: HttpServletRequest,
        @PathVariable vaultId: String,
        @RequestParam(required = false) afterChange: String?,
        @RequestParam(required = false) limit: String?,
    ): SectionPage =
        cloak.sections.list(callers.require(request), Params.vault(vaultId), Params.queryLong(afterChange, "afterChange", minimum = 0), Params.limit(limit))
            .toApi()

    /** `GET /vaults/{vaultId}/section-headers`. */
    @GetMapping("/section-headers")
    @CloakOperation("listVaultSectionHeaders")
    fun headers(
        request: HttpServletRequest,
        @PathVariable vaultId: String,
        @RequestParam(required = false) afterChange: String?,
        @RequestParam(required = false) limit: String?,
    ): SectionHeaderPage =
        cloak.sections.headers(
            callers.require(request),
            Params.vault(vaultId),
            Params.queryLong(afterChange, "afterChange", minimum = 0),
            Params.indexLimit(limit),
        ).toApi()

    /** `POST /vaults/{vaultId}/section-headers/batch-get`. */
    @PostMapping("/section-headers/batch-get")
    @CloakOperation("batchGetSectionHeaders")
    fun batchHeaders(
        request: HttpServletRequest,
        @PathVariable vaultId: String,
        @RequestBody body: BatchGetSectionHeadersRequest,
    ): BatchGetSectionHeadersResponse =
        Params.vault(vaultId).let { cloak.sections.headers(callers.require(request), it, body.toCore(it)) }.toApi()

    /** `GET /vaults/{vaultId}/nodes/{nodeId}`. */
    @GetMapping("/nodes/{nodeId}")
    @CloakOperation("getNode")
    fun node(
        request: HttpServletRequest,
        @PathVariable vaultId: String,
        @PathVariable nodeId: String,
        @RequestParam(required = false) cursor: String?,
    ): NodeSections = cloak.nodes.get(callers.require(request), NodeAddress(Params.vault(vaultId), Params.node(nodeId)), cursor).toApi()
}
