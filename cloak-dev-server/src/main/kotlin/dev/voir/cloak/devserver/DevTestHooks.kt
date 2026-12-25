package dev.voir.cloak.devserver

import dev.voir.cloak.server.CloakServer
import dev.voir.cloak.server.identity.domain.HostUserId
import dev.voir.cloak.server.node.domain.NodeAddress
import dev.voir.cloak.server.node.domain.PurgeResult
import org.springframework.http.HttpStatus
import org.springframework.web.bind.annotation.PathVariable
import org.springframework.web.bind.annotation.PostMapping
import org.springframework.web.bind.annotation.RequestParam
import org.springframework.web.bind.annotation.ResponseStatus
import org.springframework.web.bind.annotation.RestController
import java.util.UUID

/**
 * Test-only hooks that stand in for what a real host does from its own code, so client
 * end-to-end tests can drive it over HTTP. Anyone may call them: this host is never deployed, and
 * the starter has no such endpoint.
 *
 * @property cloak Cloak operations.
 */
@RestController
internal class DevTestHooks(
    private val cloak: CloakServer,
) {
    /**
     * `POST /dev/users/{hostUserId}/erase`: the host's erasure of a user (`PROTOCOL.md` §5.7), through
     * [dev.voir.cloak.server.identity.IdentityOperations.erase], and of the vaults they own that nobody
     * else is in. Idempotent.
     *
     * @param hostUserId The host's id of the user to erase.
     */
    @PostMapping("/dev/users/{hostUserId}/erase")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    fun erase(@PathVariable hostUserId: String) {
        cloak.identity.erase(HostUserId.of(hostUserId)).filterNot { it.hasOthers }.forEach { cloak.vaults.erase(it.vaultId) }
    }

    /**
     * `POST /dev/vaults/{vaultId}/nodes/{nodeId}/purge?user={hostUserId}`: the host removing a record of a user
     * whose data ends, through [dev.voir.cloak.server.node.NodeOperations.purge].
     *
     * @param vaultId The node's vault.
     * @param nodeId The node.
     * @param user The host's id of the user whose data ends.
     * @return What came of it.
     */
    @PostMapping("/dev/vaults/{vaultId}/nodes/{nodeId}/purge")
    fun purge(@PathVariable vaultId: UUID, @PathVariable nodeId: UUID, @RequestParam user: String): Map<String, PurgeResult> =
        mapOf("result" to cloak.nodes.purge(user, listOf(NodeAddress.of(vaultId, nodeId))).values.single())
}
