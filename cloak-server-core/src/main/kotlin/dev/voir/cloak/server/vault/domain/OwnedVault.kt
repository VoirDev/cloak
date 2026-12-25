package dev.voir.cloak.server.vault.domain

import java.util.UUID

/**
 * A vault an erased user owns (`PROTOCOL.md` §5.7), for the host to erase or to leave.
 *
 * @property vaultId The vault.
 * @property hasOthers Whether anyone else who is not deleted is in it, invited people included.
 */
public data class OwnedVault(
    /** The vault. */
    public val vaultId: UUID,
    /** Whether anyone else who is not deleted is in it, invited people included. */
    public val hasOthers: Boolean,
)
