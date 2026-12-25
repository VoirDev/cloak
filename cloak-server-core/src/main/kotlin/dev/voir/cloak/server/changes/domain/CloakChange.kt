package dev.voir.cloak.server.changes.domain

import dev.voir.cloak.server.node.domain.NodeId
import dev.voir.cloak.server.section.domain.SectionWriteInput
import dev.voir.cloak.server.section.domain.SeenSection
import dev.voir.cloak.server.vault.domain.AcceptanceSignature
import dev.voir.cloak.server.vault.domain.LogEntryInput
import dev.voir.cloak.server.vault.domain.MemberEnvelope
import dev.voir.cloak.server.vault.domain.VersionEnvelope
import kotlinx.io.bytestring.ByteString

/**
 * One change of a vault (`PROTOCOL.md` §12.0). A request holds a list of them for one vault, applied
 * whole or not at all, each in the state the ones before it leave.
 */
public sealed interface CloakChange {
    /**
     * Creates the vault, personal or shared, with the caller as its owner (`PROTOCOL.md` §12.3). The first
     * change of its request.
     *
     * @property keyEnvelope Key version 1 sealed to the caller's current keys.
     * @property log The signed `vault_created`.
     * @property acceptance The caller's acceptance of the new vault.
     */
    public data class CreateVault(
        /** Key version 1 sealed to the caller. */
        public val keyEnvelope: ByteString,
        /** The signed `vault_created`. */
        public val log: LogEntryInput,
        /** The caller's acceptance. */
        public val acceptance: AcceptanceSignature,
    ) : CloakChange

    /**
     * Appends one signed entry that needs nothing beside it: a role, a removal, the
     * caller's replaced keys, the vault's new owner, or its deletion as the last change of its request.
     *
     * @property log The signed entry.
     */
    public data class AppendEntry(
        /** The signed entry. */
        public val log: LogEntryInput,
    ) : CloakChange

    /**
     * Invites a person with the vault keys sealed to them (`PROTOCOL.md` §12.4).
     *
     * @property keyEnvelopes The current key and every version it does not lead to, each once.
     * @property log The signed `member_added`.
     */
    public data class AddMember(
        /** The vault keys sealed to the new member. */
        public val keyEnvelopes: List<VersionEnvelope>,
        /** The signed `member_added`. */
        public val log: LogEntryInput,
    ) : CloakChange

    /**
     * Rotates the vault key (`PROTOCOL.md` §7.4), as the only change of its request.
     *
     * @property previousVersion The newest earlier key version the caller can open; 0 for none.
     * @property previousWrappedKey The key of [previousVersion] wrapped by the new one; `null` exactly
     *   when that is 0.
     * @property envelopes The new key for every member who is not deleted, sealed to their newest keys.
     * @property throughChangeSeq The vault's last change number the checkpoint covers; unsigned.
     * @property log The signed `key_rotated`.
     */
    public data class RotateVault(
        /** The newest earlier key version the caller can open. */
        public val previousVersion: Int,
        /** The key of [previousVersion] wrapped by the new one. */
        public val previousWrappedKey: ByteString?,
        /** The new key for every member. */
        public val envelopes: List<MemberEnvelope>,
        /** The vault's last change number the checkpoint covers. */
        public val throughChangeSeq: Long,
        /** The signed `key_rotated`. */
        public val log: LogEntryInput,
    ) : CloakChange

    /**
     * Accepts a vault the caller was added to, or renews that with their current keys (`PROTOCOL.md` §9,
     * §12.4).
     *
     * @property acceptance The signed acceptance.
     */
    public data class AcceptVault(
        /** The signed acceptance. */
        public val acceptance: AcceptanceSignature,
    ) : CloakChange

    /**
     * Creates, changes or deletes a section with one signed write (`PROTOCOL.md` §8.3).
     *
     * @property createsNode Whether the request creates the node; the same on every write of it. Unsigned.
     * @property input The signed fields and the ciphertext.
     */
    public data class WriteSection(
        /** Whether the request creates the node. */
        public val createsNode: Boolean,
        /** The signed fields and the ciphertext. */
        public val input: SectionWriteInput,
    ) : CloakChange

    /**
     * Ends a node for good with one signature (`PROTOCOL.md` §8.5).
     *
     * @property nodeId The node.
     * @property sections Every live section as the user was shown it, by ascending bytes of its name.
     * @property logSeq Head of the vault log the caller verified right before.
     * @property logHeadHash Hash of that head.
     * @property writerKeyVersion The caller's key version that signed.
     * @property signature Signature over the canonical deletion.
     */
    public data class DeleteNode(
        /** The node. */
        public val nodeId: NodeId,
        /** Every live section as the user was shown it. */
        public val sections: List<SeenSection>,
        /** Head of the vault log the caller verified right before. */
        public val logSeq: Long,
        /** Hash of that head. */
        public val logHeadHash: ByteString,
        /** The caller's key version that signed. */
        public val writerKeyVersion: Int,
        /** Signature over the canonical deletion. */
        public val signature: ByteString,
    ) : CloakChange
}
