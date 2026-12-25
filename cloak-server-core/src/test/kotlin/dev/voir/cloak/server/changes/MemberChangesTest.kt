package dev.voir.cloak.server.changes

import dev.voir.cloak.server.CloakFixture
import dev.voir.cloak.server.assertCloakError
import dev.voir.cloak.server.assertInvalid
import dev.voir.cloak.server.changes.domain.CloakChange
import dev.voir.cloak.server.error.CloakErrorCode
import dev.voir.cloak.server.meta.Limits
import dev.voir.cloak.server.testing.TestBlobs
import dev.voir.cloak.server.testing.TestClient
import dev.voir.cloak.server.vault.domain.Role
import dev.voir.cloak.server.vault.domain.VaultKind
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** Inviting and removing people, roles, leaving and handing a vault over. */
class MemberChangesTest {
    private val cloak = CloakFixture()
    private val alice = cloak.user()
    private val bob = cloak.user()
    private val vera = cloak.user()
    private val vault = cloak.vault(alice)

    @Test
    fun `an admin invites below their own role, an editor nobody`() {
        cloak.join(alice, vault, bob, Role.ADMIN)

        assertCloakError(CloakErrorCode.ROLE_REQUIRED) { cloak.invite(bob, vault, vera, Role.ADMIN) }
        cloak.join(bob, vault, vera, Role.EDITOR)

        assertEquals(Role.ADMIN, assertCloakError(CloakErrorCode.ROLE_REQUIRED) { cloak.invite(vera, vault, cloak.user(), Role.VIEWER) }.role)
        assertEquals(bob.id, cloak.view(vera, vault).addedByUserId)
    }

    @Test
    fun `nobody is added again, unknown, deleted or with older keys`() {
        cloak.invite(alice, vault, bob)
        assertCloakError(CloakErrorCode.ALREADY_EXISTS) { cloak.invite(alice, vault, bob) }

        val unknown = TestClient()
        assertEquals(unknown.id, assertCloakError(CloakErrorCode.IDENTITY_REQUIRED) { cloak.invite(alice, vault, unknown) }.userId)

        val old = vera.device()
        cloak.replaceKeys(vera)
        val replaced = assertCloakError(CloakErrorCode.IDENTITY_VERSION_CONFLICT) { cloak.invite(alice, vault, old) }
        assertEquals(vera.id to 2, replaced.userId to replaced.currentVersion)

        cloak.server.identity.delete(vera.id, vera.deleteIdentity(cloak.soon()))
        assertEquals(vera.id, assertCloakError(CloakErrorCode.IDENTITY_DELETED) { cloak.invite(alice, vault, vera) }.userId)
    }

    @Test
    fun `nobody enters a personal vault`() {
        assertCloakError(CloakErrorCode.LOG_REJECTED) { cloak.invite(alice, cloak.vault(alice, VaultKind.PERSONAL), bob) }
    }

    @Test
    fun `an invitation seals the current key and any earlier one, but none there is not`() {
        cloak.act(alice, vault) { rotate() }
        fun invite(vararg versions: Int) = cloak.act(alice, vault) {
            add(bob.keys, Role.VIEWER)
            val invitation = changes.single() as CloakChange.AddMember
            changes[0] = invitation.copy(keyEnvelopes = versions.map { invitation.keyEnvelopes.single().copy(keyVersion = it) })
        }

        assertCloakError(CloakErrorCode.VAULT_CHANGED) { invite(1) }
        assertInvalid("maximum", "/changes/0/keyEnvelopes/1/keyVersion") { invite(2, 3) }
        assertCloakError(CloakErrorCode.VALIDATION_FAILED) { invite(2, 2) }
        assertCloakError(CloakErrorCode.VALIDATION_FAILED) { invite() }
        invite(2, 1)

        assertEquals(listOf(1, 1), cloak.server.vaults.keys(bob.id, vault).map { it.envelopes.size })
    }

    @Test
    fun `an invitation ends when the person replaces their keys, and is sent again`() {
        cloak.invite(alice, vault, bob)
        val old = bob.keys
        cloak.replaceKeys(bob)

        assertCloakError(CloakErrorCode.NOT_FOUND) { cloak.server.vaults.keys(bob.id, vault) }
        assertEquals(emptyList(), cloak.server.vaults.list(bob.id, pending = true).items)
        cloak.act(alice, vault) {
            remove(old)
            add(bob.keys, Role.EDITOR)
        }
        cloak.act(bob, vault) { accept() }

        assertEquals(2, cloak.view(bob, vault).acceptance?.keyVersion)
    }

    @Test
    fun `somebody whose keys the vault commits are replaced gets no stronger role, only a weaker one`() {
        cloak.join(alice, vault, bob, Role.EDITOR)
        val old = bob.keys
        cloak.replaceKeys(bob)

        val refusal = assertCloakError(CloakErrorCode.IDENTITY_VERSION_CONFLICT) { cloak.act(alice, vault) { setRole(old, Role.ADMIN) } }
        assertEquals(bob.id to 2, refusal.userId to refusal.currentVersion)
        cloak.act(alice, vault) { setRole(old, Role.VIEWER) }
        // They accepted, though with keys they replaced since.
        assertEquals(emptyList(), cloak.view(alice, vault).unacceptedUserIds)
    }

    @Test
    fun `members leave with one entry, invited ones too, and the owner does not`() {
        cloak.join(alice, vault, bob, Role.VIEWER)
        cloak.invite(alice, vault, vera)

        cloak.act(bob, vault) { remove(bob.keys) }
        cloak.act(vera, vault) { remove(vera.keys) }
        assertCloakError(CloakErrorCode.LOG_REJECTED) { cloak.act(alice, vault) { remove(alice.keys) } }

        assertEquals(1, cloak.number("select count(*) from cloak.vault_members"))
        assertEquals(1, cloak.number("select count(*) from cloak.vault_envelopes"))
    }

    @Test
    fun `whoever is no member any more reads the log up to there and nothing after`() {
        cloak.join(alice, vault, bob)
        cloak.act(alice, vault) { remove(bob.keys) }
        cloak.act(alice, vault) { rotate() }

        val log = cloak.server.vaults.log(bob.id, vault)

        assertEquals(3L to 3, log.headSeq to log.items.size)
        assertCloakError(CloakErrorCode.NOT_FOUND) { cloak.server.sections.list(bob.id, vault) }
        assertCloakError(CloakErrorCode.NOT_FOUND) { cloak.server.vaults.log(vera.id, vault) }
    }

    @Test
    fun `somebody removed and invited again in one request starts over`() {
        cloak.join(alice, vault, bob, Role.ADMIN)

        cloak.act(alice, vault) {
            remove(bob.keys)
            add(bob.keys, Role.VIEWER)
        }

        val view = cloak.view(bob, vault)
        assertEquals(Role.VIEWER to false, view.role to view.accepted)
        assertNull(view.acceptance)
        assertEquals(listOf(bob.id), cloak.view(alice, vault).unacceptedUserIds)
        assertCloakError(CloakErrorCode.NOT_ACCEPTED) { cloak.server.sections.list(bob.id, vault) }
    }

    @Test
    fun `an invitation taken back in its own request leaves nothing`() {
        cloak.act(alice, vault) {
            add(bob.keys, Role.VIEWER)
            remove(bob.keys)
        }

        assertCloakError(CloakErrorCode.NOT_FOUND) { cloak.server.vaults.keys(bob.id, vault) }
        assertEquals(1, cloak.number("select count(*) from cloak.vault_members"))
    }

    @Test
    fun `someone on replaced keys takes access away, and gives none before accepting again`() {
        cloak.join(alice, vault, bob, Role.EDITOR)
        cloak.join(alice, vault, vera, Role.EDITOR)
        cloak.replaceKeys(alice)
        cloak.act(alice, vault) { record() }

        assertCloakError(CloakErrorCode.NOT_ACCEPTED) { cloak.act(alice, vault) { setRole(bob.keys, Role.ADMIN) } }
        assertCloakError(CloakErrorCode.NOT_ACCEPTED) { cloak.act(alice, vault) { createNode() } }
        cloak.act(alice, vault) { setRole(bob.keys, Role.VIEWER) }
        cloak.act(alice, vault) { remove(vera.keys) }
        cloak.act(alice, vault) { rotate(listOf(alice.keys, bob.keys)) }
        cloak.act(alice, vault) { accept() }
        cloak.act(alice, vault) { setRole(bob.keys, Role.ADMIN) }
    }

    @Test
    fun `ownership passes at once to someone who accepted, and the old owner stays an admin`() {
        cloak.join(alice, vault, bob, Role.VIEWER)
        cloak.invite(alice, vault, vera)

        assertEquals(vera.id, assertCloakError(CloakErrorCode.NOT_ACCEPTED) { cloak.act(alice, vault) { transfer(vera.keys) } }.userId)
        assertCloakError(CloakErrorCode.LOG_REJECTED) {
            cloak.act(alice, vault) {
                transfer(bob.keys)
                val change = changes.single() as CloakChange.AppendEntry
                changes[0] = change.copy(log = change.log.copy(confirmationSignature = null))
            }
        }
        assertCloakError(CloakErrorCode.BAD_SIGNATURE) {
            cloak.act(alice, vault) {
                transfer(bob.keys)
                val change = changes.single() as CloakChange.AppendEntry
                changes[0] = change.copy(log = change.log.copy(confirmationSignature = TestBlobs.blob(65)))
            }
        }
        cloak.act(alice, vault) { transfer(bob.keys) }

        assertEquals(Role.OWNER to Role.ADMIN, cloak.view(bob, vault).role to cloak.view(alice, vault).role)
        cloak.act(alice, vault) { remove(alice.keys) }
        cloak.act(bob, vault) { delete() }
    }

    @Test
    fun `ownership passes neither to a deleted person nor to one on replaced keys`() {
        cloak.join(alice, vault, bob, Role.ADMIN)
        val old = bob.keys
        cloak.replaceKeys(bob)
        assertEquals(bob.id, assertCloakError(CloakErrorCode.NOT_ACCEPTED) { cloak.act(alice, vault) { transfer(old) } }.userId)

        cloak.server.identity.erase(bob.hostUserId)
        assertEquals(bob.id, assertCloakError(CloakErrorCode.IDENTITY_DELETED) { cloak.act(alice, vault) { transfer(old) } }.userId)
    }

    @Test
    fun `a person holds only so many active invitations, from one inviter and in all`() {
        val limit = Limits.MAX_INVITATIONS_PER_INVITER
        fun invited(count: Int, inviter: TestClient) = cloak.sql(
            """
            with made as (
                insert into cloak.vaults (id, kind, key_version, log_seq, log_head_hash, change_seq, live_section_count, stored_entry_count,
                    created_by_user_id, created_at)
                select gen_random_uuid(), 'shared', 1, 1, log_head_hash, 0, 0, 0, created_by_user_id, created_at
                from cloak.vaults, generate_series(1, $count) where id = '${vault.value}' returning id
            )
            insert into cloak.vault_members (vault_id, user_id, role, user_key_version, keys_digest, added_by_user_id)
            select made.id, k.user_id, 'viewer', 1, sha256('x'), '${inviter.id.value}'
            from cloak.identity_keys k, made where k.user_id = '${bob.id.value}'
            """.trimIndent(),
        )

        invited(limit - 1, alice)
        cloak.invite(alice, vault, bob)
        val other = cloak.vault(alice)
        assertInvalid("max_invitations", "/changes/0/log") { cloak.invite(alice, other, bob) }
        cloak.invite(vera, cloak.vault(vera), bob)

        invited(Limits.MAX_INVITATIONS - limit - 1, cloak.user())
        assertInvalid("max_invitations", "/changes/0/log") { cloak.invite(vera, cloak.vault(vera), bob) }
        // One that is declined makes room.
        cloak.act(bob, vault) { remove(bob.keys) }
        cloak.invite(vera, cloak.vault(vera), bob)
    }

    @Test
    fun `a vault has only so many members, and a removal makes room in the same request`() {
        cloak.join(alice, vault, bob)
        cloak.sql(
            """
            insert into cloak.identities (user_id, host_user_id, key_version, credentials_version, kdf_salt, kdf_memory_kib,
                kdf_iterations, kdf_parallelism, private_key_bundle, recovery_key_bundle, created_at, updated_at)
            select gen_random_uuid(), 'many-' || n, 1, 1, kdf_salt, kdf_memory_kib, kdf_iterations, kdf_parallelism, private_key_bundle,
                recovery_key_bundle, created_at, updated_at
            from cloak.identities, generate_series(1, ${Limits.MAX_MEMBERS_PER_VAULT - 2}) n where user_id = '${bob.id.value}';
            insert into cloak.identity_keys (user_id, key_version, crypto_suite, encryption_public_key, signing_public_key,
                recovery_signing_public_key, signature, created_at)
            select i.user_id, 1, 1, encryption_public_key, sha256(i.host_user_id::bytea), recovery_signing_public_key, signature, now()
            from cloak.identities i, cloak.identity_keys k where i.host_user_id like 'many-%' and k.user_id = '${bob.id.value}';
            insert into cloak.vault_members (vault_id, user_id, role, user_key_version, keys_digest, added_by_user_id)
            select '${vault.value}', user_id, 'viewer', 1, sha256('x'), '${alice.id.value}' from cloak.identities where host_user_id like 'many-%';
            """.trimIndent(),
        )

        assertInvalid("max_members", "/changes/0/log") { cloak.invite(alice, vault, vera) }
        cloak.act(alice, vault) {
            remove(bob.keys)
            add(vera.keys, Role.VIEWER)
        }
        assertFalse(cloak.view(vera, vault).accepted)
    }
}
