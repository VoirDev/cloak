# Scenarios

What happens in each situation, step by step, and what to watch for. Anna owns a shared vault, Boris
is invited to it, Vera is its admin. The rules are in [`PROTOCOL.md`](../cloak-protocol/PROTOCOL.md)
(§), the calls in the [client guide](client.md), and who does what in the
[security model](security.md#who-is-responsible-for-what).

## When which key changes

Content is **never re-encrypted**. Old sections stay under their old key until someone saves them
again.

| What happened                      | The person's keys | The vault's key                       | Checkpoint | Who notices                                 |
| ---------------------------------- | ----------------- | ------------------------------------- | ---------- | ------------------------------------------- |
| Saved, created or deleted a record |                   |                                       |            | nobody                                      |
| Invited, accepted, promoted        |                   |                                       |            | nobody                                      |
| Removed a person                   |                   | **new**                               | yes        | access ends at once, the key follows        |
| Demoted an editor to viewer        |                   | **new**                               | yes        | the same                                    |
| A person left or declined          |                   | **new**                               | yes        | an admin's client does it later, by itself  |
| Changed the password, recovered    |                   |                                       |            | nobody                                      |
| Replaced their keys                | **new**           | **new** where they are owner or admin | yes        | elsewhere an admin's client rotates the key |
| Deleted the account                | gone              | as when leaving                       | yes        | admins of the vaults they were in           |

## Account

**Registering** (§12.1). The client makes the keys and shows two codes; Anna types the recovery code
back; only then the request goes out. The server gets sealed keys only. _Watch for:_ whoever holds
Anna's host session before she registers can register in her place.

**Signing in on a known device** (§12.2). The password is enough when the device remembers the
secret key.

**Signing in on a new device.** Password and `CS1-` code. The device remembers nothing, so it trusts
the server more, but no history older than what Anna signed when she accepted a vault (§9).

**Changing the password** (§5.5). Only the lock on the keys changes; vaults are untouched. It does
not help against someone who already took the keys.

**Losing the password or the secret key** (§5.5). The recovery code sets a new password and a new
`CS1-` code. Everything else stays.

**Losing the recovery code.** Anna goes on working, but can never replace her keys, hand a vault
over or delete her account. No new code can be issued, since a thief could ask for one too.

**Losing everything** (§5.0). The data is lost. The host checks who asks, erases the identity and
gives Anna a new user id. She registers anew and is invited again. Nobody can read her personal
vaults any more. The others go on in a shared vault she owned, without an owner.

**The laptop was stolen** (§5.6).

1. On another device Anna types the recovery code and a new password, and gets two new codes. The
   old ones are destroyed.
2. One small request replaces the keys. From that second an honest server takes nothing signed with
   the old ones.
3. Cloak asks the host to end all her other sign-ins. If that fails, trying again is the host's
   part.
4. Vault by vault: her new keys are recorded; where she is the owner or an admin, the key is
   rotated.
5. Her personal vaults go on by themselves. Each shared vault shows her its members and waits: she
   removes strangers and accepts it anew, or leaves it.
6. She changes the secrets themselves: the thief has read them.

_Watch for:_ until she has come to a vault, what the thief put there looks real, and a hacked server
can let the thief go on.

**The replacement was interrupted.** Any device with the new keys goes on. The application shows
"new keys recorded in 7 of 10 vaults, key rotated in 5 of 10". A broken or busy vault holds up no
other. Anna writes nowhere before that vault is done.

**Replacing keys without a theft.** The same steps, and shared vaults wait for her as well.

**No answer came to the replacement.** The client looks at what the server holds. Until that is
certain, Anna keeps the old and the new codes.

**The other devices after a replacement** (§15). They forget everything and ask for the new password
and code.

**How others see it** (§7.6). They go on working. In each vault Anna acts with the keys its log
names; once her new ones are recorded there, the old ones count for nothing. How often she replaces
them stops nobody.

**Deleting the account** (§5.7). Recovery code; then the client leaves other people's vaults and
deletes Anna's own one by one; a last request erases the identity. While she owns a vault with
others, nothing starts: she hands it over or deletes it first. If she stops halfway, she has left
some vaults and still has the account.

**The service erases a user** (§5.7). The host calls `identity.erase`. Nobody signed, so members see
the person as deleted, by the server's word, and an admin removes them. The vaults the user owned
stay until the host erases them one by one with `vaults.erase`. _Watch for:_ a shared vault not
handed over before has no usable owner ever again.

**Two tabs, or two devices, at once** (§15). Tabs share the device's memory under a lock. When one
replaces the keys or deletes the account, the others stop and ask to sign in.

## Vaults and people

**Creating a vault** (§12.3). Personal or shared, for good. Nobody can be added to a personal one,
not even with stolen keys.

**Inviting Boris** (§12.4).

1. Vera picks the person and the role.
2. If her device does not know Boris, they compare fingerprints. It knows him when he is in a vault
   she accepted.
3. Boris holds the vault key at once; an honest server gives him the records only once he accepts.
4. Cloak tells nobody: the host sends the message.

_Watch for:_ an invitation does not run out by itself. Until Vera removes him, Boris can accept it,
and with a hacked server he could read before that. Someone without an account registers first.

**Boris accepts.** One signature, his own decision for each vault. The people in it now count as
known to him.

**Boris declines or leaves** (§7.4). One signature, "I leave", without a code. Access ends at once.
The client of the next admin to sign in rotates the key by itself. _Watch for:_ until then Boris,
together with a hacked server, can read what is new and back-date.

**The invitation ended.** Boris replaced his keys before accepting: "invite again" removes and adds
him. Or Vera removes him. Nobody is removed automatically.

**Vera removes Boris** (§7.4). One signed entry closes his access; then her client rotates the key.
Until that is done it shows "removed, the key is still old". If she closes the app, another admin's
client finishes. Nobody else waits.

**Someone saves while the key is being rotated.** The server refuses with what changed; the client
adds it and repeats, for up to a minute. If it does not get through, the vault goes on working and
the rotation is tried at the next sign-in. Someone who writes without end is stopped by the host's
guard.

**Removing Boris from five vaults.** First his access ends in all five, then the keys are rotated.
"3 of 5" is a state one can go on from.

**Changing a role** (§7.2). A promotion is one entry. A demotion to viewer stops writing at once,
and the key follows. Nobody changes their own role, and an admin cannot touch another admin.

**Handing the vault over** (§12.3). Anna compares Vera's fingerprint in person and types her
recovery code. One entry: Vera is the owner, Anna an admin. Vera must have accepted the vault; she
is not asked. If she does not want it, she hands it on or deletes it.

**An owner leaves the company.** They hand over or delete their vaults first; then the host closes
their sign-in. An owner who is gone for good cannot be replaced: the members make a new vault.

**Deleting a vault** (§12.3). Only the owner, without a code, so the application asks first.
Everything goes for everyone. The log stays, and each member's client verifies who did it.

**Replacing a key that does not open.** Vera's client sent Boris a wrong key. Any admin rotates the
key, and everybody gets a good one.

## Records

**Creating a record** (§8.3). The application makes the id and stores it in its own row, then
creates the record with its first sections. There are no empty records, and nobody signs for having
created one: each section says who wrote it last. An interrupted creation is repeated with the same
id.

**Saving.** The change names the version Anna was shown. If Vera saved in between, nothing is
written; Anna sees both and decides.

**A save got no answer.** The client looks: if the change is there, it is done; otherwise it sends
the same bytes again.

**Deleting a section.** Like saving. The name may be used again. The last section goes only with the
record.

**Deleting a record** (§8.5). One signature over the versions Anna saw. If someone changed or added
a section, it is refused and shown again. It is final, and the id is never free again. _Watch for:_
a hacked server can show a deleted record as alive to a device that never saw the deletion, until
the next checkpoint. In a personal vault that can be years.

**Putting a record into a shared vault** (§12.5). Anna is shown who will read it. The application
creates it there and, when it is to leave her personal vault, deletes the original. _Watch for:_ an
app closed between the two leaves it in both vaults: delete the original again later.

**The service removes a record.** `nodes.purge`. Members see "removed by the service", confirmed by
nobody.

**Someone deleted everything.** An editor can. No earlier version exists; `history` says who did it.

## Trust

**Meeting someone for the first time** (§9). Their keys are trusted when Anna compared the
fingerprint, or when a vault she accepted names them. An invitation from a stranger says "Anna" only
because the server says so.

**A person's keys changed.** Signed with their recovery key: the client follows. Not signed: an
alarm with both fingerprints, and no vault with that person opens until they are compared in person.

**"Anna" is not Anna.** A comparison in person shows that a vault holds false keys. There the user
can only remove the impostor, leave or delete the vault, and then changes the secrets kept there.

**The server shows an old vault, section or history** (§7.6, §8.4). A device that saw newer refuses
it: `rollback` for older state, and for another history `broken_chain` for the log and `fork` for a
section. A section that vanished without a signed reason is
reported as missing.

**The server hides something new.** A device that has not seen it cannot tell. The proof comes only
when it reads a write made on the real history.

**The device lost its memory.** It trusts as a new device does. Persistent storage makes this rare.

**The server was restored from an old backup.** Every device takes it for an attack. The only way
out is to clear each device's local state.

## Server and host

**The server says "busy".** Nothing was applied. The client repeats the same bytes for up to a
minute.

**A limit is reached** (§13). Creating stops; changing, deleting and removing people go on.

**Someone writes without end.** The host's guard is told who, in which vault and how many changes,
and refuses.

**What the server sees though all is encrypted:** people, roles, who invited whom, record ids,
section names, sizes, times. Not the content, and not the names of vaults, which the host keeps.
