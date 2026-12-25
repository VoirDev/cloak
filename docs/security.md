# Security model

What Cloak protects against, who is responsible for what, and what stays your risk. The protocol's
own account is [`PROTOCOL.md`](../cloak-protocol/PROTOCOL.md) §1 and §16.

## Whom it protects against

| Who                                 | What holds                                                        | What cannot                                                                                |
| ----------------------------------- | ----------------------------------------------------------------- | ------------------------------------------------------------------------------------------ |
| An outsider                         | Reads and writes nothing                                          |                                                                                            |
| A thief of the server's database    | Cannot read content                                               | People, roles, sizes, times and section names are visible                                  |
| A hacked or lying server            | Cannot read content, forge a change, or add a member              | Can refuse to answer, hide what is new, and show old data to a device that never saw newer |
| A former member, honest server      | Reads and writes nothing from the moment access ends              | Knows what they saw                                                                        |
| A former member with a lying server | Gets no key made afterwards; adds nothing once the key is rotated | Reads and can back-date until the rotation (`PROTOCOL.md` §16)                             |
| A thief of a user's keys            | Loses every right once the keys are replaced                      | Has read everything the user could                                                         |
| A thief of an unlocked device       | Cannot replace the keys, hand a vault over or delete the account  | Can do all else the user can                                                               |

What makes it hold:

- Every change to members, roles and keys, every write and every deletion is signed by the person
  who made it, and every reader checks the signature and whether they had the right.
- A vault key is used only when it matches the commitment in the signed log, so nobody can hand out
  a key of their choosing.
- People's keys are pinned. Other keys under the same name raise an alarm.
- A device refuses anything older than what it has seen.
- The recovery code, which no device keeps, is needed for what hands everything over or ends it:
  replacing keys, passing a vault on, deleting the account.

## Who is responsible for what

Three sides: the **library** (Cloak's client and server modules), the **application** (the screens a
person sees) and the **host** (your backend). Where the border runs:

- What mathematics can check, the library does, and gives no way around it.
- What needs a person's decision, the application asks. The library refuses until there is one.
- Identity, contracts and infrastructure are the host's.

| Matter                           | Library                                                                                                     | Application                                                                  | Host                                                                                              | If forgotten                                             |
| -------------------------------- | ----------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------- | -------------------------------------------------------- |
| Who is calling                   | Takes the id                                                                                                |                                                                              | **Sign-in and second factor.** An id that never changes, is never reused and is no e-mail address | Someone gets another person's account                    |
| Encryption, signatures, checks   | **All of it**                                                                                               | Never works around a refusal                                                 |                                                                                                   |                                                          |
| Codes                            | Makes them; finishes only once the recovery code was typed back                                             | **Shows them** and says what each is for                                     | Never asks for them                                                                               | A forgotten password loses everything                    |
| Fingerprints                     | Refuses to add a stranger without one                                                                       | **A screen to compare**, in person or by QR code                             |                                                                                                   | Trusting keys the server chose                           |
| Invitations                      | Keeps the records from them until they accept                                                               | Shows "accept" and "decline", and to admins **who has not answered yet**     | Sends the message                                                                                 | A forgotten invitation stays open                        |
| Unfinished work                  | One list, and finishes what needs no decision                                                               | Shows what is left                                                           |                                                                                                   | Some vaults stay on an old key                           |
| What cannot be undone            | Asks for the recovery code where it is needed                                                               | **Asks "are you sure?"**, for deleting a vault above all                     |                                                                                                   | One click erases a vault for everyone                    |
| After a theft                    | Ends the old keys; shared vaults wait until the user accepts them anew                                      | **Leads the user through it**, reminds them to change the secrets themselves | **Ends all other sign-ins**                                                                       | The thief goes on reading                                |
| Someone leaves the company       | Names the vaults they own                                                                                   | "Hand over", "Delete"                                                        | **Closes the sign-in only after** the owner handed over or deleted their vaults                   | A vault without a usable owner, which nobody can pass on |
| Names of vaults                  | Does not know them; gives the verified members                                                              | **Shows the members beside the name**, also before saving                    | Keeps the name                                                                                    | A password lands in the wrong vault                      |
| Where a record is                | The verified list                                                                                           | Takes addresses from it                                                      | Its own record is only a hint                                                                     | The server slips in another vault                        |
| Removing a record as the service | Removes it and says clearly what happened                                                                   |                                                                              | **Decides**; takes the person and the address from its own data, never from a request             | Someone else's record is erased                          |
| Two databases                    | Repeating with the same id is safe                                                                          |                                                                              | Creating: own row first. Deleting: Cloak first                                                    | Orphans                                                  |
| Old versions, trash              | None                                                                                                        | Says so                                                                      |                                                                                                   | An editor deletes everything, and nothing brings it back |
| Content from others              | Returns it as unchecked data                                                                                | **Checks its shape**, never inserts it as HTML                               |                                                                                                   | A member's record runs code                              |
| The device's memory              | Encrypts it                                                                                                 | Asks for persistent storage, closes the session on sign-out                  |                                                                                                   | A rollback goes unnoticed                                |
| Frequency and space              | Bounds sizes; does not start without the host's guard, which it tells who, which vault and how many changes |                                                                              | **Limits how often** a person writes, per vault too; disk quotas                                  | One member writes without end: no rotation gets through  |
| Database and releases            | Tables and migrations                                                                                       | A client of the same release                                                 | **TLS, CSRF, backups. Never restores an old database**                                            | Every device believes it is under attack                 |
| The application's code           | Cannot protect it                                                                                           |                                                                              | **Delivers it untampered**                                                                        | Whoever changes it reads everything                      |

More for the host:

- **User ids.** Unique across every identity provider you accept: an OIDC `sub` is unique only
  within its issuer. Compared byte for byte, so normalize their case yourself. Never taken from a
  header the client sets.
- **Cookies.** Allow only trusted origins in a credentialed CORS policy, and accept no `text/plain`
  bodies.
- **Access answers** (`access.canRead` and the others) are about one user. Never show one person
  what another can read.
- **Erasure.** Offer users who lost their recovery code a way to ask for it, and check strongly who
  asks: `identity.erase` and `vaults.erase` need no signature and cannot be undone. Have shared
  vaults handed over first.

## What stays your risk

`PROTOCOL.md` §16 has the full account.

- **A lying server hides what is new**: a change, a deletion, a departure, a rotation. A device that
  has not seen it cannot tell. A phone kept from a rotation goes on writing under the old key.
- **Between a departure and the rotation**, the one who left can, with such a server, read and
  back-date. What gets into the checkpoint stays. Such a server can also put the rotation off.
- **Until a user's new keys are recorded in a vault**, whoever has the old ones can, with such a
  server, act there as that user: an admin's old keys can add an accomplice. The user's client shows
  the members before the vault is accepted anew.
- **Old keys of a former admin**, with such a server, can show a device that never saw the departure
  a false history from before it.
- **An owner who is gone** without handing over cannot be replaced: the members need a new vault.
- **An altered application** sees everything, the codes included. The recovery code is typed when a
  vault is handed over and an account deleted; spyware gets the strongest code at that moment.
- **A device without memory** that makes a checkpoint confirms what the server showed it.
- **An admin working with the server** can bring back an old version of a section under its writer's
  name.
- **Any editor** can overwrite or delete everything in the vault, and use up its limits for good.
  Give each person the weakest role that does the job.
- **An old recovery code** someone has seen lets them, with such a server, show a device that does
  not know the newest keys false ones. Destroy it after a replacement. Someone whose code was seen
  while the server may have been hacked starts anew under another name, and is invited again
  (`PROTOCOL.md` §5.0).
- **Dates** of entries and writes are the server's word.
- **Names of vaults** are the host's. A hacked server can swap two of them; the verified members
  beside the name give it away.
- **Metadata**: the server sees vaults, members, roles, who invited whom, section names, record ids,
  sizes rounded up to 256 bytes and times. Any signed-in user can learn whether a host user id has a
  Cloak identity. Name sections by category, never by content.
- **Availability**: the server can delete or withhold anything. Keep copies where losing data would
  matter.

Cloak is experimental. The API, the protocol and stored data may change with any release before
1.0.0, and it may have security holes nobody has found yet. If you find one, please [report
it](../SECURITY.md).
