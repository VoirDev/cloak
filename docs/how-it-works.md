# How Cloak works

This page explains the model; [`PROTOCOL.md`](../cloak-protocol/PROTOCOL.md) defines every byte and
rule of it, and the section numbers below point there. [Scenarios](scenarios.md) walks through what
happens in each situation.

## Where it runs

Cloak is a library, not a service. It runs in two places of the host application:

- **On the backend**, the Spring Boot starter (or the core, in any JVM host) serves the Cloak API
  under `/cloak/v1` next to the host's own endpoints, and keeps its tables in a PostgreSQL schema of
  its own ([backend](backend.md)).
- **In the client**, the TypeScript client does all cryptography on the device and checks everything
  the server returns ([client](client.md)).

The host keeps its own sign-in and tells Cloak who is calling. The server is treated as an active
adversary: it may lie, replay old answers, hide data and act together with a member, and clients
refuse what does not verify ([security model](security.md)).

## Users and their keys

Cloak names a user by a UUID derived from the host's user id (§5.0). Each user has an identity:

- an encryption key pair and a signing key pair, in a **bundle** the server stores encrypted;
- a **password** and a random **secret key** (`CS1-…`) that stays on the user's devices. Together
  they open the bundle (§5.3). The server has neither, so guessing the password alone opens nothing;
- a **recovery key** (`CR1-…`), shown at registration and at each key replacement. It restores
  access, replaces the keys, and is asked for when a vault is handed over or the account deleted.

Each new version of a person's keys is signed with the recovery key of the one before, so a client
follows a person from the version it first trusted (§5.2). To add someone new, the user compares
their **fingerprint** in person or by QR code, unless a vault the user accepted vouches for them
(§9).

## Vaults

A vault is the unit of access. A **personal** vault belongs to one person, and nobody can ever be
added to it. A **shared** vault has members with roles. The kind is chosen when the vault is made
and never changes.

|                                                                     | Viewer | Editor | Admin | Owner                                     |
| ------------------------------------------------------------------- | ------ | ------ | ----- | ----------------------------------------- |
| Read everything in it, old content too                              | yes    | yes    | yes   | yes                                       |
| Create, change and delete records                                   |        | yes    | yes   | yes                                       |
| Invite and remove viewers and editors, change roles, rotate the key |        |        | yes   | yes                                       |
| Invite and remove admins, hand the vault over, delete it            |        |        |       | yes                                       |
| Leave                                                               | yes    | yes    | yes   | no: the owner hands it over or deletes it |

Everyone manages only members with a weaker role. Access has no finer grain than a vault: to share
one password with one person, use a vault for the two of them.

Each vault has a **versioned key** sealed to every member (§6), and a **log**: every change to
members, roles and keys is an entry signed by its author and chained to the one before (§7). Every
member's client replays the log and checks every rule, so neither the server nor anyone without the
needed role can add a member, change a role or hand out a key.

An invited person holds the vault key from the start, but the server serves them the records only
once they accept (§12.4). An invitation has no date: it stays open until they answer, an admin
removes them, or they replace their keys.

## Losing access

One rule covers it all: **somebody lost access, so the vault gets a new key and a checkpoint**
(§7.4).

1. One signed entry takes the access away. An honest server closes it at once.
2. The client of an admin or the owner then rotates the key by itself, and signs a **checkpoint**: a
   list of what is in the vault at that moment.

Boris leaves: his client signs "I leave". Anna removes Boris: her client signs "Boris is removed".
The rest is the same. If Anna's app closes in between, the client of the next admin to sign in
finishes. Nobody else waits, and nothing is re-encrypted: old content stays readable through the key
chain.

The checkpoint is what stops back-dating (§7.5). Boris can still sign something with yesterday's
date, but it is not in the list, so every reader refuses it.

## Records

A **node** holds the secrets of one record of the application. It lives in exactly one vault, under
a random id, and is made of named **sections**, such as `password` and `notes`. Each section is a
JSON document encrypted on the device and signed by its writer (§8).

- **Saving** names the version the user was shown. When someone else saved in between, nothing is
  overwritten: the user sees both and decides.
- **Sharing** a record means creating it in a shared vault, as a record of its own. When it is to
  leave the personal vault, the application then deletes the original.
- **Deleting** a record is one signature over the versions the user saw. It is final, and its id is
  never used again.

## Key replacement

When keys may have leaked, the user replaces them with the recovery code (§5.6):

1. **One small request** makes the new keys. From then on an honest server accepts nothing signed
   with the old ones, in any vault, and the host ends the user's other sign-ins.
2. **Then vault by vault**: the client records the new keys, rotates the vault key where the user is
   the owner or an admin, and renews the acceptance of a personal vault. In a shared one it first
   shows the user the members.

The steps can be interrupted and go on from any device. Nothing is undone: what the old keys signed
stays. After a theft the secrets themselves must be changed, since the thief has read them.

## What a device remembers

A device keeps, encrypted under a key from the user's bundle (§15), whom it trusts, the newest
verified state of each vault and the newest write it saw of each section. An older log or an older
write is refused as a **rollback**, a different history as a broken chain or a **fork**, and a
section that vanished without a signed reason is reported as missing. The store can lose these
records, which only makes the device trust as a new one would; it cannot forge them.

## Deleting

Every deletion is final. Cloak has no trash, no earlier versions and no backup.

- **A record**: signed by an editor, so members verify who deleted it. What the host removes without
  a user is shown as removed by the service, unconfirmed.
- **A vault**: signed by its owner. Its content goes; its log stays, so members verify who deleted
  it.
- **An account**: the client leaves other people's vaults and deletes the user's own, one by one; a
  last request erases the identity (§5.7). An owner of a vault with other members hands it over or
  deletes it first. The host can erase a user, or a vault, as well.
