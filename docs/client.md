# TypeScript client

`@voirdev/cloak-client` talks to a host's `/cloak/v1` endpoints and does every encryption,
decryption, signature and check on the device. Nothing the server returns is used unchecked. People
are named by the host's own user ids everywhere.

The library has no screens and stores no names. Showing codes, comparing fingerprints, asking "are
you sure?" and telling people that they are invited are the application's ([who does
what](security.md#who-is-responsible-for-what)).

**To start:** the example below, then [codes](#codes-and-passwords), [vaults](#vaults-and-members),
[records](#records), [errors](#errors), [unfinished work](#unfinished-work) and the
[browser requirements](#browser-requirements). The rest can wait until you build that screen.

It runs in browsers and in Node. Install it from GitHub Packages, with a token that may read
packages, after pointing the scope at the registry in `.npmrc`:

```ini
@voirdev:registry=https://npm.pkg.github.com
```

```ts
const cloak = createCloakClient({
  baseUrl: "/cloak/v1",
  storage: createIndexedDbStorage(),
});

// Ask the server before asking for a password.
const status = await cloak.identityStatus(); // "registered" | "none" | "deleted"

// "none": register. Show both codes, and have the user type the recovery code back.
const registration = await cloak.prepareRegistration({ userId: hostUserId, password });
await showCodes(registration.secretKeyCode, registration.recoveryKeyCode);
const session = await registration.complete({ recoveryKeyCode: await askForRecoveryCode() });

// "registered": unlock. A new device needs the secret key code, one that remembers it does not.
const session = await cloak.unlock({ password, secretKeyCode, rememberSecretKey: true });

// A personal vault is the user's alone; a shared one has members. The kind never changes.
// Choose each id first and store it in your own row, then create.
const mine = await session.createVault(newVaultId(), "personal");
const team = await session.createVault(newVaultId(), "shared");

// The same for a record.
const address = { vaultId: mine.id, nodeId: newNodeId() };
await session.createNode(address, { secrets: { password }, general: { ip } });
const record = await session.readNode(address); // every section, checked

// Invite someone new: compare fingerprints in person or by QR code.
await session.confirmFingerprint(borisId, fingerprintBorisShowed);
await session.addMember(team.id, borisId, "viewer");

// Remove him: access ends at once, then the vault gets a new key.
const [result] = await session.removeMembers([team.id], [borisId]);
if (!result.removed)
  showStillHasAccess(result.error); // nothing is thrown for a single vault
else if (!result.keyRotated) showKeyStillOld();
```

`userId` is exactly the id your backend's `CloakPrincipalResolver` returns for this person; with
another one registering fails with `bad_signature`. Outside a browser `baseUrl` is a whole URL.

`createCloakClient` also takes `fetch`, `headers`, a function read before every request for what the
host's authentication needs, such as `() => ({ Authorization: token })`, and
[`passwordHasher`](#password-hashing-off-the-main-thread). On another origin pass a `fetch` that
sets `credentials: 'include'`; the host's CORS policy must allow that origin and expose
`Retry-After` ([backend](backend.md#what-the-host-provides)).

To try it without a backend of your own, run [`cloak-dev-server`](../cloak-dev-server) on your
machine and name the user with `headers: () => ({ "X-Cloak-Dev-User": userId })`. It is not secure
and never deployed.

When `identityStatus()` says `"none"` although `remembersSecretKey(hostUserId)` is true, the server
lost or hides the identity: say so, and do not offer to register. `"deleted"` means that this id can
never register again.

## Codes and passwords

| Code                                  | What it is for                                                                         | Where to keep it                              |
| ------------------------------------- | -------------------------------------------------------------------------------------- | --------------------------------------------- |
| Secret key, `CS1-…` (`secretKeyCode`) | Signing in on a new device, with the password                                          | Within reach; a device may remember it        |
| Recovery, `CR1-…` (`recoveryKeyCode`) | A lost password or secret key; stolen keys; handing a vault over; deleting the account | On paper, somewhere safe, never on the device |

Cloak takes any password that is not empty: how strong it must be is your rule, so check both before
you call.

Ask for the recovery code only when the user has just chosen the action it is for, and never store
it. Without it a user goes on working, but can never again replace their keys, hand a vault over or
delete the account, and no new one can be issued. `session.checkRecoveryKeyCode(code)` tells whether
a code they found is the right one.

| Call                                                                          | Does                                                                                                                                       |
| ----------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------ |
| `cloak.unlock({ password, secretKeyCode?, rememberSecretKey? })`              | Opens the identity and returns the session. Throws `CloakSecretKeyMissingError` when this device remembers no secret key and none is given |
| `cloak.changePassword({ password, newPassword, secretKeyCode? })`             | Changes the password. The keys and both codes stay                                                                                         |
| `cloak.showSecretKeyCode({ password })`                                       | Shows the `CS1-` code again on a device that remembers it                                                                                  |
| `cloak.prepareRecovery({ recoveryKeyCode, newPassword, rememberSecretKey? })` | For a lost password or secret key: returns a new `secretKeyCode` to show; `complete()` returns the session. The recovery code stays        |
| `cloak.prepareKeyReplacement({ … })`                                          | For stolen keys, [below](#replacing-keys)                                                                                                  |

**After a leak neither a new password nor a recovery helps:** whoever took the keys still has them.
Neither ends a session that is open on another device, either; only a key replacement does. Offer
one whenever someone may have learned the password and the secret key, a device was stolen, or a
password stopped working though the user changed nothing.

**Show the codes before `complete()`.** The server may apply a request while its response is lost.
Call `complete()` again after any failure: it looks at what the server holds and finishes when that
is what was prepared. Until it succeeds, tell the user to keep the old codes and the new ones. The
new ones are worthless only after a conflict: `already_exists` or `identity_version_conflict`, and
`credentials_version_conflict` for a recovery. Then another device was faster: start again.

`rememberSecretKey` keeps the secret key on the device, so the next unlock needs only the password.
It is off by default. `prepareRegistration`, `unlock`, `prepareRecovery` and `prepareKeyReplacement`
take it; when a recovery or a replacement does without it, the device remembers none.

**Nothing left to open it.** Someone who lost the recovery code and the password or secret key has
lost their data. The host erases the identity and gives them a new user id
([backend](backend.md#users)); others invite them again. Say so at registration.

## Vaults and members

`createVault(vaultId, kind)` makes a vault with the user as owner; repeating it with the same id
makes no second one. Ask which kind, since it never changes. `listVaults()` returns a page of
`VaultSummary`, the server's unverified word, as `items` and a `nextCursor` to pass back as
`cursor`; `listVaults({ pending: true })` lists open invitations.

`openVault(vaultId)` verifies the log and returns a `VerifiedVault`, every field from it unless said
otherwise:

| Field                                        | Meaning                                                                                                                                                                                                                                                                    |
| -------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `id`, `kind`, `role`, `keyVersion`, `logSeq` | The vault and the user's role in it                                                                                                                                                                                                                                        |
| `addedBy`                                    | Who invited the user, and whether their keys are `vouched` for. When not, "Anna" is only a name the server chose                                                                                                                                                           |
| `rotationDue`                                | Someone lost access, and the key is still old                                                                                                                                                                                                                              |
| `members`                                    | Each with `userId`, `undefined` for a deleted person this device never knew; `role`; `keysCurrent`, whether the vault has the newest keys this device knows of them (`unfinished()` asks for newer ones); `falseKeys`; and, as the server's word, `deleted` and `accepted` |

`openVaults(ids)` does many at once and returns `{ vaultId, vault }` or `{ vaultId, error }` for
each. `addMember`, `setRole` and the like return the vault as it is afterwards. An invitation shows
who is in the vault; reading its records or history before `acceptVault` throws
`CloakNotAcceptedError`.

**Show the members beside the vault's name,** on its page and before saving into it. Cloak does not
know names: a hacked server can swap two of them, and the verified members are what gives it away.

| Call                                                      | Does                                                                                                                                                                                                                                                                                                                                              |
| --------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `addMember(vaultId, userId, role)`                        | Invites a person. Someone new needs `confirmFingerprint` first. For a person who replaced their keys before accepting it is "Invite again": a removal and a new invitation in one request, with the role they had. An invitation has no date; `removeMembers` takes it back                                                                       |
| `acceptVault(vault)`                                      | The user's own decision, one vault at a time. Never call it without being asked to. Pass the `VerifiedVault` the user was shown: when members or roles changed since, it does not accept and throws `CloakMembersChangedError`. From then on the vault vouches for the people in it                                                               |
| `leave(vaultId)`                                          | Leaves or declines, with one signature. An owner gets `log_rejected`, `reason` `no_owner`: they hand over or delete instead. One that does not verify is left all the same, but stays on the device until `forgetVault`. Declining twice throws `not_found`: the device keeps nothing of an invitation, and that is as good as done               |
| `setRole(vaultId, userId, role)`                          | Changes a role. A demotion to viewer stops writing at once and rotates the key. A stronger role needs a member who did not replace their keys since they were added or accepted the vault (`not_accepted` with their `userId`, or `CloakInvitationEndedError` when they never accepted)                                                           |
| `removeMembers(vaultIds, userIds)`                        | First ends the access in every vault, then rotates each key. Returns for each vault `{ vaultId, removed, keyRotated, error }`: **check it**. Someone a vault never had is an `error` there and nobody is removed from it; what is not rotated stays in `unfinished()`                                                                             |
| `rotate(vaultId)`                                         | A new key though nothing is due, such as when somebody was sent one that does not open                                                                                                                                                                                                                                                            |
| `transferOwnership(vaultId, userId, { recoveryKeyCode })` | Makes a member the owner at once, the user an admin. The member's fingerprint must be confirmed in person on this device, and they must have accepted the vault with their current keys (`members[].accepted` and `keysCurrent`; otherwise `not_accepted` with their `userId`). They are not asked, and only they can give it back                |
| `deleteVault(vaultId)`                                    | Deletes everything for everyone. It needs no code: **ask first**, "Delete the vault and its 42 records for all 5 members?"                                                                                                                                                                                                                        |
| `history(vaultId, { since, by? })`                        | Who did what since a `Date`, newest first: signed log `entries`, each with its kind in `change`, such as `member_added` or `key_rotated`; each of the `sections` last written or deleted; and records `ended`. Never earlier content, and nothing whose signature does not hold: `readVault` shows that as `refused`. Dates are the server's word |

**One request changes one vault.** An action over several shows how far it got: "3 of 5". Making it
again is safe. Always pass the vaults the user chose, never a list taken from the server alone.

**Before an owner leaves the company** they hand their vaults over or delete them. Afterwards nobody
can.

### Fingerprints

`session.fingerprint` is the user's own, to show others; `fingerprintOf(userId)` returns another
person's. `confirmFingerprint(userId, fingerprint)` trusts their keys from then on. Pass it only
what the user typed or scanned from the other person's screen, or the one shown after they said that
it matches. **Never call it from a `catch` or with `fingerprintOf` alone:** that trusts whatever
keys the server chose, for good. Never compare through the app or the server.

A comparison also corrects what a dishonest vault taught the device. `confirmFingerprint` then
returns in `falseIn` the vaults that hold or ever held the false keys: "In these vaults, Anna is not
Anna." Where she is still a member she has `falseKeys`, and until they are removed the user can only
remove them, leave, or delete the vault. Afterwards show the members and call `acceptVault` before
the vault vouches again, and change the secrets kept there.

## Records

A **node** holds one record's secrets in named **sections**. Its address is `{ vaultId, nodeId }`.
`newNodeId()` makes the id: store it in your own row first, then create the node, so an interrupted
save can be repeated. A section name is a lowercase letter, then up to 63 lowercase letters, digits
or `_`. The server sees it, so name sections by category, such as `secrets`. The content is any JSON
value, up to about 1 MiB a section.

| Call                                                  | Does                                                                                                                                                                                                                                                                                                                                             |
| ----------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `createNode(address, sections)`                       | Creates a record with its first sections, at least one. Repeating it with the same content succeeds; other content under the id throws `CloakNodeExistsError`                                                                                                                                                                                    |
| `createNodes(vaultId, nodes)`                         | Many, as `{ nodeId, sections }`, together or not at all                                                                                                                                                                                                                                                                                          |
| `readNode(address)`, `readSection(address, name)`     | Reads and checks a record or one section. A record the server does not know throws `not_found`, a section never written is `null`. One that ended: `readNode` returns it with `ended` and no sections, `readSection` throws `CloakNodeEndedError`                                                                                                |
| `writeSection(address, name, { content, basedOn })`   | Saves one section                                                                                                                                                                                                                                                                                                                                |
| `writeSections(vaultId, changes)`                     | Any number in one vault, together or not at all: `{ nodeId, name, content, basedOn }`, or `deleted: true` in place of `content` to delete one. A record's last section is not deleted this way: delete the record                                                                                                                                |
| `deleteNode(address, { basedOn, replaceRefused? })`   | Deletes the record for good, signed by the user. `basedOn` is the record as they were shown it. Then delete your own row. With sections `refused` or `missing` it throws, unless the user chose to delete them unseen and the call says `replaceRefused: true`. One the service says it removed throws `CloakNodeEndedError`: nobody signed that |
| `readVault(vaultId)`, `changes(vaultId, afterChange)` | All of a vault, or what changed since a number, 0 for everything ([below](#reading-a-whole-vault))                                                                                                                                                                                                                                               |

**Create a record only when the user does,** after showing who will read it. **Take the list of
records from `readVault`,** not from the host: your own row is a hint, and a hacked server could
point it at a vault of an accomplice.

**Sharing** a record of the user's personal vault is creating it in a shared one:

```ts
const { members } = await session.openVault(team.id); // show who will read it, and ask
const nodeId = newNodeId(); // store the new address in your row before the call
await session.createNode({ vaultId: team.id, nodeId }, contents); // what the user was shown
await session.deleteNode(original, { basedOn: shown }); // only when it is to leave the personal vault
```

Create first, delete second: when the app is closed in between, the record is in both vaults, and
making both calls again finishes. `deleteNode` refuses with a conflict when someone saved the
original since, so nothing unseen is lost. Without the last line there are two records that go their
own ways.

Copy nothing while a section reads `refused` or `missing`. Offer no copy of a record of a shared
vault: it belongs to that vault. Cloak cannot stop someone from copying what they read by hand.

### Conflicts

Cloak keeps no earlier version, so every change says what it is based on: `basedOn` is what a read
or an earlier write returned, or `null` when the user was shown no live section.

```ts
const opened = await session.readSection(address, "secrets"); // when the form opens
if (opened?.status === "refused") return explain(opened.reason);

try {
  await session.writeSection(address, "secrets", { content, basedOn: opened });
} catch (error) {
  if (!(error instanceof CloakConflictError)) throw error;
  showBoth(content, error.conflicts); // the user picks or merges, then saves again
}
```

`CloakConflictError` lists each section with its `current` state; nothing was written. To save over
it, write again with `basedOn` set to that. Keep `opened` from the moment the form opened: reading
again right before saving would hide the other person's edit. Never open an edit form over a refused
section as if it were empty: a change based on one throws `CloakSectionError` (`refused_basis`),
unless the user chose exactly that and the call says `replaceRefused: true`.

### Reading a whole vault

```ts
const { sections, ended, lastChangeSeq } = await session.readVault(team.id);
const records = Map.groupBy(sections, ({ address }) => address.nodeId);
// later, such as every minute or when your backend says that something happened
const news = await session.changes(team.id, lastChangeSeq); // then with news.lastChangeSeq
```

Both return `sections`, a flat list ordered by record and name, and `ended`, the records that ended,
as `{ address, ended }`. `readVault` leaves deleted sections out and lists as `ended` only those
records this device had when it last read the vault whole; `changes` has every section and record
that changed, deleted ones too. Cloak sends no events: when to ask is the application's.

### What a read returns

A `DecryptedSection` has the `name`, `writerUserId`, `writtenAt` (the server's word; right after a
save, this device's clock) and a `status`:

- `ok`, with the `content` as `unknown`: **check its shape, and never insert it as HTML**;
- `deleted`;
- `refused`, with the `reason` ([Errors](#errors)). Always show it;
- `missing`: this device has seen it, and the server no longer serves it nor says why. Show it.

A record that ended has `ended`: `{ by: "member", userId, at, confirmed }`, "Deleted by Boris",
where `confirmed` is `false` when this device cannot rule out that it was dated back: then say "The
service says that Boris deleted it"; or `{ by: "service", at }`, "Removed by the service. No member
confirmed this." `readVault` names such records once on a device, in the first read without them:
show it then, in every open tab.

## Errors

Every error Cloak throws, and every refused section, has a `kind` that says what to do with it:

| `kind`            | Means                                                                           | Show the user                               |
| ----------------- | ------------------------------------------------------------------------------- | ------------------------------------------- |
| `wait`            | Try again later: the server is busy or unreachable, or others changed the vault | At most that it takes longer                |
| `user`            | The user can solve it: a mistyped code, an edit by someone else, a limit        | What to correct or choose                   |
| `access_ended`    | Something ended honestly: a removal, a weaker role, a deletion                  | What happened and, when signed, who did it  |
| `attack_possible` | A signature, a log or a history does not hold                                   | A warning. Never retry silently             |
| `app`             | The application or the setup is wrong                                           | A general failure; log it for the developer |

Cloak says `attack_possible` only when no ordinary event explains what it sees. So an application
can start with these five and treat single errors where it has more to say ([every
error](#every-error)):

```ts
try {
  await session.addMember(team.id, borisId, "viewer");
} catch (error) {
  if (error instanceof CloakFingerprintRequiredError) return compareFingerprints(error.userId);
  switch ((error as { kind?: CloakErrorKind }).kind) {
    case "wait":
      return offerRetry();
    case "user":
      return explain(error);
    case "access_ended":
      return leaveScreen(error);
    case "attack_possible":
      return warn(error); // never retry silently
    default:
      throw error; // "app", or no error of Cloak's
  }
}
```

## Unfinished work

Taking access away and replacing keys take several steps, and an app can be closed between them. The
client keeps no list of its own: it derives what is left from the signed logs. After unlocking, the
session finishes on its own what needs no decision, one vault at a time.

- `session.unfinished()` returns what is left: `{ vaultId, needs, userIds }`, one for each thing a
  vault needs, so a vault can be there twice. `userIds` names whom it is about, and is empty when it
  is nobody else. `needs` is
  - `"new_keys"`: the user's new keys are not recorded there yet, or the acceptance is not renewed;
  - `"rotation"`: someone lost access or replaced their keys, and an admin's client will rotate the
    key. Say "Boris is removed, the key is still old", never "done";
  - `"answer"`: a shared vault after a key replacement, or an acceptance that does not hold: the
    user looks at the members and decides, [as described](#replacing-keys);
  - `"unavailable"`: the vault does not open or verify now, or the server left it out. The others go
    on.
- An invitation whose person replaced their keys before accepting is not in the list, since nothing
  waits for it: the vault's `members` show it with `keysCurrent: false` and `accepted: false`. Offer
  "Invite again" and "Remove" there.
- `session.settle()` tries again now and returns what is still left. `"new_keys"` and `"rotation"`
  then have the `error` that stopped them, if one did, and `"unavailable"` always has the one why.
  Act by its `kind` as for a [thrown one](#errors): warn on `attack_possible`, and offer no retry.
  Call it from a "Try again" button. Await it to know that the work after unlocking is over.
- Both throw when the server cannot be reached at all.

## Browser requirements

- **A secure context** (HTTPS, or `localhost`), IndexedDB and Web Locks, for
  `createIndexedDbStorage`. Without one of them it throws; there is no fallback that would let tabs
  overwrite each other.
- **Content Security Policy:** `script-src 'wasm-unsafe-eval'` for Argon2id, which runs as
  WebAssembly, and `worker-src 'self'` (or the origin that serves your build) for the password
  worker.
- **Persistent storage.** A browser may evict IndexedDB under storage pressure. The device then
  loses its pins, verified heads and marks and trusts the server as a new device would, and a
  remembered secret key is gone. Ask the browser not to with `navigator.storage.persist()` after
  sign-in. Browsers grant it more readily to installed or bookmarked apps; tell the user when it
  answers `false`.
- **Integrity of the code.** The page that runs Cloak sees the password. Serve it so that its
  integrity can be checked independently of the server that stores the data
  ([security model](security.md)).

## Storage

What the device trusts and has seen lives in the `CloakStorage` the app passes, per user, encrypted
with a key from the user's bundle: the store can lose it, never read or forge it.
`createIndexedDbStorage({ databaseName?, indexedDB? })` suits browsers. Elsewhere implement the
interface over a file or the keychain: `get`, `set` and `delete` of bytes by key, `deletePrefix` and
`keys` for all that start with a prefix, and `lock(name, work)`, which must keep every tab or
process that shares the store apart. `createMemoryStorage()` forgets everything on reload: tests
only.

- With `rememberSecretKey: true` the secret key is kept there as is; `cloak.forgetSecretKey(userId)`
  removes it.
- **Several tabs** share the store. When one replaces the keys, deletes the account or forgets the
  user, the others stop with `CloakSessionClosedError`.
- **After a key replacement** every device starts anew and verifies everything again. The others ask
  for the new password and `CS1-` code.
- A vault's records go only on a signed fact: the user left or was removed, or the owner deleted it.
  Opening it then throws `CloakAccessEndedError`, which says who did it; after a declined
  invitation it throws `not_found`. A vault the server only
  stops listing is kept, since it could be hiding it; `session.forgetVault(vaultId)` drops it on the
  user's say-so, and `cloak.forgetUser(userId)` everything.
- **A server restored from an older backup looks like an attack** and is refused as one. Only
  forgetting the vault or the user lets the device trust it again.

## Sessions

A session holds the user's keys in memory. `session.close()` aborts what runs, then overwrites them;
close on sign-out and to lock an idle app. JavaScript cannot promise that no copy is left.
`session.userId` is the host user id, `session.keyVersion` the current key version.

## When a change did not finish

A request applies whole or not at all, but its response can be lost.

- **While the app runs**, the client looks at the signed state and reports success when the change
  is there; otherwise it sends the same bytes once more, which cannot apply twice. When it still
  cannot tell, the call throws `network_error`, `internal_error` or `unexpected_response`.
- **After one of these, or when the app was closed**, read the current state and show it. Making
  a change again is safe: one whose result is there succeeds.
- Keep what the user typed on screen until a save succeeds.

## Replacing keys

```ts
const prepared = await cloak.prepareKeyReplacement({
  recoveryKeyCode,
  newPassword,
});
await showCodes(prepared.secretKeyCode, prepared.recoveryKeyCode);
const session = await prepared.complete({ recoveryKeyCode: await askForRecoveryCode() }); // the new one
```

1. **From here on the old keys are dead** on an honest server, in every vault. The user destroys the
   old codes and signs in anew on their other devices. Every device forgets what it knew, this one
   too: fingerprints compared in person are compared again, unless an accepted vault holds the
   person's keys.
2. **The host ends the user's other sign-ins** (`CloakOtherSessions`,
   [backend](backend.md#what-the-host-provides)). Cloak does not tell the client whether it worked:
   until it has, a thief may still read.
3. **Vault by vault,** the session records the new keys and, where the user is the owner or an
   admin, rotates the key. Show the progress from [`session.unfinished()`](#unfinished-work): "New
   keys recorded in 7 of 10 vaults". Count the vaults that `needs` `"new_keys"`, not all entries.
   Compare the vaults with the ones your app has names for: a hacked server can leave one out. Open
   that one by its id and call `acceptVault`.
4. **Every shared vault then waits for the user**: `unfinished()` lists it with `needs` `"answer"`,
   since whoever had the old keys may have let somebody in. Open the vault, show its members, and
   call `removeMembers` for strangers and `acceptVault(vault)` for "the rest is right", or `leave`.
   It need not wait for step 3. Until then the user can read there, but changes nothing else.
   Personal vaults go on by themselves.

Invitations the user had not accepted end: they ask to be invited again.

**Nothing is undone.** What the old keys wrote stays. `history(vaultId, { since, by: userId })`
lists, vault by vault, what was done in the user's name since a date. After a theft, tell the user
the one thing that matters most: **change the secrets themselves**, in every vault. The thief has
read them.

## Deleting accounts

`session.deleteAccount({ recoveryKeyCode, onProgress })` leaves other people's vaults and deletes
the user's own, one by one, calling `onProgress({ done, total })` after each, then erases the
identity. It changes nothing and throws
`CloakAccountNotEmptyError` with `vaultIds` while the user owns vaults with other members: they hand
them over or delete them first. Someone who stops halfway has left some vaults and still has the
account; calling it again goes on. For leaked keys this is the wrong tool: replace them.

Afterwards the device has forgotten the user and the session is closed. A user who lost their
recovery code cannot do this. Offer them a way to ask you for an erasure.

## Password hashing off the main thread

Argon2id with 64 MiB or more takes a second or longer and freezes the page while it runs. Pass a
`passwordHasher` to run it in a Web Worker started from this package's `kdf-worker` entry; each call
starts a fresh worker and terminates it once the key arrives:

```ts
// Vite
import KdfWorker from "@voirdev/cloak-client/kdf-worker?worker";
const cloak = createCloakClient({
  baseUrl: "/cloak/v1",
  storage: createIndexedDbStorage(),
  passwordHasher: createWorkerPasswordHasher(() => new KdfWorker()),
});

// webpack 5
const passwordHasher = createWorkerPasswordHasher(
  () =>
    new Worker(new URL("@voirdev/cloak-client/kdf-worker", import.meta.url), {
      type: "module",
    }),
);
```

The worker receives the password, so serve it from your own origin as part of your build, never from
a URL that configuration or another origin decides. When it cannot start, crashes or answers oddly,
the call fails with `CloakPasswordWorkerError` and nothing changes; the client never falls back to
the main thread on its own.

## Every error

Each error is a class of its own, exported by the package, with the fields named here.

| Error                           | When                                                                                                                                                                                                                                                                                                                                                     | `kind`                                           |
| ------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------ |
| `CloakUnlockError`              | `reason`: `wrong_credentials`, the password or the secret key; `wrong_recovery_key`. On a device that remembers a secret key, ask for the `CS1-` code too. When the user is sure and changed nothing, treat it as a theft                                                                                                                                | `user`                                           |
| `CloakSecretKeyMissingError`    | This device remembers no secret key: ask for the `CS1-` code                                                                                                                                                                                                                                                                                             | `user`                                           |
| `CloakApiError`                 | The server refused, with the API's stable `code`, `network_error` when none answered, or `unexpected_response` when something else than Cloak did, such as a proxy; `status`, `fieldErrors`, `traceId`, and `vaultId`, `vaultIds`, `userId` where the problem is about them                                                                              | by its code                                      |
| `CloakNotAcceptedError`         | Reading or changing what is in a vault the user is only invited to, or changing one that waits for their answer after a key replacement; `vaultId`                                                                                                                                                                                                       | `user`                                           |
| `CloakFingerprintRequiredError` | Inviting someone nothing vouches for, or handing a vault to someone whose fingerprint was not confirmed in person; `userId` names them                                                                                                                                                                                                                   | `user`                                           |
| `CloakFingerprintMismatchError` | The person's keys do not have this fingerprint: mistyped, or the server serves false keys. `userId` names them; with `confirmedBefore` it contradicts an earlier comparison in person                                                                                                                                                                    | `user`; `attack_possible` with `confirmedBefore` |
| `CloakConflictError`            | Someone changed a section since, in `conflicts`. Nothing was written                                                                                                                                                                                                                                                                                     | `user`                                           |
| `CloakMembersChangedError`      | The members of a vault changed after they were shown, before it was accepted; `members` has the new list                                                                                                                                                                                                                                                 | `user`                                           |
| `CloakSectionError`             | A change refused on the device, by `reason`: `refused_basis`, `missing_basis`, `last_section`, `not_an_editor` (`user`); `rollback`, `fork` (`attack_possible`)                                                                                                                                                                                          | by its reason                                    |
| `CloakNodeExistsError`          | The id has a record with other content, in `nodes`                                                                                                                                                                                                                                                                                                       | `user`                                           |
| `CloakNodeEndedError`           | The record ended, as `ended` says. Keep what the user typed                                                                                                                                                                                                                                                                                              | `access_ended`                                   |
| `CloakKeyUnavailableError`      | The vault's current key, as the user was sent it, does not open. An admin rotates it                                                                                                                                                                                                                                                                     | `user`                                           |
| `CloakNotAMemberError`          | The vault never had the people in `userIds`, or, for a role or a transfer, does not have them now. The id is likely wrong, and the right person still has access                                                                                                                                                                                         | `app`                                            |
| `CloakAlreadyMemberError`       | Inviting a member who has another `role`: offer `setRole`                                                                                                                                                                                                                                                                                                | `user`                                           |
| `CloakInvitationEndedError`     | A stronger role or a transfer for someone who replaced their keys before accepting: offer to invite them again                                                                                                                                                                                                                                           | `user`                                           |
| `CloakAccessEndedError`         | The user is no longer in the vault: `removed`, `left` or `vault_deleted`, and `byUserId` who signed it                                                                                                                                                                                                                                                   | `access_ended`                                   |
| `CloakAccountNotEmptyError`     | `deleteAccount` while the user owns vaults with others, in `vaultIds`                                                                                                                                                                                                                                                                                    | `user`                                           |
| `CloakSessionOutdatedError`     | The user replaced their keys on another device                                                                                                                                                                                                                                                                                                           | `user`                                           |
| `CloakSessionClosedError`       | The session is closed: `closed` (`app`), or `keys_replaced`, `account_deleted`, `user_forgotten` in another tab or on another device (`user`)                                                                                                                                                                                                            | by its reason                                    |
| `CloakVaultLogError`            | The server, or someone with it, is lying about the vault in `vaultId`; `reason` is the rule broken                                                                                                                                                                                                                                                       | `attack_possible`                                |
| `CloakKeyChangedError`          | The server gives other keys for a person than this device trusts: `userId`, and the fingerprints `trusted` and `served`. Ask to compare them in person. With `confirmed` they were compared already: the vault has someone who poses as `userId`, and only removing them helps. For the user's own id, the server shows other keys than this device made | `attack_possible`                                |
| `CloakPasswordWorkerError`      | The password worker failed                                                                                                                                                                                                                                                                                                                               | `app`                                            |
| `CloakInputError`               | The app passed something the call does not take, such as an id that is no UUID or a record without a section. Nothing was changed                                                                                                                                                                                                                        | `app`                                            |
| `CloakCryptoError`              | Malformed input: `bad_code`, a mistyped code (`user`); `invalid_kdf`, parameters that would weaken the password (`attack_possible`); an empty password, or a damaged record on this device (`app`): `forgetVault` or `cloak.forgetUser` drops what is damaged                                                                                            | by its code                                      |

`CloakApiError` kinds: `wait` for `network_error`, `internal_error`, `busy`, `rate_limited`,
`vault_changed` and an `unexpected_response` with a `status` from 500; `access_ended` for
`role_required`, `node_ended` and `identity_deleted`; `user` for `not_found`, which says only that
the server does not show it: access ended, a wrong id, or a server that hides it; `user` also for
`not_accepted` about another member, in `userId`, and for `unauthenticated`, `identity_required`,
`identity_in_vaults`, both version conflicts, `too_many_vaults`, `payload_too_large` and a reached
limit (rules `max_…`, and `size` for a section too large); `app` for the rest.
`isCloakApiError(error, code)` tests for one.

Refused sections:

| `reason`            | What to say                                                                                          | `kind`            |
| ------------------- | ---------------------------------------------------------------------------------------------------- | ----------------- |
| `key_unavailable`   | You were not given the key it is under. Someone who can read it saves it again                       | `wait`            |
| `not_in_checkpoint` | It was hidden from a checkpoint, or written after its author lost the right. Someone writes it again | `user`            |
| `bad_content`       | Its writer stored something that is not JSON                                                         | `user`            |
| any other           | The server or a member misbehaves                                                                    | `attack_possible` |

The client sends the very same request again after `busy` and `rate_limited` when the answer has a
`Retry-After` it can read, of 30 seconds at most, and within a minute in all. After `vault_changed`
it signs again only when verified data shows that the vault really moved, and three times at most,
so a server that claims conflicts cannot collect signed versions of one change. A rotation goes on
for up to a minute.

The limits themselves are in [backend](backend.md#limits); your code can read most of them from
`GET /cloak/v1/meta`, which needs no session, to warn before one is reached.
