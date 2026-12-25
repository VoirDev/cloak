# Cloak protocol, version 1

This document defines every byte that Cloak clients produce and the server checks: key derivation,
encryption, signatures, the vault log, and the human-readable codes users see. The TypeScript
packages and the Kotlin server match it exactly, and so must any other implementation. The test
vectors in [`test-vectors/v1`](test-vectors/v1) are the executable form of this document; when the
two disagree, fix whichever one is wrong.

The HTTP API that carries these bytes is [`openapi/cloak-api.v1.yaml`](openapi/cloak-api.v1.yaml).

## 1. Model and goals

Cloak stores encrypted **nodes** for registered users. A node is one record. It lives in exactly one
**vault** and is made of named **sections**. A vault is **personal** or **shared**, for good. A
personal vault has one member, its owner. A shared vault has **members**, each with a role: viewer,
editor, admin or owner. It has exactly one owner, and everyone manages only members with a weaker
role than their own. Vaults are independent of each other: there is no nesting, no inheritance and
no access without an account.

To share a record is to write it into a shared vault. Every record belongs to the vault it was made
in; there is no operation that takes one from a vault to another.

The server is an active adversary. It may return any response, replay an old one, hide data, and act
together with a former or current member. Host authentication only tells Cloak who is calling, and
may be on the server's side too. Against that server, on the history a client is shown:

1. **Confidentiality.** A section is readable only by members of its vault and, until the next
   rotation, by whoever left it or holds replaced keys of a member. The server cannot substitute a
   vault key, add a member nobody authorized, or swap the keys of a person a client has pinned.
2. **Membership integrity.** Every change to a vault's members, roles and keys is signed by someone
   who held the needed role, and every member's client checks it.
3. **Content integrity.** Every write and deletion is signed by an editor of its vault. Once
   somebody has lost the right to write and the vault key was rotated, nothing they sign counts any
   more unless the signed checkpoint of that rotation holds it.
4. **Revocation.** Whoever lost their access gets no key created afterwards.
5. **Fork evidence.** Every write names the newest log entry its writer saw. If the server shows
   members diverging histories of a vault, a member who reads a write made on another branch detects
   it.
6. **No veto.** On a server that follows this document, no member can keep someone with a stronger
   role from taking away their access by writing: that is one signed entry, whatever is written at
   the moment. An admin who changes people and roles without end can delay it, which the host's
   limit on frequency ends (§16).
7. **Key compromise recovery.** A user whose identity keys leak replaces them with the recovery key.
   From then on a server that follows this document accepts nothing the old keys sign, in any vault.
   Against any other server the old keys lose their rights vault by vault, where the replacement is
   recorded.
8. **Interoperability.** Independent implementations produce byte-identical output for the same
   inputs and refuse the same inputs.

**Client and application.** "The client" below is Cloak's library together with the application that
embeds it. Where it verifies, signs, refuses or keeps something, that is the library. Where it
shows, asks, tells or warns somebody, the library hands the application verified facts and, where an
answer is needed, does nothing until it has one; the screen and its words are the application's.
[docs/security.md](../docs/security.md#who-is-responsible-for-what) lists both sides.

"On the history a client is shown": the server chooses what each device sees, and can keep a device
on its own branch of a vault's history. §16 says what that allows, together with the other limits:
code delivery, metadata, availability, what a person learned before losing access, and trust on
first contact.

## 2. Primitives (crypto suite 1)

| Purpose                          | Primitive                                                                             | Why                                                                           |
| -------------------------------- | ------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------- |
| Content, bundle and key wrapping | XChaCha20-Poly1305 (draft-irtf-cfrg-xchacha)                                          | 24-byte random nonces are safe without a counter, across devices              |
| Sealing a key to a user          | HPKE, RFC 9180, mode_base, DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, ChaCha20-Poly1305 | An IETF standard with associated data, built into the JDK, CryptoKit and Tink |
| Signatures                       | Ed25519 (RFC 8032)                                                                    | Deterministic, small, everywhere                                              |
| Password hashing                 | Argon2id (RFC 9106), parallelism 1                                                    | Memory-hard; parallelism 1 because libsodium supports only that               |
| Key derivation and commitments   | HKDF-SHA256 (RFC 5869)                                                                | Standard domain separation from one secret                                    |
| Hashing                          | SHA-256                                                                               | Digests in signatures, log hashes, checkpoints, fingerprints                  |
| Randomness                       | The platform CSPRNG                                                                   | Keys, nonces, HPKE ephemeral keys                                             |

**HKDF and HPKE labels.** `HKDF(ikm, salt, info)` is HKDF-SHA256 with `info` the raw UTF-8 bytes of
the label (no length prefix) and always 32 bytes of output. HPKE `info` is
likewise the raw UTF-8 bytes of its label. An Ed25519 seed derived with HKDF is used as the RFC 8032
seed. A salt written as an id is its 16 uuid bytes.

**Ed25519 is verified strictly** as RFC 8032 §5.1.7 says, without the ZIP-215 relaxations: `S` must
be below the group order, `R` and `A` must be canonical encodings, and the equation is the
cofactorless one: `[S]B − [k]A` must encode to exactly the bytes of `R`, with
`k = SHA-512(R ‖ A ‖ message) mod L`. An encoding is canonical when its `y` is below p and its sign
bit is clear wherever `x` is 0, which is the case only for `y` = 1 and `y` = p − 1. A cofactored
check would ignore small-order parts of `R` and `A`; this one does not: under a key without one it
refuses every `R` with one, and under a key with one a signature passes only where the parts of `R`
and `[k]A` cancel out. An `R` of small order, the identity included, is refused (`bad_signature`)
before the equation is checked: only a signer who chose it on purpose makes one, and libraries
disagree about it, the JDK accepting what OpenSSL refuses. A signature blob of another length or
format (§4) is a `bad_signature` too. Public keys of small order are refused by
the server when registered and by every client when used. Every implementation must refuse the same
signatures for the same reason, checked in this order: `non_canonical_key` and `small_order_key` for
a public key, `non_canonical_signature` for an `S` or `R` out of range, `bad_signature` for
everything else. The vectors include the edge cases. A library's own strict mode may still use the
cofactored equation; then the equation is computed from its point operations.

The suite number is stored per identity (`cryptoSuite`). A future suite adds new values; it never
changes these.

## 3. Canonical encoding

Associated data, signed messages, hashes, commitments and fingerprints are built with one binary
encoding, so that both clients and the server produce the same bytes. JSON is never signed.

A canonical message is a concatenation of fields, with no separators:

| Type                | Encoding                                                                                                       |
| ------------------- | -------------------------------------------------------------------------------------------------------------- |
| `label`             | Same as `str`. Always the first field, always starts with `cloak/v1/`                                          |
| `str`               | Length as u16 big-endian, then UTF-8 bytes; at most 65 535 bytes. Strings are used as given, not normalized    |
| `u8`, `u32`, `u64`  | Unsigned, big-endian, 1, 4 or 8 bytes                                                                          |
| `flag`              | One byte, 0 or 1; any other value is refused                                                                   |
| `uuid`              | 16 bytes in RFC 9562 order (the hex digits of the canonical form). An absent id is the nil UUID, 16 zero bytes |
| `key32`, `digest32` | Exactly 32 raw bytes. An absent value is 32 zero bytes                                                         |

A `str` is well-formed Unicode: a string with a lone surrogate has no UTF-8 encoding, and an encoder
that wrote U+FFFD for it would give two different strings the same bytes, so every encoder and
verifier refuses one.

Byte ranges such as `digest[0..20]` are half-open: bytes 0 to 19. The label gives every message its
own domain, so a signature or ciphertext made for one purpose can never be accepted for another. An
absent `u32` or `u64` is 0; versions and sequence numbers start at 1. Real ids and keys are random,
so a nil UUID or a zero value never collides with a present one, and one sent as if present is
refused. Ids of users and vaults are unique across the server, a node's within its vault. Where a
message lists which fields a kind sets, every other field must be absent; a verifier refuses one
that is not.

Enumerations (0 means absent where a field is optional):

| Name           | Values                                                                                                                                                                                |
| -------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Role           | `viewer` = 1, `editor` = 2, `admin` = 3, `owner` = 4                                                                                                                                  |
| Vault kind     | `personal` = 1, `shared` = 2                                                                                                                                                          |
| Log entry kind | `vault_created` = 1, `member_added` = 2, `member_role_set` = 3, `member_removed` = 4, `member_keys_replaced` = 5, `key_rotated` = 6, `ownership_transferred` = 7, `vault_deleted` = 8 |

## 4. Blob formats

Every binary value a client sends starts with a one-byte format version. The server checks this byte
and the length, and stores the rest without parsing it. This version of the protocol defines format
1; the server refuses a blob of any other format (`validation_failed`), and a reader does not open
one, nor one too short for its layout (`decryption_failed`; `bad_signature` for a signature).

| Blob           | Layout (format 1)                           | Size           |
| -------------- | ------------------------------------------- | -------------- |
| Encrypted blob | `0x01 ‖ nonce (24) ‖ ciphertext ‖ tag (16)` | 41 + plaintext |
| Sealed blob    | `0x01 ‖ enc (32) ‖ ciphertext ‖ tag (16)`   | 49 + plaintext |
| Signature blob | `0x01 ‖ Ed25519 signature (64)`             | 65             |

- **Encrypted blob:** XChaCha20-Poly1305 with a fresh random nonce. Associated data is given per use
  below and is never stored; the reader rebuilds it from context.
- **Sealed blob:** single-shot HPKE `Seal(pkR, info, aad, plaintext)` with a fresh ephemeral key.
  `enc` is the ephemeral X25519 public key.
- **Signature blob:** Ed25519 over a canonical message (§11). A message signed twice carries two
  signature blobs, sent as separate fields.

Concrete sizes: a vault key sealed to a user is 81 bytes; a vault key wrapped by another is 73
bytes; a private key bundle is 41 + 97 + 32·p bytes, where p is the number of earlier encryption
keys it carries (§5.4).

## 5. Identity

### 5.0 User ids

Cloak runs inside a host application, which authenticates its users; Cloak only decides what each of
them may read and write. The host names a user by its own **host user id**: any string of 1 to 255
bytes in UTF-8 without U+0000, exactly as the host's authentication gives it, compared byte for
byte. Cloak names the same user by a UUID derived from it:

```text
userNamespace = UUIDv5(NameSpace_URL, "urn:cloak:v1:user")
              = 715ec4b7-23ef-5724-a2a7-6bd5871ab13d
userId        = UUIDv5(userNamespace, hostUserId)          (RFC 9562 §5.5, lowercase)
```

Every signed message, the log and the API name users by `userId`. The server keeps each identity's
host user id and returns it beside the user's keys; a client accepts it only when it derives that
`userId`, so the server cannot attach one person's keys to another's name. A client shows people by
their host user id.

A deleted identity (§5.7) keeps its key statements, which the logs that name it still need, but not
its host user id: the server returns its keys marked deleted and without one. A client keeps the
host user ids it has checked (§15), so it goes on showing a person it knew by theirs, and shows one
it never knew as a deleted user. The mark is the server's word and is not signed: a client only ever
does less because of it, such as not sealing a vault key to that person, never accepts more.

**Starting anew.** Someone who lost both the password or secret key and the recovery key cannot open
their identity again, and nobody can open it for them. A deleted id never registers again either: if
it could, a server could swap a person's keys and say that they started anew. The host may instead
erase the identity (§5.7) and name the person by a new host user id from then on. To Cloak this is a
new person: they register, their fingerprint is compared again, and members invite them again. What
only the old identity could read is lost. A vault it owned goes on for its other members, without an
owner, until the host erases it (§5.7).

Someone whose recovery key was seen by others starts anew too when the server may have worked with
them: other people's devices may then trust a next version of the keys that is not theirs (§16), and
nothing they sign themselves tells the two apart. Everyone else only does what is ordinary, removing
the old name and inviting the new one. On a server that can be trusted a key replacement (§5.6) is
enough.

### 5.1 Identity keys and versions

Each user has three key pairs:

- **Encryption:** X25519. Vault keys are sealed to its public key.
- **Signing:** Ed25519, kept as its 32-byte seed. It signs writes and log entries.
- **Recovery signing:** Ed25519, derived from the recovery key (§5.5). It signs the next key version
  (§5.2) and, beside the signing key, the two changes that hand everything over or end everything:
  passing a vault's ownership (§7.2) and deleting the identity (§5.7). No device keeps it, so a
  thief of the device keys can do none of these.

The three public keys have an **identity key version**: 1 at registration and one more at each
replacement.

Every public key must be usable before anyone relies on it; the server refuses others when they are
registered, and every client refuses a key statement that carries one. The two Ed25519 keys are
checked as §2 says. The X25519 key must have its top bit clear, a u-coordinate below p, and not be
one of the five points of small order (u = 0, 1, p − 1, and the two points of order 8): sealing to
such a key fails or gives a secret everyone knows, and a member with one would make every rotation
that keeps them fail. Whether an Ed25519 encoding is a point of the curve at all is not asked here:
under one that is not, no signature verifies.

```text
fingerprintMessage = label "cloak/v1/fingerprint" ‖ uuid userId ‖ u8 cryptoSuite ‖ u32 keyVersion
                     ‖ key32 encryptionPublicKey ‖ key32 signingPublicKey
                     ‖ key32 recoverySigningPublicKey
keysDigest         = SHA-256(fingerprintMessage)
```

`keysDigest` is how the vault log commits to a person's keys (§7).

### 5.2 Key statements

Each key version is published as a **key statement**, which the server stores and serves for every
version of every user:

```text
keyStatement = label "cloak/v1/key-statement" ‖ uuid userId ‖ u32 keyVersion
               ‖ digest32 keysDigest ‖ digest32 previousKeysDigest
```

- Version 1 has no previous digest and is signed by its own signing key.
- Version n + 1 names the `keysDigest` of version n and is signed twice: by its own signing key, and
  by the **recovery signing key of version n**.

A client accepts version n + 1 of a user only through a statement chained to a version it already
trusts (§9), and refuses any other (`bad_statement`). Only the holder of the previous recovery key
can make a new version, so neither a thief of device keys nor the server can. Whoever holds the
recovery key of a replaced version can still sign another successor of that version (§16). A version
is **superseded** once a client has verified a statement for a later one. A second, different
statement for a version the client already trusts does not replace it: the client keeps what it
trusts and raises a key alarm (§9).

### 5.3 Secret key and master key

A random 16-byte **secret key** is generated at registration and never sent to the server. It lives
on each device (keychain or secure storage) and is shown once as a code (§10). A new device needs
the code typed in; a device that keeps the secret key afterwards unlocks with the password alone.

```text
passwordKey       = Argon2id(UTF-8(NFKC(password)), salt, memoryKib, iterations, parallelism = 1, length = 32)
secretKeyMaterial = HKDF(ikm = secretKey, salt = userId, info = "cloak/v1/secret-key")
masterKey         = passwordKey XOR secretKeyMaterial
```

A stolen database plus a guessed password is useless without the device-held secret key. A stolen
device is useless without the password, as long as the password resists guessing: a device that
remembers the secret key and is still signed in to the host can fetch the bundle and try passwords
on it. A password that is empty or not well-formed Unicode is refused; how strong it must be is the
application's rule, not Cloak's. The server keeps `salt` (16 random bytes) and the Argon2id
parameters. A client refuses parameters below 65 536 KiB or 2 iterations, and above 1 048 576 KiB or
10 iterations (`invalid_kdf`), before deriving anything. New bundles use 65 536 KiB and 3
iterations.

### 5.4 Private key bundle

```text
bundleKey        = HKDF(ikm = masterKey, salt = empty, info = "cloak/v1/private-key-bundle")
bundlePlaintext  = 0x01 ‖ X25519 private key (32) ‖ Ed25519 seed (32) ‖ localStateKey (32)
                   ‖ earlier X25519 private keys (32 each, newest first)
ad               = label "cloak/v1/private-key-bundle" ‖ uuid userId ‖ u8 cryptoSuite ‖ u32 keyVersion
privateKeyBundle = EncryptedBlob(bundleKey, ad, bundlePlaintext)
```

`localStateKey` is 32 random bytes that encrypt the device's local state (§15); a new one is made at
each key replacement, and no earlier one is kept in it, since whoever leaked the keys may hold it:
every device of the user starts anew then (§15). The earlier encryption keys let a user open
envelopes sealed to a replaced version, which the server keeps (§6.3).

### 5.5 Recovery key

A random 32-byte **recovery key** is generated at registration and at each key replacement, and
shown once as a printable code (§10). Only its owner holds it.

```text
recoveryBundleKey   = HKDF(ikm = recoveryKey, salt = userId, info = "cloak/v1/recovery-key-bundle")
recoverySigningSeed = HKDF(ikm = recoveryKey, salt = userId, info = "cloak/v1/recovery-sign")
ad                  = label "cloak/v1/recovery-key-bundle" ‖ uuid userId ‖ u8 cryptoSuite ‖ u32 keyVersion
recoveryKeyBundle   = EncryptedBlob(recoveryBundleKey, ad, bundlePlaintext)
```

A user has two codes to keep: the secret key and the recovery key. The recovery code is typed for
four things: recovering the account, replacing the keys, handing a vault over and deleting the
account. Before a client changes anything with it, it derives the recovery signing key and compares
its public key with the one of the current key version. It keeps neither the code nor the key once
the action has ended.

Without the recovery code a user goes on working with the password and the secret key, but can never
again replace their keys, hand a vault over or delete the account, and no new code can be issued: a
thief could ask for one as well. A client therefore has the user type the code once more when it is
created, and can check it on the device at any time.

**Recovery** (lost password or secret key): the client opens `recoveryKeyBundle` with the recovery
key, picks a new password, generates a new secret key and salt, shows the new secret key code, and
only then replaces `privateKeyBundle` with `PUT /identity/credentials`. The keys and the recovery
key do not change.

**Changing credentials.** Every new `privateKeyBundle`, from a password change or a recovery, is
signed with the signing key of the current version, which the opened bundle holds:

```text
credentialsStatement = label "cloak/v1/credentials" ‖ uuid userId ‖ u32 keyVersion
                       ‖ u32 credentialsVersion ‖ digest32 SHA-256(privateKeyBundle)
                       ‖ digest32 SHA-256(salt) ‖ u32 memoryKib ‖ u32 iterations ‖ u8 parallelism
```

`credentialsVersion` is the version the change creates, one more than the current one, which the
request names. The server stores the bundle only if the signature verifies with the user's current
keys, so someone who holds only the host's session, and not the password, the secret key or the
recovery key, cannot replace a user's bundle and lock them out. A key replacement (§5.6) needs no
such statement: its new bundle comes with statements of its own, and the credentials version starts
over at 1.

A credentials change whose response is lost may have been applied: the client reads `GET /identity`
and counts it as done when the server holds exactly the bundle it sent.

Neither change helps against someone who already holds the keys. After a theft the client offers a
key replacement.

### 5.6 Key replacement

A user replaces their identity keys with the recovery key in hand. It takes one small request, which
ends the old keys, and then one step in each vault.

**1. The replacement.** The client opens the current bundle with the recovery key, generates new
encryption and signing key pairs, a new recovery key, `localStateKey`, secret key and salt, takes a
new password, and shows the two new codes. It signs the key statement of version n + 1 (§5.2) and,
with the new signing key,

```text
keyReplacement = label "cloak/v1/key-replacement" ‖ uuid userId ‖ u32 keyVersion ‖ digest32 keysDigest
                 ‖ u64 notAfter
```

where `keyVersion` and `keysDigest` are the new ones and `notAfter` is a Unix time in seconds at
most 10 minutes ahead, so that nobody can keep the request and send it later. The request holds
nothing about any vault, so no vault, and nobody in one, can hold it up. From the moment it is
applied, the server refuses everything signed with the old keys, in every vault
(`identity_version_conflict`). The server checks the `keyReplacement` and keeps nothing of it.

The client counts `notAfter` from the server's clock (`now` in `GET /meta`), keeping its difference
to its own for the session. The server refuses a request past it (`validation_failed`, rule
`expired`), or further ahead (rule `maximum`).

**2. The other sign-ins.** Whoever holds the old keys and a live session at the host can still read:
reading needs no signature. Right after the replacement is stored, the server asks the host once to
end every other session of the user. The replacement stands whether that works or not, and Cloak
keeps no note of it: trying again until it is done is the host's part.

**3. Vault by vault.** The step is due in every vault the user accepted at any time since they last
became a member there. In each one, on its own, the client:

1. verifies the log and signs `member_keys_replaced` (§7.2) with the new key. It carries no
   checkpoint, so nobody who keeps writing can hold it up;
2. where the user is the owner or an admin, rotates the vault key (§7.4);
3. renews the acceptance (§9) of a personal vault. A shared one waits for the user's answer, as
   below.

**Until step 3.3 is done, the user writes nothing in that vault and gives nobody access** (§12.4):
what they saved would be under a key the thief knows. The other members go on working meanwhile
(§7.6). A vault that is busy, broken or unavailable holds up no other. A step that was applied is
seen in the verified log, so any device with the new keys goes on where another stopped, and shows
how many vaults have the new keys and in how many the key was rotated, as the verified logs say.
They are the vaults the server lists: a device that starts anew (§15) knows of no other, so the
application compares them with the ones it has names for, and the user opens a missing one by its
id.

**What waits for the user.** Nobody but the user can be in a personal vault, so the client renews
its acceptance on its own. Whoever held the old keys could have let somebody into a shared one, so
after every replacement, for whatever reason it was made, the client shows the user the members of
each shared vault and asks. The user removes whom they do not know, with an ordinary removal (§7.4),
and accepts the vault anew, or leaves it. An acceptance that does not stand (§9) is asked about in a
personal vault too.

**Nothing is undone.** What the old keys signed before the replacement stays, whether by the user or
by a thief: nothing in a signature tells them apart. The log of each vault says what they changed,
and each section who wrote it last. After a theft the user's secrets themselves must be changed:
whoever held the keys has read them.

**When no response comes,** the client reads `GET /identity`. When the server holds exactly the new
keys, the replacement is done. When it holds another identity than both the old and the new, another
device replaced the keys first, and the codes shown open nothing. While it still holds the old one,
the request may arrive until `notAfter`; the user keeps both sets of codes until then, and the
client says so. Codes that end up unused, and those of a replaced version, are destroyed: whoever
sees an old recovery code can still sign another successor of that version (§16).

A second replacement may come before the vaults of the first are done. Each vault then records the
newest version.

A session that verifies a newer version of its own user's keys (§5.2), made on another device or in
another tab, stops: it signs nothing more, wipes its keys and asks the user to unlock again.

### 5.7 Account deletion

Deleting an identity erases what unlocks it: both bundles, the KDF parameters and the host user id.
Its key statements stay, because the log entries and writes it signed name them and members still
verify those. What it signed stays valid: deletion does not revoke keys (§16).

**By the user**, in steps, each an ordinary request:

1. The client checks the recovery code, and that the user owns no vault with another member who is
   not marked deleted. If they do, it names those vaults and changes nothing: they are handed over
   or deleted first.
2. It leaves every other vault they accepted, one by one (§7.2). One whose log does not verify it
   leaves all the same: leaving gives nobody anything.
3. It deletes the user's own vaults one by one (§12.3), except one whose other members are all
   marked deleted: the mark is the server's word, so the client signs no deletion on the strength of
   it. Such a vault, one whose acceptance does not stand (§9) and one whose log does not verify are
   left to the last request.
4. It sends the last request, a statement signed twice, with the current signing key and with the
   recovery signing key of the current version:

```text
identityDeletion = label "cloak/v1/identity-deletion" ‖ uuid userId ‖ u32 keyVersion
                   ‖ u32 credentialsVersion ‖ u64 notAfter
```

`credentialsVersion` is the current one and `notAfter` as for a replacement (§5.6). The server
refuses it with `identity_in_vaults` while the user owns a vault with another member who is not
deleted, or is a member of someone else's vault they accepted. With the identity it deletes every
vault the user still owns, and the envelopes sealed to them where they never accepted. After a
success the client clears the user's local state (§15).

Whoever stops halfway has left some vaults and still has the account. A client that finds new keys
not yet recorded in a vault (§5.6) records them in the same request that leaves it. When the last
request gets no response, the client reads `GET /identity`: `identity_deleted` counts as success.
Outside a deletion the user asked for, `identity_deleted` is only the server's word and clears
nothing.

**By the host**, for a user who cannot or will not do it, such as on an erasure request: the server
erases the identity as above and removes the envelopes sealed to it. Nobody can sign for the user,
so their memberships stay in the logs: members see them marked deleted, and someone with a stronger
role removes them. The vaults they own stay too, and the server names them to the host. In one with
other members these go on as before, but nobody can hand it over any more (§12.3), so the host has
the user do that first where they can.

**A vault is erased by the host** on its own, whoever owns it and whether or not they are erased. It
is gone for everyone with its log and members, and answers `not_found`. Its id is never free again,
like that of a vault its owner deleted (§12.3): otherwise a former member could make a vault of
their own that the application and the other members take for the old one. Its members' clients
cannot tell the erasure from hiding: they keep its records (§15) and show it as unavailable.

Which vaults to erase, and in what order, is the host's decision. Each erasure applies whole or not
at all, and repeating it changes nothing.

A deleted identity can do nothing. The server answers every request it makes with
`identity_deleted`, refuses to add it to a vault, and refuses to register its user id again: the
same host user id derives the same `userId`, and memberships left behind would pass to whoever
registered it. No rotation seals to a deleted member (§6.3).

## 6. Vault keys

### 6.1 Versions and derived keys

Each vault has a random 32-byte **vault key** per key version. Version 1 is created with the vault;
each rotation (§7.4) creates the next. A vault key is never used directly:

```text
contentKey(v)    = HKDF(ikm = vaultKey(v), salt = vaultId, info = "cloak/v1/vault-content")
wrapKey(v)       = HKDF(ikm = vaultKey(v), salt = vaultId, info = "cloak/v1/vault-wrap")
keyCommitment(v) = HKDF(ikm = vaultKey(v), salt = uuid vaultId ‖ u32 v, info = "cloak/v1/vault-key-commit")
```

Every version's `keyCommitment` is in the signed entry that creates it: `vault_created` for version
1, `key_rotated` for the others. A client uses a vault key only after checking it against that
commitment, and passes over any other (§6.3). The commitment reveals nothing about the key and no
other key matches it, so neither the server nor an admin can give a member a key of their choosing.

### 6.2 Key chain

Each version after the first carries an earlier key, so a holder of the current key can read content
written under an older one:

```text
ad                 = label "cloak/v1/vault-previous" ‖ uuid vaultId ‖ u32 version ‖ u32 previousVersion
previousWrappedKey = EncryptedBlob(wrapKey(version), ad, vaultKey(previousVersion))
```

`previousVersion` is the newest earlier version whose key the author can open: `version - 1`, unless
somebody spoiled it. When the author can open none, `previousWrappedKey` is absent and
`previousVersion` is 0. The server cannot check what a wrap holds; the reader does, against the
commitment of `previousVersion`.

### 6.3 Envelopes

Each member receives vault keys sealed to their encryption key:

```text
envelopeContext = label "cloak/v1/vault-key" ‖ uuid vaultId ‖ u32 keyVersion ‖ uuid userId
                  ‖ u32 userKeyVersion
envelope        = SealedBlob(pkR = member's X25519 key of userKeyVersion, info = "cloak/v1/vault-key",
                             aad = envelopeContext, plaintext = vaultKey)
```

A member receives an envelope in these ways and no other: when they create the vault, from
themselves; when they are added, from whoever adds them; and at a rotation, from whoever rotates. A
rotation seals the new key to every member the log names who is not deleted (§5.7), each to **their
newest version**, on a verified chain from the committed one (§5.2), also where that version is not
recorded in this vault yet: sealing to the committed one would hand the new key to whoever stole it.
Whoever adds a member also seals every version they can open that the current key does not lead to,
so a new member reads what the one who added them can read. A version leads to another only when the
client itself opened the wrap and the key inside matched its commitment (§6.1): a wrap nobody could
open yet proves nothing. All of it is part of a signed change; nobody sends keys outside one. A user
who replaced their keys opens the envelopes sealed to earlier versions with the earlier keys in
their bundle (§5.4).

**Keys are only added.** The server cannot check what an envelope holds, so a wrong one must never
take the place of a good one:

- the server keeps one envelope per vault, key version, recipient and recipient key version, and
  never replaces one. It drops a recipient's envelopes only when they leave, are removed or have
  their identity deleted;
- the server keeps every version's `previousWrappedKey`;
- a client opens a version from its envelope for it, or through the chain from a newer version, and
  takes the first key that matches the commitment (§6.1). It passes over everything that does not
  match;
- only when nothing matches is that version unavailable, and only the sections written under it are
  refused, as `key_unavailable`. The rest of the vault stays readable; writing waits only when the
  unavailable version is the current one.

**A key that does not open is not repaired, it is given anew.** Someone who was sent a wrong key
asks an admin or the owner outside Cloak. The next rotation gives every member a new key, which
leads to all the one who rotates can open. An owner who was sent a wrong key rotates themselves.

A client writes only under the current version, and only once it can open it.

## 7. Vault log

Every change to a vault's members, roles, committed keys and key versions is an entry in the vault's
append-only log. Members replay it to learn the vault's state, and accept nothing it does not
support. Records are not in it: their creation, changes and deletion are signed on their own (§8).

### 7.1 Entry message

```text
logMessage = label "cloak/v1/vault-log" ‖ uuid vaultId ‖ u64 seq ‖ digest32 previousHash
             ‖ u8 kind ‖ u8 vaultKind ‖ uuid subjectUserId ‖ u8 role ‖ u32 keyVersion
             ‖ digest32 subjectKeys ‖ u32 subjectKeyVersion
             ‖ digest32 keyCommitment ‖ digest32 checkpoint
             ‖ uuid authorUserId ‖ u32 authorKeyVersion
entryHash  = SHA-256(logMessage)
```

- `seq` starts at 1 and increases by one. `previousHash` is the previous entry's `entryHash`, or
  absent for `seq` 1. So an entry fits only the one place its author signed it for.
- `vaultKind` is set only by `vault_created` and says for good whether the vault is personal or
  shared (§7.2).
- `keyVersion` is the vault's key version once the entry applies.
- `subjectKeys` and `subjectKeyVersion` are the subject's `keysDigest` and key version, so a server
  that swaps a member's keys breaks the hash chain.
- `checkpoint` is set only by `key_rotated` (§7.5).

The author signs `logMessage` (§11). An `ownership_transferred` carries a second signature over the
same `logMessage`, the **confirmation**, by the author's recovery signing key of `authorKeyVersion`
(§5.5). Every member checks it, so not even the server can hand a vault over with stolen device
keys.

Every entry but `vault_deleted` is a **head** that a write may cite (§8) once it is the last one.

### 7.2 Entry kinds

A **membership** is a user's role in the vault together with the key version it commits. An author's
rights come from their membership in the state right before the entry, and count only if the author
signs with the committed key version.

| Kind                    | Subject       | `role`                | `keyVersion` | Set fields                                                       | Required author role                                                                     | Further rules                                                                                                                        |
| ----------------------- | ------------- | --------------------- | ------------ | ---------------------------------------------------------------- | ---------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------ |
| `vault_created`         | user = author | owner                 | 1            | `vaultKind`, `subjectKeys`, `subjectKeyVersion`, `keyCommitment` | none                                                                                     | `seq` 1 only, and only there; `authorKeyVersion` = `subjectKeyVersion`; the author becomes its owner                                 |
| `member_added`          | user          | new role, below owner | current      | `subjectKeys`, `subjectKeyVersion`                               | admin or owner, stronger than the new role                                               | Not a member; the version is not superseded, and not below one of the same key chain this log committed for them before              |
| `member_role_set`       | user          | new role, below owner | current      | `subjectKeys`, `subjectKeyVersion` = committed                   | admin or owner, stronger than the old and the new role                                   | A member; the role changes; the version is not superseded, unless the role gets weaker                                               |
| `member_removed`        | user          | none                  | current      | `subjectKeys`, `subjectKeyVersion` = committed                   | admin or owner, stronger than the subject; none when the subject is the author (leaving) | A member; the owner cannot leave                                                                                                     |
| `member_keys_replaced`  | user = author | none                  | current      | `subjectKeys`, `subjectKeyVersion` = new                         | none                                                                                     | A member; `authorKeyVersion` = `subjectKeyVersion`; a chain of key statements leads from the committed version to the new one (§5.2) |
| `key_rotated`           | none          | none                  | current + 1  | `keyCommitment`, `checkpoint`                                    | admin or owner                                                                           | none                                                                                                                                 |
| `ownership_transferred` | user          | none                  | current      | `subjectKeys`, `subjectKeyVersion` = committed                   | owner                                                                                    | A member other than the author; the version is not superseded. The subject becomes the owner, and the author an admin                |
| `vault_deleted`         | none          | none                  | current      | none                                                             | owner                                                                                    | The last entry the log ever has                                                                                                      |

Roles are ordered viewer, editor, admin, owner, and a **stronger** role is one further along. The
author of an entry about someone else must be an admin or the owner and stronger than that person,
so admins manage editors and viewers, only the owner manages admins, and nobody manages an equal.
Nobody changes their own role.

**Personal and shared vaults.** A personal vault belongs to one person: its log takes only
`vault_created`, `member_keys_replaced`, `key_rotated` and `vault_deleted`. So nobody is ever added
to it, not even with stolen keys, and it is never handed over. A shared vault takes every kind, also
while its owner is alone in it. One never turns into the other.

**One owner.** A vault has exactly one owner after every entry. Ownership passes in one entry, at
once and for good: there is no offer, and nobody is asked to agree. The new owner may remove the old
one or delete the vault. Whoever does not want it hands it on or deletes the vault.

**Order of checks.** An entry is refused with the first failure:

1. the fields the kind sets: `unexpected_field` for one it does not set, and for one it sets that is
   missing;
2. `keyVersion` (`wrong_key_version`);
3. the kind, which the vault takes (above), and the subject's state (`invalid_entry`): a
   `vault_created` as entry 1 only, with the role owner; not a member yet for `member_added`; the
   author themselves for `vault_created` and `member_keys_replaced`, signing with the version the
   entry names, and a member for the latter; a member with the committed keys for the others; a new
   role below owner, and another than the old one; for a transfer, a subject other than the author;
4. the author's right (`not_authorized`), where the owner leaving is `no_owner`;
5. new keys. For `member_added`: keys the reader trusts (`unverified_keys`), then a version not
   below one of the same key chain this log committed for the person (`superseded_keys`). For
   `member_keys_replaced`: a version above the committed one (`superseded_keys`), then on a chain
   from it (`unverified_keys`).

"Not superseded" is checked by the author's client and the server when the entry is made, and by no
reader (§7.6).

### 7.3 One entry at a time

Each entry is judged in the state the one before it leaves, and leaves the vault in a state that is
complete. No entry needs another one to follow it at once. A request (§12.0) may hold several of one
author, such as the removal of three people.

### 7.4 Losing access, and the rotation after it

**Taking access away is one entry:** `member_removed`, by someone stronger or by the person
themselves, or a `member_role_set` to viewer. An honest server applies it at once: from then on a
removed person reads and writes nothing there, and a new viewer writes nothing. The entry depends on
nothing that is stored in the vault, so no one can hold it up by writing.

**Then the vault key is rotated.** The person still knows the current key, and what they sign could
still be dated back. A rotation is **due** while the log has, after its last `key_rotated`,

- a `member_removed`;
- a `member_role_set` that takes an editor or admin down to viewer; or
- a `member_keys_replaced`.

The debt is read from the signed log and from nothing the server says. Whoever took the access away
rotates right after it. If that did not happen, the client of any admin or the owner who has
accepted the vault does it on its own, without asking: after signing in, one vault at a time. Until
it is done, clients show the person as removed with the key still old, never as finished. An
invitation that ended (§12.4) makes no rotation due by itself.

The rotating client:

1. reads and verifies the log to its head;
2. generates the next key and its commitment, and wraps by it the newest key it can open (§6.2);
3. seals the new key to every member (§6.3);
4. reads the vault's headers, compares them with what it knows and computes the checkpoint (§7.5);
5. signs `key_rotated` and sends it.

When somebody saved meanwhile, the server refuses with `vault_changed` and returns what changed;
when a member replaced their keys or was deleted meanwhile, it names them, and the client reads
their key statements again. The client compares that in the same way, computes the checkpoint again
and repeats, for up to a minute. Not getting through is no alarm: the debt stays, and the next
client tries again. When another client was faster, the log shows no debt any more and there is
nothing to do.

Content is not re-encrypted: older sections stay readable through the key chain, and the checkpoint
fixes which of them stand. New writes use the new key. A rotation never depends on the current key:
an owner who was sent a wrong one goes on from the last good version, and only what was written
under the skipped version stays unavailable to them, until someone who can read it saves it again.
An admin or the owner may also rotate when nothing is due.

Changing a role to viewer rotates too, though a viewer gets the new key: what it needs is the
checkpoint, and this is the one way to make one.

**What a person does after leaving is of no concern to the vault.** What they signed before stays
valid, and whether they replace their keys later changes nothing in it.

### 7.5 Checkpoints

A **checkpoint** is the signed list of everything stored in a vault at the moment its key is
rotated. What was written before it and is not in it can never be added later.

```text
leaf    = SHA-256(0x00 ‖ uuid nodeId ‖ str sectionName ‖ u64 dataVersion ‖ digest32 writeHash)
node    = SHA-256(0x01 ‖ left ‖ right)
checkpoint = RFC 6962 §2.1 Merkle tree hash over the leaves of the latest write of every live
             section of the vault, ordered by (nodeId bytes, sectionName bytes);
             SHA-256 of nothing when there are none
```

Only `key_rotated` carries one, so only an admin or the owner makes one. A deletion is never a leaf:
a deleted section is simply absent, and so is every section of a deleted or removed node (§8.5).

**A checkpoint is a fact, not a judgement.** It holds the latest write of every live section the
server stores, whether it stands or not, and the server refuses the entry (`vault_changed`) unless
the root equals the one over its stored writes. So nobody can drop another member's write from it,
and no write that does not stand can hold up a rotation. Being in a checkpoint never makes a write
stand: §8.4 also asks whether its writer had the right to write it.

**Before signing, the author checks that the server is not turning back time.** It reads the leaf
list of the vault's last checkpoint, and signs nothing (`rollback`) when

- a served write whose `logSeq` is before that checkpoint's entry is live and not its leaf, or is a
  deletion, of a section or a node, of something the checkpoint has a leaf for;
- a served write, a deletion included, whose `logSeq` is at or after it does not have a higher
  `dataVersion` than its leaf for the section;
- the checkpoint has a leaf for a section that is neither served, live or deleted, nor of a node
  served as deleted or as removed by the host (§8.5); or
- any of it contradicts what this device remembers (§15): a write §8.4 rule 5 refuses, a section it
  has seen that is missing without one of these explanations, or a section of a node it knows to be
  deleted.

It also signs nothing when a header has a field outside the range of its type or a section is named
twice. An honest server never serves any of this. The author does not judge whether each write
stands.

A deletion's latest write stays stored as a small record without content, so the next write of the
section chains to it and its versions keep rising.

A checkpoint has at most one leaf per section. A reader refuses the log at an entry whose leaf list
names a section twice or does not give the signed root (`bad_checkpoint`). This is checked after
everything else about the entry.

The server keeps every checkpoint's leaf list and serves it whole, in checkpoint order and in pages.
A client that reads all of it recomputes the root, which must equal the signed checkpoint, and from
then on knows what the checkpoint holds for every section of the vault. A checkpoint is immutable,
so what a client verified about it stays true.

### 7.6 Verifying the log

A member reads the log from `seq` 1, or from the head of a verified snapshot it keeps (§15), and for
each entry first refuses one with a field outside the range of its type in §3 (`malformed`): a `u32`
of 2^32 or more, a key or digest that is not 32 bytes, an unknown kind, vault kind or role, or such
a field in a leaf the member holds for the entry's checkpoint. Such an entry has no canonical
message. Then it checks:

1. `seq` and `previousHash` continue the chain, and `entryHash` matches the message
   (`broken_chain`); nothing follows a `vault_deleted` (`vault_deleted`);
2. that entry 1, and no other, is a `vault_created` (`invalid_entry`), and that the author of any
   other is a member (`not_authorized`). Then the signature (the reasons of §2), against the
   author's public keys of `authorKeyVersion`, whose `keysDigest` is the one committed for the
   author (`unverified_keys` for any other keys); for `vault_created` and `member_keys_replaced`,
   whose digest is the entry's own `subjectKeys`; whether these follow the committed ones, §7.2
   says. Then the confirmation (§7.1), against the same version's recovery signing key: missing from
   an `ownership_transferred` it is `missing_confirmation`, on any other kind `unexpected_field`;
3. the rules of the kind and the author's role (§7.2).

**The log alone says which keys count in a vault.** A member acts there with the version the log
commits, until their `member_keys_replaced`, and with nothing older after it. That a client knows a
newer version of theirs from elsewhere changes no verdict: key statements carry no time and are not
part of the log, and a lying server would simply not show them. So nothing anyone does with their
own keys can stop a vault.

**A log that ends for the member,** because its last entry removes them or is `vault_deleted`, is
judged like any other. The user can have the client forget the vault (§15).

A `member_added` that names a key version below one the log committed for that person before is
refused (`superseded_keys`), so nobody comes back with keys the log shows replaced.

A client keeps the verified head per vault and refuses a log whose head is behind it or does not
pass through it (`rollback`).

**Leaving needs no verified log.** A client that cannot verify a vault, whatever the reason, may
still sign the user's own departure on the head the server names, after `member_keys_replaced` where
the committed keys are old. Neither gives anyone a right. No verified log then shows the departure,
so the client keeps the vault's records until the user has it forget the vault (§15).

## 8. Nodes and sections

### 8.1 Address and content

A node is addressed by its vault and its **node id**, `{ vaultId, nodeId }`. The node id is a random
UUID (version 4) that the client makes before it saves the node. It is unique within its vault, and
once used there it is never free again, also after the node has ended. The server sees it, and the
section names.

A section name is 1 to 64 characters: a lowercase letter, then lowercase letters, digits and `_`. A
writer signs, the server stores and a reader accepts no other form. A section is identified by
`(vaultId, nodeId, sectionName)`.

```text
plaintext  = pad(content)
ad         = label "cloak/v1/section-content" ‖ uuid vaultId ‖ uuid nodeId ‖ str sectionName
             ‖ u32 vaultKeyVersion
ciphertext = EncryptedBlob(contentKey(vaultKeyVersion), ad, plaintext)
```

`content` is one JSON value in UTF-8. A client never writes anything else, and refuses content that
is not JSON (`bad_content`) like any other content it cannot read: that section alone. What kind of
record a node is, the application says inside the content; Cloak knows no node types.

**Padding:** ISO/IEC 7816-4 to a multiple of 256 bytes: append `0x80`, then `0x00` until the length
is a multiple of 256. Unpadding strips trailing zeros and one `0x80`, and refuses anything else,
including more than one block (256 bytes) of padding.

A node exists while it has a live section. It comes into being with its first ones and has no record
of its own, so there is no empty node, and nobody signs for having created it: each section says who
wrote it last.

### 8.2 Section write

Every change to a section, including its creation and its deletion, is a write that signs the
section's whole state:

```text
sectionWrite = label "cloak/v1/section-write" ‖ uuid vaultId ‖ uuid nodeId
               ‖ str sectionName ‖ u32 vaultKeyVersion ‖ u64 dataVersion ‖ flag deleted
               ‖ u64 logSeq ‖ digest32 logHeadHash ‖ digest32 previousWriteHash
               ‖ uuid writerUserId ‖ u32 writerKeyVersion ‖ digest32 SHA-256(ciphertext)
writeHash    = SHA-256(sectionWrite)
```

- `vaultKeyVersion` is the vault's key version at `logSeq`; the content is encrypted with it.
- `dataVersion` is 1 for the first write and one more for each later one, deletions included.
- `deleted` is 1 for a deletion, which has no ciphertext (the digest field is absent).
- `logSeq` and `logHeadHash` are the last entry (§7.1) of the vault log the writer verified right
  before writing.
- `previousWriteHash` is the `writeHash` of the section's previous write, absent for the first.

A write's **header** is every field above with `ciphertextHash = SHA-256(ciphertext)` in place of
the ciphertext. The message signs only that digest, so a header is enough to check the signature,
compute `writeHash` and judge the write's standing (§8.4); only reading the content needs the
ciphertext, whose digest must then match.

### 8.3 Writing

The writer must be an editor or stronger of the vault and have accepted it. Right before writing, it
reads and verifies the vault log to the server's head, and reads the section's latest write. Its
write cites that head, uses its key version, and chains to the latest write, even one it does not
accept: a refused write never blocks the section, and the new write is judged on its own. Only on a
write behind this device's mark, or another one of the marked `dataVersion` (§15), it writes nothing
(`rollback`, `fork`): that would bury a newer one the server hides. It writes to no node that has
ended.

**A write is never dated before the one it replaces.** Its `logSeq` is not below that of the
section's previous write. On an honest server this holds by itself, since every write cites the
current head; the server checks it, and so does every client that knows the previous write (§8.4
rule 5).

**A new node is an explicit wish.** The request says for each node whether it creates it. That is
not signed; the server refuses a creation where the node exists (`already_exists`), a write that
does not say so where the id was never used (`not_found`), and any write to a node that has ended
(`node_ended`), so a wrong id makes no new record. Before it creates a node the client shows who
will read it: the members the verified log names. The server promises that two people cannot create
two nodes under one id; were it to break that, readers would see the sections of both, each with its
writer.

**No edit is lost unseen.** No earlier version is kept (§16), so every change of a section, a
deletion included, names what it is **based on**: the `writeHash` of the write the user was shown,
or that they were shown no live section: none at all, or a deletion. The client compares it with the
latest write it just read, before it signs anything:

- they agree when the hashes are equal, or when the change is based on no live section and there is
  no write or the latest is a deletion that stands (§8.4). One that does not stand is a conflict, or
  a server that makes up deletions would collect a signed version of the change for each;
- otherwise, when the latest write can be read (§8.4) and already leaves the section as the change
  would, with the same content or deleted too, the change counts as done. This is how a change whose
  response was lost ends when it is made again;
- otherwise it is a **conflict**: the client writes nothing, of a batch nothing at all, and hands
  the application the latest write as read, so that the user decides. Saving over it is a new
  change, based on that write.

When the server refuses with `vault_changed`, something was written between the client's read and
its write, or the log moved: the client reads again and compares again, with the same basis. It
signs a change anew only when verified data shows that something moved, and at most three times in
all, so a server that claims conflicts cannot collect signed versions of it. A rotation has its
minute (§7.4).

**What nobody could read is not replaced by accident.** A client refuses a write or a deletion based
on a write it refused itself, a node's deletion included, unless the user says so for exactly that:
others may still read that content, and nothing brings it back.

**Deleting one section** is a write with `deleted` 1. Its name may be written again later, as a new
content that chains to the deletion. The last live section of a node is not deleted this way: the
server refuses a request that would leave a node without one (`last_section`), and the client
deletes the node instead (§8.5).

### 8.4 Reading

A write **stands** when its header passes these rules:

1. **Head.** `logSeq` and `logHeadHash` are a head in the verified log; if the reader's log is
   shorter it reads and verifies the rest first. If the log has another hash at `logSeq` it refuses
   with `fork`, when the signature verifies with the keys of `writerKeyVersion` the reader trusts
   for the writer, and otherwise with `bad_signature`; when the log the server shows ends before
   `logSeq`, or the entry there is `vault_deleted`, with `not_a_head`. The server can make up any
   header, so a fork is evidence only with a signature.
2. **Key version.** `vaultKeyVersion` is the vault's key version at `logSeq` (`wrong_key_version`),
   and the write has a `ciphertextHash` unless it is a deletion (`bad_deletion`).
3. **Writer.** The writer's keys of `writerKeyVersion` were committed for them as an editor or
   stronger at `logSeq` (`not_an_editor`, also for keys the reader does not trust), and the
   signature verifies with them (the reasons of §2).
4. **Checkpoints.** When checkpoints were made after `logSeq`, that is by entries with a higher
   `seq`, the write is checked against the **first** of them and against the **latest**.
   - A write with content must be its section's leaf in each, with its `dataVersion` and
     `writeHash`. In the first, anything else is `not_in_checkpoint`: the write was not there when
     the checkpoint was made. In the latest, a leaf with a higher `dataVersion` is `rollback`, and
     so is no leaf: the first held the write, so it was replaced or deleted since and the server
     serves it again. Any other leaf is `fork`.
   - A deletion is never a leaf, so neither may hold a leaf for its section: a leaf with a higher
     `dataVersion` is `rollback`, any other `not_in_checkpoint`. The deletion then only says why the
     section is not there. **It raises no mark**, for whoever lost the right to write could have
     dated it back; a later write that stands counts, whatever the deletion says. The ones in
     between need no check: whoever made each compared it with the one before (§7.5).

5. **Order.** Against this device's mark for the section (§15): its `dataVersion` is not behind the
   marked one, and its `logSeq` not below the marked one when it is newer (`rollback`); a write with
   the marked `dataVersion` is the marked write, and the one right after chains to it (`fork`). A
   section of a node this device knows to be deleted (§8.5) is refused with `node_deleted`.

A reader first refuses a header with a field outside the range of its type in §3, or a section name
of another form than §8.1 (`malformed`), as for log entries (§7.6), then one served with another
`writeHash` than its header gives (`bad_write_hash`), then every write of a vault whose log ends in
`vault_deleted` (`vault_deleted`), then applies the rules in order and refuses with the first that
fails. Only a write that stands raises a mark, and a deletion only while no checkpoint was made
after its `logSeq`.

**What is missing is said.** When a section or a node this device has a mark for is not served, and
neither a deletion that stands nor a removal by the host explains it, the client reports it as
`missing`. It never passes over it in silence, whether it reads one section, one node, the whole
vault or only what changed.

**The log moved while reading.** A write is fetched before or after the log entries it is judged by.
When rule 4 refuses it because of an entry the device verified only after it fetched the write, the
client reads the section once more and judges that answer: someone wrote in between, and nothing is
wrong. It reports only the second verdict. In the same way, before it reports a missing or older
section, it reads the log to its head and then the section and the node's end once more.

A member **reads** a write that stands when, in addition, its ciphertext hashes to `ciphertextHash`
(`bad_ciphertext`), a key of `vaultKeyVersion` matches the log's commitment (§6.1;
`key_unavailable`), and the content decrypts (`decryption_failed`), unpads (`bad_padding`) and is
JSON (`bad_content`). A deletion shows the section as deleted.

### 8.5 The end of a node

**Deleted by a member.** One signature ends the whole node:

```text
sectionsDigest = SHA-256(for each live section, by ascending bytes of its name:
                         str sectionName ‖ u64 dataVersion ‖ digest32 writeHash)
nodeDeletion   = label "cloak/v1/node-deletion" ‖ uuid vaultId ‖ uuid nodeId
                 ‖ u64 logSeq ‖ digest32 logHeadHash ‖ digest32 sectionsDigest
                 ‖ uuid writerUserId ‖ u32 writerKeyVersion
```

The writer is an editor or stronger who has accepted the vault, and `logSeq` and `logHeadHash` are
as for a write. The request carries the list the digest is made of: the live sections as the user
was shown them. The server refuses it (`vault_changed`) unless the list equals the node's stored
live sections exactly, so nobody's edit is lost unseen; the client then shows the node again, and
never signs for a section the user did not see. The client signs nothing when a section it has a
mark for is missing, or a write it refused is among them, unless the user says so for exactly that.

**It is final.** Cloak has no trash and nothing it can restore. The server drops everything it
stored of the node but the signed deletion, which it keeps as long as the vault. A malformed
deletion, and every one of a vault whose log ends in `vault_deleted`, is refused as a write is. A
deletion **stands** when it passes rules 1 and 3 as a write does, no checkpoint made after its
`logSeq`, first or latest, holds a leaf for the node (`not_in_checkpoint`), and this device has no
mark of the node with a higher `logSeq` (`rollback`). The client then remembers the node as deleted
**for as long as it keeps the vault's records**, and accepts no section of it, whatever a later
checkpoint holds: a server that hides the deletion from the admin who makes that checkpoint does not
bring the node back. A deletion that does not stand proves nothing: the client reads once more, as
in §8.4, then shows the sections it has a mark for as `missing`, and a node it has none of as
removed by the host (below). The exception is a deletion this device first meets after such a
checkpoint, of a node it has no mark of. Somebody removed since could have dated it back, so the
client does not remember it, it never outweighs a write that stands, and the client says that the
service shows it so. Who made any other is shown as a fact.

**Removed by the host.** Only a user can sign, so what a host deletes without one, such as at the
end of a contract, is its own word. The server removes every section of the node and records the
**removal**. It is final too: the id is never free again. A client shows the node as removed by the
service and not confirmed by any person, never as deleted by a member and never as missing. It keeps
its marks, so a section that comes back older is still a `rollback`. This gives a server nothing: it
can always hide or delete what it stores (§16), and neither read nor change it.

**What ended is announced.** Every read of a node that ended, the vault's change feed and the
headers a rotation reads name its end: the signed deletion, or the removal.

## 9. Pins and first contact

A client **pins** a person's keys, to notice when the server later serves others under the same
name. It pins only from what the user chose to trust, in this order of strength:

1. **A fingerprint the user confirmed** in person. It wins over every other source.
2. **A vault that vouches** (below): the keys of the people who are in it now and of those whose
   writes there stood, each with their verified chain from version 1.

From there the client follows the person's key statements (§5.2). **A vault the user has not
accepted pins nobody.** Anyone can add the user to a vault, and a lying server can fill it with
false keys under known names. The client checks such a vault against the pins it has and against
itself, for as long as the session lasts, and stores nothing of it.

Other keys for a pinned version, or a second statement for a version it trusts, are a **key alarm**:
the client keeps what it trusts, does not open the vault, and shows both fingerprints. When the pin
comes from a vault, either may be the false one, and only comparing in person tells.

**Signed, or the server's word.** Only what a verified signature covers, or what the user confirmed
in person, is a fact. Everything else, such as who is marked deleted or what a list of vaults says,
is the server's word: the client names it so to the application, and signs nothing on the strength
of it that gives anyone access or rights. Before a user accepts a vault, the client verifies its log
and shows who added them from it, and whether that person's keys are vouched for: under keys nobody
vouches for, "Anna" is only a name the server chose. They are not vouched for either when the entry
is signed with a version Anna has replaced since and the log does not record that: whoever holds her
old keys could have made it.

A client pins only after the entry verifies or the write stands, and, when the user accepts a vault,
only once the acceptance is stored. The keys the server serves for a person named in something that
does not verify are used to check it and nothing else.

A client adds a person only when their pin is **vouched for**: the user confirmed their fingerprint
out of band, by scanning or comparing it, or the verified log of a vault that **vouches** commits
their keys. Without that, the first time a person is added the server could hand over its own keys
under their name; the vault log would then commit those keys for everyone. A vault vouches when the
user accepted it: its view carries an acceptance the user signed with their current key version:

```text
vaultAcceptance = label "cloak/v1/vault-acceptance" ‖ uuid userId ‖ u32 keyVersion ‖ uuid vaultId
                    ‖ u64 logSeq ‖ digest32 logHeadHash
```

**Every vault is accepted by the user, one decision each.** No client accepts a vault on its own,
and there is no way to accept a person's vaults in advance. Renewing after a key replacement what
the user accepted before (§5.6) is no new decision. While an acceptance signed with the user's
current keys stands, the server keeps it and takes no other in its place. It ends when the user
leaves or is removed, and no longer counts once the keys that signed it are replaced, until the user
renews it (§5.6).

**An acceptance names what the user saw, not only an id**, since a server could show a new device a
vault of its own under the same id. `logSeq` and `logHeadHash` are the head (§7.1) of the log the
client verified right before signing; for a new vault, its `vault_created`. The acceptance counts
only for a log that has this very head, at which the user is a member with `keyVersion` committed,
and has been a member without a break since. So it covers the whole history up to that head, and
nothing the user accepted before they left counts when they are added again. The client takes the
hash from what it verified itself, never from the server's answer. An acceptance that does not count
this way is as good as none: the vault vouches for nobody, and the client shows it as waiting for
the user's answer.

A vault the server made under an account of its own, and added the user to unasked, so vouches for
nobody. Before adding a member, the client fetches their latest key statements and uses their newest
version. Before making a member's role stronger or handing the vault over it fetches them too, and
refuses while the version the vault commits is superseded (§7.2).

A confirmed fingerprint must be on a verified key chain of the person, from version 1, that the
server serves; the client then pins version 1 and follows the chain, so confirming a later version
does not skip the statements before it. What happens to a pin that exists already:

- **The chain runs through it:** the pin stays, and is confirmed from now on.
- **The chain runs through it, and then differs from a later version the client trusts:** nothing
  changes, and the client raises a key alarm (§16).
- **It came from a vault, and is on another chain:** the confirmed keys replace it. The replaced
  keys are remembered as **false** for that person. In every vault that commits them, the client
  tells the user that this member is not who the name says. There it vouches for nobody, and signs
  nothing but the removal of that member and the rotation after it, the user's own departure, the
  record of the user's own replaced keys (§5.6), or, as the owner, the deletion of the vault. Once
  they are removed and the key is rotated, the vault opens again, its history verified under the
  keys it commits, and vouches on this device once the user, shown its members, says so there.
  Nothing is signed for that: the acceptance still stands, and only this device knows of the
  comparison. What the false member read and wrote stays.
- **It was confirmed in person, and is on another chain:** nothing changes, and the client warns:
  one of the two comparisons was with false keys.

A fingerprint on no chain the server serves confirms nothing and changes nothing: it was mistyped,
or the server serves false keys. The client cannot tell and says both. The client keeps the newest
version it verified for each person; a server that later serves fewer statements, so that this
version is no longer on the chain, raises a key alarm.

## 10. Human-readable codes

All codes use **Crockford base32**: alphabet `0123456789ABCDEFGHJKMNPQRSTVWXYZ`, bytes read as one
big-endian bit string, the last group padded with zero bits. Decoders accept lowercase, map `O` to
`0` and `I`/`L` to `1`, ignore hyphens and spaces, require the prefix where the code has one, and
refuse non-zero padding bits. A code that does not parse, or whose checksum is wrong, is refused
with `bad_code`.

| Code         | Bytes encoded                                   | Shape                   |
| ------------ | ----------------------------------------------- | ----------------------- |
| Secret key   | `secretKey (16) ‖ SHA-256(secretKey)[0..1]`     | `CS1-` + 7 groups of 4  |
| Recovery key | `recoveryKey (32) ‖ SHA-256(recoveryKey)[0..3]` | `CR1-` + 14 groups of 4 |
| Fingerprint  | `keysDigest[0..20]` of a key version (§5.1)     | 8 groups of 4           |

The prefix is read by the same rules. The checksum bytes catch typos before any network call; a
fingerprint has none.

## 11. Signatures

All signatures are Ed25519, verified strictly (§2), over a canonical message, sent as a signature
blob.

| Message                  | Signer                                                                                            |
| ------------------------ | ------------------------------------------------------------------------------------------------- |
| `keyStatement` (§5.2)    | The version's signing key; for version 2 and up, also the previous version's recovery signing key |
| `keyReplacement` (§5.6)  | The new version's signing key                                                                     |
| `logMessage` (§7.1)      | The author, as §7.2 says; for `ownership_transferred`, also their recovery signing key            |
| `sectionWrite` (§8.2)    | The writer, as §8.3 and §8.4 say                                                                  |
| `nodeDeletion` (§8.5)    | The writer, as §8.5 says                                                                          |
| `vaultAcceptance` (§9)   | The accepting user's current signing key                                                          |
| Credentials (§5.5)       | The user's current signing key                                                                    |
| Identity deletion (§5.7) | The user's current signing key, and the current version's recovery signing key                    |

The server verifies every signature before storing anything and refuses `bad_signature`. Clients
verify again on read, because the server is not trusted.

## 12. Flows

### 12.0 The outcome of a change

**One request changes one vault, whole or not at all.** A request is an ordered list of changes: log
entries with the keys they need, an acceptance, section writes and node deletions. Each is checked
in the state the ones before it leave, and the server applies all of them in one transaction or
nothing. The first refusal refuses the request and says which change it is about.

**What touches several vaults goes vault by vault.** Removing a person from five vaults is five
requests; the client says how many are done, and going on later is safe. To take access away in
several vaults it first signs the removals in all of them and rotates the keys afterwards. The
vaults and people of such an action come from what the user chose, never from a list of the
server's.

There is one exception: the last request of an account deletion (§5.7) ends what is left of the
user's own vaults.

A request can be applied while its response is lost, so no answer means **unknown**, never "not
done":

1. **Codes first.** The client shows codes the user must keep before it sends the request that makes
   them valid.
2. **Look, then repeat.** Only a problem with the code `busy` or `rate_limited` means that nothing
   was applied. When no response comes, or one that leaves the outcome open (`500`, any other `5xx`,
   or an answer that is no problem of Cloak's, such as a proxy's), the client reads the state the
   change was to make: the verified log for its `entryHash`, the section for its `writeHash`, the
   node for its deletion, `GET /identity` for its keys or bundle. If it is there, the change is
   done. If not, the client may send the very same bytes again: an entry fits only its place in the
   log and a write only its place in its section, so they apply at most once. A refusal of a
   repeated request is not the outcome either; the client looks again.
3. **Already so is done.** A change whose result the verified state already shows, such as removing
   someone who is gone, succeeds and changes nothing. A client still rotates when a rotation is due.
   Removing someone the log never had as a member is no such change but a mistake: the client
   refuses it and names them, or an admin would believe that access was taken away that somebody
   still has. So is asking for the history of someone the log never had. Adding a person whose
   invitation has ended is no such change either: it invites them again (§12.4).
4. **A change that was applied is reported as applied,** also when reading the result back failed. A
   vault's id is chosen before its creation is sent, so making the call again creates no second one.

**What is left to do is seen, not remembered.** The client keeps no list of unfinished actions: it
derives them from verified logs, acceptances and the user's own identity. They are the vaults that
still need the user's new keys, a rotation or the user's answer (§5.6), and rotations that are due
(§7.4). What needs no decision it finishes on its own after
signing in, one vault at a time; the rest it lists for the application in one place.

The state is what the server shows. A server that hides an applied change makes it look not done,
and one that kept a request can still apply it until the vault's log moves on, even when the user no
longer wants it. It can do neither with a change the user never signed.

### 12.1 Register

1. Generate the encryption and signing key pairs, a 16-byte secret key, a 16-byte salt, a 32-byte
   recovery key and a 32-byte `localStateKey`.
2. Derive `masterKey`, build both bundles and the version-1 key statement.
3. Show the secret key and recovery key codes once and have the user type the recovery code again,
   before anything is sent, then `POST /identity`. A request whose response is lost may have been
   applied; when the client gets no response or `already_exists`, it reads `GET /identity` and
   counts the registration as done when the server holds exactly its keys (the same version and
   `keysDigest`).

The first registration rests on the host's sign-in alone: whoever holds a user's session before they
register can register in their place.

### 12.2 Unlock

1. `GET /identity`. Check the KDF parameters, derive `masterKey` with the device's secret key.
2. Open `privateKeyBundle`. A wrong password or secret key fails the AEAD tag, nothing more. When
   the device's state belongs to an older key version than the bundle, the device starts anew once
   step 3 holds (§15).
3. Before using anything, check that the served public keys belong to the private keys in the
   bundle, and that the user's own key statement of this version verifies over them (§5.2).
   Otherwise the server passes its own keys off as the user's, and vault keys would be sealed to
   them: a key alarm (§9). A recovery and a key replacement check the same, and also that the served
   recovery signing key is the one the recovery key derives.

### 12.3 Vaults

- **Create:** generate a random vault id, a key and its commitment; seal the key to oneself; sign
  `vault_created`, which says whether the vault is personal or shared, and the `vaultAcceptance` of
  the new vault; one request. The server refuses an id that was ever used, also by a vault deleted
  since (`already_exists`). The user chooses the kind knowing that it cannot be changed.
- **Name:** Cloak knows a vault only by its id. The application keeps the name, so the server can
  swap two names; a client shows the verified members beside it (§16).
- **Hand over:** the user types their recovery code, and the owner signs `ownership_transferred`,
  with its confirmation (§7.1), for a member whose fingerprint the user has confirmed in person
  (§9), on the key chain of the version the vault commits. A vault that vouches is not enough here:
  the admin who added the member may have done it under the server's keys, and a vault once handed
  over cannot be taken back. The new owner must have accepted the vault with their current keys,
  which the server checks (`not_accepted`). They are not asked.
- **A vault always has an owner.** The owner can neither leave (§7.2) nor delete their account while
  others are in the vault (§5.7). Nobody but the owner can hand a vault over, so it is done before
  they go. When an owner is gone for good, or the host erased them, the vault can be neither handed
  over nor rid of them, and its members need a new one.
- **Delete:** the owner signs `vault_deleted`. It needs no code; the application asks the user
  first, since it is for good and for everyone. The server removes the vault's keys, envelopes,
  sections and checkpoint leaves, and keeps its log and the members who ever accepted it, so each of
  them who verifies the log sees who deleted it and forgets it (§15). They may read the whole log,
  and a former member goes on reading it up to the entry that ended their membership; nobody else
  reads any. Whoever was added and never accepted is dropped with the vault, which answers them
  `not_found` from then on.

### 12.4 Members

- **Invite:** the user chooses a person and a role. The client checks the person's pin or a
  confirmed fingerprint, takes their newest key version (§9), seals the current key to it, and any
  version it does not lead to (§6.3), and signs `member_added`. A person without an identity cannot
  be invited: they register first. Cloak notifies nobody; the application does. An invited person
  holds the vault key from the first day, and only an honest server keeps the records from them
  until they accept. An invitation has no date: an application that wants one to run out removes the
  person.
- **Accept:** by the log an invited person is a member at once, and they hold the vault key. The
  server lists the invitation for them and lets them read the vault's log and keys. Its sections it
  serves only once they accept, signing the `vaultAcceptance`, and only then does it count them for
  the host's access checks. A member whose acceptance waits to be renewed (§5.6) goes on reading.
  The client accepts only a vault whose current key it can open: with a wrong one (§6.3) it says so,
  and an admin or the owner rotates the key. Acceptance never decides what a member may write by the
  log's rules: the log alone does.
- **Decline** is leaving (§7.4).
- **An invitation ends**, as long as it is not accepted, when the person replaces their keys, or
  when they are removed or decline. From then on it no longer counts among those they hold, and the
  server answers them `not_found` for the vault and takes no acceptance; only someone removed or
  declined still reads the log up to that entry, as every former member does. Their own client
  accepts none where the vault commits an older version of their keys. Replacing keys removes nobody
  from a log: an admin sees that the vault names old keys, and either removes the person or invites
  them again, which is a `member_removed` and a `member_added` in one request, and the rotation
  follows.
- **Change a role:** sign `member_role_set`, and rotate when it takes away the right to write
  (§7.4).
- **Remove:** sign `member_removed`, for one person or several in one request, then rotate (§7.4).
- **Leave:** sign `member_removed` with oneself as subject, and nothing else.
- **Accept first, then change.** The server refuses every change by a member whose acceptance is not
  signed with their current keys (`not_accepted`), but for these: recording their new keys,
  accepting and leaving; and, where they accepted before, removing or lowering members and rotating
  as an admin or the owner, and deleting the vault as the owner. So a person never signed anything
  in a vault they never accepted, and replacing their keys need not touch it. The log does not show
  who accepted, so a server working with that person could let such a change through; it gives them
  no right the log does not.
- **How many.** A person can hold only so many active invitations, in all and from any one inviter,
  so no single person can fill another's list, and only so many accepted vaults (`too_many_vaults`).
  The server keeps each acceptance and returns it with the vault's view, so every device of the user
  learns which vaults vouch (§9).
- **Reading many vaults.** One request returns the view and the next log entries of up to 100
  vaults; the server answers for every vault asked, with its data or as not found, and a vault
  missing from the answer fails the read rather than counting as one the user left.

### 12.5 Nodes and sections

Creating a node is writing its first sections (§8.3). Any number of writes and deletions in one
vault go in one request.

**Putting a record into a shared vault** is two ordinary actions of the application: it creates a
new node in the shared vault with the content the user was shown, and, when the record is to leave
the personal vault, deletes the old node afterwards (§8.5). In that order nothing is lost when the
second step does not happen: the record is in both vaults until the deletion is repeated. The
deletion names the versions the user was shown, so what someone saved in between is not deleted
unseen. An application copies nothing while a section of the original is refused or missing: the
copy would silently lack it.

Whoever read a record in a shared vault keeps what they saw. That an application offers no copy out
of a shared vault is a rule of conduct and no protection: whoever reads a secret can write it down
somewhere else.

**Where the user looks for a node.** The list of nodes comes from the verified vault, not from the
host's records: a server could hand the application the address of an accomplice's node in another
vault, and the user would type a secret into it. An application shows which vault a node is in and
who reads it before the user saves.

A client keeps a vault's replica current by reading what changed after the last change number it
has: every section whose latest write is newer, deletions included, and every node that ended. It
reads on until a page reaches the vault's latest change number as that page names it, since a
section written again meanwhile moves to the end; when the end keeps moving, the client stops after
some pages and asks the user to try later: honest people may write that fast too, so it is no alarm.
Change numbers are the server's word, so what changed since a number is only as complete as the
server is honest about them. Reading the whole vault compares with everything this device saw. Every
response that carries ciphertext holds whole sections, at least one, up to a page of them and a
page's budget of ciphertext (`GET /meta`), and a reader refuses one that holds more.

## 13. Server checks

For every request the server, which holds no keys, checks:

- the first byte of every blob is an accepted format version, and each blob has its exact size:
  signature 65; envelope 81; previous-key wrap 73; private key and recovery bundles 138 + 32·(n − 1)
  at key version n; commitments, checkpoints and digests 32;
- every signature, by rebuilding the canonical message from the request fields, the stored log head
  and the SHA-256 of each blob, against the stored public keys of the named version;
- that the key version a signed request names is the user's current one, before the signature, so
  that a device with replaced keys learns that (`identity_version_conflict`) rather than
  `bad_signature`;
- a signing key belongs to one identity and one key version: another registration or replacement
  with it is refused (`already_exists`), so a signature names one signer;
- every key statement chains to the user's current version and is signed as §5.2 says, comes with a
  `keyReplacement` for a version above 1 (§5.6), and an identity holds at most 100 key versions, so
  every chain a reader checks stays bounded;
- every log entry exactly as a member checks it (§7.6), and that the request matches what it does:
  an envelope for every member at a rotation, sealed to their newest version, and none for a deleted
  one or anyone else; a `previousVersion` below the new version with a wrap exactly when it is not
  0; and a checkpoint equal to the root over the stored latest writes of all live sections;
- a `member_added` comes with an envelope of the current key for the new member, whose version is
  their newest;
- whoever is given a stronger role or the vault holds, by the version the entry names, their newest
  keys (§7.2);
- every section write as §8.4 says, plus: it cites the current log head, uses the current key
  version, chains to the stored latest write of the section, its `dataVersion` is one more, its
  `logSeq` is not below the one it replaces, and the node exists or the write creates it (§8.3);
- every node deletion as §8.5 says, citing the current log head, with a list equal to the live
  sections;
- section ciphertext is no larger than 1 MiB and holds whole padded blocks: 41 + 256·n bytes, n ≥ 1;
  a deletion has none;
- no request leaves a node without a live section but by deleting it (`last_section`), and nothing
  is written to a node that ended (`node_ended`);
- acceptance first (§12.4), for every change;
- a new vault carries its creator's `vaultAcceptance`; every acceptance is signed with the caller's
  current keys, names a head at which the vault commits those keys and no older than the entry that
  made the caller a member; one for a vault whose acceptance stands changes nothing and succeeds;
- the new owner in an `ownership_transferred` has accepted the vault with their current keys;
- nothing is appended after `vault_deleted`;
- a new private key bundle carries a `credentialsStatement` signed with the user's current keys, and
  an identity deletion is signed as §5.7 says and refused while it says so;
- the caller is not a deleted identity, and neither is a member being added.

**Limits.** They bound what one request, one vault and one person can cost everybody else.

| What                                                                       | Limit                                                       |
| -------------------------------------------------------------------------- | ----------------------------------------------------------- |
| Time one request may take, waiting included                                | 15 seconds, or what the host sets from 1 to 60, then `busy` |
| Changes in one request                                                     | 2 000                                                       |
| Requests of one person changing one vault at the same time                 | 1, another gets `busy`                                      |
| Live sections of a vault, and so the size of a checkpoint                  | 10 000                                                      |
| Live sections of a node                                                    | 1 000                                                       |
| Entries stored in a vault: live sections, deleted sections and ended nodes | 100 000                                                     |
| Members of a vault, invited ones included                                  | 1 000                                                       |
| Vault key versions sealed to a person by one invitation                    | 10 000                                                      |
| Accepted vaults of a person                                                | 5 000                                                       |
| Active invitations of a person, in all and from one inviter                | 1 000 and 100                                               |

Requests at the same moment may pass the limit of active invitations by a few, and one that adds a
person while they are erased may still leave their invitation behind, which nobody can accept:
nobody's identity is locked for another's request. Only what creates something runs into a limit.
Deleting a section or a node that is there never raises a count, so it always passes, and so does
taking access away. The entries stored in a vault never become fewer by more than a deleted node's
sections: that limit is for the life of the vault. How often somebody may write is for the host to
bound (§16): it is asked about every request, and told the person, the vault and the number of
changes of each kind. That is also what bounds the length of a log and the number of rotations.

How large a request body may be is the host's setting, which `GET /meta` names with the limits an
application meets. A client stops at the same limits: a server that serves it more sections or
vaults than there can be is refused, so no lie keeps it reading without end.

**Order of work.** The server first checks cheaply, without a lock, that the caller is a member who
may change this vault at all. Then it locks the caller's identity in shared mode, or exclusively
when the request changes or deletes the identity or accepts or creates a vault, and the vault
exclusively. It locks nobody else's identity, so nobody can hold up a person by adding them to
vaults. **Under the lock it makes every check again:** role, committed keys, acceptance, log head,
versions. Between the first check and the lock a rotation may have passed, and a write applied after
it with the head from before would be refused by every reader. A vault's change numbers commit in
order, so a client reading what changed never skips a write.

## 14. Label registry

| Label                          | Used for                                                   |
| ------------------------------ | ---------------------------------------------------------- |
| `cloak/v1/secret-key`          | HKDF info: secret key material                             |
| `cloak/v1/private-key-bundle`  | HKDF info and AD: private key bundle                       |
| `cloak/v1/recovery-key-bundle` | HKDF info and AD: recovery bundle                          |
| `cloak/v1/recovery-sign`       | HKDF info: recovery signing seed                           |
| `cloak/v1/fingerprint`         | Fingerprint and keys digest                                |
| `cloak/v1/key-statement`       | Signature: key statement                                   |
| `cloak/v1/key-replacement`     | Signature: a key replacement                               |
| `cloak/v1/vault-content`       | HKDF info: content key                                     |
| `cloak/v1/vault-wrap`          | HKDF info: key wrapping key                                |
| `cloak/v1/vault-key-commit`    | HKDF info: key commitment                                  |
| `cloak/v1/vault-key`           | HPKE info and AD label: envelopes                          |
| `cloak/v1/vault-previous`      | AD: a vault key's previous version                         |
| `cloak/v1/vault-log`           | Signature and hash: vault log entry                        |
| `cloak/v1/section-content`     | AD: section ciphertext                                     |
| `cloak/v1/section-write`       | Signature and hash: section write                          |
| `cloak/v1/node-deletion`       | Signature: deleting a node                                 |
| `cloak/v1/credentials`         | Signature: a new private key bundle                        |
| `cloak/v1/identity-deletion`   | Signature: deleting one's identity                         |
| `cloak/v1/vault-acceptance`    | Signature: accepting a vault                               |
| `cloak/v1/local-state`         | HKDF info and AD: a client's local state (§15); never sent |

A label is never reused for another purpose. A new purpose gets a new label.

## 15. Client state

A member's client keeps, per user and device:

- **pins and key chains:** each person's pinned and newest verified key versions, what vouches for
  the pin: which vaults, or a fingerprint the user confirmed, and the keys a confirmed fingerprint
  showed to be false (§9). A vault counts only while its acceptance at the user's current key
  version stands, so what a thief's acceptance vouched for ends with the key replacement (§5.6), and
  a pin that came from such a vault alone no longer counts. Its keys stay in the record, trusted for
  nothing, so that a later comparison can still show them to be false;
- **vouching vaults:** the vaults whose acceptance this device verified, so it vouches for the
  members of a vault the first time it accepts it, and for those its later entries add;
- **vault snapshots:** for each vault the user accepted, the verified state, so later sessions
  verify only new entries: the vault's kind; per entry its `seq`, `entryHash`, kind, the key version
  after it and its author with their key version; each member's role and committed keys as they
  changed, by `seq`; the checkpoints; the key commitments; what has happened since the last rotation
  that makes one due (§7.4); and whether the vault was deleted. It grows with the log, not with the
  log times the members;
- **section marks:** for each section of those vaults, the highest `dataVersion` seen, the
  `writeHash` and `logSeq` of that write, and whether it was a deletion;
- **ended nodes:** the id of each node whose deletion this device verified, for as
  long as the records of the vault (§8.5). The marks of its sections go;
- **verified sections:** each live section's latest write as read, with its verdict, in buckets that
  each say through which change number they are complete, so a later session reads only what changed
  since the least complete one; a bucket lost or put back from an older copy only makes it read
  more. A write's signature never changes, so it is checked once; the standing of a write that stood
  is judged again whenever the log adds a checkpoint. A refusal is never final: a refused write is
  judged and opened anew at every read, since a newer key may lead to the one it needs. A section
  the host removed leaves the cache and never lowers the section's mark;
- **host user ids:** each person's host user id the client checked derives their `userId` (§5.0);
- **forgotten vaults:** the verified head of each vault whose records the client dropped on a signed
  fact.

The records of a vault are dropped only on a signed fact: its verified log ends in `vault_deleted`,
the user left it, or the log removes them. A server's answer to a request is not such a fact: a
client that deletes a vault reads its log again and drops the records only once the log holds its
`vault_deleted`. The client then keeps the vault's verified head as a forgotten vault, and a log it
is shown later must pass through that head (§7.6). A former member can read the log up to the entry
that removed them or by which they left, and nothing else of the vault. Their client so verifies who
removed them, tells the user, and keeps that entry as the head. A server that only claims a
departure or a removal shows a log without it. A vault the server stops listing, or answers
`not_found` for, is not forgotten on its own: the server could hide it now and show an older history
later. An app may still forget one on the user's say-so, which drops the head too and leaves the
device as new for that vault. Deleting the account (§5.7), or signing the user out of the device for
good, drops all of the user's records.

A server restored to an older state is a rollback to its clients, and they refuse it (§7.6); the
protocol does not tell an honest restore from an attack. Clearing a device's records for the vault,
or for the user, is the only way to trust such a server again, exactly as a new device would.

Each record is encrypted with `HKDF(localStateKey, salt = userId, info = "cloak/v1/local-state")`,
with associated data `label "cloak/v1/local-state" ‖ str recordName`, so local storage can neither
read, change nor move records. It can delete one, which resets it to unseen, or put back an older
copy, which lowers what the device remembers to that copy; either way the device is no worse off
than a new one. A client raises what it keeps only after the signatures behind it verify.

**Several sessions share one store.** Tabs of a browser, or processes of an app, may use the records
of one user at the same time, so records change only under an exclusive **lock** per user that all
of them take:

1. A client takes the lock, reads the records it is about to change as they are now, judges what it
   verified against them, writes, and releases the lock. It never writes back a record from its own
   memory, so what another session raised is never lowered. It hands a value to the application only
   after this step.
2. It holds the lock for local work only, never while it waits for the server or the user, so
   neither can hold up the other sessions.
3. An answer may be behind the records only because another session raised them after this one
   asked. So the client reads the record before it asks. When the record under the lock is another
   one than it read then, it asks again; it refuses (`rollback`) only when the record is the same.
4. Under the lock it first checks that the store still holds the user's records at this session's
   key version. When they are gone or under another version, because another session replaced the
   keys, deleted the account or forgot the user, it writes nothing and stops as §5.6 says.

A crash under the lock may leave some records raised and others not. Each stands on its own, so this
only makes the client verify more again.

**After a key replacement every device starts anew**, the one that made it too. The device stores
the user's key version beside its records. When it opens a verified bundle of a newer version
(§12.2), the keys the records are under may be a thief's, who could have written any of them: the
device deletes every record of the user and the secret key it remembers, carries nothing over, and
reads and verifies everything again as a new device. Until then, such as when a replacement got no
answer, the records stay as they are. A bundle of an older version than the records is a rollback:
the client refuses it and deletes nothing. A new password or a recovery changes no key, so every
device keeps its records then.

## 16. Security notes

- **Visible to the server:** vaults, members and their roles, who added whom and which vaults a user
  accepted, node ids and section names, which vault each section is in, who wrote or deleted it
  last, how often it changed and when, sizes rounded up to 256 bytes, and access times.
- **Code delivery.** A web client served by the same host can be replaced with code that leaks the
  password. The protocol cannot defend against the code that runs it; native clients, or web builds
  whose integrity is checked independently, can.
- **Branches.** The server chooses what each device sees. It can stop showing a device the newer
  entries of a vault and give it a branch of its own from that point, on any device and at any time.
  On such a branch, a person who had admin rights at the branch point can, together with the server,
  act as admin: rotate to a key they choose, add members, write content the device accepts. The
  branch shows only when the device reads a write made on the real history, which the server may
  never serve it. Stopping needs no one's help: a device that is shown nothing new goes on writing
  under the old key, which people removed since can read, and accepts what they write there. In the
  same way the server can hide any newer write or deletion from a device that has not seen it.
  Nothing in the protocol closes this.
- **Until the rotation.** From the moment somebody leaves, is removed or replaces their keys until
  the vault key is rotated, the holder of their keys can, together with the server, read what is
  written, and date writes and deletions back to before the entry. The client of the admin who
  rotates cannot tell them from real ones and signs a checkpoint that holds them, so they **stay for
  good**. The server decides how long this lasts: it can keep the entry from every admin. On a
  server that follows this document none of it is possible.
- **Replaced keys not recorded yet.** Until a user has come to a vault with their new keys, the
  holder of the old ones can, with the server, go on acting there as that user, and nothing shows it
  to the others: whoever has an admin's old keys can add an accomplice, who then reads the vault.
  The server can also hide a vault from the user's list, so that they never come to it (§5.6), or
  keep the record from other devices once it is made. The user's own client
  shows them the members before they accept the vault anew (§5.6). On a server that follows
  this document the old keys do nothing from the moment they are replaced.
- **Keys of former members.** What a person signed before leaving stays valid, whatever happens to
  their keys later. Someone who holds replaced keys of a former admin can therefore, together with
  the server, show a device that has not seen the departure a false history in which that admin
  acted and then left. Where the user accepted the vault themselves, a new device accepts such a
  history only after the head they signed (§9).
- **The owner's keys.** Whoever holds the owner's current keys can do all the owner can, until the
  owner replaces them: copy everything, delete or overwrite every section, remove the members and
  delete the vault. Handing it over needs the recovery code as well; with that they can give it to
  an accomplice, and replacing the keys does not bring it back.
- **Protection by an honest server.** That keys are only added, that a checkpoint holds every write,
  that nobody creates a node under an id in use, that access ends at once and that limits hold are
  checks of the server. A server that works with a member can skip them, and then hide or lose data,
  as it can alone. It gains no key, and no content written without the right to write.
- **Old bundles.** A new password does not change the keys. A server that kept an old bundle still
  opens it with the old password and secret key; after a leak the keys must be replaced (§5.6).
- **Members.** Cloak protects a vault from outsiders and from the server. A member can use their
  role against the others, and this much of it comes with the role itself:

  | Role                  | Can always                                                                                                         |
  | --------------------- | ------------------------------------------------------------------------------------------------------------------ |
  | viewer                | Copy and pass on everything they can read, and the vault's keys                                                    |
  | editor                | Also overwrite or delete everything in the vault; no earlier version is kept. Fill the vault's limits for good     |
  | admin                 | Also add and remove editors and viewers, and spoil a key version they create, which loses what is written under it |
  | owner                 | Also appoint and remove admins, hand the vault over, delete it                                                     |
  | invited, not accepted | Hold the vault's keys, and read what is written when the server works with them                                    |

  An editor who writes many times a second can also keep a rotation from getting through, while the
  vault goes on working. An admin who changes roles or rotates without end can delay every other
  entry, their own removal included, and lengthen the log every new device reads. The library sets
  sizes, and the host bounds how often a person writes. Whether to remove them is for the admins.
  Give each person the weakest role that does the job.

- **First contact.** A person added on the word of a vault that vouches, without a confirmed
  fingerprint, gets the keys that vault's log commits for them: as trustworthy as its admins, who
  may have added them under the server's keys (§9), and, on a device new to the vault, as whoever
  holds replaced keys of a former admin (above). Such a person can become an admin, whom the owner
  can remove again, but not the owner.
- **Checkpoints.** Whoever signs one confirms what the server shows them, as far as their device
  does not know better. The author does not check each write's signature, so a made-up newer one can
  bury a real one. A section hidden from them or shown older by the server is left out or fixed as
  it was; the real write then stops being accepted until someone writes it again. An admin who works
  with the server can bring back an older write of anybody's on purpose, under its writer's name.
  Content is hidden or old, never forged.
- **The recovery key** is the root of a replacement: whoever holds it can replace the user's keys,
  and with the current keys also hand their vaults over and delete the account. A code typed on a
  device someone else controls is theirs too. That of a replaced version stays dangerous: with it
  and the server, someone can make another next version and show it to a device that has not seen
  the real one, which then seals keys to them. That device raises a key alarm when it meets the real
  version, and goes on trusting the false one, also after a comparison in person, since both follow
  from the version it knew. It opens no vault whose log names the real one, so somebody else there
  removes the person, or the members go on in a new vault; the person starts anew (§5.0). So users
  destroy an old recovery code once the new one is certain.
- **After a theft.** What the thief wrote stays, and looks right until someone corrects it. The
  device that makes the replacement forgets what it knew, like every other (§15): people the user
  compared fingerprints with are compared again, unless a vault vouches for them, a member shown to
  be false is known as such only after another comparison, and the server can show older writes than
  the device had seen.
- **Names of vaults** are kept by the application. A server can swap two of them, and the user would
  save a secret in the wrong vault; the verified members shown beside the name are what gives it
  away.
- **What is not signed.** Every change that gives access or writes a secret, and every deletion by a
  member, is signed by that member's keys. The rest is the server's word and can only do less:
  hiding a section or a vault, the deletion mark of a user, whether an envelope reaches its
  recipient (a wrong one never opens), who has accepted a vault, every date, and what the host
  deletes itself: a user or a vault it erases, or a node it removes. Which vaults vouch for people's
  keys is signed (§9).
- **Availability.** The server can withhold or delete anything it stores. Signatures show that what
  it serves is genuine, never that it serves all of it. Cloak keeps no copy of its own, and a server
  restored from an older backup is a rollback to its clients (§15).
- **A stolen device.** Whoever holds a user's current device keys and host session cannot replace
  the keys, delete the identity or hand a vault over: all three need the recovery code. They can do
  all else the user can: read everything, change the password and the secret key, which a recovery
  alone does not answer, overwrite and delete, copy the user's records into other vaults, leave
  vaults, delete the user's own ones and, where the user is an admin or the owner, add, remove and
  change members. Replacing the keys ends that and brings nothing back.
- **Deletion.** Deleting an identity does not revoke its keys: what it signed stays valid, and
  whoever holds them keeps knowing the vault keys they knew until a rotation. An account deleted for
  a leak is a mistake: the keys are replaced first.
- **Lost credentials.** Without the recovery key, losing the password or the secret key loses the
  data. This is deliberate.
- **Knowledge.** What a person decrypted before losing access stays with them, and so does any old
  ciphertext they kept, which their old keys still open.

## 17. Versioning

- A new blob layout gets a new format byte. `GET /meta` names the formats the server accepts.
- New algorithms get a new crypto suite number on the identity.
- A change to canonical messages or labels is a new protocol version with `cloak/v2/` labels.

## 18. Test vectors and tools

[`test-vectors/v1`](test-vectors/v1) holds one JSON file per area: `encoding`, `text`, `kdf`,
`aead`, `hpke`, `signatures`, `identity`, `vault-log`, `checkpoints` and `sections`. Every file has
positive cases and negative ones, which every implementation must refuse for the stated reason:
wrong associated data, bad padding, bad flags, non-canonical and small-order signatures, broken key
statement chains, malformed codes, and each rule of the vault log, checkpoints and section reading.
The `failSeq` of a refused log is the position, from 1, of the first entry refused, whatever `seq`
the entry states. Inputs that are random in production (nonces, HPKE ephemeral keys) are fixed in
the vectors; implementations whose HPKE library cannot take a fixed ephemeral key must at least open
every sealed blob.

- [`tools/generate-vectors.mjs`](tools/generate-vectors.mjs) writes the vectors with the reference
  implementation in [`tools/reference`](tools/reference); the cases are in
  [`tools/vectors`](tools/vectors). It needs Node.js 24 or later and no packages, and it checks its
  primitives against published known-answer tests (RFC 5869, 7748, 8032, 9106 and
  draft-irtf-cfrg-xchacha) before writing anything, and checks its Merkle tree code against a
  second, independent computation.
- [`tools/VerifyVectors.java`](tools/VerifyVectors.java) is an independent check written against
  this document. It uses the JDK's own HPKE, Ed25519, X25519, ChaCha20-Poly1305 and HKDF, and needs
  JDK 27 or later. Argon2id is not in the JDK, so it takes `passwordKey` from the vectors.

```bash
node tools/generate-vectors.mjs
java tools/VerifyVectors.java test-vectors/v1
```
