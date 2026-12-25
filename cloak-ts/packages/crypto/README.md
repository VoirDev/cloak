# @voirdev/cloak-crypto

> **Experimental.** The API may change with any release before 1.0.0, and there may be security holes
> nobody has found yet: [SECURITY.md](../../../SECURITY.md).

Cloak protocol v1 ([`PROTOCOL.md`](../../../cloak-protocol/PROTOCOL.md)) for TypeScript: everything
a client computes and checks around the server. No network, no storage, no framework.

| Area                               | Functions                                                                                                                                                                                                                                                                                                           |
| ---------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| User ids (§5.0)                    | `cloakUserId`, a UUIDv5 of the host's user id                                                                                                                                                                                                                                                                       |
| Identity (§5)                      | `createIdentity`, `replaceIdentityKeys`, `publicKeysOf`, `holdsKeys`, `deriveMasterKey` (Argon2id where a `PasswordHasher` says, `derivePasswordKey` by default, with `requireKdfParams` and `DEFAULT_KDF_COST`), `seal`/`openPrivateKeyBundle`, `openRecoveryKeyBundle`, `encryptionKeyFor`, `wipeIdentitySecrets` |
| Recovery key (§5.5)                | `deriveRecoverySigningKey`                                                                                                                                                                                                                                                                                          |
| Key versions (§5.1, §5.2)          | `keysDigest`, `sameKeys`, `fingerprint`, `verifyKeyStatement`, `followKeyChain`                                                                                                                                                                                                                                     |
| Signed requests (§5.5 to §5.7, §9) | `credentialsMessage`, `keyReplacementMessage`, `identityDeletionMessage`, `vaultAcceptanceMessage`, signed with `sign`                                                                                                                                                                                              |
| Vault keys (§6)                    | `generateVaultKey`, `keyCommitment`, `isCommittedKey`, `seal`/`openEnvelope` (HPKE), `wrap`/`unwrapPreviousKey`                                                                                                                                                                                                     |
| Vault log (§7)                     | `entryHash`, `signLogEntry`, `createVaultLogReader` (page by page), `roleIncludes`, `manages`, `trustedKeys`, and on its state `logHead`, `membershipAt`, `memberSince`, `addedBy`                                                                                                                                  |
| Checkpoints (§7.5)                 | `compareSections`, `checkpointRoot`, `openCheckpoint`, `checkBeforeCheckpoint`                                                                                                                                                                                                                                      |
| Sections (§8)                      | `isSectionName`, `encryptSection`, `signSectionWrite`, `toSectionHeader`, `writeHash`, `headerWriteHash`, `judgingCheckpoints`, `checkSectionStanding`, `openSectionContent`, `checkSectionOrder`                                                                                                                   |
| The end of a node (§8.5)           | `sectionsDigest`, `signNodeDeletion`, `checkNodeDeletion`                                                                                                                                                                                                                                                           |
| Signatures (§2)                    | `sign`, `checkSignature` (strict RFC 8032, cofactorless)                                                                                                                                                                                                                                                            |
| Codes (§10)                        | `to`/`fromSecretKeyCode`, `to`/`fromRecoveryKeyCode`                                                                                                                                                                                                                                                                |
| Bytes                              | `randomBytes`, `equalBytes` (constant time), `toBase64Url`, `fromBase64Url`                                                                                                                                                                                                                                         |
| Local state (§15)                  | `deriveLocalRecordKey`, `sealLocalRecord`, `openLocalRecord`                                                                                                                                                                                                                                                        |

Every ciphertext is bound to where it belongs: an envelope to its vault, key version, member and
member key version; section content to its vault, node, section and key version. Opening one with
any other address fails with `decryption_failed`. A vault key is never used directly, and a client
uses one only after `isCommittedKey` matches it to the commitment in the signed log.

The package also holds the reader's rules, because the server is not trusted:

- `createVaultLogReader` verifies a vault log entry by entry (`PROTOCOL.md` §7.6), from the start or
  from a snapshot: the hash chain, each signature against the author's committed keys, and the
  fields, state and authority of each kind. The log alone says which keys count. The state it
  returns is the snapshot a client keeps.
- `openCheckpoint` verifies the leaf list of a checkpoint against its signed root. Only what it
  returns judges anything.
- `checkSectionStanding` judges a write from its header against that state (§8.4), and
  `checkNodeDeletion` the end of a node (§8.5). The caller first asks `judgingCheckpoints` which
  checkpoints matter and opens them. `openSectionContent` then checks the ciphertext against the
  signed digest and opens it, and `checkSectionOrder` applies the device's section marks (§15).
- `checkBeforeCheckpoint` compares what a server serves with the last checkpoint and the device's
  marks, before the device signs a new checkpoint over it (§7.5).
- What a reader knows of people's keys is one `KeyTrust`: the key chains it verified.
- `followKeyChain` follows a user's key statements from a pinned version and raises a key alarm
  when the server shows different keys for a version (§5.2, §9).

Refusals of the log and of writes are results with a `reason`, not exceptions; the reasons match
the `reason` fields of the test vectors. Malformed input and failed primitives throw
`CloakCryptoError` with a stable `code`: `decryption_failed`, `invalid_format`, `bad_padding`,
`bad_code` or `invalid_kdf`.

Primitives come from established libraries: `@noble/ciphers` (XChaCha20-Poly1305), `@noble/curves`
(X25519, Ed25519) and `@noble/hashes` (SHA-256, HKDF), plus `@hpke/*` (RFC 9180) and `hash-wasm`
(Argon2id). This package only composes them as the protocol specifies.

## Tests

`pnpm test` checks every file of `cloak-protocol/test-vectors/v1` byte for byte and verdict for
verdict: every accepted log with its state after each entry, continued from each of them, and every
refused log, write, deletion and served vault with its reason. The same vectors are verified
independently by the JDK verifier in `cloak-protocol/tools` and by the Kotlin server, so the
implementations agree. Apps use it through
`@voirdev/cloak-client` ([docs/client.md](../../../docs/client.md)).
