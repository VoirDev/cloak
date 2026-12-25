---
name: cloak-protocol
description: How to change or review Cloak's protocol and security-critical code - PROTOCOL.md, test vectors, canonical messages, signatures, encryption, keys, the vault log, checkpoints, section reading rules and client state. Use when touching cryptography or verification in Kotlin or TypeScript, cloak-protocol/, a refusal reason, anything that handles keys or trusts a server answer, or when reviewing a change for security.
---

# Cloak protocol and security

[`PROTOCOL.md`](../../../cloak-protocol/PROTOCOL.md) is the only source of truth for bytes and rules.
Read the section you are about to touch before the code, and cite it (`PROTOCOL.md` §7.6) instead of
restating it. The threat model is [`docs/security.md`](../../../docs/security.md).

## Threat model in one paragraph

The server is hostile: it may lie, replay, hide data and work with a former or current member. So may
local storage. The client verifies everything it is given before using or remembering it. The
server's own checks stop honest mistakes and outsiders; they never replace the client's.

## Writing a rule

A second implementation is built from `PROTOCOL.md` alone. A rule is complete when it says:

- who checks it, against which data, and at what point in the order of checks;
- the reason of the refusal, and what the reader does then;
- its limits, and the allowed characters of a string as well as its length;
- what happens when the response is lost, the request is repeated, or another change comes between;
- how it treats people who left, came back or replaced their keys.

A strict check is defined by what it accepts, so name the edge cases one by one. A negative vector is
useful only if it passes once its rule is removed: try it.

## Changing the protocol

One pull request holds all of it, in this order:

1. `PROTOCOL.md`: the rule, its place in the order of checks, and the refusal reason.
2. `cloak-protocol/tools/generate-vectors.mjs`: a positive case and a negative one per new rule, each
   negative naming its reason. Then regenerate; never edit a vector file by hand.
3. `cloak-protocol/tools/VerifyVectors.java`: written from `PROTOCOL.md`, not ported from the
   generator. It is worth something only while it is independent.
4. TypeScript: `cloak-ts/packages/crypto`, then the client.
5. Kotlin: `protocol/` in `cloak-server-core`, when the server checks the rule (§13).
6. `docs/security.md` when a guarantee or a residual risk changes, and `CHANGELOG.md`.

```bash
node cloak-protocol/tools/generate-vectors.mjs
```

```bash
cd cloak-protocol && java tools/VerifyVectors.java test-vectors/v1
```

`ci/verify` does not run the Java verifier: run it yourself (JDK 27 or later) and say so if you could
not.

A vector that starts failing is a finding. Decide from `PROTOCOL.md` which side is wrong; never
regenerate to make a test pass.

While the repository is pre-release, v1 changes in place and labels stay `cloak/v1/`. Afterwards §17
applies.

## Rules that must hold

**Canonical messages.** Everything signed, hashed or used as associated data is built with
`Canonical`, starting with a label. JSON is never signed. A new purpose gets a new label in §14, in
TypeScript's `labels.ts` and in Kotlin where the server needs it.

**Strict verification.** Every implementation accepts exactly the same signatures and keys (§2):
canonical encodings, no small-order points, the cofactorless equation. A library's default may be
looser. Never call its `verify` directly; use `StrictEd25519` in Kotlin and `signatures.ts` in
TypeScript.

**Primitives.** Use the libraries already chosen; no hand-written cipher, KDF or curve arithmetic. A
new algorithm, library or parameter is a question to the maintainer.

**Verify, then use, then remember.** Pins, heads and section marks are raised only after the
signatures behind them verify.

```ts
// Bad: a hostile server chooses what the device remembers.
await pin(served.keys);
verifyEntry(entry, served.keys);

// Good: only what verified is pinned.
verifyEntry(entry, served.keys);
await pin(served.keys);
```

**Recompute, never trust an echo.** A hash, id or role the server sends beside the data it describes
is computed again from that data and compared.

**Check at the point of use.** Right before sealing a key to someone, compare their keys with the
digest the verified log commits. Do not rely on an earlier step, or on a local record, having done it.

**The server's word never permits.** An unsigned flag, name or role may only make the client do less.
What needs the user's consent needs the user's signature.

**Fail closed.** A check that cannot be completed refuses. No fallback to unverified data, no silent
retry, no flag that skips a check. The order of checks is part of the protocol, because it decides
the reason.

**A server's word does not earn a second signature.** After `busy` or no answer, resend the same
bytes. After a claimed conflict, sign a changed version only once verified data shows that something moved, as
`retrying` in the client's `vaults/applyChanges.ts` does. Otherwise a lying server collects several valid versions
of one change.

**Secrets.** Keys, passwords, codes and plaintext never appear in an error, a log line, a URL or a
test snapshot. A decryption failure does not say which part failed. Overwrite key bytes the code owns
once it is done with them (`key.fill(0)`), on the failure path too. This is best effort: a garbage
collector may have copied them, so never document it as a guarantee.

**Comparing secret bytes** uses `equalBytes` in TypeScript and `MessageDigest.isEqual` on the JVM.
**Randomness** comes from `randomBytes` or `SecureRandom`, never `Math.random` or `kotlin.random`.

**Bounds.** Whatever the server or a client sends has a maximum size, count and number of pages,
checked before it is decoded or looped over. The protocol sets the client's maximum; the server can
only lower it. A limit on a request that takes access away must cover the worst vault an attacker can
build.

**The log stays readable.** Nothing that happens later outside the log may make an accepted entry
invalid. Test each rule with a reader who starts at `seq` 1, and for people who left, were removed or
came back.

**Local records are lost one by one.** For each record ask what follows if only it is missing or old.
Write what guards before what relies on it: pins, then the snapshot, then the head.

**An attack error means an attack.** Before raising one, rule out an honest change between two
requests by reading again, a bounded number of times.

## Tests

| Change | Test |
| --- | --- |
| A byte format or a rule | Vectors, positive and negative |
| Something a lying server could exploit | A case in `maliciousServer.e2e.ts` or `maliciousRecords.e2e.ts` of `cloak-ts/packages/client/test` |
| A server check (§13) | `cloak-server-core`, including the race when it guards concurrent writes |
| A fixed vulnerability | A test that fails without the fix, written first |

## Review checklist

- [ ] `PROTOCOL.md`, generator, vectors, Java verifier and both implementations agree.
- [ ] Each new rule has a negative vector with its reason.
- [ ] For every new server response: what happens if it is false, old, missing, repeated or endless?
- [ ] Nothing is stored or shown before it verifies.
- [ ] No secret reaches an error, a log or a URL.
- [ ] Every protection claimed in `docs/security.md` is still true.

A vulnerability found along the way is reported to the maintainer in the conversation, not in a
public issue, pull request or `TODO.md`.
