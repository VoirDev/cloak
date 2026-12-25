---
name: cloak-typescript
description: TypeScript conventions of Cloak's npm packages - the crypto and client boundary, public exports, validating server answers with Zod, error classes, bytes and secrets, async work, TSDoc and Vitest. Use when writing, reviewing or debugging .ts files, package.json, tsconfig or ESLint settings under cloak-ts.
paths:
  - "cloak-ts/**"
---

# Cloak in TypeScript

For anything that verifies, encrypts or keeps keys, apply `cloak-protocol` first; for the generated
client, `cloak-api`. How apps use the client is in [`docs/client.md`](../../../docs/client.md).

## Boundaries

- `@voirdev/cloak-crypto` is the protocol: no network, no storage, no knowledge of the HTTP API.
- `@voirdev/cloak-client` adds the API, sessions and storage. It imports the crypto package by name,
  never by a path into its `src`.
- Protocol rules live in crypto, where the vectors reach them. The client never has its own copy.
- `src/generated/` is never edited.

## Public API

- `src/index.ts` is the only entry point. Exports are named and listed one by one, types inline; no
  `export *`, no default exports, nothing exported only for a test.
- A new, changed or removed export is a question to the maintainer, and goes under `Unreleased` in
  `CHANGELOG.md`.
- The packages run in browsers and Node: no Node built-ins in `src`. A new runtime dependency is a
  question too, since every app that uses Cloak inherits it.

## Language

The compiler and ESLint settings are strict; never weaken them. What they mean while writing:

- Erasable syntax only: no `enum`, `namespace` or parameter properties. Relative imports end in `.ts`.
- No `any`, no non-null `!`, no cast that silences a mismatch. `unknown` is narrowed before use.
- `readonly` properties and arrays by default; closed choices are string-literal unions.
- `undefined` means absent. Under `exactOptionalPropertyTypes`, leave the key out:

```ts
const query = { limit, cursor };                                        // Bad when `cursor?: string`
const query = { limit, ...(cursor === undefined ? {} : { cursor }) };   // Good
```

- Never spread an array whose size comes from data into a call (`Math.max(...items)`): it overflows the
  stack.
- A lint suppression covers one line and says why after `--`.

## Server answers

Generated types describe what an honest server sends; this one is not assumed honest. Every response
passes a Zod schema in `api/shapes.ts` before anything reads it.

```ts
const vault = response.data as Schemas['Vault'];   // Bad: a cast checks nothing
const vault = await answer(api.GET('/vaults/{vaultId}', …), vaultShape);   // Good
```

- Schemas check exact sizes of keys, hashes, signatures and blobs, and the canonical spelling of ids.
- Check that the answer is about what was asked: the same vault, node, section or range.
- Loops over pages have a bound and refuse a repeated or stalled page.
- Then verify signatures and proofs. A valid shape is not a valid claim.
- Data read back from storage gets the same treatment. Recovery drops the smallest broken record,
  never the marks that guard against a rollback.
- One bad item never fails a list. What another member wrote, its decoding included, becomes a refusal
  of that item.
- Before caching a verdict, ask what could change it. Refusals change too, and a verdict about how an
  answer was served is never cached.

## Bytes and secrets

- Bytes are `Uint8Array`; compare them with `equalBytes`, never `===` or through strings.
- Overwrite owned key bytes in a `finally`, and copy before keeping or returning an array someone else
  may overwrite.
- Secrets go into no error message, `cause`, URL or `console` call. The library does not log.

## Errors

- Each kind of failure has one `Cloak…Error` class with `readonly` fields and a stable `code` or
  `reason`. Apps branch on those, never on `message`.
- `catch (error: unknown)`, only to recover, translate or clean up, and keep the `cause`.
- Errors that mean an attack are for attacks. A typo, an unknown person or a race has its own.
- An action on someone who was never there throws; it does not report success. Removing someone who
  has already gone is done.
- No bare `catch {}`. An error the docs tell apps to show reaches them, also from inside a loop.
- An aborted request stays an `AbortError`. A refused verification is never turned into an empty
  result or retried.

## Async

- Settle every promise. `Promise.all` for bounded independent work, `for…of` when order matters.
- `busy` and rate limits are retried only in the transport (`api/transport.ts`), as the same bytes. After no
  answer the client looks at the state first (`PROTOCOL.md` §12.0). Conflicts are retried
  only through `retrying` in `vaults/applyChanges.ts`, which signs again only when verified data moved.
- Do everything that can fail locally before a request that cannot be undone. Show the user what they
  must keep before sending what makes it necessary.
- A lost response means "unknown", not "not done". Keep no list of unfinished actions: the user makes
  one again on the current state (`PROTOCOL.md` §12.0). Only the hashes of own writes and entries are
  stored, before sending, so they are not taken for a thief's (§15).
- A write chains to exactly what was read, not to whatever is latest by then.
- "Safe to call again" includes at the same time: share the running promise.
- Nothing that wipes secrets waits for the server without a limit.
- Every session operation runs inside the session gate, so closing wipes keys only once nothing uses
  them. Start no work that outlives its operation.

## TSDoc

Exported and internal declarations have TSDoc; keep that. State the contract: units, absence, order,
failures, and the `PROTOCOL.md` section behind a rule.

## Tests

- Vitest with explicit imports; `it` with a sentence that states the behaviour. Time and randomness are
  controlled.
- Crypto runs every vector file. The client has unit tests without a server (`*.test.ts`) and
  end-to-end suites against the Kotlin server (`*.e2e.ts`, needs Docker).
- New trust in a server answer needs a case in `maliciousServer.e2e.ts`, or `maliciousRecords.e2e.ts` for records.

```bash
cd cloak-ts && pnpm check
```

```bash
cd cloak-ts && pnpm test:e2e
```
