---
name: cloak-api
description: How Cloak's HTTP API changes - the OpenAPI 3.1 contract, fabrikt Kotlin models, the generated TypeScript client, operation ids, error codes and RFC 9457 problems, paging, and contract tests. Use when adding or changing an endpoint, a request or response field, a status or an error code, or when editing cloak-api.v1.yaml, starter controllers and mappings, or the client's wire validation.
paths:
  - "cloak-protocol/openapi/**"
  - "cloak-spring-boot-starter/**/web/**"
  - "cloak-ts/packages/client/src/api/**"
---

# Cloak HTTP API

[`cloak-api.v1.yaml`](../../../cloak-protocol/openapi/cloak-api.v1.yaml) is the contract; its
introduction holds the conventions. Change it first: its diff is the API review. An endpoint, field,
status or code is visible to hosts, so its shape is agreed with the maintainer before it is built.

## Order of a change

1. The contract.
2. Core: the operation, and `CloakErrorCode` for a new code (`cloak-kotlin`).
3. Starter: the controller and its mapping. Kotlin models regenerate at build time.
4. TypeScript: generate, then the shape in `api/shapes.ts`, then the client (`cloak-typescript`).
5. Tests, the docs that describe the behaviour, and `CHANGELOG.md`.

```bash
cd cloak-ts/packages/client && pnpm generate
```

Commit the generated `cloakApi.ts`; never edit it. When a signed or encrypted value changes, start
with `cloak-protocol`.

## Contract

- Every operation has an `operationId` that reads as a function name and lists every status it can
  answer.
- Schemas are named in `components/schemas`, never inline, so generated names stay stable.
- A property is either required or omitted when it has no value; never `null`.
- Binary is base64url without padding, ids are lowercase hyphenated UUIDs, instants are RFC 3339.
  Give exact sizes and bounds: the client's schemas repeat them.
- Lists are paged and every array has a maximum.
- What the caller may not see answers `404 not_found`, never `403`.
- A limit is one number: a test compares the contract's with `Limits`.
- Every schema keyword is enforced over HTTP. A generated type can swallow one, so test a request that
  breaks it.
- State in the description what the server only claims and what the client verifies.

The API is pre-release: change it in place, with no deprecated fields and no second version.

## Starter

- A handler carries `@CloakOperation("<operationId>")`, resolves its caller through `Callers`, maps,
  and calls one core operation. No rule lives there.
- Generated models stop in `web/mapping`: `toCommand` and `toCore` go in, `toApi` comes out.
- The host may add a servlet path, message converters, or an exception handler for
  everything. Attach a protection to the handler or to reading the body, never to a URL pattern alone,
  extend `CloakController`, and test inside such a host (`CloakHostileHostTest`).
- Parsing goes through `Wire` and `Params`, which refuse non-canonical spellings and name the value's
  JSON Pointer.

## Errors

Every failure is an RFC 9457 problem with a stable `code`. Callers branch on `code`, never on `title`
or `detail`.

- A new code goes into the contract's `ErrorCode` (the table and the enum), `CloakErrorCode`, and
  `CloakApiErrorCode` in the client. Reuse a code when the caller would react the same way.
- `detail` helps a developer and never holds a secret, ciphertext or someone else's data.
- An answer that means "try later" carries `Retry-After` and guarantees that nothing was applied.
- Only `CloakController` and `Problems` build error responses. Its handlers belong to the controllers
  and are no advice, so no advice of the host comes before them. What the starter itself refuses is a
  `RequestRefusal`, which is logged where it is answered; the core logs its own `CloakException`.

## Tests

- `CloakApiTest` drives the operation over HTTP; `OpenApiContract` checks each response against the
  contract. Cover each new status and code.
- `ContractStrictnessTest` breaks every keyword of every request schema. A new operation with a body,
  or a new kind of change, gets a valid example there; a new keyword gets its break in `SchemaBreaks`.
- `CloakAdmissionTest` compares handlers with the contract's operations and checks that a deleted
  caller is refused.
- `CloakApiError.test.ts` stops type-checking (`pnpm typecheck`) while the client does not name a code
  of the contract.
- The end-to-end suites cover the honest flow, and the lie when the client trusts something new.

```bash
./gradlew :cloak-spring-boot-starter:test
```
