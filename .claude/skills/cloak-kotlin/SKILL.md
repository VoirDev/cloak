--- name: cloak-kotlin description: Kotlin conventions of Cloak's server modules - module
boundaries, public API for Kotlin and Java hosts, operations and transactions, Exposed tables, the
Flyway migration, errors, logging, KDoc and tests. Use when writing, reviewing or debugging .kt,
.kts or .sql files in cloak-server-core, cloak-spring-boot-starter, cloak-dev-server or build-logic.
paths:
  - "**/*.kt"
  - "**/*.kts"
  - "**/cloak/migration/**"
---

# Cloak in Kotlin

The layout is in [`docs/development.md`](../../../docs/development.md). For anything that verifies
or signs, apply `cloak-protocol` first; for HTTP mapping, `cloak-api`.

## Boundaries

- `cloak-server-core` knows no web framework: no Spring, servlet, Jackson or generated API model.
- `cloak-spring-boot-starter` maps HTTP to core commands and back. It holds no protocol or access
  rule.
- Core code is grouped by area (`identity`, `vault`, `section`), not by layer. In an area, `domain/`
  holds public models and commands, `persistence/` internal tables and repositories.
- Exposed types never leave `persistence/`: repositories return domain models or `*Row` classes.

## Public API

Hosts compile against these modules, so every public declaration is a promise.

- Explicit API mode is on. Everything is `internal` or `private` unless a host needs it, and is
  never widened for a test.
- A new, changed or removed public declaration is a question to the maintainer, and goes under
  `Unreleased` in `CHANGELOG.md`.
- Hosts may be written in Java. Functions meant for them take `String` and `java.util.UUID`, because
  Kotlin value classes mangle the signature; `JavaHostTest` covers them. Inside the core, use
  `kotlin.uuid.Uuid`.
- Each id has its own value class (`VaultId`, `NodeId`, `UserId`), so two ids cannot be swapped.

## Everyday code

- Warnings are errors. A `@Suppress` is narrow and has its reason beside it.
- `val`, read-only collections, early returns, exhaustive `when` without `else` on own types.
- No `!!`: `require` for a caller's contract, `checkNotNull` with a message for the impossible,
  `CloakException` for what a request can cause.
- Bytes cross function boundaries as `ByteString`, which has value equality and cannot be changed;
  `ByteArray` stays local to the call that needs it.
- Time comes from the context's `CloakClock`, never `Clock.System`. `System.nanoTime()` only
  measures.
- One main declaration per file, named after it. No `Utils`, `Helper` or `Manager`.

## Operations and transactions

Every API operation runs through `CloakContext.operation(name)`, where `name` is its `operationId`.
Its transaction opens with `asCaller`, which refuses a deleted caller; `withoutCaller` is only for
requests no registered user makes. The host's own access checks (`AccessOperations`) are short reads
through `unrecorded`, and check for a deleted user themselves.

- One transaction per operation, always on the host's `Database`, never Exposed's global default. A
  refusal is thrown inside it, so nothing of the request stays.
- **Lock order: the caller's identity row, then vaults in id order.** Another order deadlocks.
- A rule that concurrent requests could break rests on a constraint or a lock, never on reading and
  then writing.
- Values answered together come from one moment: bound the second read by the first, or use one
  statement.
- A guard names everything the verified signature covered, not one counter that can start over.
- Locking several rows takes their locks in id order first, also for one `UPDATE` or `DELETE`.
- The isolation level a rule relies on is set by Cloak, not inherited from the host. Conflicts the
  database reports (serialization, deadlock, lock and statement timeout) answer `busy`.
- Events are recorded with `record` and delivered only after commit.
- No network call inside a transaction.

## Exposed and SQL

- Use the DSL and select only the columns needed. No query inside a loop or `map`: load with
  `inList`.
- Large lists page by keyset, with a limit on rows and, where they carry ciphertext, on bytes.
- Never read ciphertext to check a header.
- Every foreign key that cascades has an index on its own columns, or its rows are deleted
  explicitly first. Test deletion at the documented limits.
- Hand-written SQL only for what the DSL cannot express. Values are bound; only constants of this
  code are concatenated.
- Every object has an explicit name:

| Object | Name |
| --- | --- |
| Primary key | `pk_<table>` |
| Foreign key | `fk_<table>__<columns>__<target>`, with its `onDelete` and `onUpdate` |
| Unique | `uq_<table>__<columns>` |
| Index | `ix_<table>__<columns>` |
| Check | `ck_<table>__<rule>` |

The Flyway SQL defines the schema and the Exposed tables mirror it: change both together. While the
repository is pre-release, edit `V1__create_cloak_schema.sql` in place. A check the DSL cannot
express is declared with `SqlCondition`, using exactly the migration's text. `CloakSchemaDriftTest`
compares the two; `CloakSchemaConstraintsTest` gets a rejected row for each new constraint.

## Inside someone else's application

Cloak is a library: the host picks the JVM, the providers, the data source and the settings.

- Name the provider of every cryptographic call whose verdict matters, and turn anything it throws
  into a refusal. Test with another provider installed first.
- Validate a setting in the unit it is sent in. Zero often means "no limit".
- Isolate each host callback: one that throws stops neither Cloak nor the next one.
- Never log the message of a database exception; it quotes the row.

## Errors and logs

- An expected failure is a `CloakException` with a `CloakErrorCode`; use its factories where one
  fits. A resource the caller may not see is `not_found`, the same as a missing one.
- Never swallow an exception. A catch translates it, keeps its cause, or states why it is safe.
- Logs go through SLF4J with placeholders. A line names the operation and the code: never a user,
  host user, vault or node id, a key, a body or a request path. Metrics carry no ids either.
- Refusals are logged by `RefusalLog` alone.

## KDoc

Every declaration here has KDoc, private ones included; keep that. Say what the signature does not:
units, what `null` means, ordering, locks, failures, and the `PROTOCOL.md` section behind a rule.
Keep it true in the same change.

## Tests

- JUnit with `kotlin.test` assertions; names are sentences in backticks that state the behaviour.
- PostgreSQL runs in Testcontainers through `testFixtures` (`TestPostgres`, `TestClient`); never an
  in-memory database, and no mock of the core.
- Test through the public operation. Clocks are controlled; there is no sleeping.
- A rule about concurrent requests has a test that races them.
- A file a test reads is a declared input of the Gradle task, or Gradle skips the test when it
  changes.

```bash
./gradlew :cloak-server-core:test --tests '*MemberChangesTest'
```

Run the narrow test while working and `./ci/verify` before proposing the change. A new or updated
dependency also needs `gradle/verification-metadata.xml` regenerated, as
[`docs/development.md`](../../../docs/development.md#supply-chain) describes.
