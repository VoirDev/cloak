# Development

## Layout

| Path                                                        | What it is                                                                                                   |
| ----------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------ |
| [`cloak-protocol`](../cloak-protocol)                       | The contract: `PROTOCOL.md`, the OpenAPI spec, test vectors, their generator and an independent JDK verifier |
| [`cloak-api-models`](../cloak-api-models)                   | Kotlin API models, generated from the OpenAPI spec by fabrikt at build time                                  |
| [`cloak-server-core`](../cloak-server-core)                 | The server without a web framework: the protocol's server checks, persistence, migrations                    |
| [`cloak-spring-boot-starter`](../cloak-spring-boot-starter) | Serves the API under `/cloak/v1` in a Spring Boot 4 app                                                      |
| [`cloak-dev-server`](../cloak-dev-server)                   | A throwaway Spring Boot host for the client's end-to-end tests; never deploy it                              |
| [`cloak-ts/packages/crypto`](../cloak-ts/packages/crypto)   | `@voirdev/cloak-crypto`: the protocol in TypeScript, including the reader's checks; no network               |
| [`cloak-ts/packages/client`](../cloak-ts/packages/client)   | `@voirdev/cloak-client`: the TypeScript client apps use                                                      |
| [`build-logic`](../build-logic)                             | Gradle convention plugins shared by the Kotlin modules                                                       |
| [`ci`](../ci)                                               | `ci/verify` and the release scripts the workflows call                                                       |

Dependencies run one way: the protocol feeds the API models, the core, the starter and the
TypeScript packages; nothing depends on a host.

`cloak-server-core` groups its code by area, not by layer:

| Package                                            | Holds                                                                                                         |
| -------------------------------------------------- | ------------------------------------------------------------------------------------------------------------- |
| `identity`, `vault`, `node`, `section`             | Operations; `domain/` public models and commands; `persistence/` internal Exposed tables and repositories     |
| `changes`                                          | A request that changes a vault: checked, applied and stored whole or not at all; `domain/` the changes        |
| `protocol`                                         | Canonical messages, strict Ed25519, X25519 key checks, Merkle trees, blob size rules                          |
| `protocol/log`                                     | The rules of the vault log: who signed an entry, memberships and when a rotation is due                       |
| `access`, `error`, `paging`, `persistence`, `meta` | Access checks and validation, error codes, keyset, leaf and node cursors, transactions and migrations, limits |
| `observability`                                    | `CloakEvents`, what the server reports for the host's metrics, and the log of refusals                        |

The server checks every log entry with the same rules each member's client applies (`protocol/log`),
so it stores nothing a member would refuse.

## Requirements

- A JDK for Gradle (the Kotlin modules compile on a Java 21 toolchain).
- Docker, for PostgreSQL in Testcontainers.
- Node.js 24 or later, as `cloak-ts/.nvmrc` and the workspace's `engines` field say; the vector
  generator needs it too.
- pnpm, the version `packageManager` in `cloak-ts/package.json` names, and jq, for `ci/verify`.
- JDK 27 or later for the independent vector verifier only.

## How a change is made

Documentation comes first, code second: a change starts in `PROTOCOL.md`, the OpenAPI contract or
`docs/`, then gets a failing test or vector, then the code. [`AGENTS.md`](../AGENTS.md) holds the
steps and what to do when the two disagree; they apply to people and agents alike.

## Checks

`ci/verify` runs everything a pull request must pass, in this order: the protocol's vectors match
their generator, the Kotlin build with every test, the TypeScript checks (format, lint, types,
tests, build), the client's end-to-end suites against the Kotlin server, and that every package
still publishes. `[skip verify]` in the description of a pull request by an owner, member or
collaborator skips it in CI, except for a release.

```bash
./ci/verify
```

Parts of it on their own:

```bash
./gradlew build
```

```bash
cd cloak-ts && pnpm install && pnpm check
```

```bash
cd cloak-ts && pnpm test:e2e
```

## Supply chain

- **Actions.** Every `uses:` in `.github/workflows` names a full commit SHA, with its release in a
  `# vX.Y.Z` comment. Dependabot (`.github/dependabot.yml`) proposes new releases of them weekly.
- **Gradle Wrapper.** `gradle/wrapper/gradle-wrapper.properties` holds the SHA-256 of the Gradle
  distribution, so the wrapper refuses a download that does not match. When the Gradle version
  changes, take the new value from
  `https://services.gradle.org/distributions/gradle-<version>-bin.zip.sha256`.
- **Dependencies.** `gradle/verification-metadata.xml` holds the SHA-256 of every plugin, library
  and POM the build resolves, and Gradle fails a build that resolves anything not listed or not
  matching. The release consumer (`ci/release/consumer`) is a separate build and is not covered.

When a dependency or plugin is added or changes version, regenerate the file with every task
`ci/verify` runs in Gradle, so every configuration resolves, then review the diff, which names each
artifact the build now trusts. Run it with an empty Gradle home, as CI starts: with a filled cache
Gradle does not read the parent POMs and BOMs again, so it leaves them out and CI fails on them.

```bash
GRADLE_USER_HOME="$(mktemp -d)" ./gradlew --write-verification-metadata sha256 \
  --no-configuration-cache \
  build publishAllPublicationsToReleaseRepository -PreleaseVersion="$(cat VERSION)"
```

Regeneration adds entries and keeps old ones. To drop the entries of dependencies the build no
longer uses, delete the file and run the command again. `./gradlew build` then passes with
verification on.

## Protocol vectors

`cloak-protocol/test-vectors/v1` is the executable form of `PROTOCOL.md`. The generator writes it
and checks its own primitives against published known-answer tests; the JDK verifier checks it
again, independently, with the JDK's own primitives:

```bash
node cloak-protocol/tools/generate-vectors.mjs
```

```bash
cd cloak-protocol && java tools/VerifyVectors.java test-vectors/v1
```

A change to the protocol changes `PROTOCOL.md`, the generator, the vectors, and every implementation
in the same pull request; `ci/verify` fails while the vectors differ from what the generator writes.
It does not run the JDK verifier: run that by hand.

## Generated code

- `cloak-api-models` is generated from the OpenAPI spec at build time.
- `cloak-ts/packages/client/src/generated/cloakApi.ts` is generated by `pnpm generate` and checked
  in. `pnpm typecheck` generates it again into a temporary file and fails when the checked-in copy
  differs.

## Tests

**Protocol in TypeScript** (`cloak-ts/packages/crypto`, `pnpm test`) checks every vector file byte
for byte and verdict for verdict: canonical encoding, codes and fingerprints, user ids, key
derivation, encrypted and sealed blobs through the functions that make them, padding, envelopes and
small-order X25519 keys, strict signatures, key statements and their chains, signed credentials
changes, key replacements, acceptances and deletions, the scenario vault log with each of its
negative logs, checkpoint trees, and every section write and node deletion with its expected reason.
It also covers what the vectors cannot: fields outside their types refused as `malformed`, lone
surrogates, log snapshots continued with new entries, and section marks.

**Server core** (`cloak-server-core`, against PostgreSQL 17 in Testcontainers) covers schema drift
between the migration and the Exposed tables, every named constraint, the vectors of everything the
server checks, and each change's rules: who may make it, in what order it is checked, what it leaves
behind, and that a request applies whole or not at all. Races run for real: writes of one section, a
write against a rotation, additions of one person against the invitation limits, an erasure against
new vaults, a vault's erasure against writes, a key replacement against acceptances, a write against
the deletion of its node. Merkle trees are checked against RFC 6962's recursive definition, and a
vault at its limit of sections rotates within the default time budgets. Also covered: ends of nodes,
live and stored limits, change feeds and their cursors, reads of large sections within one page's
budget, purges, access by node, busy answers, settings and events. `testFixtures` provides a fresh
database and a test client that signs like a real one.

**Spring Boot starter.** `CloakApiTest` drives every operation over MockMvc and checks every
response against the OpenAPI contract. `ContractStrictnessTest` breaks every keyword of every
request schema, one at a time, and expects a refusal that names it. `CloakAdmissionTest` checks,
with the limit at its 2 MB floor, that the starter serves exactly the contract's operations under
their names, what an unknown path, method or media type gets, that a deleted user is refused by
every operation, the guard's view of requests and changes, the size limit and the largest requests
it has to let through, and that logs and meters carry no id. `CloakServletPathTest` runs under
`spring.mvc.servlet.path`, `CloakHostileHostTest` in a host that handles every exception first, and
`CloakAutoConfigurationTest` covers what startup requires, wrong settings, a path prefix and the
optional Micrometer and health support. `OpenApiContractTest` checks that the contract check itself
rejects a missing field, an unlisted status and an unknown code. `JavaHostTest` is a host written in
Java, so a public signature Java cannot call fails the build.

**TypeScript client** (`cloak-ts/packages/client`):

- `pnpm test`: unit tests without a server, in the folders of what they test: the transport and
  changes whose outcome is open, local state and its stores, the keyring, the change feed, the
  checkpoint index, the password worker and the errors.
- `pnpm test:e2e`: the whole client against the real Kotlin server, through `cloak-dev-server`. The
  suites run side by side and share the server, so every test makes users of its own.
  - `account.e2e.ts`: registration, unlocking, passwords and recovery. Only here does
    registration run Argon2id; the other suites use a quick hash;
  - `vaults.e2e.ts`: members, roles, key rotation, leaving, ownership, lost responses, and closing a
    session;
  - `nodes.e2e.ts`: records, conflicts, sharing, deletion, reading a vault and its history;
  - `trust.e2e.ts`: fingerprints, whom the device trusts, and people under false keys;
  - `keyReplacement.e2e.ts`: replacing keys, after a theft too, step by step and interrupted;
  - `accountDeletion.e2e.ts`: deleting an account, step by step and interrupted;
  - `maliciousServer.e2e.ts`: a lying server between the client and the real one. Each test is one
    attack, and shows that the client catches it;
  - `maliciousRecords.e2e.ts`: the same for records, their change feed and checkpoints;
  - `scale.e2e.ts`: how many requests large vaults take, and a checkpoint while others write.

## Versioning

`VERSION` holds the version of the repository; every artifact of a release carries it, and
[`CHANGELOG.md`](../CHANGELOG.md) says what each release changed. Versions follow semantic
versioning over the public API of the packages: a minor release adds, a major release removes or
reshapes. Before 1.0.0 any release may change the protocol, the API and the schema in place; the
changelog says when. Run the server and the clients of one release: `GET /meta` does not tell such
changes apart. When stored data is no longer readable, drop the `cloak` schema and clear every
device's local state. The wire protocol has versions of its own (`PROTOCOL.md` §17): a release that
changes it says so, and the server's `GET /meta` names the protocol and API versions it speaks.

## Releases

A release goes through a reviewed pull request, and what was verified is what is published:

1. **Prepare Release** (run by hand on `main`, choosing patch, minor or major) opens
   `release/vX.Y.Z`, which changes only `VERSION`. On that branch, rename the `## Unreleased`
   heading of `CHANGELOG.md` to `## X.Y.Z`; changes collect under `Unreleased` as they land.
2. **Verify** runs `ci/verify` on it, then **Build release artifacts**
   (`ci/release/build-artifacts`) builds the Maven artifacts of `ci/release/packages` and the npm
   packages once and keeps them, and **Exercise release artifacts**
   (`ci/release/exercise-artifacts`) resolves and runs a copy of them in consumers. The consumers
   resolve dependencies nothing pins, so they run in a job of their own, after what is published was
   built and kept.
3. Merging it runs **Publish Release**, which, after approval in the `release` environment, uploads
   exactly those artifacts to GitHub Packages, tags `vX.Y.Z` and creates the GitHub Release with the
   `CHANGELOG.md` section and the published coordinates.

The repository needs a `release` environment with required reviewers, the secret `RELEASE_BOT_TOKEN`
and the variables `RELEASE_BOT_NAME` and `RELEASE_BOT_EMAIL` (a pull request opened with the
workflow's own token would start no workflow), and branch protection on `main` that requires **Build
and check whole repository**, **Build release artifacts** and **Exercise release artifacts** on an
up-to-date branch.
