# Backend

Cloak's server side is a library the host backend embeds. It never decrypts anything and holds no
keys: it checks every request against the protocol (`PROTOCOL.md` §13) and stores ciphertext and
signed records.

| Artifact                    | Use it when                                                                                    |
| --------------------------- | ---------------------------------------------------------------------------------------------- |
| `cloak-spring-boot-starter` | The host is a Spring Boot 4 servlet application: it serves the API under `/cloak/v1`           |
| `cloak-server-core`         | Any other JVM host: the same operations without a web framework, for the host's own HTTP layer |
| `cloak-api-models`          | The wire models, generated from the OpenAPI spec; the starter brings them in                   |

The API is [`cloak-api.v1.yaml`](../cloak-protocol/openapi/cloak-api.v1.yaml).

## Installation

Releases are published to GitHub Packages of `VoirDev/cloak`, which needs a token that may read
packages. Every artifact of a release has the same version, built for Java 21. Take `dev.voir.cloak`
from that repository alone, so no other repository can serve an artifact under its name; its
dependencies come from Maven Central.

```kotlin
repositories {
    exclusiveContent {
        forRepository {
            maven {
                url = uri("https://maven.pkg.github.com/VoirDev/cloak")
                credentials {
                    username = providers.gradleProperty("githubPackagesUser").get()
                    password = providers.gradleProperty("githubPackagesToken").get()
                }
            }
        }
        filter { includeGroup("dev.voir.cloak") }
    }
    mavenCentral()
}

dependencies {
    implementation("dev.voir.cloak:cloak-spring-boot-starter:<version>")
    runtimeOnly("org.postgresql:postgresql:<version>")
}
```

Cloak brings Flyway's PostgreSQL support but no JDBC driver: the host brings its own, as it does for
its `DataSource`.

## Spring Boot

The starter maps HTTP to the core and renders failures as RFC 9457 problems. Request and response
bodies are the generated models, read and written with Cloak's own JSON settings, so the host's
Jackson configuration does not affect them. Those settings read JSON as strictly as the contract
types it: no string is taken for a number or a boolean, no number for a string or a boolean, no
fraction for an integer, no `null` for a value left out, and an object that repeats a key, or a list
of distinct items that repeats one, is refused, each with `400 validation_failed`; unknown
properties are ignored. Every answer is JSON, whatever the request's `Accept` says, and carries
`Cache-Control: no-store`. Ids are taken only in their canonical form, lowercase and hyphenated, as
the contract writes them: in a body or a query any other spelling (uppercase, without hyphens,
base64) answers `400 validation_failed`, and in a path `404 not_found`. The host's own exception
advice and `spring.mvc.problemdetails` never replace Cloak's problems, and Cloak's handling never
touches the host's endpoints.

The API sits below the dispatcher servlet's path: with `spring.mvc.servlet.path=/api` it is served,
and its request size limit applied, at `/api/cloak/v1`. `server.servlet.context-path` moves it with
the whole application. Nothing else may: a prefix the host adds to all controllers, such as
`PathMatchConfigurer.addPathPrefix("/api", ...)`, would move the endpoints away from the request
guard and the size limit, so startup fails when a Cloak endpoint is mapped anywhere but under
`/cloak/v1`. Give such a prefix a predicate that leaves out the controllers in `dev.voir.cloak`. A
request that reaches Cloak by another way than that path, such as a second dispatcher servlet or a
forward, answers `404 not_found`.

The guard and the JSON settings reach Spring MVC through a `WebMvcConfigurer`. A host that takes
Spring MVC over with its own `WebMvcConfigurationSupport`, or adds a handler mapping of its own that
serves Cloak's controllers, would leave them out, so startup fails when Cloak's endpoints are served
without either, or when another converter that can read them comes before Cloak's.
`WebMvcConfigurer` beans and `@EnableWebMvc` keep them; add a JSON converter of your own after the
others, not first.

### What the host provides

| Bean                     | Required | Purpose                                                                                                           |
| ------------------------ | -------- | ----------------------------------------------------------------------------------------------------------------- |
| `DataSource`             | yes      | PostgreSQL 17, the version Cloak is tested on; its tables are in the `cloak` schema with their own Flyway history |
| PostgreSQL JDBC driver   | yes      | On the classpath, such as `org.postgresql:postgresql`                                                             |
| `CloakPrincipalResolver` | yes      | Says who is calling: the host's own user id                                                                       |
| `CloakRequestGuard`      | yes      | Limits how often a person asks and changes, such as with the host's rate limiter                                  |
| `CloakOtherSessions`     | yes      | Ends every other sign-in of a user who replaced their keys                                                        |
| `java.time.Clock`        | no       | Time source; defaults to the system clock                                                                         |
| `CloakEvents`            | no       | Any number of listeners of Cloak's events                                                                         |

Startup fails without a required one, and no setting turns that off.

```kotlin
import dev.voir.cloak.spring.auth.CloakPrincipalResolver // CloakOtherSessions too

@Bean
fun cloakPrincipalResolver() = CloakPrincipalResolver { request ->
    request.userPrincipal?.name // the host's user id, or null without a session
}

@Bean
fun cloakOtherSessions(sessions: MySessions) = CloakOtherSessions { request, hostUserId ->
    sessions.endAll(hostUserId, except = request.session.id) // refresh tokens and API tokens too
}
```

**The resolver** returns the host's id of the user exactly as its authentication gives it: any
string of 1 to 255 bytes in UTF-8 without U+0000, such as an OIDC `sub` or a database key. `null`
answers `401`; an id of another form, or a resolver that throws, answers `500 internal_error`.

**Ending other sessions** matters because reading needs no signature: until it is done, a thief's
session goes on reading with an honest server too. Cloak calls it right after new keys are stored.
It is called once, after the transaction and before the answer. When it throws, the keys stay
replaced, the user gets their answer, and Cloak logs the error. **Trying again is yours**: put the
work in a queue of your own when it can fail, and offer "sign out everywhere", since a process that
stops in between never calls it.

Every endpoint needs the host's session except `GET /cloak/v1/meta`. Do not component-scan
`dev.voir.cloak.spring`: the auto-configuration creates the controllers. It applies in every servlet
web application, whose start fails without a `DataSource` bean. Its `CloakServer` bean is
`@ConditionalOnMissingBean`: for a host that declares its own, the `cloak.*` properties, the `Clock`
and the `CloakEvents` beans do nothing, Cloak's metrics of operations among them. It passes them to
`CloakSettings` and migrates the schema itself.

**What stands in front of the API** must let its requests through. Spring Security's CSRF protection
refuses every change unless the client sends the token, which the client's `headers` can add. A web
client on another origin needs your CORS policy to allow that origin with credentials, the methods
`GET`, `POST` and `PUT`, the `Content-Type` header and those you add, and to expose `Retry-After`;
Cloak sets no CORS headers. A proxy needs a body limit no smaller than `cloak.max-request-size`, and
a timeout above `cloak.request-timeout`.

### Configuration

| Property                   | Default | Meaning                                                                                             |
| -------------------------- | ------- | --------------------------------------------------------------------------------------------------- |
| `cloak.migrate-on-startup` | `true`  | Migrate the `cloak` schema when the context starts                                                  |
| `cloak.max-request-size`   | `16MB`  | Largest request body; at least `2MB`, below `2GB`                                                   |
| `cloak.statement-timeout`  | `5s`    | Most time per database statement; at most the request timeout                                       |
| `cloak.request-timeout`    | `15s`   | Most time per request, waiting included; 1 to 60 seconds. Running out answers `503 busy`, unapplied |

The request timeout covers Cloak's own work. The time your resolver, your guard and your
`CloakOtherSessions` take comes on top, and so does the check that the caller is not deleted, which
has `cloak.statement-timeout` of its own. A wrong value fails startup before the database is
touched. Everything else is a constant ([Limits](#limits)).

### Database

- **Rights.** Migration creates the `cloak` schema and its tables, so its user needs `CREATE` on the
  database. Serving requests needs only `USAGE` on the schema and `SELECT`, `INSERT`, `UPDATE` and
  `DELETE` on its tables. To keep the two apart, set `cloak.migrate-on-startup=false` and run
  `CloakMigrations.migrate(dataSource)` with the stronger user first. The `cloak` health indicator
  is down until the schema is current.
- **Pool.** Cloak uses the application's `DataSource`, one connection per request, for at most
  `cloak.request-timeout`. The wait for a free connection is the pool's own: set its timeout below
  `cloak.request-timeout` (HikariCP waits 30 s by default), or a request with the pool exhausted
  waits longer than its limit before it answers `503 busy`.

### Admission

Every request passes, in order (`GET /meta`, an unknown path and a method a path does not have only
the first):

1. a filter that refuses a body over `cloak.max-request-size` with `413 payload_too_large` before
   parsing it;
2. the resolver (`401 unauthenticated`), then the guard's `admit` with the caller and the
   `operationId`, then a check that the caller is not deleted (`410 identity_deleted`), which the
   operation repeats in its transaction;
3. a check that the body is JSON (`415 unsupported_media_type`) and the query can be read;
4. for what changes a vault, once the body is parsed and before the database is read, the guard's
   `admitChanges`: the caller, the vault and how many changes of each kind the request holds. A kind
   is the change's `type`, or for `append_entry` that of its log entry.

```kotlin
@Bean
fun cloakRequestGuard(limiter: MyRateLimiter) = object : CloakRequestGuard {
    // Every request, before its body is read. Null admits, a duration refuses until then.
    override fun admit(hostUserId: String, operationId: String): Duration? =
        limiter.wait("$hostUserId:$operationId", permits = 1, perMinute = 600)

    // A change of a vault, such as {write_section=3} or {add_member=1}.
    override fun admitChanges(hostUserId: String, vaultId: UUID, changes: Map<String, Int>): Duration? =
        limiter.wait("$hostUserId:changes", permits = changes.values.sum(), perMinute = 5_000)
            ?: limiter.wait("$hostUserId:$vaultId", permits = changes.values.sum(), perMinute = 2_000)
            ?: limiter.wait("$hostUserId:invite", permits = changes["add_member"] ?: 0, perDay = 300)
}
```

A refusal answers `429 rate_limited` with `Retry-After`, and nothing is applied.

**What the guard has to bound.** Cloak bounds sizes and never frequency. An editor who saves many
times a second can keep the vault's key from being rotated, fill the vault's stored entries for
good, or fill the disk. An admin who changes roles without end lengthens the log every new device
reads and can delay their own removal. A person who invites strangers fills their lists. Only the
host knows what is normal for its application. Limits of a few thousand changes a minute, and a few
hundred invitations a day, leave honest people alone. A gateway cannot replace the guard: it sees
one request where there may be 2 000 changes.

### Metrics, health and logs

With Micrometer on the classpath, Cloak reports to the host's `MeterRegistry`: `cloak.requests`
(timer; tags `operation`, the `operationId` or, for a call of your own, `eraseIdentity`,
`eraseVault` or `purgeNodes`, and `outcome`), `cloak.changes` (counter; `kind`), `cloak.refusals`
(counter; `code`), `cloak.log.entries` (counter; `kind`) and `cloak.checkpoint.size` (distribution).
Tags take closed sets of values, never an id. With Spring Boot's health support, a `cloak` indicator
is up when the database answers and the schema is current.

Refusals that suggest an attack or a broken client (`bad_signature`, `log_rejected`) are logged at
WARN on `dev.voir.cloak.server.refusals`, every refusal at DEBUG. How many there can be is what the
request guard allows. No line holds a user id, a host id, a vault id, a key or a body. Unexpected
failures are logged at ERROR with the route template, the `operationId` and the trace id the problem
carries, never with the path or a failure's message. Three lines show an exception as it is, message
included: what your `CloakEvents` listener throws, what your function throws that ends other
sessions when you call `replaceKeys` yourself, and a database that cannot be reached. Name nobody in
the first two.

## Other JVM hosts

`CloakServer` is the whole server without a web framework:

```kotlin
CloakMigrations.migrate(dataSource) // before serving requests
val cloak = CloakServer(dataSource, Clock.System, CloakSettings.builder().events(listener).build())
```

| Group      | Does                                                                                                                                |
| ---------- | ----------------------------------------------------------------------------------------------------------------------------------- |
| `identity` | `get`, `register`, `updateCredentials`, `replaceKeys`, `delete` (signed by the user), `userKeys`; the host's `erase`                |
| `vaults`   | `apply`, the changes of one vault, whole or not at all; `list`, `getMany`, `log`, `keys` and `checkpointLeaves`; the host's `erase` |
| `sections` | `list`, a vault's changes since a number, and `headers` of them or of up to 100 named sections                                      |
| `nodes`    | `get` one node a page at a time; the host's `purge`                                                                                 |
| `access`   | The host's own checks: `role`, `canRead`, `readableNodes`                                                                           |

Plus `meta()`. Each call runs in a transaction of its own and blocks the calling thread. A refusal
throws `CloakException` with a stable `CloakErrorCode`. An argument no caller of yours should pass,
such as an empty host id or more nodes than a call takes, throws `IllegalArgumentException`. A
database failure that is no `busy` throws `SQLException`: when the connection was lost, the change
may have been applied. Who is meant is given as

- `UserId`, derived from the host's id (`HostUserId.of(id).userId`), in what a request asks for;
- `HostUserId` in `identity.register`, which keeps the host's id, and in `identity.erase`;
- the host's id as a string in `access` and `nodes.purge`.

`identity.replaceKeys` also takes the function that ends the user's other sessions, so it cannot be
forgotten; it runs after the transaction. A host with its own HTTP layer calls
`identity.requireNotDeleted` before it reads a request's body, so every request of a deleted user is
answered the same; the operations check it again. Such a host limits requests and changes in its own
web layer, enforces `maxRequestBytes`, and counts what it refuses itself. From Java, `access.role`,
`access.canRead`, `identity.erase`, `vaults.erase`, `nodes.purge`, the settings, the events and the
three beans can be used; the rest takes Kotlin value classes and is called from Kotlin.

`CloakSettings` holds the settings above and `events`, a `CloakEvents` listener, which learns of
each operation's outcome and duration, applied changes and stored log entries by kind, and
checkpoints by size, never an id. A listener that throws is logged and never fails a request.

## Users

The host names its users by its own ids (`HostUserId`). Cloak names the same user by `UserId`, the
UUIDv5 of that string (`PROTOCOL.md` §5.0).

**An id is one person for good.** Never change it and never give it to someone else, with one
exception: when a person lost everything that opens their identity, erase it and let the resolver
return a new id for them, such as `account-17#2`. Cloak then treats them as someone new. Do this
only at the person's own request and after a strong check of who asks: it destroys what only they
could read.

**The first registration rests on the host's session alone.** Whoever holds a user's session before
they registered can register in their name. A user who is told they have an account and never made
one may be such a case: erase the identity and give them a new id.

**When someone leaves the company,** the order matters:

1. `cloak.vaults.list` names the vaults they own, as below. Never call `identity.erase` to find out:
   it erases.
2. They hand each one over or delete it, in the application. Nobody can hand it over for them, not
   even your server.
3. Then close their sign-in, and erase the identity if you want to.

```kotlin
import dev.voir.cloak.server.identity.domain.HostUserId
import dev.voir.cloak.server.paging.PageRequest
import dev.voir.cloak.server.vault.domain.Role // not the wire model of the same name
import dev.voir.cloak.server.vault.domain.Vault

fun ownedVaults(id: String): List<Vault> {
    val owned = mutableListOf<Vault>()
    var cursor: String? = null
    do {
        val page = cloak.vaults.list(HostUserId.of(id).userId, PageRequest(limit = 100, cursor = cursor))
        owned += page.items.filter { it.role == Role.OWNER }
        cursor = page.nextCursor
    } while (cursor != null)
    return owned
}
```

Closing the sign-in first leaves a vault whose owner cannot act: its members go on, but only
`vaults.erase` can end it. Closing a sign-in alone deletes nothing in Cloak.

**Erasing.** Two calls, for users who cannot or will not delete their account themselves; no
endpoint serves them. Which vaults go, when and in what order is yours to decide:

- `identity.erase(HostUserId.of(id))` erases the bundles, KDF parameters and host user id. Their
  memberships stay in the logs, marked deleted, until someone stronger removes them. It returns the
  vaults they own that are still there, also a deleted one whose log nobody else can read, each with
  `hasOthers`: whether other people are in it.
- `vaults.erase(vaultId)` erases one vault for everyone in it. It returns `false` when there was
  nothing to erase: the vault was erased before, or no vault has that id.

```kotlin
for (vault in cloak.identity.erase(HostUserId.of("account-17"))) {
    if (!vault.hasOthers) cloak.vaults.erase(vault.vaultId)
}
```

Each call applies whole or not at all, and can be repeated: after a crash, `identity.erase` again
returns the vaults that are left. A vault with gigabytes in it may take longer than a request may:
when `vaults.erase` keeps answering `busy`, raise `cloak.statement-timeout` and
`cloak.request-timeout`, to 60 seconds at most. Have shared vaults handed over **before** you erase
their owner: afterwards the others can go on in them, but nobody can ever own them, and you can only
leave them so or erase them.

Of a vault that is erased only its row in `vaults` stays: its id and kind, who created it, when, its
last key version and change number, and where its log ended. So nobody can make another vault under
an id you may still have a name or a project for.

A deleted id never registers again. The Cloak user id, a hash of the host's id, stays in logs and
headers that name it. Deletion does not revoke keys: for leaked keys the user replaces them
(`PROTOCOL.md` §5.6).

## Host APIs

Call these from the host's own code, behind its own authorization; none of them is served over HTTP.
A node is named by its vault **and** its id everywhere, since an id is unique only within its vault:
asked by the id alone, Cloak could be answered with a record a user made under the same id in a
vault of their own.

| Call                                                       | Answers                                                                                                              |
| ---------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------- |
| `access.canRead(hostUserId, NodeAddress(vaultId, nodeId))` | The user's role in that vault, or `null` when they cannot read the node                                              |
| `access.readableNodes(hostUserId, after, limit)`           | A page of the nodes the user can read, each with its vault and the user's role there                                 |
| `access.role(hostUserId, vaultId)`                         | The user's role in a vault, or `null`                                                                                |
| `nodes.purge(ownerHostUserId, addresses)`                  | A map of each node to `PURGED`, `ALREADY_GONE`, `NOT_FOUND` or `NOT_ADMIN`; only with the last may it still be there |

`NodeAddress` and `PurgeResult` are in `dev.voir.cloak.server.node.domain`. With ids from your own
rows, `NodeAddress.of(vaultId, nodeId)` takes two `java.util.UUID`s.

The `access` answers count only vaults the user accepted, never invitations. Use them to show the
host's own plaintext about a record, such as its title. Take the address from your own row, and let
only people who may change the record set it.

**Deleting a record.** When a user deletes it, their client first calls `session.deleteNode`, which
is signed, so every member can verify who did it; then the host deletes its row. `nodes.purge` is
for what the service deletes on its own, such as at the end of a contract. `ownerHostUserId` is
whose data ends: the call removes a node only where that person is an admin or the owner. Take it
from your own data, never from a request, or a user who put someone else's address into their own
record could have it erased. Members see such a node as removed by the service, unconfirmed.

**Two databases.** Create your own row first, then the node; delete the node first, then your row.
Each step can be repeated with the same id. `nodes.purge` takes at most 2 000 addresses and runs in
a transaction of its own: call it after yours has committed, and repeat it on `busy`. For a person
whose identity was erased it answers `NOT_ADMIN` and removes nothing, so purge first and erase
second.

## Limits

| What                                                                       | Limit                                             | When it is reached                                     |
| -------------------------------------------------------------------------- | ------------------------------------------------- | ------------------------------------------------------ |
| Time of a request                                                          | 15 s by default                                   | `503 busy`, nothing applied                            |
| Requests of one person changing one vault at once                          | 1                                                 | `503 busy`                                             |
| Changes in a request                                                       | 2 000                                             | rule `max_changes`                                     |
| One section                                                                | 1 MiB of ciphertext                               | rule `size`                                            |
| Live sections of a node                                                    | 1 000                                             | rule `max_node_sections`                               |
| Live sections of a vault                                                   | 10 000                                            | rule `max_sections`                                    |
| Live sections, deleted sections and ended nodes a vault stores in its life | 100 000                                           | rule `max_stored_entries`; changing and deleting go on |
| Vault key versions sealed to a person by one invitation                    | 10 000                                            | rule `size`                                            |
| Members of a vault, invited ones included                                  | 1 000                                             | rule `max_members`                                     |
| Accepted vaults of a person                                                | 5 000                                             | `409 too_many_vaults`                                  |
| Active invitations of a person                                             | 1 000, 100 from one inviter                       | rule `max_invitations`                                 |
| Key versions of an identity                                                | 100                                               | rule `max_key_versions`                                |
| A page                                                                     | 100 items, 1 000 of an index, 8 MiB of ciphertext | the next page                                          |

"Rule `x`" is a `400 validation_failed` whose `errors` hold an item with the `code` `x`. `GET /meta`
publishes the limits of requests, pages, sections, members and stored entries; those on invitations,
accepted vaults, key versions and sealed keys are only here. The limits
of a vault are shared by its members: one editor can use them up, which the guard slows down and an
admin ends by removing them. What takes access away never runs into a limit.

**Refusals say why.** Every failure is an RFC 9457 problem with a stable `code`; `log_rejected`
carries a `reason` from `PROTOCOL.md` §7. `409 vault_changed` means the vault moved on since the
client read it: it reads again and compares. `503 busy` always means that nothing was applied. After
a `500` the outcome is unknown, and the client looks (`PROTOCOL.md` §12.0). Every request below
`/cloak/v1` that the container passes on is answered with a problem, also an unknown path, for which
nobody is asked for a session.

## Data

Cloak keeps its tables in the PostgreSQL schema `cloak`, migrated by Flyway with a history of its
own:

| Table                                   | Holds                                                                                                                                                         |
| --------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `identities`, `identity_keys`           | The host user id, current key version and credentials, or a tombstone; every key version with its statement                                                   |
| `vaults`, `vault_keys`, `vault_members` | Vaults with kind, log head, last change number, counts and deletion time; key versions with commitments and wraps; members with committed keys and acceptance |
| `vault_envelopes`                       | Every envelope, one per vault, key version, recipient and recipient key version; deleted when the recipient leaves, is removed or deleted                     |
| `vault_log`, `checkpoint_leaves`        | The signed log; each section's leaf over a span of checkpoints                                                                                                |
| `sections`                              | The latest write of every section; a deleted one keeps a small row without content, so its next write chains to it                                            |
| `node_ends`                             | Every node that ended, for the life of its vault: its signed deletion, or that the host removed it, with the change number it took                            |

**Concurrency.** A request first checks without a lock that the caller may change this vault, then
locks the caller's identity and the vault, and makes every check again under the lock (`PROTOCOL.md`
§13). It locks no other person's identity. Changes of one vault run one at a time. Transactions run
at `READ COMMITTED`, and Cloak never retries one itself.

**Checkpoints.** In the transaction that stores one, the server reads its leaves back and fails the
request unless they give the signed root.

## Running in production

- **Instances.** Several may run at once: every change locks the vault's row. There is no background
  work.
- **Upgrades.** Before 1.0.0, stop every instance, upgrade, start them, then ship the application
  with the clients of the same release. When the changelog says that stored data is no longer
  readable, drop the `cloak` schema before the start and clear every device's local state
  ([versioning](development.md#versioning)).
- **Backups.** Never restore the `cloak` schema to an older point: clients refuse it as a rollback,
  and the only way out is clearing each device's local state. For durability use replication and
  point-in-time recovery that loses no committed transaction.
- **Removing Cloak.** Only the users can read their data, so let them copy it out first. Then drop
  the `cloak` schema and clear every device's storage.
