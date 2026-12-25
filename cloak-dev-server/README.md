# cloak-dev-server

A throwaway Spring Boot host for the client's end-to-end tests: PostgreSQL in a Testcontainers
container and "authentication" by the `X-Cloak-Dev-User` header, whose value is the caller's host
user id. It is not secure. Never deploy it, and never copy its endpoints into a real host.

Because anyone who reaches it can act as any user and erase or purge anything, it listens on
`127.0.0.1` only (`server.address` in `src/main/resources/application.properties`), not on every
interface as Spring Boot would. Reach it as `127.0.0.1` or `localhost` from the same machine.

It serves the Cloak API under `/cloak/v1` through `cloak-spring-boot-starter` with the starter's
defaults, including the 16 MB request size limit, which a test may change with
`--cloak.max-request-size=<size>`, a request guard that limits nothing, and no other sessions to end.

## Test-only hooks

| Endpoint                                                                                         | Stands in for                                                                                                                                                                       |
| ------------------------------------------------------------------------------------------------ | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `POST /dev/users/{hostUserId}/erase` → 204                                                       | The host erasing a user from its own code (`IdentityOperations.erase`, `PROTOCOL.md` §5.7), then every vault they own that nobody else is in (`VaultOperations.erase`). Idempotent. |
| `POST /dev/vaults/{vaultId}/nodes/{nodeId}/purge?user={hostUserId}` → 200 `{"result": "PURGED"}` | The host removing a record of a user whose data ends (`NodeOperations.purge`); the result is a `PurgeResult`.                                                                       |

These hooks exist only here: the starter never serves them, and a real host calls
`CloakServer.identity.erase`, `CloakServer.vaults.erase` and `CloakServer.nodes.purge` from its own code, behind its own
authorization.

```bash
./gradlew :cloak-dev-server:run --args='--server.port=8080'
```
