# cloak-spring-boot-starter

> **Experimental.** The API may change with any release before 1.0.0, and there may be security holes
> nobody has found yet: [SECURITY.md](../SECURITY.md).

Serves the Cloak API (`cloak-protocol/openapi/cloak-api.v1.yaml`) under `/cloak/v1` in a Spring
Boot 4 servlet application. All rules live in `cloak-server-core`; this module maps HTTP to it,
renders failures as RFC 9457 problems, and reports metrics and health.

The host provides a PostgreSQL `DataSource` with its JDBC driver, which Cloak does not bring, and
three beans, without which the application does not start: a `CloakPrincipalResolver` that names the
caller by the host's own user id, a `CloakRequestGuard` that limits requests and changes per caller
([what it has to bound](../docs/backend.md#admission)), and a `CloakOtherSessions` that ends the
other sign-ins of a user who replaced their keys.

```kotlin
@Bean
fun cloakPrincipalResolver(): CloakPrincipalResolver = CloakPrincipalResolver { request ->
    request.userPrincipal?.name // the host's user id, or null without a session
}

@Bean
fun cloakOtherSessions(sessions: MySessions) = CloakOtherSessions { request, hostUserId ->
    sessions.endAll(hostUserId, except = request.session.id)
}
```

Installation, configuration, admission, host APIs and operations are in
[docs/backend.md](../docs/backend.md).
