# Cloak

End-to-end encryption for the sensitive part of your application's data: passwords, keys, private
notes. Users' devices encrypt and sign it; your server stores only ciphertext and signed records,
and cannot read or forge them. Users share with each other through vaults, with roles they control.

Cloak is a **library**, not a service. You embed it in your backend and in your client, and keep
your own sign-in, screens and business logic.

> **Experimental.** The API, the protocol and stored data may change with any release before 1.0.0,
> and there may be security holes nobody has found yet. If you find one, please
> [report it privately](SECURITY.md).

## How it works

- **Users** hold their own keys, opened by a password and a secret key that stays on their devices.
  A recovery code replaces them when they are lost or stolen.
- **Vaults** hold access. A personal vault is one person's alone; a shared one has viewers, editors,
  admins and one owner. Every change of members, roles and keys is signed, and every member's device
  checks it.
- **Records** live in one vault each and are made of named sections, any JSON, encrypted and signed
  on the device.
- **Removing someone** ends their access at once and gives the vault a new key.

Clients check everything the server returns and treat it as an adversary. What that covers, and what
stays your risk, is in the [security model](docs/security.md).

## In your backend

A Spring Boot 4.2 application with PostgreSQL adds the starter, which serves the API under
`/cloak/v1`, and says who is calling:

```kotlin
@Bean
fun cloakPrincipalResolver() = CloakPrincipalResolver { request -> request.userPrincipal?.name }
```

Two more beans limit how often a person writes and end a user's other sign-ins after a key
replacement: [backend guide](docs/backend.md). Any other JVM host uses the core without a web
framework.

## In your client

```ts
const cloak = createCloakClient({ baseUrl: "/cloak/v1", storage: createIndexedDbStorage() });
const session = await cloak.unlock({ password, secretKeyCode });

const vault = await session.createVault(newVaultId(), "shared");
const address = { vaultId: vault.id, nodeId: newNodeId() };
await session.createNode(address, { secrets: { password: "hunter2" } });
await session.addMember(vault.id, "boris", "viewer"); // after comparing fingerprints

const record = await session.readNode(address); // decrypted and checked
```

Registration, codes, invitations and errors: [client guide](docs/client.md).

## What stays yours

Cloak decides nothing for your users. You show the codes and the fingerprints, ask before what
cannot be undone, send invitations, name the vaults, limit how often people write, and decide what
happens when someone leaves. [Who is responsible for
what](docs/security.md#who-is-responsible-for-what) lists it all.

## Packages

Every release is published to GitHub Packages, all under one version.

| Package                                    | For                                                  |
| ------------------------------------------ | ---------------------------------------------------- |
| `dev.voir.cloak:cloak-spring-boot-starter` | Spring Boot 4.2 backends                             |
| `dev.voir.cloak:cloak-server-core`         | Any other JVM backend                                |
| `@voirdev/cloak-client`                    | TypeScript clients                                   |
| `dev.voir.cloak:cloak-api-models`          | The wire models; the starter brings them in          |
| `@voirdev/cloak-crypto`                    | The protocol's cryptography; the client brings it in |

## Documentation

- [How Cloak works](docs/how-it-works.md) and [scenarios](docs/scenarios.md), step by step
- [Backend](docs/backend.md) and [TypeScript client](docs/client.md): how to integrate
- [Security model](docs/security.md)
- [Protocol](cloak-protocol/PROTOCOL.md), its [HTTP API](cloak-protocol/openapi/cloak-api.v1.yaml)
  and [test vectors](cloak-protocol/test-vectors/v1): to build another implementation
- [Development](docs/development.md): layout, checks and releases, [ideas](TODO.md) and
  [changes](CHANGELOG.md)

[Apache License 2.0](LICENSE).
