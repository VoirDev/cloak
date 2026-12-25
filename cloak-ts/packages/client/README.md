# @voirdev/cloak-client

> **Experimental.** The API may change with any release before 1.0.0, and there may be security holes
> nobody has found yet: [SECURITY.md](../../../SECURITY.md).

The Cloak client for TypeScript. It talks to a host's `/cloak/v1` endpoints and does every
encryption, decryption, signature and log check on the device; the server only stores ciphertext
and signed entries, and nothing it returns is used unchecked.

```ts
const cloak = createCloakClient({ baseUrl: '/cloak/v1', storage: createIndexedDbStorage() });

// Show both codes, and have the user type the recovery code back, before anything is sent.
const registration = await cloak.prepareRegistration({
  userId: hostUserId, // the host's id of the signed-in user
  password,
});
await showCodes(registration.secretKeyCode, registration.recoveryKeyCode);
// Safe to call again after a failure.
const session = await registration.complete({ recoveryKeyCode: await askForRecoveryCode() });

// Choose each id first and store it in your own row, then create.
const vault = await session.createVault(newVaultId(), 'shared'); // or 'personal', for the user alone
const address = { vaultId: vault.id, nodeId: newNodeId() };
await session.createNode(address, { secrets: { password } });
const record = await session.readNode(address); // every section, checked
```

**Replacing stolen keys undoes nothing.** It locks the thief out; the user must then change the
secrets themselves. See
[Replacing keys](../../../docs/client.md#replacing-keys).

The full guide (sessions, vaults, nodes, invitations, storage, errors, browser requirements) is
[docs/client.md](../../../docs/client.md), and what the application must do for Cloak's
protections to hold is [docs/security.md](../../../docs/security.md).
