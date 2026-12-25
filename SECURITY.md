# Security

Cloak is experimental. The API, the protocol and stored data may change with any release before
1.0.0, and it may have security holes nobody has found yet. If you find one, please tell us.

## Reporting a vulnerability

Report it privately with
[**Report a vulnerability**](https://github.com/VoirDev/cloak/security/advisories/new) on this
repository's Security tab. Please do not open an issue or a pull request for it: both are public
before a fix is.

Say what you can of:

- the version, and the part: protocol, server or client;
- what an attacker needs, such as control of the server, a role in a vault or a leaked key;
- what they gain, and the steps or a test that shows it.

We discuss it with you there and publish an advisory once a fix is released, with credit if you want
it. Never test against an application or data that is not yours.

## Supported versions

Only the latest release gets fixes; see [versioning](docs/development.md#versioning).

## What counts

Cloak assumes that the server is hostile. A way for the server, an outsider, or a member beyond
their role to read, forge or silently undo what [the security model](docs/security.md) says is
protected is a vulnerability. The risks listed there under "What stays your risk", such as a server
that deletes data, are known limits. A case where the documents and the code disagree is worth a
report too.
