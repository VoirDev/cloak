# Repository Instructions

## Release stage

**Pre-release.** No application or tester holds Cloak data. Protocol v1, its test vectors, the HTTP
API, the public Kotlin and TypeScript APIs and the `V1` migration change in place: no data
migrations, compatibility shims, deprecated aliases or fallbacks for old shapes.

## How a change is made

Documentation first, code second, without exceptions: for a feature, a fix and a refactoring alike.

1. **Discuss.** A problem, and every decision visible outside, goes to the maintainer first, one at a
   time.
2. **Document.** Write the rule or behaviour where it belongs: `PROTOCOL.md`, the OpenAPI contract or
   `docs/`. Someone who has never seen the code must be able to build it from the text.
3. **Test.** Add the vector or test that fails.
4. **Code.** Make it pass, and build nothing the document does not describe.
5. **Review** with [`cloak-review`](.claude/skills/cloak-review/SKILL.md), including the code beside the
   change.

When code and document disagree, the document is presumed right and the code is a bug. If the document
itself is wrong or unsafe, agree its correction, change it, and only then the code. Never edit a
document just to describe what the code happens to do.

## Before changing code


- Read [docs/development.md](docs/development.md) for the layout, the checks and the tests, and
  [`cloak-protocol/PROTOCOL.md`](cloak-protocol/PROTOCOL.md) for every byte and rule.
- Run `./ci/verify` before proposing a change; CI runs exactly it.
- A change to the protocol changes `PROTOCOL.md`, the vector generator, the vectors, the JDK
  verifier and every implementation together.
- A change to the HTTP API changes `cloak-protocol/openapi/cloak-api.v1.yaml` and regenerates the
  TypeScript client with `pnpm generate`.
- A new, changed or removed public API is agreed with the maintainer first and goes under
  `Unreleased` in [CHANGELOG.md](CHANGELOG.md).

## Skills

Project skills live in [`.claude/skills`](.claude/skills). Read the ones that match the work, also
when your tool does not load them by itself:

| Work | Skill |
| --- | --- |
| Protocol, cryptography, verification, keys, security review | [`cloak-protocol`](.claude/skills/cloak-protocol/SKILL.md) |
| Kotlin, Exposed, the migration | [`cloak-kotlin`](.claude/skills/cloak-kotlin/SKILL.md) |
| TypeScript packages | [`cloak-typescript`](.claude/skills/cloak-typescript/SKILL.md) |
| HTTP API, generated models and client, error codes | [`cloak-api`](.claude/skills/cloak-api/SKILL.md) |
| Finishing any change, reviewing one, an audit | [`cloak-review`](.claude/skills/cloak-review/SKILL.md) |

A skill says how to work here; `PROTOCOL.md` and `docs/` say what Cloak does. When they disagree, the
latter win and the skill is corrected in the same change.

### Plugins

[`.claude/settings.json`](.claude/settings.json) enables three public plugins from
[Trail of Bits](https://github.com/trailofbits/skills). Claude Code offers to install them; the project
skills work without them.

| Plugin | When |
| --- | --- |
| `spec-to-code-compliance` | Before a release and after a protocol change: checks `PROTOCOL.md` against the code. It starts many agents and checks at most 30 requirements a run, so name one section and a limit, and run it only when asked |
| `sharp-edges` | When a public API or a setting is added or changed: can a host misuse it? |
| `property-based-testing` | When writing tests of encodings, Merkle trees, cursors and other rules over all inputs. The repository has no property-testing library; adding one is agreed first |

Reports these tools write are never committed. What they find is a claim until it is confirmed in the
code, and a vulnerability is reported as `cloak-protocol` says.
