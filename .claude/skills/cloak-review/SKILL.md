---
name: cloak-review
description: The check every Cloak change passes before it is called done, and how an audit runs - documentation against code, a hostile server, lost responses, races, crashes, limits, misuse, and the code beside the change. Use before finishing or committing any change to the protocol, docs, Kotlin, TypeScript or CI, when reviewing a diff or a pull request, when fixing a bug or a vulnerability, and when asked for an audit or a comparison of docs and code.
---

# Reviewing Cloak

Tests show that the cases someone thought of work. This skill is for the others. Go through the
questions that fit the change, try to break it, and write down the input or the sequence that does.

## 1. The document and the code say the same

- Every sentence that describes the change is found in the code that enforces it, and read there. A
  function's name is not evidence.
- The other way round: every behaviour a user, a host or another implementation can notice is in a
  document. So are limits, defaults, the order of checks and the reasons of refusals.
- "Every", "never", "always" and "all" are claims. Each has a test that would fail if it were false;
  otherwise the sentence says less.
- One number in the contract, the code and the docs is compared by a test, not by eye.

When they disagree, `AGENTS.md` says what to do: the document is presumed right.

## 2. Questions that find holes

**Whatever comes from the other side**

- What if it is false, old, missing, repeated, reordered, huge, endless or for something else?
- Does an unsigned value *permit* anything? It may only make the client do less.
- Is what the user is asked to approve taken from verified data? Verify, show, then sign.
- Is a limit supplied by the side it is meant to limit?

**Time**

- Two requests are two moments. What if someone else honestly changed the data between them?
- What if the request was applied and the response was lost? What if it is sent again?
- What if two calls, two tabs, two devices or two sessions with different keys run at once?
- What if the process stops after each single write? Which record is then missing while the others
  are there?
- Can a check that passed stop holding before it is used? Can a refusal that was kept become wrong?

**People**

- What if the person left, was removed, came back, replaced their keys once or twice, or deleted
  their account?
- Can an editor, or a former member, store something that stops others from reading, or that stops an
  admin from taking access away?

**Limits**

- What happens at the largest size every limit allows, all at once? An attacker builds that vault.
- Is everything a member can add bounded, and is removing it bounded too?

**Misuse**

- What does an app get by default, by ignoring the result, or by passing a misspelled id or
  `undefined`? A security action that did nothing must not look like success.
- Does an honest mistake or a race raise the error that means an attack? People then learn to ignore
  it.

## 3. Look beside the change

Read the callers, the callees, the sibling operations and the same rule in the other language. A
hole seldom comes alone: when one is found, search for its pattern in the whole repository.

- A problem in the same behaviour is part of the task: tell the maintainer and agree the fix.
- Any other is reported in the conversation with its scenario and severity, and agreed separately.
  Never widen a change silently, and never leave a finding unmentioned.

## 4. When a hole is found

1. Prove it: a failing test, a vector, or a script outside the repository. Say so when it is only read.
2. Decide which side is wrong. If the document allows it, the document changes first.
3. Keep the failing test as the regression test.
4. If the mistake could be made again elsewhere, add one general line to the skill it belongs to. A
   rule a test, a type or a lint can enforce goes there instead of a skill.

The repository is public. An open vulnerability is told to the maintainer in the conversation: not in
`TODO.md`, a commit message, a pull request, an issue or a skill.

## 5. An audit

- Split it by section of `PROTOCOL.md` and by document, not by file, so that code no document
  mentions shows up. Reviewers get the scope and the threat model, not the expected answer.
- Accepted risks (`PROTOCOL.md` §16, `docs/security.md`) and planned work (`TODO.md`) are not findings.
- Each finding has: the quoted sentence, the code line, a concrete scenario, the severity, which side
  is wrong, and whether it was reproduced or only read. Whoever leads the audit checks each serious
  one again.
- Report what was not checked. The report stays in the conversation; it is never committed.

## Before saying "done"

- [ ] The document was written first and still matches.
- [ ] A test or vector fails without the change.
- [ ] The questions above were asked, and what stays open was told.
- [ ] The code beside the change was read.
- [ ] `./ci/verify` passed, and the Java verifier after a protocol change; or it is said that they did
      not run.
