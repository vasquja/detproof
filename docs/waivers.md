# Waivers

A **waiver** is a written exception. It says: "this rule cannot pass one check, a person looked at it, and the rule is accepted as it is, for now."

detproof decides with checks, not with opinions. Most of the time that is what you want. But a small number of correct rules have a shape that one check cannot accept. A waiver is the way to let such a rule through without turning the check off for all rules.

A waiver is:

- **for one rule and one check.** It does not change the check for other rules.
- **a decision of a person.** detproof cannot decide that an exception is right.
- **temporary.** It has an expiry date, and it stops when the rule changes.
- **visible.** It is a few lines in a file beside the rule, and detproof can list each new one in review.

If you are new to detproof, read [concepts.md](concepts.md) first. It explains the words *case*, *near-miss* and *surface field* that this page uses.

## When you need one

Only the sufficiency check has waivers. There are three. That check asks: "would the tests of this rule catch a wrong version of the rule?" It wants a test event that is almost the attack and differs in one detail that matters. Two shapes of rule cannot give it that, and a third kind of rule cannot pass its rename test.

| Waiver | The rule | Why the check cannot pass |
| --- | --- | --- |
| `chokepoint` | Matches every record of one kind, for example every `DeleteTrail` call. | The rule has no detail to vary. Its items only say which kind of record it is. This is also the shape of a rule that lost a condition by accident, so the check fails it until a person says that the shape is intended. |
| `presence` | Has one item and no filter. | A near-miss must keep part of the rule true and break one item. With one item there is nothing to keep. |
| `naming` | Reads a part of a name that the platform itself writes, for example the ending `-service-role` that a platform gives to each role that it makes for a service. | The rename test ([concepts.md](concepts.md)) renames the names of the test data, and it cannot tell the part that the platform writes from the part that your emulation chose. The waiver lists the part to keep in `keep`. |

Do not use a waiver when the rule can be fixed. If the failure message says that an item is missing or that a test is missing, add the item or the test. A waiver is for a rule that is right and still cannot pass.

## An example

This rule fires when someone deletes an audit trail. The full project is in [`examples/waiver/`](../examples/waiver/).

```yaml
title: Audit trail deleted
logsource:
  product: aws
  service: cloudtrail
detection:
  selection:
    eventSource: cloudtrail.amazonaws.com
    eventName: DeleteTrail
  condition: selection
```

Without a waiver, `detproof check` fails it:

```text
FAIL  rules/audit_trail_deleted.yml: 1 positive, 1 verified negative(s), items exercised 1/2
      FAIL negatives: every positive item reads a surface field (eventSource, eventName), so
      the rule matches every record of that kind and no negative can show that an argument of
      the technique is load-bearing. [...] Only if the record kind itself is the technique may
      a human add a `chokepoint` waiver to `rules/audit_trail_deleted.proof.yml`, with an
      owner, the reason, an `expires` date and the digest "24c9c06d12ee..."
```

The message is correct to ask. A rule that matches every call of one kind is often a rule that lost a condition. Here it is intended: each deletion of an audit trail is worth an alert. So a person writes the waiver in the file beside the rule, `rules/audit_trail_deleted.proof.yml`:

```yaml
waivers:
  - check: chokepoint
    owner: detection-team
    reason: Deleting a trail is the technique itself. The record has no argument that separates a good delete from a bad one.
    expires: 2027-06-30
    digest: "24c9c06d12ee1ab5bba9ddcbe156fbe0c8d04559cc42d542281c2fc4942b5ac4"
```

Now the rule passes.

## The fields

Each field is required, except `base` and `keep`.

| Field | What to write |
| --- | --- |
| `check` | `chokepoint`, `presence` or `naming`: which exception this is (the table above). |
| `owner` | The person or team that approved the waiver. They look at it again when it expires. |
| `reason` | Why the rule is right as it is. Write it for a reviewer who does not know the rule. |
| `expires` | The last day on which the waiver holds, as `YYYY-MM-DD` (UTC). |
| `digest` | A fingerprint of the rule that was approved. Copy it from the failure message, and write it in quotes. |
| `keep` | Only for `naming`, and required there: a list of the parts of a name that the platform writes, for example `["-service-role"]`. |
| `base` | Only for a correlation rule: the name of the one base rule that the `chokepoint` waiver is for. |

## What a waiver does not do

- A `chokepoint` waiver does not remove the need for tests. The rule still needs a positive case and a near-miss or filtered case.
- A waiver does not cover a rule that it does not fit. If the rule gets a second condition, the gate warns that the waiver is stale, and you remove it.
- A waiver does not excuse a failing test, a rule that fires on its benign file, or any other check.

## When a waiver stops

A waiver stops in two ways. Both make the rule fail again, so a person looks at it again.

**It expires.** `expires` is the last day on which the waiver holds. In the 14 days before it, the check warns:

```text
WARN  rules/audit_trail_deleted.yml: ...
      warn negatives: the chokepoint waiver in `rules/audit_trail_deleted.proof.yml` expires
      on 2027-06-30 (in 8 day(s)); after that day the rule fails until detection-team reviews it
```

From the next day the rule fails:

```text
FAIL  rules/audit_trail_deleted.yml: ...
      FAIL negatives: the chokepoint waiver in `rules/audit_trail_deleted.proof.yml` expired
      on 2027-06-30 (owner: detection-team), so it no longer excuses the rule. [...]
```

The owner then reads the rule again. If the reason still holds, they set a new `expires` date. If the log now has a field that the rule can use, they improve the rule and remove the waiver.

**The rule changes.** The `digest` is a fingerprint of the parts of the rule that decide what it matches: its name, id, logsource and detection. If one of them changes, the fingerprint no longer matches and the waiver stops:

```text
      FAIL negatives: the chokepoint waiver [...] was approved for rule digest 24c9c06d12ee1ab5...,
      and the rule's name/id/logsource/detection/correlation now digest to 49c2216ebb85...:
      the rule changed since a human approved the waiver [...]
```

This prevents one approval from covering a different rule later. A person reads the changed rule and, if the reason still holds, puts the new digest in the waiver. A change to a comment, the title or the description does not change the digest.

## How a reviewer sees a new waiver

The waiver is in the same repository as the rule, so the person who writes a rule can also write its waiver. detproof gives you two ways to make sure that a second person sees it.

### The report (always available)

Give `detproof check` the branch that the change will merge into:

```bash
detproof check --base-ref origin/main
```

It adds a section that lists each waiver that is new or that differs from that branch:

```text
== waivers and budgets (compared with origin/main)
ADDED   rules/audit_trail_deleted.proof.yml: chokepoint waiver, owner detection-team, expires 2027-06-30: Deleting a trail is the technique itself. [...]
1 waiver(s) added or changed: a waiver is a human decision, so a person approves each one in review.
No budget was added or changed.
```

The same section lists each new or changed **budget**: the noise that a rule may make on the benign corpus ([concepts.md](concepts.md)). A budget also has an owner and an expiry date.

The detproof action does this for each pull request without more setup. It also puts a warning on the file in the pull request, so the reviewer sees it beside the diff.

The report does not fail the check. A new waiver can be right. The report only makes sure that it is not missed.

### A required approver (optional)

If your team wants a named person or group to approve each waiver, use the code-owner feature of GitHub:

1. Add a file `.github/CODEOWNERS` with this line (use your own team):

   ```text
   *.proof.yml   @your-org/detection-leads
   ```

2. In the branch protection rule or ruleset of your default branch, turn on **Require review from Code Owners**.

Then GitHub does not let a pull request merge a change to a `*.proof.yml` file until that team approves it. That file also holds the evidence entries and the budget of a rule, so the team reviews those changes too.

## Checklist for a new waiver

1. Read the failure message. Can you fix the rule or add the missing test? Then do that.
2. If the rule is right as it is, add the waiver to `<rule name>.proof.yml` with the `check` that the message names.
3. Write the `reason` for a reviewer who does not know the rule.
4. Set `owner` and an `expires` date that your team will keep, for example six months from now.
5. Copy the `digest` from the failure message, in quotes.
6. Run `detproof check`. Say in the pull request that it adds a waiver.
