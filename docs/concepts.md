# Concepts

This page explains the ideas and the words of detproof in plain language. Read it first. The other pages are reference:

- [sidecars.md](sidecars.md): the format of the files beside a rule.
- [definition-of-done.md](definition-of-done.md): each check and when it fails.
- [waivers.md](waivers.md): exceptions to a check.
- [ci.md](ci.md): the config file and how to run detproof in CI.

## The problem

A detection rule can look right and be wrong. It can fail to fire on the real attack. It can fire on normal activity. It can pass its tests only because the tests are too easy. A person who reads the rule does not see these faults.

detproof replaces "the rule looks right" with checks that a machine runs. Each check is called a **gate**. A rule is done when each gate passes.

## The files

Your repository keeps its Sigma rules. Beside each rule file `my_rule.yml` you can put two more files. They are called **sidecars**, because they travel with the rule.

| File | What it holds |
| --- | --- |
| `my_rule.cases.jsonl` | Small test events that a person wrote, each with what the rule must do. |
| `my_rule.proof.yml` | Pointers to recorded log files (evidence), the noise budget, and waivers. |

One file `detproof.toml` at the top says where the rules are. The command `detproof check` reads it and runs the gates.

## Gate 1: cases

A **case** is one line of the cases file: a few events and a claim about them.

```json
{"name": "login-no-mfa", "kind": "positive", "why": "a login without MFA is the behavior", "events": [{"eventName": "ConsoleLogin", "additionalEventData": {"MFAUsed": "No"}}]}
```

The `kind` is the claim:

| Kind | The claim | In plain words |
| --- | --- | --- |
| `positive` | The rule fires. | This is the attack. |
| `near-miss` | The rule does not fire, and one changed detail would make it fire. | This is almost the attack. |
| `filtered` | The rule does not fire, only because an allowlist (a `not` part of the rule) excludes it. | This looks like the attack and is an accepted exception. |
| `confounder` | The rule does not fire, and part of the rule matches. | This is related and is no attack. |
| `benign` | The rule does not fire. | This is normal activity. |

The cases gate does not trust the claim. It runs the rule with a real Sigma backend and checks the claim itself. For a `near-miss` it changes the one detail that the case names (in `breaks`) and confirms that the rule then fires. So an unrelated event cannot pass as a near-miss.

## Gate 2: sufficiency

The cases gate checks that each test is true. The **sufficiency** gate checks that the tests are enough.

Think of a rule that should fire when a user logs in **without MFA**. Someone deletes the MFA condition by accident. The rule now fires on every login. A test that only checks "a file listing does not fire the rule" still passes. The tests did not catch the fault.

A near-miss catches it: the same login **with** MFA must not fire. The broken rule fires on it, and the test fails. So the sufficiency gate asks each rule for:

- one positive that passes, and
- one near-miss or filtered case that breaks a detail that matters.

Two words describe which details matter:

- A **surface field** says what kind of record this is: the event name, the system call, the API verb. Changing it gives a different kind of record.
- A **discriminating item** is a condition on any other field: an argument, a flag, who did it, what the policy says. It separates the attack from normal records of the same kind.

A near-miss must break a discriminating item or an allowlist. A near-miss that only changes the kind of record does not count, because the rule with its important condition deleted would pass that test too.

Some correct rules cannot satisfy this gate, for example a rule that fires on every record of one kind on purpose. For those a person writes a **waiver**: see [waivers.md](waivers.md).

### The rename test

There is one more wrong rule that good tests do not catch: a rule that matches the **names of the test data**.

To test a rule, you run the attack in a lab. The run makes objects and gives them names: a user `demo-nomfa-user`, a role `emu-0042-role`. If the rule says "the user name contains `demo-`", it fires on each test, and each near-miss can still pass. But the real attacker does not use your test names, so the rule finds nothing in production.

The same fault exists for the place where the test data was recorded. A rule that needs the account id of your lab fires in no other account.

The sufficiency gate catches both with a simple experiment: it **renames** these names in each attack event and runs the rule again. A rule that keys on the technique still fires. A rule that keys on the name stops, and the gate fails it with the check `names`.

You tell detproof which names to rename:

```toml
emulation_names = ["demo-", "emu-"]            # how your emulations name their objects
environment_constants = ["123456789012"]       # ids of the lab: account, tenant, cluster
```

The marker of an evidence entry (Gate 3) is renamed too, with no setup. The new names are random and differ in each run, so a rule cannot be written to pass.

### The ratchet

A ratchet is a tool that turns one way only. The sufficiency **ratchet** does the same for the proof of a rule: the proof may grow, and it must not shrink.

Why is that needed? The sufficiency gate asks for one near-miss that matters. A rule with five near-misses still passes with four. So when a change breaks a rule and one near-miss starts to fail, there is a quick way to a green check: delete that case, or edit its events until it passes. Each gate is green, and the rule is worse than before.

The ratchet closes that way. With `--base-ref`, the check compares each rule with the same rule on the branch that the change will merge into. It fails when the rule has **less proof** than there:

- a case is gone, or its kind, its `breaks` or its events changed;
- a near-miss or filtered record of an evidence file is gone;
- an item of the rule had a near-miss on that branch and has none now;
- the rule has fewer positives that pass;
- the rule itself is gone (deleted or renamed);
- the log source of the rule changed, so the benign gate scores it on other records.

```text
== sufficiency ratchet (compared with origin/main)
FAIL  rules/my_rule.yml: case(s) gone: login-with-mfa; verified negatives 3 -> 2 (gone: case:login-with-mfa); item(s) that its negatives exercised, now untested: selection.additionalEventData.MFAUsed
```

New cases and new rules always pass. A change to the `why` text of a case passes too, because that text is for people.

Sometimes a decrease is correct: a case was wrong, or a rule is retired. That is a decision of a person, so a person **accepts** it in the same change, and puts a name and a reason on it. The failure says how. For a rule that is still there, it prints a short code (a digest) of the decrease, and the person writes this in the rule's proof sidecar:

```yaml
accepted_decreases:
  - owner: detection-team
    reason: The case tested a field that the platform no longer writes.
    digest: "3f2a9c41d07b6e58"
```

The digest stands for this exact decrease. If the change later removes one more case, the digest is different and the check fails again. For a rule that was deleted or renamed, the sidecar is gone too, so the person lists the rule in `detproof.toml`:

```toml
retired_rules = [
  { rule = "rules/old_rule.yml", owner = "detection-team", reason = "Merged into rules/my_rule.yml." },
]
```

The check then prints the decrease as `ACCEPTED`, with the owner and the reason, so the reviewer sees it. A team that wants a list only sets `sufficiency_ratchet = "report"` in `detproof.toml`.

### The change proof

The ratchet protects the tests. The **change proof** looks at the other half of a change: the rule itself. Its question is simple: *does a test show why this change is needed?*

Think of a change that adds one more name to an allowlist:

```yaml
filter_break_glass:
  userIdentity.userName|startswith:
    - 'break-glass-'
    - 'svc-'          # new
```

Each test still passes, and no gate complains. But nothing shows that the new value does what the author thinks. Maybe it has a typing error and excludes nothing. Maybe it excludes much more than one service account, and real attacks with it. An allowlist is the easiest place to make a rule blind, so each new entry needs a test.

detproof checks this with an experiment. With `--base-ref`, it finds each change between the rule on the base branch and the rule now. For each change it builds a copy of the rule **without that one change**. Such a copy is called a **mutant**. Then it runs the copy on all the test data of the rule: the cases, the evidence files and the benign corpus.

- If one test gives a different result for the copy, that test proves the change. The check prints `ok` and names the test.
- If no test can tell the copy from the rule, the change is **not proven**, and the check fails.

```text
== change proof (compared with origin/main)
FAIL  rules/my_rule.yml: change not proven: flt-value:filter_break_glass.userIdentity.userName="svc-". [...]
```

The usual way to green is to add the test that the change needs. For the example: a `filtered` case with a login of `svc-backup`. The rule excludes it, and the copy without `svc-` fires on it, so the case proves the value.

```text
ok    rules/my_rule.yml: flt-value:filter_break_glass.userIdentity.userName="svc-": proven by the filtered case 'service-login'
```

Some changes only matter on another log product. Think of a change that adds the upper-case form of the same name, because one product does not ignore letter case when it compares text:

```yaml
filter_break_glass:
  userIdentity.userName|startswith:
    - 'break-glass-'
    - 'BREAK-GLASS-'  # new
```

The way detproof normally runs a rule ignores letter case for `startswith`, so there the copy without the new value excludes `BREAK-GLASS-root` too, and no test can tell the two apart. So the change proof runs each test again in each **variant** of the variants gate ([Gate 6](#gate-6-variants)). One variant that tells the copy from the rule is enough, and the line names it:

```text
ok    rules/my_rule.yml: flt-value:filter_break_glass.userIdentity.userName="BREAK-GLASS-": proven by the filtered case 'break-glass-upper', as cs_like (LIKE does not fold letter case)
```

You do nothing more for this: write the case as always, and detproof tries each variant.

A change that only rewords the title or the description, or that puts a list in another order, is no change of the logic and needs no test. A new rule has nothing to compare with, so the other gates judge it.

Sometimes no test can exist, for example when the change rewrites a regular expression in an equal form. Then a person accepts the change in the proof sidecar, with an owner, a reason and the code that the failure prints (`accepted_changes`, like `accepted_decreases` above). A team that wants a list only sets `change_proof = "report"`.

## Gate 3: evidence

A case is an event that a person typed. **Evidence** is a file of log records from a real or recorded run of the attack. It answers: "does the rule fire on what the attack really writes?"

An evidence entry in the proof sidecar names two files:

```yaml
evidence:
  - attack: ../evidence/my_rule/attack.json
    benign: ../evidence/my_rule/benign.json
    marker:
      value: demo-nomfa-user
      fields: [userIdentity.userName]
```

- The **attack file** holds the records of the attack run. The rule must fire on it.
- The **benign file** is the control: records of normal activity. The rule must not fire on it.
- The **marker** is a value that the attack run puts in its own records, such as the name of the test user. A match counts only when the record carries the marker. Without it, the rule could fire on some other record in the file, and the check would pass for the wrong reason.

The gate also asks that the benign file is a **hard baseline**. A benign file of unrelated records proves nothing: every rule is quiet on it, also a broken rule. So one record or more in the benign file must be almost the attack: a copy of an attack record with one important detail changed. The usual way to make one is to copy the attack record and change the value that the rule depends on.

A rule with no evidence entry is not checked by this gate.

## Gate 4: benign

The first three gates ask whether a rule finds the attack. The **benign** gate asks how much noise the rule makes on a normal day.

For this the project keeps a **benign corpus**: a folder of log records of normal activity. It is split into **slices**. A slice is one file of records from one log source, with a small descriptor beside it that says which log source it is:

```yaml
# benign/aws-console-day.slice.yml
id: aws-console-day
logsource:
  product: aws
  service: cloudtrail
records: aws-console-day.jsonl
description: One morning of routine console and API work (synthetic).
```

The gate runs each rule on each slice of the rule's own log source and counts the **hits**: the alerts that the rule raises on normal activity. Each hit is a false alarm.

A rule may raise no hit, unless it has a **budget**. A budget is a number in the rule's proof sidecar that says how many hits are accepted, with the reason:

```yaml
budget:
  max_hits: 2
  why: The nightly backup job reads this secret, and that is expected.
  owner: detection-team
  expires: 2027-12-31
```

Like a waiver, a budget is a decision of a person: it says "this much noise is acceptable". So it names its **owner**: the person or team that accepted the noise.

It also has an **expiry date** (`expires`). What is normal changes with time: the backup job moves, a team stops using a tool. After the date the budget accepts nothing, the rule fails on its hits, and the owner looks again. If the reason still holds, the owner sets a new date. We recommend a date 6 to 12 months away. In the last 30 days the gate gives a warning, so the date does not come as a surprise.

Some teams do not want a date, for example for a rule so narrow that its noise will not change. A project can make the date optional with one line in `detproof.toml`:

```toml
budget_expiry = "optional"
```

A budget with no date then holds until a person changes it. The owner is always required.

`detproof check --base-ref` lists each new or changed budget beside the waivers, so a reviewer sees it ([waivers.md](waivers.md)).

When a rule is over its budget, first try to improve the rule. Never remove records from the corpus to make a rule pass: the corpus is the measure.

A rule whose log source has no slice was not measured at all. The gate fails it and asks for a slice. If no such records can be had, a person writes `unscored: <reason>` in the budget, with an owner and an expiry date as above.

The gate runs only when the config names a `benign_corpus` folder.

### The score snapshot

A budget leaves room. A rule with a budget of 5 can go from 1 hit to 4, and the gate still passes. So that such a change is not silent, the project can keep a **score snapshot**: one file that records the hits of each rule on the corpus.

```toml
benign_scores = "benign/scores.json"
```

The file is in the repository, and a command writes it:

```bash
detproof scores --write
```

`detproof check` then fails when the file is **stale**: when it does not match the hits of the rules as they are now. So a change that makes a rule noisier or quieter must also change the file, and the reviewer sees the new number in the diff. The history of the file shows how the noise of each rule moved with time.

With `--base-ref`, the check also compares each rule with the branch that the change will merge into. A rule that got **noisier** (it raises more hits than on that branch) fails the check, also when it is inside its budget. The reason: new noise is cheapest to correct in the change that brings it, while the person who made the change still knows why.

There are two ways to make the check pass:

1. Correct the rule, so that it raises no more hits than before.
2. Accept the noise. A person adds or updates the budget of the rule in the same change: the number, the reason, the owner or the expiry date. The check then lists the rule as accepted, and the budget report shows the reviewer who accepted it and why.

A rule that got quieter is listed and fails nothing. A team that wants a list only sets `benign_noisier = "report"` in `detproof.toml`.

Do not edit the snapshot by hand. Run the command.

## Gate 5: regex lint

A Sigma rule can hold a regular expression: a pattern for text, in an item whose name ends in `|re`. Each search product reads such patterns in its own way. A pattern that works in one product can be an error in another, or can match other text there.

detproof tests your rule with one engine only. So the **regex lint** gate reads each pattern and accepts only the parts that the common products read in the same way: this is the **portable subset**. For example, it refuses `\d` and tells you to write `[0-9]`, because some engines read `\d` as each digit of each script, not only 0 to 9.

The gate needs no extra file. A rule with no `|re` item passes. [definition-of-done.md](definition-of-done.md) lists what is allowed and what to write in place of each refused part.

## Gate 6: variants

detproof tests a rule in one way: it puts the test records in one kind of table and searches them with one engine. The product that runs your rule in production does some things differently. The **variants** gate asks: *does the rule only work because of how detproof stores the data?*

An example. A log record holds a list of groups:

```json
{"user": {"groups": ["admins", "dev"]}}
```

detproof stores that list as one piece of text: `["admins", "dev"]`, with a blank after the comma. A rule that looks for the text `"admins", "dev"` fires in each test. But another product stores the same list without the blank, and a third stores each group as a value of its own. There the rule finds nothing, and no test told you.

So the gate runs the rule again on the same test records, once for each **variant**: another way to store or to match the same data.

| Variant | What is different |
| --- | --- |
| `compact` | A list is text without blanks: `["admins","dev"]`. |
| `sorted` | As `compact`, and the keys of each object in a list are in sorted order. |
| `multi` | A list is not text. Each element is a value of its own, and an item is tested on one element at a time. |
| `cs_like` | `contains`, `startswith`, `endswith` and wildcards do not ignore letter case. |
| `re2` | A regular expression is run with the RE2 engine in place of Python's. Needs `pip install "detproof[re2]"`. |

A rule passes when each variant gives the same hits as the normal run. When one does not, the gate shows which record changed, which item of the rule changed its answer, and the value that the item read:

```text
FAIL  rules/my_rule.yml: 3 event set(s)
      FAIL difference: case positive admin-login: [compact] loss: fires by default, quiet as compact; the rule misses the technique on that representation
          record #0: selection.user.groups: yes -> no; user.groups = '["admins", "dev"]'
```

The usual correction is in the rule: match one element (for example `user.groups|contains: admins`), and do not depend on blanks, on quotes, on key order or on letter case.

Sometimes the rule cannot avoid a difference, or the difference does not matter for the products that you use. Then a person lists it as an **expected difference** in the rule's proof sidecar, with a reason, a sentence that says why, and an owner. The gate prints the entry to copy. If you plan to correct the rule later, the entry can also name where that work is tracked (`defect: "issue 12"`), so that the next reader finds it. Two variants have no such way out: a difference under `compact` or `re2` is always corrected in the rule.

To see what each variant changes before you write a rule, read the table of **golden probes** in [semantics.md](semantics.md), or run `detproof probes`. Each row is one small rule item and one record, with the answer in the normal run and in each variant. For example, the row `list-quotes` shows that a value with JSON quotes fires on the text of a list and is quiet when each element is a value of its own.

## Gate 7: null safety

Many rules have this shape: *fire on the behavior, but not when it comes from a known exception*.

```yaml
detection:
  selection:
    verb: delete
  filter_dry_run:
    dryRun: All
  condition: selection and not filter_dry_run
```

Now a record arrives that has no `dryRun` field at all: `{"verb": "delete"}`. Does the rule fire?

In Sigma the answer is yes. The record does not match the filter, so `not filter_dry_run` is true. detproof and many products work like this.

But some products follow the rules of SQL (for example Elastic's ES|QL and other SQL engines). In SQL, a test on a field that is not there is not false. It is **NULL**, which means "unknown". "Not unknown" is still unknown, and a search keeps only the records that are surely true. So on such a product the rule **drops each record that has no `dryRun` field**, and that can be most of the real attacks. No other gate sees this, because each of them uses Sigma's meaning.

The **null safety** gate runs each rule a second time with SQL's meaning, on the same test records (the cases and the evidence files). It fails when a record that fires the first time is lost the second time, and it names the record, the `not` and the missing field:

```text
== null_safety (1 rule file(s))
FAIL  rules/my_rule.yml: 2 event set(s)
      FAIL lost: case positive delete-without-dry-run: fires in two-valued logic, not in three-valued logic
          record #0 is lost:
            `not filter_dry_run` is NULL (block filter_dry_run):
                filter_dry_run.dryRun is NULL: dryRun = <absent>
```

("Two-valued logic" is true or false. "Three-valued logic" is true, false or NULL.)

The correction is a **guard**: say in the rule what happens when the field is not there.

```yaml
  sel_no_dry_run:
    dryRun: null          # "the record has no dryRun field"
  condition: selection and (sel_no_dry_run or not filter_dry_run)
```

For a record without the field, `sel_no_dry_run` is true on each product, so the rule fires on each product. For a record with the field, the filter decides as before. The rule means the same as before in Sigma, and now it means the same in SQL too.

Two more things the gate checks, because they break a rule on other products in the same silent way:

- **A guard that does not fit its filter**, for example a guard on `dryrun` beside a filter on `dryRun`. Such a guard is true on each record, so the filter never applies.
- **A field name in another letter case than the records have.** detproof ignores the letter case of a field name, and most products do not. A rule that reads `Verb` when the log writes `verb` passes each test here and never fires there.

The gate can only test what the test records show. If each positive case carries the `dryRun` field, the gate never sees a record without it. So when a field can be missing in real logs, add a positive case without it.

To help you find those fields, the gate lists them. For a rule that passes, it takes each positive record that fires and removes one filter field at a time. When the record without the field would be lost in three-valued logic, the gate prints a `note` line:

```
PASS  rules/console_login_without_mfa.yml: 7 event set(s), same hits in two- and three-valued logic
      note untested: without `userIdentity.userName`, a record of case positive login-no-mfa is lost in three-valued logic, and no record tests that. If a real record can lack `userIdentity.userName`, add a positive case without it and guard the filter
```

A note fails nothing. It is a question for a person: can a real record lack this field? Many fields are always there (a Linux audit record of a program start always has `exe`), and then the note needs no action. When the field can be missing, as the user name is on a login of the root account, add a positive case without it. That case fails the gate until the filter has a guard, and then the note goes away. A team that does not want the list sets `null_safety_untested = "off"` in `detproof.toml`.

## How detproof checks itself

A gate that never fails proves nothing. So the tests of detproof plant mistakes: each test makes one small wrong change to a copy of the Linux example (a made-up rule and made-up data), and then runs the whole of `detproof check` on the copy. Examples of a plant are a positive case that no longer fires, an evidence file that is gone, a benign record that the rule hits, and a rule change that no test tells apart.

A plant passes its test only when the check fails, the gate that owns the problem is the gate that reports it, and the output holds the expected reason. The plants are in `tests/test_planted.py`. When you write a gate of your own or change one, add the mistake that it must catch there.

## What the output means

`detproof check` prints one section for each gate, and one line for each rule or entry.

| You see | Meaning |
| --- | --- |
| `ok` or `PASS` | The check holds. |
| `WARN` | The check holds, and something needs attention soon. A warning does not fail the run. |
| `FAIL` | The check does not hold. The lines below say what failed and what to do. |
| `Gates not run: ...` | Gates that are off in the config. |
| `PASSED: ...` or `FAILED: ...` | The result of the run, with the gates that passed or failed. |

The exit code is 0 when each gate passes, 1 when a gate fails, and 2 when detproof cannot load the project.

The same results can go to a file for another tool: JSON for your own scripts, JUnit for the test view of a CI system, and SARIF for code scanning on GitHub. See [ci.md](ci.md).

A failure message names the file and the item, and says what to change. Read it before you change something. Do not make a check pass by weakening a test or relabeling a case: fix the rule, or fix the test so that it is true.

## Glossary

| Word | Meaning |
| --- | --- |
| Allowlist, filter | A `not` part of a rule that excludes known good activity. |
| Atom, item | One condition of a rule, named `<block>.<field>`. `detproof cases --atoms RULE.yml` lists them. |
| Base ref | The branch that a change will merge into. detproof compares waivers, budgets, benign scores and the proof of each rule with it. |
| Benign corpus | A folder of log records of normal activity, split into slices. |
| Budget | How many hits on the benign corpus a rule may raise, with the reason, the owner and an expiry date. |
| Case | A small test: events and a claim about what the rule does with them. |
| Change proof | The check that each change to the logic of a rule is proven by a test: some test must judge the rule and the rule without the change differently, in the normal run or in one variant. |
| Chokepoint | A rule that fires on every record of one kind on purpose. Also the name of the waiver for it. |
| Correlation rule | A Sigma rule that fires on a group of events, for example two steps by one user in five minutes. Each step is a **base** rule. |
| Accepted decrease | A loss of proof that a person approved in the rule's proof sidecar, with an owner, a reason and the digest of that loss. |
| Digest | A fingerprint. A waiver holds one of the parts of a rule that decide what it matches. An accepted decrease holds one of what the rule lost. |
| Emulation name | A name, or the start of the names, that an emulation gives to the objects that it makes. |
| Emulation | A safe, repeatable run of the attack technique that produces log records. |
| Environment constant | A value that identifies the environment of the test data: an account id, a tenant id, a cluster name. |
| Event set | The records of one test: one case, or one evidence file. |
| Evidence | Log records of an emulation (attack file) with a control (benign file). |
| Expected difference | A difference under a variant that a person accepted in the proof sidecar, with a reason, a why and an owner. It can name a `defect`: the issue or list entry that tracks the correction of the rule. |
| Expiry date | The last day on which a waiver or a budget holds (`expires`). After it a person must look again. |
| Gate | One check that `detproof check` runs. |
| Golden probe | A very small experiment: one rule item and one record, with the answer (fires or quiet) in the normal run and in each variant. The probes show how detproof evaluates a rule. [semantics.md](semantics.md) has the table, and `detproof probes` prints it. |
| Hard baseline | A benign file that holds a record that is almost the attack. |
| Hit | One alert of a rule. On the benign corpus each hit is a false alarm. |
| Marker | A value that the emulation puts in its own records, so that a match can be tied to it. |
| Mutant | A copy of a rule with one change undone. The change proof builds one for each change. A test that tells it apart from the rule "kills" it. |
| Near-miss | An event that is one changed detail away from firing the rule. |
| Noisier | Said of a rule that raises more hits on the benign corpus than on the base ref. |
| Note | A line of the null safety gate that names a filter field whose absence no test record shows. It fails nothing. It asks a person whether a real record can lack the field. |
| Null safety | A rule is null-safe when it gives the same hits on a product that treats a missing field as SQL does (the test is NULL, "unknown") as in Sigma (the test is false). |
| Guard | A block such as `sel_no_x: {field: null}` that is joined with `or` to a `not filter`. It says that a record without the field fires, so the rule does not depend on how a product treats a missing field. |
| Owner | The person or team that approved a waiver, a budget or a decrease, and that reviews a waiver or a budget when it expires. |
| Portable subset | The parts of the regular expression language that the common search products read in the same way. |
| Proof (of a rule) | What shows that a rule works: its cases, its evidence records, and the items that its near-misses exercise. |
| Planted artifact | A file with a deliberate mistake that a test of detproof gives to a gate. The test passes only when the gate rejects the file. |
| Proof sidecar | The file `<rule name>.proof.yml` beside a rule. |
| Ratchet | The comparison of each rule's proof with the base ref. It fails a rule that has less proof than there. |
| Regular expression, `re` | A pattern for text in a rule item whose name ends in `|re`. |
| Retired rule | A rule that was removed on purpose. `retired_rules` in the config lists it with an owner and a reason. |
| Rename test | The part of the sufficiency gate that renames the names of the test data and checks that the rule still fires. |
| Report | A file with the results of a run for another tool, in JSON, JUnit or SARIF. |
| SARIF | A standard file format for the results of code analysis. GitHub shows it as code scanning alerts. |
| Score snapshot | A file in the repository with the hits of each rule on the benign corpus. `detproof scores --write` writes it. |
| Slice | One file of benign records from one log source, with its descriptor `<name>.slice.yml`. |
| Stale | Said of the score snapshot when it does not match the rules and the corpus as they are now. |
| Surface field | A field that says what kind of record this is, not what makes it an attack. |
| Verified negative | A near-miss or filtered case that detproof has confirmed by flipping the one detail. |
| Variant | Another way to store or to match the same records: a list without blanks, a list as separate values, a search that does not ignore letter case, another regex engine. |
| Waiver | A written, temporary exception to a check for one rule, approved by a person. |
