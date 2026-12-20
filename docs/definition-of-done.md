# Definition of done

A rule is done when each gate passes. A gate is a check that a machine runs; none of them asks a person whether the rule looks right.

| Gate | What it proves | Status |
| --- | --- | --- |
| `cases` | Each case of the rule's sidecar holds: a positive fires, and a negative is the kind of negative it declares. | Works |
| `sufficiency` | The cases would catch a plausible wrong rule: there is a positive, and a verified negative breaks a discriminating item or a filter. | Works |
| `evidence` | The rule fires on recorded telemetry of its own emulation and stays quiet on a hard benign baseline. | Works |
| `benign` | The rule's hits on a benign corpus stay within its budget. | Works |
| `regex_lint` | Each `re` value stays in a portable regex subset. | Works |
| `variants` | The rule gives the same hits when the records are stored, or matched, in another way. | Works |
| `null_safety` | The rule gives the same hits when a test on a missing field is NULL (SQL's three-valued logic). | Works |

## The sufficiency gate

The commonest wrong rule is the right rule with its argument deleted. A rule for "a raw socket is opened" that lost its `a0` item fires on every `socket()` call, and it still passes a test that only checks an unrelated event. So the gate asks for a negative that such a rule would fail.

| Check | Fails when |
| --- | --- |
| `loads` | The rule does not compile, or a detection item does not compile on its own. |
| `positive` | The sidecar has no positive case that passes, and no evidence entry has an attack file that the rule fires on. |
| `cases` | A line of the sidecar is no case, or a case fails. |
| `negatives` | No verified negative breaks a discriminating item or a filter (below). |
| `names` | The rule keys on the names of its test data or on the environment of the data: the rename test (below). |
| `ratchet` | With `--base-ref`: the rule has less proof than at the base ref (below). |
| `thin` | Warning only: the negatives exercise under half the items that the median rule of the same logsource product exercises, or they break only filters. |

A **verified negative** is a `near-miss` or `filtered` case that passes. The cases gate has checked that it is one item flip from firing, on the item it declares. A record of a benign evidence file that the gate grades near-miss or filtered is a verified negative too.

A **surface field** names the kind of a log record or its generic outcome: `syscall`, `verb`, `eventName`. A **discriminating item** is a selection item on any other field: an argument, a provenance field, a policy pattern. A negative that breaks only a surface field does not count, because the rule with its argument deleted rejects that record too. The built-in list covers auditd, Kubernetes audit, CloudTrail, GCP audit logs and Azure. Add fields of your own logs with `surface_fields` in `detproof.toml`.

For a **correlation rule** the check runs on each base rule. A negative counts for a base only when one event misses that base by one discriminating item and sits in the right group and window. A set that only drops a base's event, or moves events out of the window, does not count for the base.

### The rename test

A rule can pass each case and each evidence file because it matches what the test data is called. The rename test takes each **positive unit** of the rule, renames the names in it, and runs the rule again. The rule must still fire.

A positive unit is the event set of a positive case that passes, or one attack record of an evidence entry that the rule fires on and that carries the marker. For a correlation rule the unit is the attack file.

| What is renamed | From | How |
| --- | --- | --- |
| An **identity**: an emulation name or a marker value, with the rest of its token (letters, digits, `_`, `.`, `-`) | `emulation_names` in the config, and the `marker.value` of each evidence entry of the rule | Two renames. *Same-shape*: each letter and digit becomes another of its class. *Neutral*: the identity becomes random lowercase letters of another length. |
| An **environment constant**, as a whole value (no letter or digit beside it) | `environment_constants` in the config | Each letter and digit becomes another of its class. |
| Both together | A unit that holds both and that each rename alone leaves firing | A rule that needs "the constant or the name" stops here. |

What stands before the name in its token is kept, because the platform often writes it: in `role/emu-0042-role` only `emu-0042-role` is renamed. The replacements are drawn at random for each run, and no message prints them.

The check `names` fails when:

- a unit stops firing under a rename. The message names the unit, the names, and the items of the rule that depend on them;
- the detection of the rule spells an emulation name of the config;
- each verified negative breaks only items that depend on a name. Such negatives differ from the attack only in the naming.

```text
FAIL names: the positive case 'attach-admin' stops firing when its emulation name(s) 'emu-0042-role-xkqd' are renamed (same-shape and neutral rename). The item(s) that depend on the name: selection.requestParameters.roleName. A rule that needs the name of the test data does not find the real attack: key those items on the technique. [...]
```

Limits: only the listed names and constants are renamed. A rule keyed on another value of one run (a source address, a timestamp, an id that is in no list) passes this test. A unit that holds no name and no constant shows nothing either way, so give your emulations names with a fixed start and list it.

Sometimes the platform itself writes a part of a name, and the rule is right to read it: a platform that ends the name of each role that it makes for a service with `-service-role`. The rename cannot tell that part from your own naming. A person then writes a `naming` waiver with the part in `keep` ([waivers.md](waivers.md)); the rename keeps it and renames the rest.

### The ratchet

The checks above ask for enough proof. They do not ask for as much proof as before, so a change could delete a near-miss that started to fail, or edit its events until it passes. `detproof check --base-ref <ref>` compares each rule with the same rule at the ref and fails the check `ratchet` on a **decrease**:

| Decrease | Meaning |
| --- | --- |
| The rule is gone | A rule file of the base is not in the project: deleted or renamed. |
| A case is gone or changed | A case of the base (by name) is not in the sidecar, or its kind, `breaks` or events differ. The `why` and `source` text may change. |
| The sidecar is gone | The base had a cases sidecar and the rule has none. |
| A verified negative is gone or changed | A case negative is found by its name. A record of a benign evidence file is found by its content, so a new record above it in the file is no change. Fewer verified negatives is also a decrease. |
| An item is untested | An item that a negative of the base exercised has no negative now. For a correlation rule this also holds for the items of each base rule. |
| Fewer positives | Fewer positive cases pass. |
| The log source changed | The `logsource` of the rule, or of a base rule of a correlation, differs. The benign gate scores a rule only on the slices of its log source, so other records and another budget apply. |

```text
== sufficiency ratchet (compared with origin/main)
FAIL  rules/my_rule.yml: case(s) changed (kind, breaks or events): break-glass-login (filtered -> benign)
FAILED: 1 rule(s) have less proof than on origin/main. [...]
```

How the base is measured: detproof puts the files of the project at the ref in a temporary directory and runs the sufficiency gate of the installed version on them. So both sides are measured in the same way, and no file of the base branch can claim proof that it does not have. This runs the gate twice.

Not compared: a rule that is new, and a run without `--base-ref`. When the ref holds no `detproof.toml`, or holds a project that the installed version cannot load (for example after an upgrade that made a schema stricter), the run says so and compares nothing.

A decrease is sometimes right: a case was wrong, a rule is retired or renamed. That is a human decision, and a person accepts it in the change that brings it:

- **A rule that is still there:** an entry of `accepted_decreases` in its proof sidecar with an `owner`, a `reason` and the `digest` that the failure prints. The digest is of the exact list of what the rule lost (the text after the rule name), so an entry accepts that decrease and no other. When the base moves and the list changes, the digest changes too, and the person looks again.
- **A rule that is gone:** an entry of `retired_rules` in `detproof.toml` with the `rule` (the path that the failure prints), an `owner` and a `reason`.

```text
ACCEPTED rules/my_rule.yml: case(s) gone: old-case; verified negatives 3 -> 2 (gone: case:old-case) (accepted by detection-team: The case tested a field that the platform no longer writes.)
```

An accepted decrease fails nothing. It is printed, and annotated in GitHub Actions, so the reviewer sees who accepted it and why. No expiry date applies: after the merge the base holds the new state, and the entry accepts nothing more. Remove old entries when you like. As for waivers, a code owner rule on the proof sidecars and the config makes this a hard control ([ci.md](ci.md)).

`sufficiency_ratchet = "report"` in the config makes the ratchet a list (`LESS`) that fails nothing; use it when you run the ratchet for information only, or in a job that is not required.

### Waivers

[waivers.md](waivers.md) explains waivers from the start, with an example. In short: two shapes of rule cannot pass `negatives`, and a person may waive each in the rule's proof sidecar ([sidecars.md](sidecars.md)):

- `chokepoint`: every positive item reads a surface field, and the record kind itself is the technique. The rule still needs a verified negative.
- `presence`: the rule has one positive item and no filter, so no one-flip negative exists.
- `naming`: the rule reads a part of a name that the platform writes. The waiver lists that part in `keep`, and the rename test keeps it.

A waiver is a human decision, and it is temporary. Each waiver names:

- an `owner`: the person or team that approved it;
- a `reason`;
- an `expires` date: the last day (UTC) on which it holds. From the next day the rule fails until the owner reviews it and sets a new date. In the last 14 days the gate gives a warning;
- the `digest` of the rule that the person approved. When the rule's detection changes, the waiver stops excusing it and the failure prints the new digest.

A waiver sits in the same diff as its rule, so a change can add one. Two controls make that visible:

- `detproof check --base-ref <ref>` prints each waiver that was added or changed compared with a ref of git, and in GitHub Actions it puts a warning annotation on the file ([ci.md](ci.md)). This is a report: it fails nothing.
- For a hard control, make a person or team the code owner of the proof sidecars and require their review ([ci.md](ci.md)). Then no waiver merges without them.

## The change proof

`detproof check --base-ref <ref>` also compares the logic of each rule with the rule at the ref. Each change, undone alone, must change a verdict on the test data of the project. It is not a gate of `[gates]`: it runs with each `--base-ref`.

**Pairs.** A rule file and a rule file of the base are a pair when they have the same Sigma `id` and one file on each side has it; else when they have the same path. A rule with no pair is new. A pair with equal `detection`, `correlation` and `logsource` blocks is unchanged and is not judged.

**Undo mutants.** For each change of a pair, detproof builds the rule with that one change undone:

| Change | The mutant |
| --- | --- |
| An added item, list value or map | It is dropped. |
| A removed item, list value, map or block | It is added back. |
| A changed item (value or modifiers) | It gets the item of the base. |
| An added block | It gets the value that the operator above it ignores: under an `or` it never holds, under an `and` it always holds. |
| A changed condition | It gets the condition of the base. |
| A changed key of a correlation (`type`, `rules`, `group-by`, `timespan`, `condition`) | It gets the value of the base. |

A list that is only reordered is no change. A mutant has a key such as `flt-value:filter_tools.Image="nc"`: the side (`sel` under no `not`, `flt` under a `not`, `mix`, `unused`), the kind of change, the item, and the value.

**Proven.** A change is proven when one event set judges the mutant and the rule differently:

- a positive case stops firing, or another case starts firing;
- the attack file of an evidence entry loses a hit, or the benign file gains one;
- a slice of the benign corpus that the rule reads gains a hit. A slice that loses a hit proves nothing: such a mutant is better on the corpus.

**Representations.** Each event set is judged as the other gates read it (the default representation) and under each variant of the [variants gate](#the-variants-gate): `compact`, `sorted`, `multi`, `cs_like`, and `re2` when the module is installed. A change is proven when one representation tells the mutant apart from the rule. An `ok` line names the variant when it is not the default: `proven by the filtered case 'x', as cs_like (LIKE does not fold letter case)`. So a correction that only a variant can show is proven, for example an anchored value for a list that a product holds as separate values. The variants run here whether the `variants` gate of the project is on or off. A variant that does not run (RE2 is not installed, or the variant is not in force) gets the line `NOT RUN: variant <name>: <why>. No change is judged under it.`

An event set on which the rule itself fails under a representation is skipped under that one. A mutant with the same compiled query as the rule, or with the same items and an equal condition (at most 10 items), is **equivalent** and needs no proof.

| Line | Meaning |
| --- | --- |
| `ok` | The change is proven, by the event set that the line names. |
| `same` | The mutant is equivalent, or the logic did not change. |
| `new` | A new rule. For information, the line lists the discriminating items that no event set would miss if they were dropped. |
| `pair` | The rule was paired by its id with a file of another name. |
| `skip` | The rule or its test data cannot be read. Another gate reports that. |
| `FAIL` | A change is not proven, or it cannot be undone alone (a renamed block, maps that moved, a mutant that does not compile). |
| `ACCEPTED` | A person accepted the changes that are not proven. |

To make a failure pass, add the test: a `filtered` case for a new allowlist value, a `near-miss` for a new selection item, a positive for a new selection value. Only when no test can tell the change apart does a person accept it, with an entry of `accepted_changes` in the proof sidecar: an `owner`, a `reason` and the `digest` that the failure prints. The digest is of the exact set of changes that are not proven. `change_proof = "report"` in the config makes the check a list (`OPEN`) that fails nothing.

Limits: a changed `logsource` is not judged here (the ratchet reports it). The representations are those of the variants gate and no more: a change that only shows on a representation that detproof does not model is reported as not proven, and a person accepts it.

## The evidence gate

A case is a small event set that a person wrote. Evidence is a file of records that a run of the emulation wrote, with a file of benign records as its control. The rule's proof sidecar names both files ([sidecars.md](sidecars.md)). A rule with no evidence entry is not checked by this gate.

| Check | Fails when |
| --- | --- |
| `loads` | The rule does not compile. |
| `files` | A file is missing, leaves the project directory, or cannot be read as records. The message names the file and the line or the record. |
| `fires` | The rule matches no record of the attack file, or no match carries the marker. |
| `holds` | The benign file holds no record. A control that read nothing cannot fail. |
| `quiet` | The rule matches a record of the benign file. |
| `hard` | No benign record is one item flip from firing through an item that counts (below). |

The **marker** is a value that the emulation puts in its own records, for example the name of a role that it creates. A match counts only when one of the marker's fields contains the value. So the rule must fire on the records of its own emulation, and a match on another record of the file does not pass. An entry with no marker counts each match.

A benign file of unrelated records is quiet for any rule, also for a wrong one. So the gate asks for a **hard** baseline: one benign record or more is a near-miss or a filtered negative of the rule, and its flip item

1. differs between the record and a counted attack match (the item holds on one and fails on the other),
2. is a filter, or reads a field that is no surface field, or belongs to a rule with a `chokepoint` waiver that holds, and
3. if it is a filter, does not hold only through documentation addresses (RFC 5737, RFC 3849). Such an allowlist entry is a placeholder for your own ranges.

The usual hard record is a copy of the attack record with one discriminating value changed. For a correlation rule the unit is the event set of the file, and only a near-miss on a base counts.

A file of records is a JSON array, one JSON object, JSON lines, or an envelope with its list under `Records`, `value`, `items` or `entries`.

## The benign gate

The gate runs when the config names a `benign_corpus` folder ([ci.md](ci.md)). It runs each rule on every slice of the corpus that has the rule's log source and compares the hits with the rule's budget ([sidecars.md](sidecars.md)).

| Check | Fails when |
| --- | --- |
| `loads` | The rule does not compile. |
| `scored` | No slice has the rule's log source, and the budget gives no `unscored` reason. |
| `budget` | The rule raises more hits than `max_hits` (0 with no budget, and 0 when the budget has expired). In `shadow` mode this is a warning. |
| `snapshot` | The config names a `benign_scores` file, and that file is missing, is no snapshot, or is stale: it does not match the scores of this run. |
| `noisier` | With `--base-ref` and a `benign_scores` file: the rule raises more hits than the snapshot at the base ref holds, and its budget did not change compared with that ref. |

A slice has a rule's log source when the product and the service are the same. The category decides only when neither names a service.

The run fails before any rule is scored when the corpus cannot be trusted: the folder holds no slice, two slices share an id, a records file is missing or cannot be read, or a slice holds no record.

A failure prints up to three of the hits, each with its slice and record number:

```text
FAIL  rules/my_rule.yml: 1 hit(s) on 8 record(s) of 1 slice(s), budget 0
      FAIL budget: 1 hit(s) on 8 benign record(s), over its budget of 0. Read the hits below: narrow the rule or add an allowlist for activity that is known to be normal. [...]
        slice aws-console-day, record(s) #6: eventTime='2026-01-06T11:05:00Z', ...
```

A budget above zero and a budget in `shadow` mode need a `why`. Do not edit the corpus to silence a rule.

A budget that accepts something (`max_hits` above zero, `shadow` mode, or `unscored`) is a human decision, like a waiver. It names:

- an `owner`: the person or team that accepted it. Always required.
- an `expires` date: the last day (UTC) on which it holds. From the next day the budget accepts nothing: hits fail the rule, `shadow` no longer softens them, and `unscored` no longer excuses a rule with no slice. The owner reviews it and sets a new date. In the last 30 days the gate gives a warning. An expired budget on a rule that passes without it gives a warning to remove it.

What is normal changes with the environment, usually over months to years. So we recommend a date 6 to 12 months from the review; many teams renew once a year. The gate enforces no shortest or longest period. A project where some budgets need no review date sets `budget_expiry = "optional"` in the config: a budget may then leave `expires` out, and a date that is there is still enforced.

`detproof check --base-ref <ref>` prints each such budget that was added or changed, beside the waivers ([ci.md](ci.md)).

## The regex lint gate

detproof runs a rule with Python's `re`. Elasticsearch (Lucene), Splunk (PCRE), Microsoft Sentinel (KQL) and the Go-based backends (RE2) each read a regular expression in their own way. A pattern that Python accepts can fail to convert for another backend, or convert to a query that matches something else. So the gate reads each `|re` value of each rule file and accepts only the constructs that all of these engines read in the same way.

| Check | Fails when |
| --- | --- |
| `loads` | The rule file is not YAML. |
| `portable` | A `re` value uses a construct outside the portable subset (below), is longer than 1000 characters, is no text, or has a sub-modifier other than `i` and `s`. |
| `compiles` | A pattern does not compile with Python `re`, or with RE2 when the module `google-re2` is installed. |

The portable subset:

| Allowed | Write it as |
| --- | --- |
| Literal characters, and a backslash before a punctuation character | `\.` `\(` `\"` `\#` `\@` `\&` `\~` `\{` `\}` `\]` |
| Any character | `.` |
| Anchors, only at the edges | `^` as the first character, `$` as the last |
| Greedy quantifiers | `*` `+` `?` `{n}` `{n,}` `{n,m}`, with n and m of 1000 or less |
| Classes with ranges | `[a-z0-9]` `[^/]` |
| Alternatives and plain groups | `(a|b)` |
| White space and its opposite | `\s` `\S` |
| Sub-modifiers | `|re|i` (ignore case), `|re|s` (`.` matches a line break) |

| Refused | Write in its place |
| --- | --- |
| Each `(?` group: lookahead, lookbehind, `(?:`, named groups, inline flags such as `(?i)` | A plain `( )` group, or the `i` or `s` sub-modifier |
| `\d` `\D` `\w` `\W` | `[0-9]` `[^0-9]` `[A-Za-z0-9_]` `[^A-Za-z0-9_]`. Python and KQL read the shorthand as a Unicode class. |
| `\b` `\B` `\A` `\Z` and backreferences such as `\1` | No portable form. Use a class for the character before or after. |
| `\n` `\t` `\x41` `\u00e9` `\p{L}` and each other backslash before a letter or digit | `\s` or `\S`, or the character itself |
| Lazy and possessive quantifiers: `*?` `+?` `*+` | A greedy quantifier with a narrower class, for example `[^/]*` |
| A bare `"` `#` `@` `&` `~` | `\"` `\#` `\@` `\&` `\~`. They are operators in Lucene. |
| A bare `<` `>`, and `\<` `\>` | `[<]` `[>]`. `\<` is a word boundary in KQL. |
| A bare `{` `}` `]` | `\{` `\}` `\]` |
| In a class: `[`, a `-` first or last, `&&` `--` `~~` `||` | `\[` `\-`, and no set operators |
| A raw tab or line break in the pattern | `\s` |
| `^` or `$` that is not at the edge, and the `m` sub-modifier | Lucene has no anchors, so a backend can translate only the edge anchors. |

A failure names the item, the construct and its place in the pattern:

```text
FAIL  rules/my_rule.yml: 1 problem(s) in 1 `re` value(s)
      FAIL portable: detection.selection.CommandLine|re: shorthand \d (write [0-9]: Python and KQL read \d as any Unicode digit) at offset 19: ...tc -name id_\d+...
```

The lint cannot remove each difference. Lucene matches a pattern against the whole value, and the other engines search in the value. `.` and `\s` do not match the same characters in each engine. Write a pattern that gives the same result in both readings, for example with `.*` at each open end.

The gate also compiles each pattern with RE2 when the Python module `google-re2` is installed. Set `require_re2 = true` in the config to make a missing module an error ([ci.md](ci.md)).

### The score snapshot

With `benign_scores = "<file>"` in the config, the gate keeps a committed record of each rule's hits ([ci.md](ci.md)). `detproof scores --write` writes the file, and `detproof scores` prints it.

```json
{
  "schema": 1,
  "slices": {
    "aws-console-day": {"records": 8, "sha256": "<64 hex digits>", "logsource": {"product": "aws", "service": "cloudtrail"}}
  },
  "rules": {
    "rules/my_rule.yml": {"records": 8, "hits": 0, "rate_per_10k": 0.0, "slices": {"aws-console-day": 0}}
  }
}
```

- For a slice: the count of its records, a sha256 digest of its records (it does not depend on the layout of the file), and its log source.
- For a rule: the records that it was run on, its hits, the hits for each 10,000 records, and the hits on each slice that has its log source. A rule that no slice reads has `"scored": false`.

The file is stale when a rule, a slice or a count differs. The failure lists what differs:

```text
FAIL  benign/scores.json: the benign score snapshot is stale: it does not match the rules and the corpus as they are. Run `detproof scores --write` and commit the file, so that the change shows in review
        slice aws-console-day: its records or its log source changed
        rules/my_rule.yml: 2 hit(s) now, 0 hit(s) in the snapshot
```

The snapshot does not replace the budget. The budget says how much noise is accepted. The snapshot makes each change of the noise show in review, also a change inside the budget.

### A rule that got noisier

`detproof check --base-ref <ref>` compares the hits of each rule with the snapshot at the ref. A rule that both hold with a score, and that raises more hits now, fails the check `noisier`:

```text
== benign scores (compared with origin/main)
FAIL  rules/my_rule.yml: 2 hit(s) on the benign corpus, 0 on origin/main: the rule got noisier. Narrow the rule, or add an allowlist for activity that is known to be normal. Only if this noise is accepted may a human add or update the `budget` of the rule in `rules/my_rule.proof.yml` (its `max_hits`, `why`, `owner` or `expires`) in this change: that records who accepted it
FAILED: 1 rule(s) raise more hits than on origin/main.
```

The rule fails also when its hits are inside its budget: the budget was accepted for the noise of that time. The rule passes when its budget was added or changed compared with the ref, because a person then accepted the new noise in the same change. The run lists it as `NOISIER ... (accepted)`, and the report of waivers and budgets shows the changed budget to the reviewer.

Not checked: a rule that is new, a rule that the base did not score, and a run without `--base-ref`. For those the budget alone decides. A rule that got quieter is listed as `QUIETER`.

`benign_noisier = "report"` in the config makes the comparison a list that fails nothing.

## The variants gate

The other gates run a rule in one way: pySigma's SQLite backend on the table of the oracle ([semantics.md](semantics.md)). That fixes four things that each log store and search product decides in its own way: the JSON text of a list, a list as one value, the letter case of `LIKE`, and the dialect of a regular expression. The gate runs each rule again on the same records, once for each variant, and compares the hits with the default run.

| Variant | How the run differs |
| --- | --- |
| `compact` | A list is JSON text without blanks, key order kept. The default text has a blank after each `,` and `:`. |
| `sorted` | As `compact`, with the keys of each object sorted. |
| `multi` | A list field has one value for each element (a scalar as it is, an object as its JSON text). An item holds when it holds on one value; `not item` holds when no value matches. An empty list has no value. |
| `cs_like` | `LIKE` does not fold letter case, so `contains`, `startswith`, `endswith` and a wildcard value are case-sensitive. |
| `re2` | RE2's search in place of Python's for `re`. Without the module `google-re2` the variant does not run and the gate says `NOT RUN`; `require_re2 = true` in the config makes that a failure. |

The records are each case of the cases sidecar and each attack and benign file of the evidence entries (an **event set** each), from their raw records.

| Check | Fails when |
| --- | --- |
| `loads` | The rule, its cases sidecar or an evidence file cannot be read. |
| `difference` | An event set gives other hits under a variant, and no entry lists the difference. `loss`: a record that fires by default does not fire. `gain`: a record that is quiet by default fires. |
| `check` | A variant cannot judge an event set. `multi` does not cover a correlation rule on records with a list, or an item that negates inside itself (`neq`) on a list. |
| `expected` | An entry of `expected_differences` does not hold (below). |
| `in_force` | A variant does not change what it must change on this machine (below). No rule is checked then. |
| `weakened` | Warning only: a near-miss or filtered case stays quiet under a variant, but the item that it declares in `breaks` is no longer one flip from a hit there. |

### Expected differences

A difference that the rule cannot remove is a human decision. The entry lives in the rule's proof sidecar, and the failure prints it ready to copy:

```yaml
expected_differences:
  - variant: multi
    source: case                 # or evidence
    name: admin-login            # the case, or the evidence file as the gate prints it
    fault: loss
    lost: [[0]]                  # the hits that the variant loses: lists of record numbers
    gained: []
    items: [selection.user.groups]
    reason: LIST_TEXT
    why: The rule reads the order of two elements, which only the text of the list holds.
    owner: detection-team
    defect: "issue 12"           # optional: where the correction is tracked
```

`defect` is optional. Use it when the rule will be corrected later and the work has a place: an issue number, a link, or the id of an entry in your own list of defects. The gate prints the value beside the entry and does not judge it. `--base-ref` reports an entry that gains or changes it as changed.

| Reason | Variant | Meaning |
| --- | --- | --- |
| `KEY_ORDER` | `sorted` | The item reads a list as JSON text and needs the key order of the record. The gate refuses it when the same event set differs as `compact` text too. |
| `LIKE_CASE` | `cs_like` | The item is a `LIKE` test and needs the letter case to be folded. |
| `LIST_TEXT` | `multi` | The item reads a field that is a list, and needs its text. |

`compact` and `re2` have no reason: correct such a difference in the rule. An entry fails when the run shows no such difference (stale: delete it), when its fault, hits or items are not those of the run, when its reason belongs to another variant, when its `why` or `owner` still starts with `TODO`, and when a second entry names the same event set and variant. `detproof check --base-ref` lists each entry that was added or changed, beside the waivers.

### In force

Before a rule runs, the gate proves that each variant works on this machine. A table of small **probes** (one detection, one record, and the answer by default and under each variant) is run, and each variant must give its declared answers, one of which differs from the default. A variant that changes nothing would pass every rule; the gate then fails with the check `in_force` and names the variant.

## The null safety gate

`null_safety = true` in `[gates]` (on when left out). The other gates read `not` as Sigma does: a record without the field of a filter does not match the filter, so `selection and not filter` fires on it. A backend with SQL semantics (ES|QL and other SQL backends) uses three-valued logic: a test on a missing field is NULL, `NOT NULL` is NULL, and the search keeps only true. There the same condition drops each record that lacks the field.

The gate runs each rule two times on each event set (each case of the cases sidecar, each attack and benign file of the evidence entries): as the other gates run it, and compiled without the null-safe wrapper of the backend, on a table where a regular expression on a missing field is NULL. The hits must be the same.

| Check | Fails when |
| --- | --- |
| `loads` | The rule, its cases sidecar or an evidence file cannot be read. |
| `no_records` | The rule has no case and no evidence file: nothing shows that it is null-safe. |
| `lost` | An event set gives other hits in three-valued logic. The lines name each lost record and each negation whose operand is NULL on it: a `not`, or an item that negates inside itself (`neq`), with the items that are NULL and the fields they read. For a correlation the lines name the base rule and the record. |
| `structure` | A null guard or a null-safe copy is not a correct one (below). This check does not need a record. |
| `field_case` | The rule reads a field that a record carries in another letter case. SQLite matches column names without regard to case, so each gate reads the field, but Lucene, Splunk and ES\|QL do not. For a correlation this covers the group-by fields, the counted field and the time too. |
| `check` | An event set cannot be judged. |

**The two null-safe forms.** Each has the same verdict as the plain `not` in Sigma's logic.

A *guard*, for a filter whose every map reads the field that a record can lack: join the `not` with a block that the field is absent.

```yaml
sel_no_dry_run:
  dryRun: null
condition: selection and (sel_no_dry_run or not filter_dry_run)
```

`not` may also take several such filters: `not (filter_a or filter_b)` or `not 1 of filter_*`.

A *copy*, for a filter whose maps read different fields: repeat each map as a block of its own, and read each one only where its field is present.

```yaml
condition: selection and not (filter and
    ((filter_uri and not sel_no_uri) or
     (filter_body and not sel_no_body)))
```

**`structure` failures.** A guard on a near spelling of a field that the filter reads (another letter case, or a typing error: the guard is then true on each record); a guard on a field that only some maps of its filter read (it changes the rule); a guard on several fields whose filter tests values (it holds only where all the fields are absent); a copy that does not repeat the maps of its filter exactly, or that tests a field that no guard of its term covers. If the gate reads a real selection as a broken guard, write `sel_no_x or not filter` as `not (filter and not sel_no_x)`: it means the same and is not read as a guard.

Three-valued logic can only lose hits. A hit that only the three-valued run has is reported as an internal error.

Limit: the gate proves null safety on the records that the cases and the evidence files hold. A filter on a field that each positive record carries is never tested without the field. When a record of the log source can lack the field, add a positive case without it.

The gate lists those fields. For a rule that passes (a correlation is left out), it takes each record that fires in a positive case or an attack file, and removes one field at a time that a filter item or a negating item (`neq`) reads. A field gets a `note untested` line when a record without it still fires in two-valued logic and is lost in three-valued logic. The outcome can depend on the other fields of the record, so a field can be listed also when another positive record lacks it. A note is information: it does not fail the run, it does not change `PASS`, and it is not in the report files. `null_safety_untested = "off"` in the config turns the list off. There is no list of exceptions for this gate: a team whose products all use Sigma's meaning turns the gate off.
