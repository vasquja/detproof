# Definition of done

A rule is done when each gate passes. A gate is a check that a machine runs; none of them asks a person whether the rule looks right.

| Gate | What it proves | Status |
| --- | --- | --- |
| `cases` | Each case of the rule's sidecar holds: a positive fires, and a negative is the kind of negative it declares. | Works |
| `sufficiency` | The cases would catch a plausible wrong rule: there is a positive, and a verified negative breaks a discriminating item or a filter. | Works |
| `evidence` | The rule fires on recorded telemetry of its own emulation and stays quiet on a hard benign baseline. | Works |
| `benign` | The rule's hits on a benign corpus stay within its budget. | Works |
| `regex_lint` | Every `re` value stays in a portable regex subset. | Planned |

## The sufficiency gate

The commonest wrong rule is the right rule with its argument deleted. A rule for "a raw socket is opened" that lost its `a0` item fires on every `socket()` call, and it still passes a test that only checks an unrelated event. So the gate asks for a negative that such a rule would fail.

| Check | Fails when |
| --- | --- |
| `loads` | The rule does not compile, or a detection item does not compile on its own. |
| `positive` | The sidecar has no positive case that passes, and no evidence entry has an attack file that the rule fires on. |
| `cases` | A line of the sidecar is no case, or a case fails. |
| `negatives` | No verified negative breaks a discriminating item or a filter (below). |
| `thin` | Warning only: the negatives exercise under half the items that the median rule of the same logsource product exercises, or they break only filters. |

A **verified negative** is a `near-miss` or `filtered` case that passes. The cases gate has checked that it is one item flip from firing, on the item it declares. A record of a benign evidence file that the gate grades near-miss or filtered is a verified negative too.

A **surface field** names the kind of a log record or its generic outcome: `syscall`, `verb`, `eventName`. A **discriminating item** is a selection item on any other field: an argument, a provenance field, a policy pattern. A negative that breaks only a surface field does not count, because the rule with its argument deleted rejects that record too. The built-in list covers auditd, Kubernetes audit, CloudTrail, GCP audit logs and Azure. Add fields of your own logs with `surface_fields` in `detproof.toml`.

For a **correlation rule** the check runs on each base rule. A negative counts for a base only when one event misses that base by one discriminating item and sits in the right group and window. A set that only drops a base's event, or moves events out of the window, does not count for the base.

### Waivers

[waivers.md](waivers.md) explains waivers from the start, with an example. In short: two shapes of rule cannot pass `negatives`, and a person may waive each in the rule's proof sidecar ([sidecars.md](sidecars.md)):

- `chokepoint`: every positive item reads a surface field, and the record kind itself is the technique. The rule still needs a verified negative.
- `presence`: the rule has one positive item and no filter, so no one-flip negative exists.

A waiver is a human decision, and it is temporary. Each waiver names:

- an `owner`: the person or team that approved it;
- a `reason`;
- an `expires` date: the last day (UTC) on which it holds. From the next day the rule fails until the owner reviews it and sets a new date. In the last 14 days the gate gives a warning;
- the `digest` of the rule that the person approved. When the rule's detection changes, the waiver stops excusing it and the failure prints the new digest.

A waiver sits in the same diff as its rule, so a change can add one. Two controls make that visible:

- `detproof check --base-ref <ref>` prints each waiver that was added or changed compared with a ref of git, and in GitHub Actions it puts a warning annotation on the file ([ci.md](ci.md)). This is a report: it fails nothing.
- For a hard control, make a person or team the code owner of the proof sidecars and require their review ([ci.md](ci.md)). Then no waiver merges without them.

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
| `budget` | The rule raises more hits than `max_hits` (0 with no budget). In `shadow` mode this is a warning. |

A slice has a rule's log source when the product and the service are the same. The category decides only when neither names a service.

The run fails before any rule is scored when the corpus cannot be trusted: the folder holds no slice, two slices share an id, a records file is missing or cannot be read, or a slice holds no record.

A failure prints up to three of the hits, each with its slice and record number:

```text
FAIL  rules/my_rule.yml: 1 hit(s) on 8 record(s) of 1 slice(s), budget 0
      FAIL budget: 1 hit(s) on 8 benign record(s), over its budget of 0. Read the hits below: narrow the rule or add an allowlist for activity that is known to be normal. [...]
        slice aws-console-day, record(s) #6: eventTime='2026-01-06T11:05:00Z', ...
```

A budget above zero and a budget in `shadow` mode need a `why`. Do not edit the corpus to silence a rule.
