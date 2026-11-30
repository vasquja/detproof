# Definition of done

A rule is done when each gate passes. A gate is a check that a machine runs; none of them asks a person whether the rule looks right.

| Gate | What it proves | Status |
| --- | --- | --- |
| `cases` | Each case of the rule's sidecar holds: a positive fires, and a negative is the kind of negative it declares. | Works |
| `sufficiency` | The cases would catch a plausible wrong rule: there is a positive, and a verified negative breaks a discriminating item or a filter. | Works |
| `evidence` | The rule fires on recorded telemetry of its own emulation and stays quiet on a hard benign baseline. | Works |
| `benign` | The rule's hits on a benign corpus stay within its budget. | Planned |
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

Two shapes of rule cannot pass `negatives`, and a person may waive each in the rule's proof sidecar ([sidecars.md](sidecars.md)):

- `chokepoint`: every positive item reads a surface field, and the record kind itself is the technique. The rule still needs a verified negative.
- `presence`: the rule has one positive item and no filter, so no one-flip negative exists.

A waiver holds the digest of the rule that the person approved. When the rule's detection changes, the waiver stops excusing it and the failure prints the new digest. Protect the proof sidecars with your review rules (for example CODEOWNERS): a waiver is a human decision.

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
