# Definition of done

A rule is done when each gate passes. A gate is a check that a machine runs; none of them asks a person whether the rule looks right.

| Gate | What it proves | Status |
| --- | --- | --- |
| `cases` | Each case of the rule's sidecar holds: a positive fires, and a negative is the kind of negative it declares. | Works |
| `sufficiency` | The cases would catch a plausible wrong rule: there is a positive, and a verified negative breaks a discriminating item or a filter. | Works |
| `evidence` | The rule fires on recorded telemetry of its own emulation and stays quiet on a hard benign baseline. | Planned |
| `benign` | The rule's hits on a benign corpus stay within its budget. | Planned |
| `regex_lint` | Every `re` value stays in a portable regex subset. | Planned |

## The sufficiency gate

The commonest wrong rule is the right rule with its argument deleted. A rule for "a raw socket is opened" that lost its `a0` item fires on every `socket()` call, and it still passes a test that only checks an unrelated event. So the gate asks for a negative that such a rule would fail.

| Check | Fails when |
| --- | --- |
| `loads` | The rule does not compile, or a detection item does not compile on its own. |
| `positive` | The sidecar has no positive case that passes. |
| `cases` | A line of the sidecar is no case, or a case fails. |
| `negatives` | No verified negative breaks a discriminating item or a filter (below). |
| `thin` | Warning only: the negatives exercise under half the items that the median rule of the same logsource product exercises, or they break only filters. |

A **verified negative** is a `near-miss` or `filtered` case that passes. The cases gate has checked that it is one item flip from firing, on the item it declares.

A **surface field** names the kind of a log record or its generic outcome: `syscall`, `verb`, `eventName`. A **discriminating item** is a selection item on any other field: an argument, a provenance field, a policy pattern. A negative that breaks only a surface field does not count, because the rule with its argument deleted rejects that record too. The built-in list covers auditd, Kubernetes audit, CloudTrail, GCP audit logs and Azure. Add fields of your own logs with `surface_fields` in `detproof.toml`.

For a **correlation rule** the check runs on each base rule. A negative counts for a base only when one event misses that base by one discriminating item and sits in the right group and window. A set that only drops a base's event, or moves events out of the window, does not count for the base.

### Waivers

Two shapes of rule cannot pass `negatives`, and a person may waive each in the rule's proof sidecar ([sidecars.md](sidecars.md)):

- `chokepoint`: every positive item reads a surface field, and the record kind itself is the technique. The rule still needs a verified negative.
- `presence`: the rule has one positive item and no filter, so no one-flip negative exists.

A waiver holds the digest of the rule that the person approved. When the rule's detection changes, the waiver stops excusing it and the failure prints the new digest. Protect the proof sidecars with your review rules (for example CODEOWNERS): a waiver is a human decision.
