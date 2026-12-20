# Sidecars

Everything that proves a rule lives beside the rule file `<stem>.yml`.

## `<stem>.cases.jsonl`

One JSON object on each line: a small event set and what the rule must do with it. Schema: [`cases.schema.json`](../src/detproof/schemas/cases.schema.json). Example: [`examples/cloud-minimal/rules/`](../examples/cloud-minimal/rules/).

| Field | Meaning |
| --- | --- |
| `name` | Unique within the file. |
| `kind` | `positive`, `near-miss`, `filtered`, `confounder` or `benign` (below). |
| `why` | One line: what the case proves. |
| `events` | The events, as the log source writes them. Nested JSON is flattened to dotted field names. |
| `breaks` | `near-miss` and `filtered` only: the condition atoms the case is built to flip. |
| `source` | Optional provenance note: `synthetic: ...` or `recorded: ...`. |

| Kind | The gate checks that |
| --- | --- |
| `positive` | The rule fires. |
| `near-miss` | The rule does not fire, some selection item holds, and flipping each atom in `breaks` alone would fire the rule. |
| `filtered` | The rule does not fire, and flipping one `not` (filter) item alone would fire it: an allowlisted look-alike. |
| `confounder` | The rule does not fire, and some positive item holds (the case is not trivial). |
| `benign` | The rule does not fire. Any shape. |

An atom is one detection item, named `<block>.<field>`. `detproof cases --atoms RULE.yml` lists the atoms of a rule. For a correlation rule the atoms are `base:<ref>`, `group-by`, `timespan`, `order` and `threshold`.

The gate computes the grade of each case itself. A case that declares `near-miss` on an atom fails unless that single flip really fires the compiled rule, so an unrelated event cannot pass as a near-miss.

```bash
detproof cases rules/*.yml            # run the cases of each rule
detproof cases --explain RULE.yml     # print the item-by-item table of each case
```

## `<stem>.proof.yml`

Schema: [`proof.schema.json`](../src/detproof/schemas/proof.schema.json). `detproof check` refuses a proof sidecar that does not fit the schema.

```yaml
evidence:
  - attack: ../evidence/my_rule/attack.json   # relative to the proof sidecar
    benign: ../evidence/my_rule/benign.json   # the control: must hold a hard record
    marker:                                   # optional: what marks the emulation's records
      value: demo-role
      fields: [userIdentity.arn]
waivers:
  - check: chokepoint        # or: presence
    owner: detection-team    # who approved it, and reviews it when it expires
    reason: The record kind itself is the technique, because ...
    expires: 2027-06-30      # the last day (UTC) on which the waiver holds
    digest: 0f3c...          # 64 hex digits: the gate prints the digest to write
    base: toy_open           # chokepoint only: one base of a correlation rule
```

Each waiver needs `check`, `owner`, `reason`, `expires` and `digest`, and a `naming` waiver also needs `keep`. Write the digest in quotes. [waivers.md](waivers.md) explains what a waiver is and when to use one.

The sufficiency gate reads `waivers`, and the evidence gate reads `evidence` ([definition-of-done.md](definition-of-done.md)). The benign gate reads `budget`. The field `defects` is a draft that no gate reads yet.

```yaml
budget:
  max_hits: 2          # the most hits on the benign corpus that are accepted (default 0)
  mode: enforce        # or shadow: over the budget is a warning only
  why: The nightly backup job reads this secret, and that is expected.
  owner: detection-team   # who accepted this noise
  expires: 2027-12-31     # the last day (UTC) on which the budget holds
  # unscored: No benign records of this log source exist yet.
```

A budget above zero and a budget in `shadow` mode need a `why`. `unscored` is the reason why no slice of the corpus has the rule's log source; without it such a rule fails.

A budget that accepts something (`max_hits` above zero, `shadow` mode, or `unscored`) also needs an `owner` and an `expires` date. After the date the rule is judged as a rule with no budget, until the owner reviews the budget and sets a new date. A date 6 to 12 months away is usual. With `budget_expiry = "optional"` in the config ([ci.md](ci.md)) a budget may leave `expires` out. A budget of zero in `enforce` mode needs neither field.

```yaml
accepted_decreases:
  - owner: detection-team
    reason: The case tested a field that the platform no longer writes.
    digest: "3f2a9c41d07b6e58"   # 16 hex digits: the ratchet prints the digest to write
```

`accepted_decreases` is for the sufficiency ratchet of `detproof check --base-ref`: each entry accepts one exact loss of proof of the rule ([definition-of-done.md](definition-of-done.md)). Each entry needs `owner`, `reason` and `digest`.

`accepted_changes` has the same three fields. It is for the change proof: each entry accepts one exact set of changes to the logic of the rule that no test can prove.

`expected_differences` is for the variants gate: each entry lists one difference under a representation variant that a person accepted, with `variant`, `source`, `name`, `fault`, `lost`, `gained`, `items`, `reason`, `why` and `owner`, and optionally `defect` (where the correction of the rule is tracked: an issue number, a link, an id of your list of defects). The gate prints the entry to copy ([definition-of-done.md](definition-of-done.md)).

## The benign corpus: `<name>.slice.yml`

The folder that `benign_corpus` names in the config holds slices, at any depth. Schema: [`slice.schema.json`](../src/detproof/schemas/slice.schema.json). Example: [`examples/cloud-minimal/benign/`](../examples/cloud-minimal/benign/).

| Field | Meaning |
| --- | --- |
| `id` | Unique within the corpus. |
| `logsource` | The Sigma logsource of the records: `product`, and `service` or `category`. |
| `records` | The file of records beside the descriptor: a JSON array, JSON lines, or a log envelope. |
| `description` | Optional: what activity the slice represents and where it comes from. |
