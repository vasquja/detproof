# Run detproof in CI

## The project config

Put a `detproof.toml` at the root of the repository that holds the rules. Schema: [`config.schema.json`](../src/detproof/schemas/config.schema.json). Each path is relative to the config file.

```toml
rules = ["rules/**/*.yml"]      # glob patterns of the Sigma rule files

benign_corpus = "benign"        # optional: the folder of benign slices; turns the benign gate on
benign_scores = "benign/scores.json"   # optional: the committed score snapshot (needs benign_corpus)
benign_noisier = "fail"         # optional: "report" only lists a rule that got noisier than the base
sufficiency_ratchet = "fail"    # optional: "report" only lists a rule that has less proof than the base
retired_rules = []              # optional: rules removed on purpose, each with `rule`, `owner`, `reason`
change_proof = "fail"           # optional: "report" only lists a change to a rule that no test proves
null_safety_untested = "list"   # optional: "off" hides the notes on filter fields whose absence no record tests
surface_fields = ["action"]     # optional: more surface fields for the sufficiency gate
emulation_names = ["demo-"]     # optional: how your emulations name their objects (the rename test)
environment_constants = ["123456789012"]   # optional: ids of the environment of your test data
budget_expiry = "required"      # optional: "optional" lets a budget leave its `expires` date out

[gates]
cases = true                    # a gate that is left out is on when this version has it
sufficiency = true
evidence = true                 # checks each rule whose proof sidecar names evidence
regex_lint = true               # checks each `|re` value of each rule
variants = true                 # runs each rule again with the records stored or matched in another way
null_safety = true              # runs each rule again with SQL's meaning of a missing field
```

The regex lint gate also compiles each pattern with RE2 when the Python module `google-re2` is installed (`pip install "detproof[re2]"`). The variants gate runs its `re2` variant only with that module. To make a missing module an error for both gates, put `require_re2 = true` at the top of the config, above `[gates]`.

`detproof check` reads the config, finds the rule files and the sidecars beside them ([sidecars.md](sidecars.md)), and runs each gate that is on.

| Exit code | Meaning |
| --- | --- |
| 0 | Each gate that is on passes. |
| 1 | A gate fails, or a sidecar has no rule file beside it. |
| 2 | The project cannot be loaded. The message names the file and the problem. |

The check refuses a project that could pass by accident:

- a `rules` pattern that matches no rule file (a typo would otherwise check nothing);
- a gate that is set to `true` and that this version does not implement;
- a sidecar whose rule file was renamed or removed;
- a `rules` pattern that leaves the directory of the config file.

A file whose name starts with a dot is never matched as a rule.

## GitHub Actions

```yaml
jobs:
  detproof:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: vasquja/detproof/action@main
        with:
          config: detproof.toml
```

## Waivers and budgets in review

A waiver excuses a rule from a check, and a budget accepts noise of a rule on the benign corpus. Both are decisions of a person, and both live in the rule's proof sidecar ([definition-of-done.md](definition-of-done.md)). To see each waiver and each budget that a change adds or alters, give `detproof check` the base of the change:

```bash
detproof check --base-ref origin/main
```

```text
== waivers and budgets (compared with origin/main)
ADDED   rules/my_rule.proof.yml: chokepoint waiver, owner detection-team, expires 2027-06-30: The record kind itself is the technique, because ...
CHANGED rules/other_rule.proof.yml: budget, 2 hit(s) accepted, owner detection-team, expires 2027-12-31 (max_hits changed): The nightly backup job reads this secret.
1 waiver(s) added or changed: a waiver is a human decision, so a person approves each one in review.
1 budget(s) added or changed: accepted noise is a human decision, so a person approves each one in review.
```

A budget of zero is not listed: it accepts nothing.

When the config names a score snapshot (`benign_scores`), the same run compares the hits of each rule with the snapshot at the base. This part can fail the check:

```text
== benign scores (compared with origin/main)
FAIL  rules/other_rule.yml: 2 hit(s) on the benign corpus, 0 on origin/main: the rule got noisier. [...]
FAILED: 1 rule(s) raise more hits than on origin/main.
```

A rule that got noisier fails, also inside its budget, until the rule is corrected or a person adds or updates its budget in the same change ([definition-of-done.md](definition-of-done.md)). A rule that is new, or that the base did not score, is not compared: its budget governs it. In GitHub Actions each noisier rule gets an annotation on its file. Set `benign_noisier = "report"` to get a list that fails nothing.

The same run holds the sufficiency ratchet. It compares the proof of each rule with the same rule at the base, and it can fail the check too:

```text
== sufficiency ratchet (compared with origin/main)
FAIL  rules/my_rule.yml: case(s) gone: login-with-mfa; verified negatives 3 -> 2 (gone: case:login-with-mfa)
FAILED: 1 rule(s) have less proof than on origin/main. [...]
```

A rule fails when a case or a verified negative is gone or changed, when an item lost its last negative, when fewer positives pass, when its log source changed, or when the rule file is gone ([definition-of-done.md](definition-of-done.md)). New cases and new rules pass. The ratchet reads the files of the base from git and runs the sufficiency gate on them, so it needs no file from an earlier run. In GitHub Actions each such rule gets an annotation. When a decrease is right, a person accepts it in the same change, with an owner and a reason: an entry of `accepted_decreases` in the proof sidecar, or of `retired_rules` in the config for a rule that is gone. The run then prints it as `ACCEPTED`. Set `sufficiency_ratchet = "report"` to get a list that fails nothing.

The run also holds the change proof. It finds each change to the logic of a rule and checks that a test proves it:

```text
== change proof (compared with origin/main)
ok    rules/my_rule.yml: flt-value:filter_tools.Image="nc": proven by the filtered case 'nc-by-admin'
FAIL  rules/other_rule.yml: change not proven: sel-item:selection.CommandLine. [...]
FAILED: 1 rule(s) have a change that no test proves.
```

A change fails when no case, evidence file or corpus record judges the rule and the rule without the change differently, by default or under one variant of the variants gate ([concepts.md](concepts.md) explains it with an example). The way to green is the missing test. When no test can exist, a person accepts the change with an entry of `accepted_changes` in the proof sidecar. Set `change_proof = "report"` to get a list that fails nothing. In the reports this check has the gate name `change_proof`.

The lists of waivers and budgets fail nothing. A ref that git cannot read gives exit code 2.

The action does this for each pull request: it fetches the base branch, compares with it, and annotates the file of each such waiver, budget and rule. Set the input `base-ref` to another ref that the checkout holds, or to `none` to leave the comparison out.

### A hard control: CODEOWNERS

The report shows a new waiver; it does not stop one. A team that wants a named approver for each waiver adds a `CODEOWNERS` file and turns on "Require review from Code Owners" in the branch protection or ruleset of the default branch:

```text
# .github/CODEOWNERS
*.proof.yml   @your-org/detection-leads
```

The proof sidecar also holds the evidence entries and the budget of a rule, so the code owners then review those changes too.

## Reports for other tools

The text that `detproof check` prints is for a person. For a tool, the check can also write the same results to a file:

```bash
detproof check --report-json detproof.json --report-junit detproof.xml --report-sarif detproof.sarif
```

| Option | Format | Use it for |
| --- | --- | --- |
| `--report-json FILE` | One JSON document | Your own scripts and dashboards. |
| `--report-junit FILE` | JUnit XML | The test view of a CI system (GitLab, Jenkins, Azure Pipelines and others). One test suite for each gate, one test case for each rule. |
| `--report-sarif FILE` | SARIF 2.1.0 | Code scanning. GitHub shows each failure and each warning on the rule file in the pull request. |

A report changes nothing else: the text and the exit code stay the same. A report that cannot be written gives exit code 2.

Each format holds one **result** for each gate and each rule file:

```json
{
  "gate": "regex_lint",
  "file": "rules/my_rule.yml",
  "status": "fail",
  "findings": [
    {"level": "fail", "check": "portable", "message": "detection.selection.CommandLine|re: shorthand \\d ..."}
  ]
}
```

- `status` is `pass`, `warn`, `fail`, or `skip`. `skip` says that the gate had nothing to check for this file, for example a rule that names no evidence.
- `file` is relative to the config file. In SARIF it is relative to the top of the git repository, as code scanning needs.
- A problem of the project itself has the gate `project`, and a problem of the benign corpus is a result on the config file.

The top of the JSON document says how the run ended:

```json
{
  "schema": 1,
  "detproof": "0.0.1",
  "passed": false,
  "gates": {"cases": "passed", "sufficiency": "passed", "evidence": "passed", "benign": "passed", "regex_lint": "failed"},
  "gates_not_run": [],
  "failed": ["regex_lint"],
  "counts": {"pass": 4, "warn": 0, "fail": 1, "skip": 0},
  "results": []
}
```

`schema` changes when a field is removed or changes its meaning. New fields can come without a change of `schema`.

With the action, name the files in its inputs. This workflow sends the SARIF report to code scanning, also when the check fails:

```yaml
jobs:
  detproof:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write
    steps:
      - uses: actions/checkout@v4
      - uses: vasquja/detproof/action@main
        with:
          sarif-file: detproof.sarif
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: detproof.sarif
```

The inputs `junit-file` and `json-file` do the same for the other formats.

## Path filters

`detproof paths` prints each file the gates read, relative to the config file: the config, the rule files, their sidecars, the evidence files, the benign corpus and the score snapshot. Use it to decide in a workflow whether a change needs the check, in place of a path list kept by hand.
