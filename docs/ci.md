# Run detproof in CI

## The project config

Put a `detproof.toml` at the root of the repository that holds the rules. Schema: [`config.schema.json`](../src/detproof/schemas/config.schema.json). Each path is relative to the config file.

```toml
rules = ["rules/**/*.yml"]      # glob patterns of the Sigma rule files

benign_corpus = "benign"        # optional: the folder of benign slices; turns the benign gate on
surface_fields = ["action"]     # optional: more surface fields for the sufficiency gate
budget_expiry = "required"      # optional: "optional" lets a budget leave its `expires` date out

[gates]
cases = true                    # a gate that is left out is on when this version has it
sufficiency = true
evidence = true                 # checks each rule whose proof sidecar names evidence
regex_lint = true               # checks each `|re` value of each rule
```

The regex lint gate also compiles each pattern with RE2 when the Python module `google-re2` is installed (`pip install "detproof[re2]"`). To make a missing module an error, put `require_re2 = true` at the top of the config, above `[gates]`.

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

The report fails nothing. A ref that git cannot read gives exit code 2.

The action does this for each pull request: it fetches the base branch, compares with it, and annotates the file of each such waiver and budget. Set the input `base-ref` to another ref that the checkout holds, or to `none` to leave the comparison out.

### A hard control: CODEOWNERS

The report shows a new waiver; it does not stop one. A team that wants a named approver for each waiver adds a `CODEOWNERS` file and turns on "Require review from Code Owners" in the branch protection or ruleset of the default branch:

```text
# .github/CODEOWNERS
*.proof.yml   @your-org/detection-leads
```

The proof sidecar also holds the evidence entries and the budget of a rule, so the code owners then review those changes too.

## Path filters

`detproof paths` prints each file the gates read, relative to the config file: the config, the rule files, their sidecars, the evidence files and the benign corpus. Use it to decide in a workflow whether a change needs the check, in place of a path list kept by hand.
