# Run detproof in CI

## The project config

Put a `detproof.toml` at the root of the repository that holds the rules. Schema: [`config.schema.json`](../src/detproof/schemas/config.schema.json). Each path is relative to the config file.

```toml
rules = ["rules/**/*.yml"]      # glob patterns of the Sigma rule files

surface_fields = ["action"]     # optional: more surface fields for the sufficiency gate

[gates]
cases = true                    # a gate that is left out is on when this version has it
sufficiency = true
evidence = true                 # checks each rule whose proof sidecar names evidence
```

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

## Path filters

`detproof paths` prints each file the gates read, relative to the config file: the config, the rule files and their sidecars. Use it to decide in a workflow whether a change needs the check, in place of a path list kept by hand.
