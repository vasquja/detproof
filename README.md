# detproof

Prove Sigma detections in CI. A rule is done only when the checks show that it:

1. **Fires** on telemetry from its own emulation, not on any matching event.
2. **Stays quiet** on its controls: a benign baseline that differs from the attack only in the field that matters.
3. **Has sufficient checks:** a positive case and at least one near-miss that breaks exactly one required item. A change must not take such proof away from a rule (the ratchet), and each change to a rule's logic needs a test that proves it (the change proof).
4. **Stays within its benign budget** on a benign corpus.
5. **Lints clean:** every `|re` value stays in a portable regex subset.
6. **Holds in each representation:** the same hits when a list is stored, or a value is matched, in another way.
7. **Is null-safe:** the same hits on a product that treats a missing field as SQL does.

Rules are evaluated by a real Sigma backend (pySigma's SQLite backend), not by a hand-written matcher.

detproof holds no detection content. Your repository keeps its rules, and next to each rule:

- `<stem>.cases.jsonl`: small event sets with a declared expectation ([schema](src/detproof/schemas/cases.schema.json)).
- `<stem>.proof.yml`: the evidence, marker fields, budget, waivers and known defects ([schema](src/detproof/schemas/proof.schema.json)).

A `detproof.toml` at the repository root says where the rules and the benign corpus are ([schema](src/detproof/schemas/config.schema.json)).

## Try it

```bash
pip install -e .
detproof check --config examples/cloud-minimal/detproof.toml
detproof check --config examples/linux-minimal/detproof.toml
```

Each example is a small project with one made-up rule, its cases, recorded evidence and a benign corpus. Copy one as a start for your own repository.

| Example | The rule |
| --- | --- |
| [examples/cloud-minimal](examples/cloud-minimal) | AWS CloudTrail: a console login without MFA, with an allowlist for break-glass accounts. |
| [examples/linux-minimal](examples/linux-minimal) | Linux auditd: a local user added from a login session, not by a boot-time service. |
| [examples/waiver](examples/waiver) | A rule that cannot pass the sufficiency gate, with the waiver that a person wrote for it. |

In your own repository, add a `detproof.toml` ([docs/ci.md](docs/ci.md)) and run `detproof check`.

## Documentation

| Page | Read it for |
| --- | --- |
| [docs/concepts.md](docs/concepts.md) | Start here: what each check is for, in plain language, and a glossary. |
| [docs/waivers.md](docs/waivers.md) | What a waiver is, when to use one, when it expires, and how reviewers see a new one. |
| [docs/sidecars.md](docs/sidecars.md) | The format of the files beside a rule. |
| [docs/definition-of-done.md](docs/definition-of-done.md) | Each check and when it fails. |
| [docs/ci.md](docs/ci.md) | The config file, GitHub Actions, waivers and budgets in review, and reports in JSON, JUnit and SARIF. |
| [docs/semantics.md](docs/semantics.md) | How a rule is evaluated. |

## Status

Pre-release. The cases, sufficiency, evidence, benign, regex lint, variants and null safety gates work today ([docs/definition-of-done.md](docs/definition-of-done.md)). For what comes next, see [docs/roadmap.md](docs/roadmap.md).

## License

Apache-2.0.
