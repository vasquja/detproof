# detproof

Prove Sigma detections in CI. A rule is done only when the checks show that it:

1. **Fires** on telemetry from its own emulation, not on any matching event.
2. **Stays quiet** on its controls: a benign baseline that differs from the attack only in the field that matters.
3. **Has sufficient checks:** a positive case and at least one near-miss that breaks exactly one required item.
4. **Stays within its benign budget** on a benign corpus.
5. **Lints clean:** every `|re` value stays in a portable regex subset.

Rules are evaluated by a real Sigma backend (pySigma's SQLite backend), not by a hand-written matcher.

detproof holds no detection content. Your repository keeps its rules, and next to each rule:

- `<stem>.cases.jsonl`: small event sets with a declared expectation ([schema](src/detproof/schemas/cases.schema.json)).
- `<stem>.proof.yml`: the evidence, marker fields, budget, waivers and known defects ([schema](src/detproof/schemas/proof.schema.json)).

A `detproof.toml` at the repository root says where the rules and the benign corpus are ([schema](src/detproof/schemas/config.schema.json)).

## Try it

```bash
pip install -e .
detproof check --config examples/cloud-minimal/detproof.toml
```

In your own repository, add a `detproof.toml` ([docs/ci.md](docs/ci.md)) and run `detproof check`.

## Status

Pre-release. The cases and sufficiency gates work today ([docs/definition-of-done.md](docs/definition-of-done.md)). v0.1 adds evidence replay, benign budget and regex lint. See [docs/roadmap.md](docs/roadmap.md).

## License

Apache-2.0.
