# Roadmap

## v0.1: offline gates

- [x] Oracle: compile a rule with pySigma's SQLite backend and run it on an in-memory event table
- [x] Explain: a rule's condition atoms and the single flips that make it fire
- [x] Project: load `detproof.toml`, discover rules, load and validate sidecars
- [x] Gate: cases (`detproof cases`)
- [x] Gate: sufficiency (positive, verified negatives, waivers in the proof sidecar)
- [x] Gate: evidence replay (fires on the marked attack records, quiet on a hard benign baseline); its records count for sufficiency
- [x] Sufficiency: the rename test (a rule must not key on the names of its emulation or on its test environment), with the `naming` waiver
- [x] Sufficiency: the ratchet against a base branch (`detproof check --base-ref`: a rule must not lose a case, a verified negative, an exercised item or a positive)
- [x] Ratchet: a person accepts a decrease with an owner and a reason (`accepted_decreases` in the proof sidecar, `retired_rules` in the config)
- [x] Gate: benign budget (hits on the slices of a benign corpus against the budget in the proof sidecar)
- [x] Budgets: an owner and an expiry date (optional by config) for a budget that accepts noise; new and changed budgets in the `--base-ref` report
- [x] Benign: a committed snapshot of the scores (`benign_scores`, `detproof scores --write`), and a comparison with the base branch
- [x] Gate: regex lint (each `re` value stays in a portable subset; compiles with RE2 when `google-re2` is installed)
- [x] CLI: `check`, `paths`, `cases`
- [x] Reports in JSON, JUnit and SARIF (`detproof check --report-json|--report-junit|--report-sarif FILE`)
- [x] GitHub Action and two toy examples (cloud, Linux auditd); CI runs the action on each example
- [x] Planted-artifact tests: each gate rejects its planted bad artifacts (`tests/test_planted.py`: one wrong change to a copy of the Linux example, then the whole of `detproof check`)

Done when a real detection repository gets the same results through detproof as through its own gates.

## v0.2

- [x] The change proof (mutant coverage): each change to a rule's logic is told apart by a case, an evidence file or a corpus record (`detproof check --base-ref`), with `accepted_changes` for a change that no test can prove
- [x] Gate: variants (the same hits when a list is stored, or a value is matched, in another way), with `expected_differences` in the proof sidecar
- [x] The change proof also judges under each variant of the variants gate: a change that only another representation can show is proven there
- [x] The probe table of the variants gate in `docs/semantics.md`, checked against the code (`detproof probes`, with `--check-doc` and `--write-doc`)
- [x] Gate: null safety (the same hits in two-valued and in three-valued logic, the null-safe guard and copy forms, field names in the letter case of the records)
- [x] Null safety: list the filter fields that each positive record carries, so that no record tests the rule without them (`note untested` lines; `null_safety_untested = "off"` hides them)

## Later

A plugin interface for live labs (auditd, kind) that write evidence files; pinned external datasets.
