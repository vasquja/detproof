"""The variants gate: the golden probes, the in-force check, and a rule that gives
other hits under a variant, with and without an expected entry."""

import json
import os
import tempfile
import unittest

import yaml

from detproof import cli, project
from detproof.gates import variants

from .test_scores import Planted

HAS_RE2 = variants.re2_search()[0] is not None


class Probes(unittest.TestCase):
    def test_each_probe_gives_its_declared_answer(self):
        ctx = variants.Context()
        wrong = [(ident, got, want) for ident, _, got, want in variants.probe_results(ctx)
                 if got != want]
        self.assertEqual(wrong, [])

    def test_the_shortcuts_change_no_answer(self):
        fast = variants.probe_results(variants.Context())
        slow = variants.probe_results(variants.Context(shortcuts=False))
        self.assertEqual([r[2] for r in fast], [r[2] for r in slow])

    def test_each_variant_is_in_force(self):
        self.assertEqual(variants.in_force(variants.Context()), {})

    def test_a_variant_that_changes_nothing_is_not_in_force(self):
        class Dead(variants.Context):
            def table(self, variant, flat):     # cs_like without its option
                return super().table("compact" if variant == "cs_like" else variant, flat)
        dead = variants.in_force(Dead())
        self.assertEqual(list(dead), ["cs_like"])
        lines = []
        code, results, faults = variants.run([], out=lines.append, ctx=Dead())
        self.assertEqual((code, results, [c for c, _ in faults]), (1, [], ["in_force"]))
        self.assertIn("the variant cs_like is not in force", lines[0])

    def test_a_variant_that_changes_less_than_declared_is_not_in_force(self):
        class Unsorted(variants.Context):
            @staticmethod
            def records(variant, raw):
                return variants.Context.records("compact", raw)
        self.assertEqual(list(variants.in_force(Unsorted())), ["sorted"])

    def test_ids_are_unique(self):
        ids = [p[0] for p in variants.PROBES]
        self.assertEqual(len(ids), len(set(ids)))

    @unittest.skipUnless(HAS_RE2, "google-re2 is not installed")
    def test_re2_runs(self):
        self.assertIn("re2", variants.Context().variants)

    def test_without_re2_the_variant_is_skipped_or_required(self):
        ctx = variants.Context()
        ctx.variants = [v for v in ctx.variants if v != "re2"]
        ctx.skipped = {"re2": "the module re2 (google-re2) is not installed"}
        lines = []
        code, _, faults = variants.run([], out=lines.append, ctx=ctx)
        self.assertEqual((code, faults), (0, []))
        self.assertTrue(any(line.startswith("NOT RUN: variant re2") for line in lines))
        code, _, faults = variants.run([], out=lambda *_: None, ctx=ctx, require_re2=True)
        self.assertEqual((code, [c for c, _ in faults]), (1, ["re2"]))


RULE = """title: toy
id: 11111111-2222-3333-4444-555555555555
logsource: {product: toy}
detection:
  selection:
%s
  condition: selection
"""


class Gate(unittest.TestCase):
    """One toy rule in a folder of its own, with one positive case."""

    def setUp(self):
        self._dir = tempfile.TemporaryDirectory()
        self.addCleanup(self._dir.cleanup)
        self.root = os.path.realpath(self._dir.name)
        self.number = 0

    def check(self, items, events, expected=None, kind="positive", breaks=None):
        # A new file for each check: the explainer keeps a rule by its path.
        self.number += 1
        stem = os.path.join(self.root, f"toy{self.number}")
        with open(stem + ".yml", "w", encoding="utf-8") as fh:
            fh.write(RULE % "\n".join("    " + line for line in items))
        case = {"name": "the-case", "kind": kind, "why": "w", "source": "synthetic",
                "events": events}
        if breaks:
            case["breaks"] = breaks
        with open(stem + ".cases.jsonl", "w", encoding="utf-8") as fh:
            fh.write(json.dumps(case) + "\n")
        proof = {"expected_differences": expected} if expected else None
        lines = []
        code, results, _ = variants.run([(stem + ".yml", proof)], out=lines.append,
                                        name=os.path.basename)
        return code, results[0], "\n".join(lines)

    GROUPS = [{"user": {"groups": ["admins", "dev"]}}]

    def entry(self, **change):
        entry = {"variant": "multi", "source": "case", "name": "the-case", "fault": "loss",
                 "lost": [[0]], "gained": [], "items": ["selection.user.groups"],
                 "reason": "LIST_TEXT", "why": "the rule reads the text of the list",
                 "owner": "detection-team"}
        entry.update(change)
        return [entry]

    def test_a_rule_that_needs_no_representation_passes(self):
        code, result, text = self.check(["verb: create"], [{"verb": "create"}])
        self.assertEqual((code, result.failures), (0, []), text)
        self.assertIn("1 event set(s), same hits as compact, sorted, multi, cs_like", text)

    def test_the_text_of_a_list_with_blanks_fails_as_compact(self):
        code, result, text = self.check(["user.groups|contains: '\"admins\", \"dev\"'"],
                                        self.GROUPS)
        self.assertEqual(code, 1)
        found = {d.variant: d.fault for d in result.differences}
        self.assertEqual(found, {"compact": "loss", "sorted": "loss", "multi": "loss"})
        self.assertIn("[compact] loss: fires by default, quiet as compact; the rule misses "
                      "the technique on that representation", text)
        self.assertIn("record #0: selection.user.groups: yes -> no; user.groups = ", text)
        self.assertIn("the variant compact has no reason that an entry can give: correct "
                      "the rule", text)

    def test_letter_case_fails_as_cs_like_and_proposes_the_entry(self):
        code, result, text = self.check(["verb|contains: Create"], [{"verb": "create"}])
        self.assertEqual([(d.variant, d.fault) for d in result.differences],
                         [("cs_like", "loss")])
        self.assertIn("a human adds this to `expected_differences` in `toy1.proof.yml`:", text)
        block = text[text.index("- variant: cs_like"):text.index("\n\n")]
        first, *rest = block.splitlines()
        proposed = yaml.safe_load("\n".join([first] + [line[12:] for line in rest]))
        self.assertEqual(proposed[0]["reason"], "LIKE_CASE")
        self.assertEqual((proposed[0]["lost"], proposed[0]["gained"]), ([[0]], []))
        # The proposed entry as it is does not pass: a person must write the why.
        code, result, text = self.check(["verb|contains: Create"], [{"verb": "create"}],
                                        expected=proposed)
        self.assertEqual(code, 1)
        self.assertIn("`why` or `owner` starts with TODO", text)
        proposed[0].update(why="the product folds the case of this field", owner="team")
        code, result, text = self.check(["verb|contains: Create"], [{"verb": "create"}],
                                        expected=proposed)
        self.assertEqual(code, 0, text)
        self.assertIn("known case positive the-case: [cs_like] loss, expected (LIKE_CASE, "
                      "owner team)", text)

    def test_a_quiet_case_that_fires_is_a_gain(self):
        code, result, text = self.check(["user.groups: admins"], self.GROUPS, kind="benign")
        self.assertEqual([(d.variant, d.fault) for d in result.differences],
                         [("multi", "gain")])
        self.assertIn("quiet by default, fires as multi; a false positive there", text)

    QUOTED = ["user.groups|contains: '\"admins\"'"]

    def test_an_expected_entry_holds(self):
        code, result, text = self.check(self.QUOTED, self.GROUPS, expected=self.entry())
        self.assertEqual(code, 0, text)
        self.assertIn("; 1 expected difference(s)", text)
        self.assertIn("expected (LIST_TEXT, owner detection-team)", text)

    def test_an_expected_entry_can_name_where_the_correction_is_tracked(self):
        code, _, text = self.check(self.QUOTED, self.GROUPS,
                                   expected=self.entry(defect="issue 12"))
        self.assertEqual(code, 0, text)
        self.assertIn("expected (LIST_TEXT, owner detection-team, defect issue 12)", text)

    def test_a_stale_entry_fails(self):
        code, result, text = self.check(["verb: create"], [{"verb": "create"}],
                                        expected=self.entry())
        self.assertEqual(code, 1)
        self.assertIn("stale: this run shows no such difference; delete the entry", text)

    def test_a_reason_of_another_variant_fails(self):
        code, _, text = self.check(self.QUOTED, self.GROUPS,
                                   expected=self.entry(reason="LIKE_CASE"))
        self.assertEqual(code, 1)
        self.assertIn("reason 'LIKE_CASE' is not a reason of the variant multi (LIST_TEXT)", text)

    def test_changed_hits_fail(self):
        code, _, text = self.check(self.QUOTED, self.GROUPS, expected=self.entry(lost=[[1]]))
        self.assertEqual(code, 1)
        self.assertIn("the hits changed: listed lost [[1]]", text)

    def test_a_second_entry_fails(self):
        code, _, text = self.check(self.QUOTED, self.GROUPS,
                                   expected=self.entry() + self.entry())
        self.assertEqual(code, 1)
        self.assertIn("a second entry for this event set and variant", text)

    def test_key_order_is_proven_against_the_compact_text(self):
        rules = [{"rules": [{"verbs": ["*"], "apiGroups": [""]}]}]
        ordered = ["rules|re: '\\\"verbs\\\":\\s*\\[[^\\]]*\\],\\s*\\\"apiGroups\\\"'"]
        entry = self.entry(variant="sorted", reason="KEY_ORDER", items=["selection.rules"])
        code, result, text = self.check(ordered, rules, expected=entry)
        self.assertEqual(code, 0, text)
        self.assertEqual([(d.variant, d.status) for d in result.differences],
                         [("sorted", "expected")], text)
        # With blanks in the value the set differs as compact too: not a matter of order.
        blanks = ["rules|contains: '\"verbs\": [\"*\"], \"apiGroups\"'"]
        code, result, text = self.check(blanks, rules, expected=entry)
        self.assertIn("KEY_ORDER is not proven: the same event set differs in the compact "
                      "text too", text)

    def test_a_weakened_near_miss_is_a_warning(self):
        items = ["verb|contains: Create", "user: alice"]
        code, result, text = self.check(items, [{"verb": "create", "user": "bob"}],
                                        kind="near-miss", breaks=["selection.user"])
        self.assertEqual(code, 0, text)
        self.assertEqual([c for c, _ in result.warnings], ["weakened"])
        self.assertIn("[cs_like] weakened: quiet in both, but `breaks` ['selection.user'] is "
                      "no longer one flip from a hit", text)

    def test_a_correlation_on_records_with_a_list_cannot_be_checked_as_multi(self):
        stem = os.path.join(self.root, "corr")
        docs = [{"title": "c", "id": "21111111-2222-3333-4444-555555555555", "correlation": {
                    "type": "event_count", "rules": ["base"], "group-by": ["user"],
                    "timespan": "5m", "condition": {"gte": 2}}},
                {"title": "b", "name": "base", "logsource": {"product": "toy"},
                 "detection": {"s": {"verb": "create"}, "condition": "s"}}]
        with open(stem + ".yml", "w", encoding="utf-8") as fh:
            yaml.safe_dump_all(docs, fh)
        events = [{"verb": "create", "user": "a", "tags": ["x"],
                   "_time": f"2026-01-01T00:0{i}:00Z"} for i in range(2)]
        with open(stem + ".cases.jsonl", "w", encoding="utf-8") as fh:
            fh.write(json.dumps({"name": "n", "kind": "benign", "why": "w",
                                 "source": "synthetic", "events": events}) + "\n")
        code, results, _ = variants.run([(stem + ".yml", None)], out=lambda *_: None)
        self.assertEqual(code, 1)
        self.assertIn("the multi-valued model does not cover a correlation rule on records "
                      "with a list", results[0].failures[0][1])


class Check(Planted):
    PROOF = "rules/console_login_without_mfa.proof.yml"
    RULE = "rules/console_login_without_mfa.yml"

    def test_the_example_passes_and_the_gate_can_be_off(self):
        code, text = self.check()
        self.assertEqual(code, 0, text)
        self.assertIn("== variants (1 rule file(s))", text)
        self.write("detproof.toml", self.read("detproof.toml").replace(
            "variants = true", "variants = false"))
        code, text = self.check()
        self.assertNotIn("== variants", text)
        self.assertIn("Gates not run: variants", text)

    def broken(self):
        self.write(self.RULE, self.read(self.RULE).replace(
            "eventName: ConsoleLogin", "eventName|startswith: consoleLogin"))

    def test_a_difference_fails_the_check_and_is_in_the_report(self):
        self.broken()
        path = os.path.join(self.repo, "report.json")
        code, text = self.check(reports={"json": path})
        self.assertEqual(code, 1, text)
        self.assertIn("FAILED: variants", text)
        with open(path, encoding="utf-8") as fh:
            doc = json.load(fh)
        found = [f["check"] for r in doc["results"] if r["gate"] == "variants"
                 for f in r["findings"]]
        self.assertIn("difference", found)

    def test_a_new_expected_difference_is_in_the_base_ref_report(self):
        self.broken()
        lines = []
        _, results, _ = variants.run([(os.path.join(self.root, self.RULE), None)],
                                     out=lines.append, name=lambda p: os.path.relpath(p, self.root),
                                     root=self.root)
        entries = [{"variant": d.variant, "source": d.source, "name": d.name, "fault": d.fault,
                    "lost": d.lost, "gained": d.gained, "items": d.items,
                    "reason": "LIKE_CASE", "why": "the product folds case", "owner": "team"}
                   for d in results[0].differences]
        self.assertTrue(entries)
        self.write(self.PROOF, self.read(self.PROOF) + yaml.safe_dump(
            {"expected_differences": entries}))
        lines = []
        cli.check(self.config, out=lines.append, base_ref="HEAD")
        text = "\n".join(lines)
        self.assertIn(f"ADDED   {self.PROOF}: expected difference [cs_like] case login-no-mfa, "
                      "loss, LIKE_CASE, owner team: the product folds case", text)
        self.assertIn("expected difference(s) of the variants gate added or changed", text)

    def test_the_sidecar_takes_a_defect_and_refuses_another_key(self):
        self.broken()
        base = self.read(self.PROOF)
        _, results, _ = variants.run([(os.path.join(self.root, self.RULE), yaml.safe_load(base))],
                                     out=lambda *_: None, root=self.root,
                                     name=lambda p: os.path.relpath(p, self.root))

        def entries(**more):
            return base + yaml.safe_dump({"expected_differences": [
                dict({"variant": d.variant, "source": d.source, "name": d.name,
                      "fault": d.fault, "lost": d.lost, "gained": d.gained, "items": d.items,
                      "reason": "LIKE_CASE", "why": "the product folds case", "owner": "team"},
                     **more) for d in results[0].differences]})
        self.write(self.PROOF, entries(defect="issue 12"))
        code, text = self.check()
        self.assertEqual(code, 0, text)
        self.assertIn("LIKE_CASE, owner team, defect issue 12)", text)
        for bad, message in (({"defect": ""}, "defect"), ({"ticket": "issue 12"}, "ticket")):
            self.write(self.PROOF, entries(**bad))
            with self.assertRaises(project.ProjectError) as raised:
                project.load(self.config)
            self.assertIn(message, str(raised.exception))
            self.assertEqual(cli.check(self.config, out=lambda line: None), 2)


if __name__ == "__main__":
    unittest.main()


class ProbeDoc(unittest.TestCase):
    """docs/semantics.md holds the table of the golden probes and names each one."""

    DOC = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                       "docs", "semantics.md")

    def setUp(self):
        self.ctx = variants.Context()
        self._dir = tempfile.TemporaryDirectory()
        self.addCleanup(self._dir.cleanup)
        self.path = os.path.join(self._dir.name, "doc.md")
        names = "".join(f"- `{ident}`\n" for ident, *_ in variants.PROBES)
        self.current = (f"# Text\n\n{names}\n{variants.DOC_BEGIN}"
                        f"{variants.doc_block(self.ctx)[0]}{variants.DOC_END}\n\nMore text.\n")

    def problems(self, text):
        with open(self.path, "w", encoding="utf-8") as fh:
            fh.write(text)
        return [p.split(":")[0] for p in variants.check_doc(self.path, self.ctx)[0]]

    def test_the_document_of_this_repository_is_current(self):
        problems, named = variants.check_doc(self.DOC, self.ctx)
        self.assertEqual(problems, [], "run `detproof probes --write-doc docs/semantics.md`")
        self.assertGreaterEqual(named, len(variants.PROBES))

    def test_the_table_is_the_same_text_without_re2(self):
        ctx = variants.Context(variants=[v for v in variants.VARIANTS if v != "re2"])
        self.assertEqual(variants.probes_table(ctx), variants.probes_table(self.ctx))
        self.assertEqual(variants.probes_table(ctx)[1], 0)

    def test_a_current_document_has_no_problem(self):
        self.assertEqual(self.problems(self.current), [])

    def test_a_changed_or_missing_row_is_stale(self):
        self.assertEqual(self.problems(self.current.replace("| quiet |", "| fires |", 1)),
                         ["STALE"])
        last = variants.probes_table(self.ctx)[0][-1]
        self.assertEqual(self.problems(self.current.replace(last + "\n", "", 1)), ["STALE"])

    def test_the_markers_must_be_there_once_and_in_order(self):
        self.assertEqual(self.problems(self.current.replace(variants.DOC_END, "")), ["ERROR"])
        self.assertEqual(self.problems(f"{variants.DOC_END}\n{variants.DOC_BEGIN}\n"), ["ERROR"])
        self.assertEqual(self.problems(self.current + variants.DOC_BEGIN + "\n"), ["ERROR"])

    def test_a_name_that_is_no_probe_is_unknown(self):
        self.assertEqual(self.problems(self.current + "A probe that is gone: `eq-letter-case`.\n"),
                         ["UNKNOWN"])

    def test_a_probe_that_the_text_does_not_name_is_unused(self):
        self.assertEqual(self.problems(self.current.replace("- `eq-case`\n", "", 1)), ["UNUSED"])

    def test_other_code_spans_and_code_blocks_are_no_names(self):
        self.assertEqual(self.problems(
            self.current + "`--check-doc` `check-me.py` `a_b-c`\n\n```\n`not-a-probe`\n```\n"), [])

    def test_a_document_that_is_not_there_is_a_problem(self):
        self.assertEqual([p.split(":")[0] for p in
                          variants.check_doc(self.path + ".none", self.ctx)[0]], ["MISSING"])

    def test_write_makes_a_stale_document_current_and_changes_no_other_text(self):
        stale = self.current.replace("| quiet |", "| fires |", 1)
        self.assertEqual(self.problems(stale), ["STALE"])
        lines = []
        self.assertEqual(variants.write_doc(self.path, self.ctx, lines.append), 0)
        self.assertTrue(lines[0].startswith("wrote the probe table"))
        with open(self.path, encoding="utf-8") as fh:
            self.assertEqual(fh.read(), self.current)
        lines = []
        self.assertEqual(variants.write_doc(self.path, self.ctx, lines.append), 0)
        self.assertTrue(lines[0].startswith("unchanged:"))

    def test_write_does_not_guess_where_the_table_goes(self):
        with open(self.path, "w", encoding="utf-8") as fh:
            fh.write("# No marker\n")
        self.assertEqual(variants.write_doc(self.path, self.ctx, lambda *_: None), 1)
        with open(self.path, encoding="utf-8") as fh:
            self.assertEqual(fh.read(), "# No marker\n")

    def test_the_command(self):
        from detproof import cli, project
        import contextlib
        import io
        text = io.StringIO()
        with contextlib.redirect_stdout(text):
            self.assertEqual(cli.main(["probes"]), 0)
            self.assertEqual(cli.main(["probes", "--check-doc", self.DOC]), 0)
        self.assertIn("| `eq-case` |", text.getvalue())
        self.assertIn("is current", text.getvalue())
