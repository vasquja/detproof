"""The cases gate: the example passes, and each planted bad sidecar fails with its reason."""

import json
import os
import shutil
import tempfile
import unittest

import jsonschema

from detproof import cli
from detproof.gates import cases

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RULE = os.path.join(ROOT, "examples", "cloud-minimal", "rules", "console_login_without_mfa.yml")
SCHEMA = os.path.join(ROOT, "src", "detproof", "schemas", "cases.schema.json")

LOGIN = {"eventName": "ConsoleLogin", "userIdentity": {"userName": "alice"},
         "responseElements": {"ConsoleLogin": "Success"}, "additionalEventData": {"MFAUsed": "No"}}


def with_mfa(value):
    return {**LOGIN, "additionalEventData": {"MFAUsed": value}}


class Example(unittest.TestCase):
    def test_the_example_passes(self):
        lines = []
        self.assertEqual(cases.run([RULE], out=lines.append), 0)
        self.assertEqual(sum(line.startswith("ok  ") for line in lines), 5)

    def test_the_example_fits_the_schema(self):
        with open(SCHEMA, encoding="utf-8") as fh:
            schema = json.load(fh)
        with open(cases.cases_path(RULE), encoding="utf-8") as fh:
            for line in fh:
                jsonschema.validate(json.loads(line), schema)

    def test_the_cli_runs_the_gate(self):
        self.assertEqual(cli.main(["cases", RULE]), 0)
        self.assertEqual(cli.main(["cases", "--atoms", RULE]), 0)


class Broken(unittest.TestCase):
    def test_a_file_that_is_no_rule_is_a_finding_and_not_a_crash(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "broken.yml")
            with open(path, "w", encoding="utf-8") as fh:
                fh.write("title: broken\ndetection:\n  condition: selection\n")
            with open(cases.cases_path(path), "w", encoding="utf-8") as fh:
                fh.write("")
            lines, found = [], {}
            self.assertEqual(cases.run([path], out=lines.append, collect=found), 1)
        self.assertIn(f"ERROR {path}: the rule does not load: SigmaLogsourceError",
                      "\n".join(lines))
        self.assertEqual(found[path][0][0], "loads")


class Planted(unittest.TestCase):
    """A sidecar with one planted line beside a copy of the example rule."""

    def setUp(self):
        self._dir = tempfile.TemporaryDirectory()
        self.addCleanup(self._dir.cleanup)
        self.rule = os.path.join(self._dir.name, "rule.yml")
        shutil.copy(RULE, self.rule)

    def run_lines(self, *lines):
        with open(cases.cases_path(self.rule), "w", encoding="utf-8") as fh:
            for line in lines:
                fh.write((line if isinstance(line, str) else json.dumps(line)) + "\n")
        out = []
        code = cases.run([self.rule], out=out.append)
        return code, "\n".join(out)

    def case(self, kind, events, **extra):
        return {"name": "planted", "kind": kind, "why": "planted", "events": events, **extra}

    def fails(self, line, reason):
        code, text = self.run_lines(line)
        self.assertEqual(code, 1, text)
        self.assertIn(reason, text)

    def test_a_positive_that_does_not_fire(self):
        self.fails(self.case("positive", [with_mfa("Yes")]), "expected a match, got near-miss")

    def test_a_negative_that_fires(self):
        self.fails(self.case("benign", [LOGIN]), "expected no match, but the rule fires")

    def test_a_near_miss_that_breaks_another_item(self):
        self.fails(self.case("near-miss", [with_mfa("Yes")], breaks=["selection.eventName"]),
                   "flipping that alone does not fire the rule")

    def test_a_near_miss_two_flips_away(self):
        event = {**with_mfa("Yes"), "responseElements": {"ConsoleLogin": "Failure"}}
        self.fails(self.case("near-miss", [event],
                             breaks=["selection.additionalEventData.MFAUsed"]),
                   "the analysis grades it distant")

    def test_an_unrelated_event_passed_off_as_a_near_miss(self):
        self.fails(self.case("near-miss", [{"x": 1}], breaks=["selection.eventName"]),
                   "the analysis grades it trivial")

    def test_breaks_that_names_no_atom(self):
        self.fails(self.case("near-miss", [with_mfa("Yes")], breaks=["selection.nope"]),
                   "`breaks` names no condition atom")

    def test_a_filtered_case_that_breaks_a_selection(self):
        self.fails(self.case("filtered", [with_mfa("Yes")],
                             breaks=["selection.additionalEventData.MFAUsed"]),
                   "a filtered case must break a `not` (filter) block")

    def test_a_trivial_confounder(self):
        self.fails(self.case("confounder", [{"x": 1}]), "a confounder must share the rule's surface")

    def test_a_near_miss_without_breaks(self):
        self.fails(self.case("near-miss", [with_mfa("Yes")]), "must declare `breaks`")

    def test_lines_that_are_no_case(self):
        self.fails("{not json", "line 1:")
        self.fails("[1, 2]", "line 1:")
        self.fails({"name": "x", "kind": "positive"}, "missing why, events")
        self.fails(self.case("maybe", [LOGIN]), "unknown kind 'maybe'")
        self.fails(self.case("positive", []), "events must be a non-empty list")
        self.fails(self.case("positive", ["text"]), "is not a JSON object")
        self.fails('{"name": "a", "name": "b", "kind": "positive", "why": "w", "events": [{}]}',
                   "holds the key 'name' two times")
        self.fails(self.case("positive", [{"comm": 1, "Comm": 2}]),
                   "keys that differ only by case")

    def test_a_name_two_times(self):
        code, text = self.run_lines(self.case("positive", [LOGIN]), self.case("positive", [LOGIN]))
        self.assertEqual(code, 1)
        self.assertIn("duplicate name 'planted'", text)

    def test_a_rule_without_a_sidecar_is_no_failure(self):
        out = []
        self.assertEqual(cases.run([self.rule], out=out.append), 0)
        self.assertTrue(out[0].startswith("NONE "))

    def test_a_missing_rule_file_fails(self):
        self.assertEqual(cases.run([self.rule + ".absent.yml"], out=lambda line: None), 1)


if __name__ == "__main__":
    unittest.main()
