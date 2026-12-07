"""The null-safety gate: constructed rules that hold and that lose a record in
three-valued logic, the null-safe forms, and the gate in `detproof check`."""

import json
import os
import tempfile
import unittest

import yaml

from detproof.explain import core
from detproof.gates import null_safety

from .test_scores import Planted, RULE, STEM

CORRELATION = [
    {"title": "a", "name": "b_a", "id": "0b0f1a52-5a51-4c0e-9d53-0e7f1f1b2a11",
     "logsource": {"product": "made-up"},
     "detection": {"sel": {"type": "A"}, "filter": {"dryRun": "All"},
                   "condition": "sel and not filter"}},
    {"title": "b", "name": "b_b", "id": "0b0f1a52-5a51-4c0e-9d53-0e7f1f1b2a12",
     "logsource": {"product": "made-up"},
     "detection": {"sel": {"type": "B"}, "condition": "sel"}},
    {"title": "c", "id": "0b0f1a52-5a51-4c0e-9d53-0e7f1f1b2a13",
     "correlation": {"type": "temporal", "rules": ["b_a", "b_b"], "group-by": ["pid"],
                     "timespan": "1m"}},
]

# (name, detection (None: CORRELATION), cases, None when the rule holds, else a text
# of the output)
RULES = [
    ("not on a missing field loses the positive",
     {"sel": {"verb": "delete"}, "filter": {"dryRun|contains": "All"},
      "condition": "sel and not filter"},
     [("positive", [{"verb": "delete"}]),
      ("filtered", [{"verb": "delete", "dryRun": "All"}], ["filter.dryRun"])],
     "`not filter` is NULL (block filter):"),
    ("guarded with field: null holds",
     {"sel": {"verb": "delete"}, "filter": {"dryRun|contains": "All"},
      "sel_no_dry_run": {"dryRun": None},
      "condition": "sel and (sel_no_dry_run or not filter)"},
     [("positive", [{"verb": "delete"}]),
      ("filtered", [{"verb": "delete", "dryRun": "All"}], ["filter.dryRun"])],
     None),
    ("a regular expression on a missing field is NULL",
     {"sel": {"verb": "patch"}, "filter": {"verb": "patch", "uri|re": "dryRun=All"},
      "condition": "sel and not filter"},
     [("positive", [{"verb": "patch"}])],
     "filter.uri is NULL: uri = <absent>"),
    ("a filter on a field that each record has holds",
     {"sel": {"verb": "delete"}, "filter": {"user": "cleanup-job"},
      "condition": "sel and not filter"},
     [("positive", [{"verb": "delete", "user": "alice"}])],
     None),
    ("a lost hit inside a case that still fires fails",
     {"sel": {"verb": "delete"}, "filter": {"dryRun": "All"},
      "condition": "sel and not filter"},
     [("positive", [{"verb": "delete", "dryRun": "None"}, {"verb": "delete"}])],
     "fires in both, but loses or adds hits"),
    ("a NULL under a double negation is named once",
     {"sel": {"verb": "delete"}, "agg": {"user": "aggregator"}, "beyond": {"rules": "x"},
      "condition": "sel and not (agg and not beyond)"},
     [("positive", [{"verb": "delete"}])],
     "`not (agg and not beyond)` is NULL"),
    ("a correlation base with a filter without a guard loses the alert",
     None, [("positive", [{"type": "A", "pid": 1, "timestamp": "2026-01-01T00:00:00Z"},
                          {"type": "B", "pid": 1, "timestamp": "2026-01-01T00:00:01Z"}])],
     "base b_a: record #0 is lost:"),
    ("a rule with no case fails", {"sel": {"verb": "delete"}, "condition": "sel"}, [],
     "no case and no evidence file"),
    ("a `|neq` item on a missing field is named",
     {"sel": {"verb": "delete", "dryRun|neq": "All"}, "condition": "sel"},
     [("positive", [{"verb": "delete"}])],
     "the negating item `sel.dryRun` (`|neq`) is NULL (block sel):"),
    ("a guard on a misspelt field fails",
     {"sel": {"verb": "delete"}, "filter": {"errorCode": "*"},
      "sel_no_error_code": {"errorCod": None},
      "condition": "sel and (sel_no_error_code or not filter)"},
     [("positive", [{"verb": "delete"}]),
      ("filtered", [{"verb": "delete", "errorCode": "Denied"}], ["filter.errorCode"])],
     "the names differ only in letter case or by a typo"),
    ("a guard on a field that only some maps of its filter read fails",
     {"sel": {"verb": "delete"}, "filter": [{"dryRun": "All"}, {"uri|re": "dryRun=All"}],
      "sel_no_dry_run": {"dryRun": None},
      "condition": "sel and (sel_no_dry_run or not filter)"},
     [("positive", [{"verb": "delete", "uri": "/x"}])],
     "but not every map of that filter reads that field"),
    ("a rule field that the records carry in another letter case fails",
     {"sel": {"Verb": "delete"}, "condition": "sel"},
     [("positive", [{"verb": "delete"}])],
     "the rule reads `Verb`, and the records carry `verb`"),
    ("a record with the other spelling beside one that holds the field fails",
     {"sel": {"verb": "delete"}, "condition": "sel"},
     [("positive", [{"verb": "get"}, {"Verb": "delete"}])],
     "the rule reads `verb`, and the records carry `Verb`"),
    # SQLite folds only the ASCII letters: the Kelvin sign (U+212A) is not `k`.
    ("a key that differs in a letter that is not ASCII is another field",
     {"sel": {"kind": "Event"}, "condition": "sel"},
     [("positive", [{"kind": "Event"}, {"Kind": "Event"}])],
     None),
    ("a null-safe copy of a filter whose maps read different fields holds",
     {"sel": {"verb": "delete"},
      "filter": [{"uri|re": "dryRun=All"}, {"body|contains": "All"}],
      "filter_uri": {"uri|re": "dryRun=All"}, "filter_body": {"body|contains": "All"},
      "sel_no_uri": {"uri": None}, "sel_no_body": {"body": None},
      "condition": "sel and not (filter and ((filter_uri and not sel_no_uri) or "
                   "(filter_body and not sel_no_body)))"},
     [("positive", [{"verb": "delete", "uri": "/x"}]),
      ("filtered", [{"verb": "delete", "uri": "/x?dryRun=All"}], ["filter[0].uri"])],
     None),
    ("the same filter without its copy loses the positive",
     {"sel": {"verb": "delete"},
      "filter": [{"uri|re": "dryRun=All"}, {"body|contains": "All"}],
      "condition": "sel and not filter"},
     [("positive", [{"verb": "delete", "uri": "/x"}])],
     "`not filter` is NULL (block filter):"),
    ("a copy that does not repeat the maps of its filter fails",
     {"sel": {"verb": "delete"},
      "filter": [{"uri|re": "dryRun=All"}, {"body|contains": "All"}],
      "filter_uri": {"uri|re": "dryRun=All"}, "filter_body": {"body|contains": "all"},
      "sel_no_uri": {"uri": None}, "sel_no_body": {"body": None},
      "condition": "sel and not (filter and ((filter_uri and not sel_no_uri) or "
                   "(filter_body and not sel_no_body)))"},
     [("positive", [{"verb": "delete", "uri": "/x"}])],
     "has the shape of a null-safe copy"),
]


class Rules(unittest.TestCase):
    def run_rule(self, detection, cases):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "rule.yml")
            docs = CORRELATION if detection is None else [
                {"title": "t", "id": "0b0f1a52-5a51-4c0e-9d53-0e7f1f1b2a10",
                 "logsource": {"product": "made-up"}, "detection": detection}]
            with open(path, "w", encoding="utf-8") as fh:
                yaml.safe_dump_all(docs, fh, sort_keys=False)
            if cases:
                with open(os.path.join(tmp, "rule.cases.jsonl"), "w", encoding="utf-8") as fh:
                    for n, (kind, events, *breaks) in enumerate(cases):
                        case = {"name": f"c{n}", "kind": kind, "why": "made-up",
                                "source": "synthetic", "events": events}
                        if breaks:
                            case["breaks"] = breaks[0]
                        fh.write(json.dumps(case) + "\n")
            lines = []
            code, results = null_safety.run([(path, None)], out=lines.append,
                                            name=os.path.basename)
            return code, "\n".join(lines), results

    def test_each_constructed_rule(self):
        for name, detection, cases, expect in RULES:
            with self.subTest(name):
                code, text, _ = self.run_rule(detection, cases)
                if expect is None:
                    self.assertEqual(code, 0, text)
                    self.assertIn("same hits in two- and three-valued logic", text)
                else:
                    self.assertEqual(code, 1, text)
                    self.assertIn(expect, text)

    def test_a_lost_record_names_the_field_and_the_way_to_green(self):
        code, text, results = self.run_rule(*RULES[0][1:3])
        self.assertIn("FAIL lost: case positive c0: fires in two-valued logic, not in "
                      "three-valued logic", text)
        self.assertIn("record #0 is lost:", text)
        self.assertIn("filter.dryRun is NULL: dryRun = <absent>", text)
        self.assertIn("FAILED: 1 of 1 rule(s) are not null-safe.", text)
        self.assertIn("sel_no_x or not filter", text)
        self.assertEqual([check for check, _ in results[0].failures], ["lost"])

    def test_kleene(self):
        tree = ("and", [("id", "a"), ("not", ("or", [("id", "b"), ("id", "c")]))])
        k = null_safety.kleene
        self.assertIs(k(tree, {"a": True, "b": None, "c": False}), None)
        self.assertIs(k(tree, {"a": True, "b": None, "c": True}), False)
        self.assertIs(k(tree, {"a": False, "b": None, "c": None}), False)
        self.assertIs(k(tree, {"a": True, "b": False, "c": False}), True)


class Check(Planted):
    """The gate in `detproof check`."""

    def test_the_example_passes_and_the_gate_can_be_off(self):
        code, text = self.check()
        self.assertEqual(code, 0, text)
        self.assertIn("== null_safety (1 rule file(s))", text)
        self.assertIn("Each hit is the same in two- and three-valued logic", text)
        self.write("detproof.toml", self.read("detproof.toml").replace(
            "null_safety = true", "null_safety = false"))
        code, text = self.check()
        self.assertEqual(code, 0, text)
        self.assertNotIn("== null_safety", text)

    def test_a_positive_without_the_filter_field_fails_and_a_guard_corrects_it(self):
        cases = f"rules/{STEM}.cases.jsonl"
        case = next(json.loads(line) for line in self.read(cases).splitlines()
                    if json.loads(line)["kind"] == "positive")
        case["name"] = "login-root-no-user-name"
        case["why"] = "a root login has no user name"
        del case["events"][0]["userIdentity"]["userName"]
        self.write(cases, self.read(cases) + json.dumps(case) + "\n")
        code, text = self.check()
        self.assertEqual(code, 1, text)
        self.assertIn("FAIL lost: case positive login-root-no-user-name: fires in two-valued "
                      "logic, not in three-valued logic", text)
        self.assertIn("filter_break_glass.userIdentity.userName is NULL: "
                      "userIdentity.userName = <absent>", text)
        self.assertIn("FAILED: null_safety", text)
        rule = self.read(RULE)
        self.write(RULE, rule.replace(
            "  condition: selection and not filter_break_glass",
            "  sel_no_user_name:\n    userIdentity.userName: null\n"
            "  condition: selection and (sel_no_user_name or not filter_break_glass)"))
        core._CACHE.clear()     # one process reads a rule file one time
        lines = []
        code, _ = null_safety.run(
            [(os.path.join(self.root, RULE), None)], out=lines.append)
        self.assertEqual(code, 0, "\n".join(lines))
