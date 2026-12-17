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

    def test_a_filter_field_that_each_positive_carries_is_listed(self):
        detection = {"sel": {"verb": "delete"}, "filter": {"user": "cleanup-job"},
                     "condition": "sel and not filter"}
        code, text, results = self.run_rule(
            detection, [("positive", [{"verb": "delete", "user": "alice"}]),
                        ("filtered", [{"verb": "delete", "user": "cleanup-job"}],
                         ["filter.user"])])
        self.assertEqual(code, 0, text)
        self.assertEqual(results[0].untested, [("user", "case positive c0")])
        self.assertEqual(results[0].status, "PASS")
        self.assertIn("PASS  rule.yml: 2 event set(s), same hits", text)
        self.assertIn("note untested: without `user`, a record of case positive c0 is lost in "
                      "three-valued logic, and no record tests that. If a real record can lack "
                      "`user`, add a positive case without it and guard the filter", text)
        self.assertIn("1 filter field(s) are not tested absent (the `note` lines).", text)

    def test_a_negating_item_is_listed_too(self):
        _, text, results = self.run_rule(
            {"sel": {"verb": "delete", "dryRun|neq": "All"}, "condition": "sel"},
            [("positive", [{"verb": "delete", "dryRun": "None"}])])
        self.assertEqual(results[0].untested, [("dryRun", "case positive c0")], text)

    def test_a_guarded_filter_is_not_listed(self):
        detection = {"sel": {"verb": "delete"}, "filter": {"user": "cleanup-job"},
                     "sel_no_user": {"user": None},
                     "condition": "sel and (sel_no_user or not filter)"}
        for events in ([{"verb": "delete", "user": "alice"}], [{"verb": "delete"}]):
            with self.subTest(events=events):
                code, text, results = self.run_rule(detection, [("positive", events)])
                self.assertEqual(code, 0, text)
                self.assertEqual(results[0].untested, [])
                self.assertNotIn("note untested", text)
                self.assertNotIn("not tested absent", text)

    def test_a_positive_without_the_field_does_not_always_test_its_absence(self):
        # A filter of two items. c0 lacks `user` and still fires in three-valued logic,
        # because its `ns` is not the value of the filter (NULL and false is false). c1
        # has that `ns`: without `user` its filter is NULL, and the record is lost.
        detection = {"sel": {"verb": "delete"}, "filter": {"user": "cleanup-job", "ns": "kube"},
                     "condition": "sel and not filter"}
        code, text, results = self.run_rule(
            detection, [("positive", [{"verb": "delete", "ns": "web"}]),
                        ("positive", [{"verb": "delete", "user": "alice", "ns": "kube"}])])
        self.assertEqual(code, 0, text)
        # (c0 without `ns` has neither field, and is lost too.)
        self.assertEqual(results[0].untested,
                         [("user", "case positive c1"), ("ns", "case positive c0")])

    def test_only_a_record_that_fires_is_tried(self):
        # The filtered case carries the field, and it does not fire: it is no test.
        # A selection field is no filter field: without it the record does not fire.
        _, text, results = self.run_rule(
            {"sel": {"verb": "delete"}, "condition": "sel"},
            [("positive", [{"verb": "delete", "user": "alice"}])])
        self.assertEqual(results[0].untested, [], text)

    def test_a_rule_that_fails_gets_no_list(self):
        code, text, results = self.run_rule(*RULES[0][1:3])
        self.assertEqual(code, 1)
        self.assertEqual(results[0].untested, [])
        self.assertNotIn("note untested", text)

    def test_a_correlation_gets_no_list(self):
        docs_cases = [("positive", [{"type": "A", "pid": 1, "dryRun": "None",
                                     "timestamp": "2026-01-01T00:00:00Z"},
                                    {"type": "B", "pid": 1,
                                     "timestamp": "2026-01-01T00:00:01Z"}])]
        code, text, results = self.run_rule(None, docs_cases)
        self.assertEqual(code, 0, text)
        self.assertEqual(results[0].untested, [])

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

    def test_the_list_of_untested_fields_is_on_and_the_config_turns_it_off(self):
        note = "note untested: without `userIdentity.userName`, a record of case positive"
        code, text = self.check()
        self.assertEqual(code, 0, text)
        self.assertIn(note, text)
        config = self.read("detproof.toml")
        self.write("detproof.toml", 'null_safety_untested = "off"\n' + config)
        code, text = self.check()
        self.assertEqual(code, 0, text)
        self.assertNotIn(note, text)
        self.assertNotIn("not tested absent", text)
        self.write("detproof.toml", 'null_safety_untested = "maybe"\n' + config)
        self.assertEqual(self.check()[0], 2)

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
        # A record now tests the rule without the field, so the field is not listed.
        self.assertNotIn("note untested", "\n".join(lines))
