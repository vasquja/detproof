"""The evidence gate on planted files: each weak or broken entry fails with its reason."""

import json
import os
import tempfile
import unittest

import yaml

from detproof.gates import evidence, sufficiency

RULE = {
    "title": "Toy login without MFA", "id": "88888888-8888-4888-8888-888888888888",
    "status": "experimental", "logsource": {"product": "aws", "service": "cloudtrail"},
    "detection": {"selection": {"eventName": "ConsoleLogin", "mfa": "No"},
                  "filter": {"user|startswith": "break-glass-"},
                  "condition": "selection and not filter"},
}
ATTACK = {"eventName": "ConsoleLogin", "mfa": "No", "user": "demo-user", "ip": "198.51.100.7"}
NEAR = {**ATTACK, "mfa": "Yes"}
FILTERED = {**ATTACK, "user": "break-glass-1"}
OTHER = {"eventName": "ListBuckets", "user": "alice"}
MARKER = {"value": "demo-user", "fields": ["user"]}


class Planted(unittest.TestCase):
    def setUp(self):
        self._dir = tempfile.TemporaryDirectory()
        self.addCleanup(self._dir.cleanup)
        self.root = self._dir.name
        self.path = os.path.join(self.root, "rule.yml")
        self.rule(RULE)

    def rule(self, doc):
        with open(self.path, "w", encoding="utf-8") as fh:
            yaml.safe_dump(doc, fh, sort_keys=False)

    def file(self, name, content):
        with open(os.path.join(self.root, name), "w", encoding="utf-8") as fh:
            fh.write(content if isinstance(content, str) else json.dumps(content))
        return name

    def entry(self, attack=(ATTACK,), benign=(NEAR,), marker=MARKER, waivers=None, **kw):
        entry = {"attack": self.file("attack.json", list(attack)),
                 "benign": self.file("benign.json", list(benign))}
        if marker:
            entry["marker"] = marker
        proof = {"evidence": [entry], **({"waivers": waivers} if waivers else {})}
        return evidence.check_rule(self.path, proof, root=self.root, **kw)[0]

    def failed(self, e, check, text):
        self.assertEqual("FAIL", e.status)
        self.assertIn(text, " | ".join(m for c, m in e.failures if c == check))


class Gate(Planted):
    def test_attack_fires_and_hard_baseline_passes(self):
        e = self.entry(attack=(OTHER, ATTACK), benign=(NEAR, FILTERED, OTHER))
        self.assertEqual(("PASS", [1], [1], []), (e.status, e.attack_hits, e.marked,
                                                  e.benign_hits))
        self.assertEqual({"near-miss": 1, "filtered": 1, "trivial": 1}, e.kinds)
        self.assertEqual([0, 1], [h["index"] for h in e.hard])

    def test_no_proof_or_no_evidence_gives_no_entry(self):
        self.assertEqual([], evidence.check_rule(self.path, None))
        self.assertEqual([], evidence.check_rule(self.path, {"budget": {"max_hits": 0}}))

    def test_rule_that_does_not_fire_on_the_attack_fails(self):
        e = self.entry(attack=(NEAR, OTHER))
        self.failed(e, "fires", "does not fire on the 2 record(s)")
        self.assertTrue(e.lines)

    def test_match_without_the_marker_fails(self):
        e = self.entry(attack=({**ATTACK, "user": "someone-else"},))
        self.failed(e, "fires", "none carries the marker")

    def test_no_marker_counts_every_match(self):
        e = self.entry(attack=({**ATTACK, "user": "someone-else"},), marker=None)
        self.assertEqual("PASS", e.status)

    def test_empty_benign_file_fails(self):
        for content in ("[]", "", '{"Records": []}', "\n\n"):
            with self.subTest(content=content):
                e = self.entry()
                self.file("benign.json", content)
                e = evidence.check_rule(self.path, {"evidence": [
                    {"attack": "attack.json", "benign": "benign.json"}]}, root=self.root)[0]
                self.failed(e, "holds", "holds no record")

    def test_benign_hit_fails(self):
        e = self.entry(benign=(NEAR, {**ATTACK, "user": "bob"}))
        self.failed(e, "quiet", "fires on 1 record(s) of the benign file")
        self.assertEqual([1], e.benign_hits)

    def test_trivial_baseline_is_not_hard(self):
        e = self.entry(benign=(OTHER,))
        self.failed(e, "hard", "holds no near-miss or filtered record")
        self.assertIn("1 trivial", " ".join(m for _, m in e.failures))

    def test_benign_hit_on_the_only_hard_record_leaves_none(self):
        e = self.entry(benign=(ATTACK,))
        self.failed(e, "quiet", "fires on 1 record")
        self.failed(e, "hard", "holds no near-miss or filtered record")

    def test_near_miss_on_a_surface_field_does_not_count(self):
        e = self.entry(benign=({**ATTACK, "eventName": "GetSigninToken"},))
        self.failed(e, "hard", "holds no near-miss")
        self.assertIn("a surface field", " ".join(e.lines))

    def test_surface_near_miss_counts_with_a_chokepoint_waiver_that_holds(self):
        self.rule({**RULE, "detection": {"selection": {"eventName": "ConsoleLogin",
                                                       "eventSource": "signin"},
                                         "condition": "selection"}})
        attack = {**ATTACK, "eventSource": "signin"}
        benign = {**attack, "eventName": "GetSigninToken"}
        self.failed(self.entry(attack=(attack,), benign=(benign,)), "hard", "holds no near-miss")
        waiver = {"check": "chokepoint", "owner": "o", "reason": "r", "expires": "2999-01-01",
                  "digest": "0" * 64}
        self.failed(self.entry(attack=(attack,), benign=(benign,), waivers=[waiver]),
                    "hard", "holds no near-miss")
        waiver["digest"] = sufficiency.detection_digest(self.path)
        e = self.entry(attack=(attack,), benign=(benign,), waivers=[waiver])
        self.assertEqual("PASS", e.status)
        waiver["expires"] = "2020-01-01"
        self.failed(self.entry(attack=(attack,), benign=(benign,), waivers=[waiver]),
                    "hard", "holds no near-miss")

    def test_flip_that_no_attack_match_differs_on_does_not_count(self):
        # The rule has two branches; the attack uses the first, the benign record is
        # a near-miss of the second only.
        self.rule({**RULE, "detection": {
            "login": {"eventName": "ConsoleLogin", "mfa": "No"},
            "token": {"eventName": "GetToken", "scope": "admin"},
            "condition": "login or token"}})
        e = self.entry(benign=({"eventName": "GetToken", "scope": "read", "user": "x"},))
        self.failed(e, "hard", "holds no near-miss")
        self.assertIn("on every counted attack match", " ".join(e.lines))

    def test_filter_that_holds_only_through_a_documentation_address_does_not_count(self):
        self.rule({**RULE, "detection": {
            "selection": {"eventName": "ConsoleLogin", "mfa": "No"},
            "filter": {"ip|cidr": ["192.0.2.0/24", "10.1.0.0/16"]},
            "condition": "selection and not filter"}})
        e = self.entry(benign=({**ATTACK, "ip": "192.0.2.9"},))
        self.failed(e, "hard", "holds no near-miss or filtered")
        self.assertIn("documentation addresses (192.0.2.0/24)", " ".join(e.lines))
        e = self.entry(benign=({**ATTACK, "ip": "10.1.2.3"},))
        self.assertEqual("PASS", e.status)

    def test_correlation_counts_only_a_base_near_miss(self):
        def base(name, selection):
            return {"title": name, "name": name, "logsource": RULE["logsource"],
                    "detection": {"sel": selection, "condition": "sel"}}
        corr = {"title": "login then key", "correlation": {
            "type": "temporal", "rules": ["toy_login", "toy_key"], "group-by": ["user"],
            "timespan": "5m"}}
        with open(self.path, "w", encoding="utf-8") as fh:
            yaml.safe_dump_all([base("toy_login", {"eventName": "ConsoleLogin", "mfa": "No"}),
                                base("toy_key", {"eventName": "CreateKey", "scope": "admin"}),
                                corr], fh, sort_keys=False)

        def at(event, minute):
            return {**event, "timestamp": f"2026-01-01T00:{minute:02d}:00Z"}
        key = {"eventName": "CreateKey", "scope": "admin", "user": "demo-user"}
        attack = (at(ATTACK, 1), at(key, 2))
        e = self.entry(attack=attack, benign=(at(ATTACK, 1), at({**key, "scope": "read"}, 2)))
        self.assertEqual(("PASS", [0, 1]), (e.status, e.marked))
        self.assertEqual([{"index": None, "kind": "near-miss", "atoms": ["base:toy_key"]}],
                         e.hard)
        e = self.entry(attack=attack, benign=(at(ATTACK, 1), at(key, 30)))
        self.failed(e, "hard", "holds no near-miss")
        self.assertIn("only on a base atom", " ".join(e.lines))

    def test_missing_file_and_path_problems_fail(self):
        proof = {"evidence": [{"attack": "nope.json", "benign": "../outside.json"}]}
        e = evidence.check_rule(self.path, proof, root=self.root)[0]
        self.failed(e, "files", "nope.json: no such file")
        self.failed(e, "files", "leaves the directory of the project config")
        proof = {"evidence": [{"attack": os.path.join(self.root, "a.json"), "benign": "b"}]}
        self.failed(evidence.check_rule(self.path, proof, root=self.root)[0], "files",
                    "is an absolute path")

    def test_rule_that_does_not_load_fails(self):
        self.rule({"title": "broken", "logsource": {}, "detection": {"condition": "nothing"}})
        self.failed(self.entry(), "loads", "the rule does not load")

    def test_run_prints_each_entry_and_returns_one_on_a_failure(self):
        good = {"evidence": [{"attack": self.file("a.json", [ATTACK]),
                              "benign": self.file("b.json", [NEAR])}]}
        lines = []
        code, _ = evidence.run([(self.path, good), (self.path, None)], out=lines.append,
                               root=self.root, name=lambda p: os.path.relpath(p, self.root))
        self.assertEqual(0, code)
        self.assertIn("PASS  rule.yml [a.json / b.json]: 1/1 attack record(s) match", lines[0])
        self.assertIn("1 rule(s) name no evidence", lines[-1])
        bad = {"evidence": [{"attack": "a.json", "benign": self.file("c.json", [OTHER])}]}
        lines = []
        code, _ = evidence.run([(self.path, bad)], out=lines.append, root=self.root)
        self.assertEqual(1, code)
        self.assertTrue(any(line.startswith("      FAIL hard:") for line in lines))


class Loader(Planted):
    def load(self, content):
        return evidence.load_records(os.path.join(self.root, self.file("f.json", content)),
                                     "f.json")

    def refused(self, content, text):
        with self.assertRaises(evidence.EvidenceError) as caught:
            self.load(content)
        self.assertIn(text, str(caught.exception))

    def test_shapes(self):
        a, b = {"a": 1}, {"b": 2}
        self.assertEqual([a, b], self.load([a, b]))
        self.assertEqual([a], self.load(a))
        for env in evidence.ENVELOPES:
            self.assertEqual([a, b], self.load({env: [a, b], "nextPageToken": None}))
        self.assertEqual([a, b], self.load('{"a": 1}\n\n{"b": 2}\n'))
        self.assertEqual([a, b], self.load('{"Records": [{"a": 1}]}\n{"b": 2}\n'))
        self.assertEqual([], self.load(""))

    def test_refusals_name_the_place(self):
        self.refused("null", "f.json: JSON that is not an array or an object (null)")
        self.refused('[{"a": 1}, 2]', "f.json, element 2 of the array: a record that is not")
        self.refused('{"a": 1}\n[1]\n', "f.json, line 2: a record that is not a JSON object")
        self.refused('{"a": 1}\n{"b": \n', "f.json, line 2: not JSON")
        self.refused('{"a": ', "f.json, line 1: not JSON")
        self.refused('{"Records": null}', "whose key 'Records' is null, not a list")
        self.refused('{"Records": [], "meta": 1}', "that also holds the key 'meta'")
        self.refused('{"value": [], "nextLink": 3}', "whose page key 'nextLink' is a number")
        self.refused('{"Records": [{"a": 1}], "Records": []}', "two times")
        self.refused('[{"a": {"b": 1, "b": 2}}]', "f.json, element 1 of the array:")
        self.refused("﻿[]", "byte order mark")

    def test_bytes_that_are_not_utf8_and_a_directory(self):
        path = os.path.join(self.root, "raw.json")
        with open(path, "wb") as fh:
            fh.write(b'[]\n\xff')
        with self.assertRaises(evidence.EvidenceError) as caught:
            evidence.load_records(path, "raw.json")
        self.assertIn("raw.json, line 2: bytes that are not UTF-8", str(caught.exception))
        with self.assertRaises(evidence.EvidenceError) as caught:
            evidence.load_records(self.root, "dir")
        self.assertIn("a directory", str(caught.exception))

    def test_record_that_one_event_table_cannot_hold(self):
        path = os.path.join(self.root, self.file("f.json", [{"a.b": 1, "a": {"b": 2}}]))
        with self.assertRaises(evidence.EvidenceError) as caught:
            evidence.load_events(path, "f.json")
        self.assertIn("f.json, element 1 of the array: a record that one event table cannot "
                      "hold", str(caught.exception))


class Sufficiency(Planted):
    def test_evidence_counts_as_positive_and_negatives(self):
        proof = {"evidence": [{"attack": self.file("a.json", [ATTACK]),
                               "benign": self.file("b.json", [NEAR, OTHER])}]}
        r = sufficiency.check_rule(self.path, proof, name="rule.yml", root=self.root,
                                   relative=lambda p: os.path.relpath(p, self.root))
        self.assertEqual(("PASS", 1), (r.status, r.evidence_positives))
        self.assertEqual([("evidence:b.json#0", "near-miss", ["selection.mfa"])],
                         [(n["source"], n["kind"], n["atoms"]) for n in r.negatives])
        r = sufficiency.check_rule(self.path, None, name="rule.yml")
        self.assertEqual("FAIL", r.status)

    def test_evidence_that_cannot_be_read_counts_nothing(self):
        proof = {"evidence": [{"attack": "missing.json", "benign": "missing.json"}]}
        r = sufficiency.check_rule(self.path, proof, name="rule.yml", root=self.root)
        self.assertEqual(("FAIL", 0, []), (r.status, r.evidence_positives, r.negatives))


if __name__ == "__main__":
    unittest.main()
